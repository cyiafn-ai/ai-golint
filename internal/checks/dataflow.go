package checks

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"regexp"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/cyiafn-ai/ai-golint/internal/model"
)

func checkDataflow(ctx *Context) []model.Finding {
	if ctx.Mod == nil || len(ctx.Mod.AffectedProd) == 0 {
		return nil
	}
	var out []model.Finding
	out = append(out, checkDeadOrReadonlyCopy(ctx)...)
	out = append(out, checkRedundantGuardOrRoundtrip(ctx)...)
	out = append(out, checkLockHeldBlocking(ctx)...)
	out = append(out, checkBrokenContextChain(ctx)...)
	out = append(out, checkAsymmetricErrorHandling(ctx)...)
	return out
}

// Rule 13: dead-or-readonly-copy (ERROR when provably dead, CHALLENGE otherwise).
// Using go/ssa, detect copy/clone operations (slices.Clone, maps.Clone, bytes.Clone,
// copy, append([]T(nil)/{}, s...), map-copy for-range loops) where:
//  - The source value is a freshly owned local with no live use after the copy (ERROR), OR
//  - Neither original nor copy is mutated on any reachable path (CHALLENGE).
func checkDeadOrReadonlyCopy(ctx *Context) []model.Finding {
	prog, ssaPkgs := ctx.Mod.SSA()
	if prog == nil {
		return nil
	}

	affectedPaths := make(map[string]bool, len(ctx.Mod.AffectedProd))
	for _, p := range ctx.Mod.AffectedProd {
		affectedPaths[p.PkgPath] = true
	}

	var out []model.Finding
	seen := make(map[string]bool)

	for _, sp := range ssaPkgs {
		if sp == nil || !affectedPaths[sp.Pkg.Path()] {
			continue
		}
		for _, mem := range sp.Members {
			switch m := mem.(type) {
			case *ssa.Function:
				analyzeFuncCopies(ctx, m, &out, seen)
			case *ssa.Type:
				mset := prog.MethodSets.MethodSet(m.Type())
				for i := 0; i < mset.Len(); i++ {
					if fn := prog.MethodValue(mset.At(i)); fn != nil && fn.Pkg == sp {
						analyzeFuncCopies(ctx, fn, &out, seen)
					}
				}
				pmset := prog.MethodSets.MethodSet(types.NewPointer(m.Type()))
				for i := 0; i < pmset.Len(); i++ {
					if fn := prog.MethodValue(pmset.At(i)); fn != nil && fn.Pkg == sp {
						analyzeFuncCopies(ctx, fn, &out, seen)
					}
				}
			}
		}
	}

	// Also check AST-level map-copy loops and append([]T(nil), s...) idioms whose SSA lowering
	// might be obscured, intersected with SSA read-only/dead checks above.
	out = append(out, checkASTDeadCopyIdioms(ctx, seen)...)
	return out
}

func analyzeFuncCopies(ctx *Context, fn *ssa.Function, out *[]model.Finding, seen map[string]bool) {
	if fn == nil || len(fn.Blocks) == 0 {
		return
	}
	for _, af := range fn.AnonFuncs {
		analyzeFuncCopies(ctx, af, out, seen)
	}

	for _, blk := range fn.Blocks {
		for idx, instr := range blk.Instrs {
			if !ctx.posAdded(instr.Pos()) {
				continue
			}
			src, dst, kind := matchSSACopyInstr(instr)
			if src == nil || dst == nil {
				continue
			}
			rel, line, ok := ctx.posRelLine(instr.Pos())
			if !ok {
				continue
			}
			key := fmt.Sprintf("%s:%d", rel, line)
			if seen[key] {
				continue
			}

			// Case 1: Provably dead copy — source is a non-escaping freshly-allocated local
			// with no live use after this copy instruction, OR copy result is never used.
			if dstUnused(dst) {
				seen[key] = true
				*out = append(*out, model.Finding{
					File:       rel,
					Line:       line,
					Rule:       "dead-or-readonly-copy",
					Severity:   model.SeverityError,
					Why:        fmt.Sprintf("%s allocates a copy whose result is never used", kind),
					Suggestion: "remove the dead copy",
				})
				continue
			}

			if isOwnedLocalValue(src) && !valueLiveAfter(src, blk, idx) {
				seen[key] = true
				*out = append(*out, model.Finding{
					File:       rel,
					Line:       line,
					Rule:       "dead-or-readonly-copy",
					Severity:   model.SeverityError,
					Why:        fmt.Sprintf("%s copies a freshly owned local value that has no live use afterward", kind),
					Suggestion: "use the original value directly without cloning",
				})
				continue
			}

			// Case 2: Read-only copy — copy stays local (does not escape out of fn) and neither copy nor source is mutated.
			if !valueEscapesFunc(dst) && !valueMutatedInFunc(dst) && !valueMutatedInFunc(src) {
				seen[key] = true
				*out = append(*out, model.Finding{
					File:       rel,
					Line:       line,
					Rule:       "dead-or-readonly-copy",
					Severity:   model.SeverityChallenge,
					Why:        fmt.Sprintf("%s creates a local copy, but neither the original nor the copy is mutated", kind),
					Suggestion: "read from the original slice/map directly instead of copying",
				})
			}
		}
	}
}

func matchSSACopyInstr(instr ssa.Instruction) (src, dst ssa.Value, kind string) {
	switch x := instr.(type) {
	case *ssa.Call:
		if b, ok := x.Call.Value.(*ssa.Builtin); ok {
			switch b.Name() {
			case "copy":
				if len(x.Call.Args) == 2 {
					if _, isMake := x.Call.Args[0].(*ssa.MakeSlice); isMake {
						return x.Call.Args[1], x.Call.Args[0], "copy(make(...), src)"
					}
				}
			case "append":
				if len(x.Call.Args) == 2 {
					base := x.Call.Args[0]
					if isEmptySliceBase(base) && !isVarargsSlice(x.Call.Args[1]) {
						return x.Call.Args[1], x, "append([]T(nil), src...)"
					}
				}
			}
			return nil, nil, ""
		}
		callee := x.Call.StaticCallee()
		if callee == nil || len(x.Call.Args) != 1 {
			return nil, nil, ""
		}
		pkgPath, name := ssaFuncPkgAndName(callee)
		if name == "Clone" || strings.HasPrefix(name, "Clone[") {
			switch pkgPath {
			case "slices":
				return x.Call.Args[0], x, "slices.Clone"
			case "maps":
				return x.Call.Args[0], x, "maps.Clone"
			case "bytes":
				return x.Call.Args[0], x, "bytes.Clone"
			}
		}
	}
	return nil, nil, ""
}

// ssaFuncPkgAndName resolves the canonical package path and function name even for
// instantiated generic SSA functions where fn.Pkg may be nil.
func ssaFuncPkgAndName(fn *ssa.Function) (string, string) {
	if fn == nil {
		return "", ""
	}
	if obj := fn.Object(); obj != nil && obj.Pkg() != nil {
		return obj.Pkg().Path(), obj.Name()
	}
	if orig := fn.Origin(); orig != nil {
		if orig.Pkg != nil && orig.Pkg.Pkg != nil {
			return orig.Pkg.Pkg.Path(), orig.Name()
		}
		if obj := orig.Object(); obj != nil && obj.Pkg() != nil {
			return obj.Pkg().Path(), obj.Name()
		}
	}
	if fn.Pkg != nil && fn.Pkg.Pkg != nil {
		return fn.Pkg.Pkg.Path(), fn.Name()
	}
	return "", fn.Name()
}

// isVarargsSlice reports whether v is a compiler-synthesized slice backing `append(s, e1, e2)`
// (which lowers to `append(s, slice(new [N]T (varargs))...)` rather than `append(s, otherSlice...)`).
func isVarargsSlice(v ssa.Value) bool {
	sl, ok := v.(*ssa.Slice)
	if !ok {
		return false
	}
	alloc, ok := sl.X.(*ssa.Alloc)
	return ok && alloc.Comment == "varargs"
}

func isEmptySliceBase(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Const:
		return x.IsNil()
	case *ssa.Slice:
		// []T{} lowers to Slice(Alloc([0]T))
		if alloc, ok := x.X.(*ssa.Alloc); ok {
			if ptr, ok := alloc.Type().(*types.Pointer); ok {
				if arr, ok := ptr.Elem().(*types.Array); ok && arr.Len() == 0 {
					return true
				}
			}
		}
	case *ssa.MakeSlice:
		if c, ok := x.Len.(*ssa.Const); ok && c.Int64() == 0 {
			return true
		}
	}
	return false
}

func dstUnused(v ssa.Value) bool {
	refs := v.Referrers()
	if refs == nil {
		return true
	}
	for _, r := range *refs {
		if _, isDebug := r.(*ssa.DebugRef); isDebug {
			continue
		}
		return false
	}
	return true
}

// isOwnedLocalValue reports whether v originates from a fresh local allocation or non-aliased call result
// (i.e. NOT a parameter, global, struct field load, map/slice element load, or captured free variable).
func isOwnedLocalValue(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.MakeSlice, *ssa.MakeMap:
		return true
	case *ssa.Slice:
		if _, ok := x.X.(*ssa.Alloc); ok {
			return true
		}
	case *ssa.Call:
		if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "append" {
			return isEmptySliceBase(x.Call.Args[0]) || isOwnedLocalValue(x.Call.Args[0])
		}
		if callee := x.Call.StaticCallee(); callee != nil {
			p, name := ssaFuncPkgAndName(callee)
			if (p == "slices" || p == "maps" || p == "bytes") && name == "Clone" {
				return true
			}
		}
	case *ssa.UnOp:
		// UnOp *alloc where alloc is a local variable whose only stored values are owned locals.
		if x.Op == token.MUL {
			if alloc, ok := x.X.(*ssa.Alloc); ok {
				return allocStoresOnlyOwned(alloc)
			}
		}
	}
	return false
}

func allocStoresOnlyOwned(alloc *ssa.Alloc) bool {
	if alloc.Referrers() == nil {
		return false
	}
	stores := 0
	for _, r := range *alloc.Referrers() {
		switch instr := r.(type) {
		case *ssa.Store:
			if instr.Addr == alloc {
				stores++
				if !isOwnedLocalValue(instr.Val) {
					return false
				}
			}
		case *ssa.UnOp, *ssa.DebugRef:
			continue
		default:
			// Address passed to call or stored elsewhere -> aliased.
			return false
		}
	}
	return stores > 0
}

// valueLiveAfter reports whether v (or its underlying local alloc) has any non-debug use
// reachable after instrIdx in blk.
func valueLiveAfter(v ssa.Value, blk *ssa.BasicBlock, instrIdx int) bool {
	// If v is a load from a local alloc, check uses of that alloc too.
	targets := map[ssa.Value]bool{v: true}
	if un, ok := v.(*ssa.UnOp); ok && un.Op == token.MUL {
		if alloc, ok := un.X.(*ssa.Alloc); ok {
			targets[alloc] = true
		}
	}

	// Collect all instructions reachable strictly after (blk, instrIdx).
	for i := instrIdx + 1; i < len(blk.Instrs); i++ {
		if instrReadsAny(blk.Instrs[i], targets) {
			return true
		}
		// If overwritten into the same alloc before being read, it's killed on this path.
		if st, ok := blk.Instrs[i].(*ssa.Store); ok && targets[st.Addr] {
			return false
		}
	}

	visited := make(map[*ssa.BasicBlock]bool)
	queue := append([]*ssa.BasicBlock(nil), blk.Succs...)
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if visited[cur] {
			continue
		}
		visited[cur] = true
		killed := false
		for _, ins := range cur.Instrs {
			if instrReadsAny(ins, targets) {
				return true
			}
			if st, ok := ins.(*ssa.Store); ok && targets[st.Addr] {
				killed = true
				break
			}
		}
		if !killed {
			queue = append(queue, cur.Succs...)
		}
	}
	return false
}

func instrReadsAny(instr ssa.Instruction, targets map[ssa.Value]bool) bool {
	if _, isDebug := instr.(*ssa.DebugRef); isDebug {
		return false
	}
	var ops []*ssa.Value
	for _, op := range instr.Operands(ops) {
		if op == nil || *op == nil {
			continue
		}
		// Ignore store destination address (that's a write, not a read).
		if st, ok := instr.(*ssa.Store); ok && *op == st.Addr {
			continue
		}
		if targets[*op] {
			return true
		}
	}
	return false
}

func valueEscapesFunc(v ssa.Value) bool {
	visited := make(map[ssa.Value]bool)
	var check func(val ssa.Value) bool
	check = func(val ssa.Value) bool {
		if val == nil || visited[val] {
			return false
		}
		visited[val] = true
		refs := val.Referrers()
		if refs == nil {
			return false
		}
		for _, r := range *refs {
			switch instr := r.(type) {
			case *ssa.DebugRef, *ssa.Range, *ssa.Lookup, *ssa.Index:
				continue
			case *ssa.Return, *ssa.Send, *ssa.MakeClosure, *ssa.Go, *ssa.Defer:
				return true
			case *ssa.Store:
				if instr.Val == val {
					// Stored into a local alloc? Follow loads from that alloc; otherwise escapes (field/global/index).
					if alloc, ok := instr.Addr.(*ssa.Alloc); ok && !alloc.Heap {
						if check(alloc) {
							return true
						}
					} else {
						return true
					}
				}
			case *ssa.MapUpdate:
				if instr.Value == val {
					return true
				}
			case *ssa.UnOp:
				if instr.Op == token.MUL && check(instr) {
					return true
				}
			case *ssa.Phi:
				if check(instr) {
					return true
				}
			case *ssa.Slice:
				if check(instr) {
					return true
				}
			case *ssa.ChangeType:
				if check(instr) {
					return true
				}
			case *ssa.MakeInterface:
				// Passing to fmt/log/etc. might escape or be safe; conservatively treat MakeInterface as escaping.
				return true
			case *ssa.Call:
				if isReadOnlyCall(instr, val) {
					continue
				}
				return true
			}
		}
		return false
	}
	return check(v)
}

func valueMutatedInFunc(v ssa.Value) bool {
	visited := make(map[ssa.Value]bool)
	var check func(val ssa.Value) bool
	check = func(val ssa.Value) bool {
		if val == nil || visited[val] {
			return false
		}
		visited[val] = true
		refs := val.Referrers()
		if refs == nil {
			return false
		}
		for _, r := range *refs {
			switch instr := r.(type) {
			case *ssa.DebugRef, *ssa.Range, *ssa.Lookup, *ssa.Index:
				continue
			case *ssa.MapUpdate:
				if instr.Map == val {
					return true
				}
			case *ssa.IndexAddr:
				if instr.X == val && addrIsWritten(instr) {
					return true
				}
			case *ssa.Store:
				if instr.Val == val {
					if alloc, ok := instr.Addr.(*ssa.Alloc); ok && !alloc.Heap {
						if check(alloc) {
							return true
						}
					}
				}
			case *ssa.UnOp:
				if instr.Op == token.MUL && check(instr) {
					return true
				}
			case *ssa.Phi:
				if check(instr) {
					return true
				}
			case *ssa.Slice:
				if check(instr) {
					return true
				}
			case *ssa.Call:
				if b, ok := instr.Call.Value.(*ssa.Builtin); ok {
					switch b.Name() {
					case "len", "cap":
						continue
					case "delete":
						if len(instr.Call.Args) > 0 && instr.Call.Args[0] == val {
							return true
						}
					case "copy":
						if len(instr.Call.Args) > 0 && instr.Call.Args[0] == val {
							return true
						}
						continue
					case "append":
						if len(instr.Call.Args) > 0 && instr.Call.Args[0] == val {
							return true
						}
						continue
					}
				}
				if isReadOnlyCall(instr, val) {
					continue
				}
				return true
			}
		}
		return false
	}
	return check(v)
}

func addrIsWritten(addr ssa.Value) bool {
	if addr.Referrers() == nil {
		return false
	}
	for _, r := range *addr.Referrers() {
		switch instr := r.(type) {
		case *ssa.Store:
			if instr.Addr == addr {
				return true
			}
		case *ssa.FieldAddr:
			if addrIsWritten(instr) {
				return true
			}
		case *ssa.Call:
			// Passing element pointer to a call may mutate it.
			return true
		}
	}
	return false
}

func isReadOnlyCall(call *ssa.Call, val ssa.Value) bool {
	if b, ok := call.Call.Value.(*ssa.Builtin); ok {
		switch b.Name() {
		case "len", "cap":
			return true
		case "copy":
			return len(call.Call.Args) == 2 && call.Call.Args[1] == val && call.Call.Args[0] != val
		}
		return false
	}
	callee := call.Call.StaticCallee()
	if callee == nil {
		return false
	}
	pkgPath, name := ssaFuncPkgAndName(callee)
	switch pkgPath {
	case "slices":
		return name == "Clone" || strings.HasPrefix(name, "Contains") || strings.HasPrefix(name, "Index") ||
			strings.HasPrefix(name, "Equal") || strings.HasPrefix(name, "Compare") ||
			strings.HasPrefix(name, "Min") || strings.HasPrefix(name, "Max") ||
			strings.HasPrefix(name, "BinarySearch") || strings.HasPrefix(name, "IsSorted") ||
			strings.HasPrefix(name, "Values") || strings.HasPrefix(name, "All")
	case "maps":
		return name == "Clone" || strings.HasPrefix(name, "Equal") || strings.HasPrefix(name, "Keys") || strings.HasPrefix(name, "Values")
	case "bytes":
		return name == "Clone" || name == "Equal" || name == "Compare" || name == "Contains" || name == "Index" ||
			name == "HasPrefix" || name == "HasSuffix" || name == "Count" || name == "TrimSpace"
	case "strings":
		return name == "Join"
	}
	return false
}

// checkASTDeadCopyIdioms catches direct AST patterns such as:
//   x = slices.DeleteFunc(slices.Clone(x), ...)
//   map-copy `for k, v := range src { dst[k] = v }` where dst is never mutated after.
func checkASTDeadCopyIdioms(ctx *Context, seen map[string]bool) []model.Finding {
	var out []model.Finding
	for _, pkg := range ctx.Mod.AffectedProd {
		if pkg.TypesInfo == nil || len(pkg.Errors) > 0 {
			continue
		}
		info := pkg.TypesInfo
		for _, file := range pkg.Syntax {
			if isGeneratedFile(file) {
				continue
			}
			absPath := ctx.Mod.SyntaxFilePath(file)
			if strings.HasSuffix(absPath, "_test.go") {
				continue
			}

			ast.Inspect(file, func(n ast.Node) bool {
				asg, ok := n.(*ast.AssignStmt)
				if !ok || asg.Tok != token.ASSIGN || len(asg.Lhs) != 1 || len(asg.Rhs) != 1 || !ctx.posAdded(asg.Pos()) {
					return true
				}
				lhsID, ok := asg.Lhs[0].(*ast.Ident)
				if !ok {
					return true
				}
				lhsObj := info.Uses[lhsID]
				if lhsObj == nil {
					return true
				}
				// Check x = slices.DeleteFunc(slices.Clone(x), ...) or x = slices.Compact(slices.Clone(x))
				outerCall, ok := asg.Rhs[0].(*ast.CallExpr)
				if !ok || len(outerCall.Args) == 0 {
					return true
				}
				innerCall, ok := outerCall.Args[0].(*ast.CallExpr)
				if !ok || len(innerCall.Args) != 1 {
					return true
				}
				sel, ok := innerCall.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Clone" {
					return true
				}
				fnObj := info.Uses[sel.Sel]
				if fnObj == nil || fnObj.Pkg() == nil || (fnObj.Pkg().Path() != "slices" && fnObj.Pkg().Path() != "maps" && fnObj.Pkg().Path() != "bytes") {
					return true
				}
				argID, ok := innerCall.Args[0].(*ast.Ident)
				if !ok || info.Uses[argID] != lhsObj {
					return true
				}
				// Only if lhsObj is a local var (not a parameter or package var that caller may still alias).
				if v, ok := lhsObj.(*types.Var); ok && !v.IsField() {
					// Check if outerCall is a mutating slices.* function overwriting x itself.
					if outerSel, ok := outerCall.Fun.(*ast.SelectorExpr); ok {
						if oObj := info.Uses[outerSel.Sel]; oObj != nil && oObj.Pkg() != nil && oObj.Pkg().Path() == "slices" {
							rel, line, ok := ctx.posRelLine(innerCall.Pos())
							key := fmt.Sprintf("%s:%d", rel, line)
							if ok && !seen[key] {
								seen[key] = true
								out = append(out, model.Finding{
									File:       rel,
									Line:       line,
									Rule:       "dead-or-readonly-copy",
									Severity:   model.SeverityChallenge,
									Why:        fmt.Sprintf("overwriting %s with slices.%s(slices.Clone(%s)) clones right before replacing the binding", lhsID.Name, outerSel.Sel.Name, lhsID.Name),
									Suggestion: fmt.Sprintf("mutate %s in place if unaliased, or justify aliasing with // gotaste:allow", lhsID.Name),
								})
							}
						}
					}
				}
				return true
			})
		}
	}
	return out
}

// Rule 14: redundant-guard-or-roundtrip (ERROR).
// Dominated/redundant predicates:
//  - if x != nil { for range x } (for slice/map, NOT chan)
//  - duplicate identical bounds clamps in the same block
//  - if s != "" { dst.S = s } when dst is freshly zero-initialized
// Representation roundtrips (T -> U -> T):
//  - slices.Sorted(slices.Values(s))
//  - json.Marshal immediately followed by json.Unmarshal into map/struct
//  - len(string(rs[:n]))
//  - []rune(s[i:])[0] / []rune(s)[0]
//  - string([]byte(s)) / []byte(string(b))
func checkRedundantGuardOrRoundtrip(ctx *Context) []model.Finding {
	var out []model.Finding

	for _, pkg := range ctx.Mod.AffectedProd {
		if pkg.TypesInfo == nil || len(pkg.Errors) > 0 {
			continue
		}
		info := pkg.TypesInfo
		for _, file := range pkg.Syntax {
			if isGeneratedFile(file) {
				continue
			}
			absPath := ctx.Mod.SyntaxFilePath(file)
			if strings.HasSuffix(absPath, "_test.go") {
				continue
			}

			ast.Inspect(file, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.IfStmt:
					if !ctx.posAdded(x.Pos()) {
						return true
					}
					// 14a) if x != nil { for range x } (slice or map only, never chan).
					if x.Else == nil && x.Init == nil && len(x.Body.List) == 1 {
						if rng, ok := x.Body.List[0].(*ast.RangeStmt); ok {
							if guardedObj := matchNilOrLenGuard(x.Cond, info); guardedObj != nil {
								if rngID, ok := rng.X.(*ast.Ident); ok && info.Uses[rngID] == guardedObj {
									if isSliceOrMap(guardedObj.Type()) {
										rel, line, ok := ctx.posRelLine(x.Pos())
										if ok {
											out = append(out, model.Finding{
												File:       rel,
												Line:       line,
												Rule:       "redundant-guard-or-roundtrip",
												Severity:   model.SeverityError,
												Why:        "nil/len guard wrapping `for range` on a slice or map is redundant (ranging over nil/empty is a no-op)",
												Suggestion: "remove the outer `if` guard and range directly",
											})
										}
									}
								}
							}
						}
					}

				case *ast.BlockStmt:
					out = append(out, checkBlockRedundancies(ctx, x, info)...)

				case *ast.CallExpr:
					if !ctx.posAdded(x.Pos()) {
						return true
					}
					// 14d) slices.Sorted(slices.Values(s))
					if isSlicesSortedOfValues(x, info) {
						rel, line, ok := ctx.posRelLine(x.Pos())
						if ok {
							out = append(out, model.Finding{
								File:       rel,
								Line:       line,
								Rule:       "redundant-guard-or-roundtrip",
								Severity:   model.SeverityError,
								Why:        "slices.Sorted(slices.Values(s)) roundtrips a slice through an iterator just to sort it",
								Suggestion: "use slices.Sort (or slices.Clone + slices.Sort if preservation is needed)",
							})
						}
					}
					// 14f) len(string(rs[:n]))
					if isLenStringRuneSlice(x, info) {
						rel, line, ok := ctx.posRelLine(x.Pos())
						if ok {
							out = append(out, model.Finding{
								File:       rel,
								Line:       line,
								Rule:       "redundant-guard-or-roundtrip",
								Severity:   model.SeverityError,
								Why:        "len(string(runes)) allocates a string solely to count UTF-8 bytes",
								Suggestion: "sum utf8.RuneLen(r) over the rune slice without allocating a string",
							})
						}
					}
					// 14h) string([]byte(s)) or []byte(string(b))
					if why, sugg, ok := isStringBytesRoundtrip(x, info); ok {
						rel, line, ok := ctx.posRelLine(x.Pos())
						if ok {
							out = append(out, model.Finding{
								File:       rel,
								Line:       line,
								Rule:       "redundant-guard-or-roundtrip",
								Severity:   model.SeverityError,
								Why:        why,
								Suggestion: sugg,
							})
						}
					}

				case *ast.IndexExpr:
					if !ctx.posAdded(x.Pos()) {
						return true
					}
					// 14g) []rune(s[i:])[0] or []rune(s)[0]
					if isRuneSliceZeroIndex(x, info) {
						rel, line, ok := ctx.posRelLine(x.Pos())
						if ok {
							out = append(out, model.Finding{
								File:       rel,
								Line:       line,
								Rule:       "redundant-guard-or-roundtrip",
								Severity:   model.SeverityError,
								Why:        "[]rune(s)[0] converts the entire string to []rune just to read the first rune",
								Suggestion: "use r, _ := utf8.DecodeRuneInString(s)",
							})
						}
					}
				}
				return true
			})
		}
	}
	return out
}

func checkBlockRedundancies(ctx *Context, block *ast.BlockStmt, info *types.Info) []model.Finding {
	var out []model.Finding

	// Track freshly zero-initialized struct locals in this block: var dst T / dst := T{} / dst := &T{}.
	zeroInitFields := make(map[types.Object]map[string]bool) // obj -> set of fields already written/initialized
	// Track active bounds clamps seen in this block: canonical key -> var obj.
	activeClamps := make(map[string]types.Object)
	// Track json.Marshal outputs in this block: byteSliceObj -> line.
	jsonMarshaled := make(map[types.Object]bool)

	for _, stmt := range block.List {
		// Invalidate clamps if their variable is mutated.
		switch s := stmt.(type) {
		case *ast.DeclStmt:
			if gd, ok := s.Decl.(*ast.GenDecl); ok && gd.Tok == token.VAR {
				for _, sp := range gd.Specs {
					if vs, ok := sp.(*ast.ValueSpec); ok && len(vs.Values) == 0 {
						for _, nm := range vs.Names {
							if obj := info.Defs[nm]; obj != nil && unwrapNamedStruct(obj.Type()) != nil {
								zeroInitFields[obj] = make(map[string]bool)
							}
						}
					}
				}
			}

		case *ast.AssignStmt:
			// Check for fresh struct zero-init: dst := T{...} or dst := &T{...}
			if s.Tok == token.DEFINE && len(s.Lhs) == 1 && len(s.Rhs) == 1 {
				if id, ok := s.Lhs[0].(*ast.Ident); ok {
					if obj := info.Defs[id]; obj != nil {
						if initFields, ok := extractFreshStructLitFields(s.Rhs[0], info); ok {
							zeroInitFields[obj] = initFields
						}
					}
				}
			}
			// Track json.Marshal result var.
			if len(s.Lhs) >= 1 && len(s.Rhs) == 1 {
				if isJSONCall(s.Rhs[0], "Marshal", info) {
					if id, ok := s.Lhs[0].(*ast.Ident); ok {
						if obj := info.ObjectOf(id); obj != nil {
							jsonMarshaled[obj] = true
						}
					}
				}
				// Check json.Unmarshal(marshaledBytes, &target)
				if isJSONUnmarshalOf(s.Rhs[0], jsonMarshaled, info) && ctx.posAdded(s.Pos()) {
					rel, line, ok := ctx.posRelLine(s.Pos())
					if ok {
						out = append(out, model.Finding{
							File:       rel,
							Line:       line,
							Rule:       "redundant-guard-or-roundtrip",
							Severity:   model.SeverityError,
							Why:        "json.Marshal followed by json.Unmarshal roundtrips Go data through JSON bytes",
							Suggestion: "convert or copy fields directly in Go instead of serializing through JSON",
						})
					}
				}
			}
			// Mark field writes on tracked zero-init structs and invalidate clamps on assigned vars.
			for _, lhs := range s.Lhs {
				if sel, ok := lhs.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok {
						if obj := info.Uses[id]; obj != nil {
							if written, ok := zeroInitFields[obj]; ok {
								written[sel.Sel.Name] = true
							}
						}
					}
				}
				if id, ok := lhs.(*ast.Ident); ok {
					invalidateClampsFor(activeClamps, info.ObjectOf(id))
				}
			}

		case *ast.ExprStmt:
			if isJSONUnmarshalOf(s.X, jsonMarshaled, info) && ctx.posAdded(s.Pos()) {
				rel, line, ok := ctx.posRelLine(s.Pos())
				if ok {
					out = append(out, model.Finding{
						File:       rel,
						Line:       line,
						Rule:       "redundant-guard-or-roundtrip",
						Severity:   model.SeverityError,
						Why:        "json.Marshal followed by json.Unmarshal roundtrips Go data through JSON bytes",
						Suggestion: "convert or copy fields directly in Go instead of serializing through JSON",
					})
				}
			}

		case *ast.IfStmt:
			// Also check `if err := json.Unmarshal(b, &dst); err != nil`
			if s.Init != nil {
				if asg, ok := s.Init.(*ast.AssignStmt); ok && len(asg.Rhs) == 1 {
					if isJSONUnmarshalOf(asg.Rhs[0], jsonMarshaled, info) && ctx.posAdded(s.Pos()) {
						rel, line, ok := ctx.posRelLine(s.Pos())
						if ok {
							out = append(out, model.Finding{
								File:       rel,
								Line:       line,
								Rule:       "redundant-guard-or-roundtrip",
								Severity:   model.SeverityError,
								Why:        "json.Marshal followed by json.Unmarshal roundtrips Go data through JSON bytes",
								Suggestion: "convert or copy fields directly in Go instead of serializing through JSON",
							})
						}
					}
				}
			}

			// 14b) Duplicate identical bounds clamp in the same block.
			if clampKey, clampVar, ok := matchBoundsClamp(s, info); ok {
				if _, dup := activeClamps[clampKey]; dup {
					if ctx.posAdded(s.Pos()) {
						rel, line, ok := ctx.posRelLine(s.Pos())
						if ok {
							out = append(out, model.Finding{
								File:       rel,
								Line:       line,
								Rule:       "redundant-guard-or-roundtrip",
								Severity:   model.SeverityError,
								Why:        "duplicate identical bounds clamp in the same block",
								Suggestion: "remove the redundant clamp check",
							})
						}
					}
				} else {
					activeClamps[clampKey] = clampVar
				}
			}

			// 14c) if s != "" { dst.S = s } when dst is freshly zero-initialized and dst.S wasn't set.
			if dstObj, fieldName, ok := matchRedundantZeroFieldAssign(s, zeroInitFields, info); ok {
				if ctx.posAdded(s.Pos()) {
					rel, line, ok := ctx.posRelLine(s.Pos())
					if ok {
						out = append(out, model.Finding{
							File:       rel,
							Line:       line,
							Rule:       "redundant-guard-or-roundtrip",
							Severity:   model.SeverityError,
							Why:        fmt.Sprintf("non-zero guard around assigning freshly zero-initialized field .%s is redundant", fieldName),
							Suggestion: fmt.Sprintf("assign .%s unconditionally", fieldName),
						})
					}
				}
				zeroInitFields[dstObj][fieldName] = true
			}
		}
	}
	return out
}

func matchNilOrLenGuard(cond ast.Expr, info *types.Info) types.Object {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok {
		return nil
	}
	// x != nil
	if bin.Op == token.NEQ {
		if id, ok := bin.X.(*ast.Ident); ok && isNilIdent(bin.Y, info) {
			return info.Uses[id]
		}
		if id, ok := bin.Y.(*ast.Ident); ok && isNilIdent(bin.X, info) {
			return info.Uses[id]
		}
	}
	// len(x) > 0 or len(x) != 0
	if bin.Op == token.GTR || bin.Op == token.NEQ {
		if lit, ok := bin.Y.(*ast.BasicLit); ok && lit.Value == "0" {
			if call, ok := bin.X.(*ast.CallExpr); ok && len(call.Args) == 1 {
				if fnID, ok := call.Fun.(*ast.Ident); ok && fnID.Name == "len" {
					if argID, ok := call.Args[0].(*ast.Ident); ok {
						return info.Uses[argID]
					}
				}
			}
		}
	}
	return nil
}

func isNilIdent(e ast.Expr, info *types.Info) bool {
	id, ok := e.(*ast.Ident)
	if !ok || id.Name != "nil" {
		return false
	}
	obj := info.Uses[id]
	return obj != nil && obj.Pkg() == nil
}

func isSliceOrMap(t types.Type) bool {
	if t == nil {
		return false
	}
	switch t.Underlying().(type) {
	case *types.Slice, *types.Map:
		return true
	}
	return false
}

func extractFreshStructLitFields(expr ast.Expr, info *types.Info) (map[string]bool, bool) {
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		expr = u.X
	}
	cl, ok := expr.(*ast.CompositeLit)
	if !ok {
		return nil, false
	}
	tv, ok := info.Types[cl]
	if !ok || unwrapNamedStruct(tv.Type) == nil {
		return nil, false
	}
	written := make(map[string]bool)
	for _, elt := range cl.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if kID, ok := kv.Key.(*ast.Ident); ok {
				written[kID.Name] = true
			}
		} else {
			// Unkeyed struct literal initializes all fields.
			return nil, false
		}
	}
	return written, true
}

func matchBoundsClamp(ifStmt *ast.IfStmt, info *types.Info) (string, types.Object, bool) {
	if ifStmt.Init != nil || ifStmt.Else != nil || len(ifStmt.Body.List) != 1 {
		return "", nil, false
	}
	bin, ok := ifStmt.Cond.(*ast.BinaryExpr)
	if !ok {
		return "", nil, false
	}
	if bin.Op != token.LSS && bin.Op != token.LEQ && bin.Op != token.GTR && bin.Op != token.GEQ {
		return "", nil, false
	}
	asg, ok := ifStmt.Body.List[0].(*ast.AssignStmt)
	if !ok || asg.Tok != token.ASSIGN || len(asg.Lhs) != 1 || len(asg.Rhs) != 1 {
		return "", nil, false
	}
	varID, ok := bin.X.(*ast.Ident)
	if !ok {
		return "", nil, false
	}
	lhsID, ok := asg.Lhs[0].(*ast.Ident)
	if !ok {
		return "", nil, false
	}
	vObj := info.Uses[varID]
	if vObj == nil || info.Uses[lhsID] != vObj {
		return "", nil, false
	}
	boundStr := simpleExprKey(bin.Y, info)
	rhsStr := simpleExprKey(asg.Rhs[0], info)
	if boundStr == "" || boundStr != rhsStr {
		return "", nil, false
	}
	key := fmt.Sprintf("%p:%s:%s", vObj, bin.Op.String(), boundStr)
	return key, vObj, true
}

func simpleExprKey(e ast.Expr, info *types.Info) string {
	switch x := e.(type) {
	case *ast.BasicLit:
		return x.Value
	case *ast.Ident:
		if obj := info.Uses[x]; obj != nil {
			return fmt.Sprintf("obj:%p", obj)
		}
		return x.Name
	case *ast.UnaryExpr:
		if x.Op == token.SUB {
			if s := simpleExprKey(x.X, info); s != "" {
				return "-" + s
			}
		}
	}
	return ""
}

func invalidateClampsFor(clamps map[string]types.Object, obj types.Object) {
	if obj == nil {
		return
	}
	for k, v := range clamps {
		if v == obj {
			delete(clamps, k)
		}
	}
}

func matchRedundantZeroFieldAssign(ifStmt *ast.IfStmt, zeroInit map[types.Object]map[string]bool, info *types.Info) (types.Object, string, bool) {
	if ifStmt.Init != nil || ifStmt.Else != nil || len(ifStmt.Body.List) != 1 {
		return nil, "", false
	}
	asg, ok := ifStmt.Body.List[0].(*ast.AssignStmt)
	if !ok || asg.Tok != token.ASSIGN || len(asg.Lhs) != 1 || len(asg.Rhs) != 1 {
		return nil, "", false
	}
	sel, ok := asg.Lhs[0].(*ast.SelectorExpr)
	if !ok {
		return nil, "", false
	}
	dstID, ok := sel.X.(*ast.Ident)
	if !ok {
		return nil, "", false
	}
	dstObj := info.Uses[dstID]
	written, ok := zeroInit[dstObj]
	if !ok || written[sel.Sel.Name] {
		return nil, "", false
	}
	rhsID, ok := asg.Rhs[0].(*ast.Ident)
	if !ok {
		return nil, "", false
	}
	valObj := info.Uses[rhsID]
	if valObj == nil {
		return nil, "", false
	}

	// Check condition is `s != ""`, `n != 0`, or `b` (for bool).
	switch c := ifStmt.Cond.(type) {
	case *ast.Ident:
		if info.Uses[c] == valObj {
			if basic, ok := valObj.Type().Underlying().(*types.Basic); ok && basic.Kind() == types.Bool {
				return dstObj, sel.Sel.Name, true
			}
		}
	case *ast.BinaryExpr:
		if c.Op == token.NEQ {
			if id, ok := c.X.(*ast.Ident); ok && info.Uses[id] == valObj && isZeroLit(c.Y) {
				return dstObj, sel.Sel.Name, true
			}
			if id, ok := c.Y.(*ast.Ident); ok && info.Uses[id] == valObj && isZeroLit(c.X) {
				return dstObj, sel.Sel.Name, true
			}
		}
	}
	return nil, "", false
}

func isZeroLit(e ast.Expr) bool {
	lit, ok := e.(*ast.BasicLit)
	if !ok {
		return false
	}
	return lit.Value == `""` || lit.Value == "0"
}

func isSlicesSortedOfValues(call *ast.CallExpr, info *types.Info) bool {
	if len(call.Args) != 1 {
		return false
	}
	outerSel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || outerSel.Sel.Name != "Sorted" {
		return false
	}
	outerObj := info.Uses[outerSel.Sel]
	if outerObj == nil || outerObj.Pkg() == nil || outerObj.Pkg().Path() != "slices" {
		return false
	}
	inner, ok := call.Args[0].(*ast.CallExpr)
	if !ok || len(inner.Args) != 1 {
		return false
	}
	innerSel, ok := inner.Fun.(*ast.SelectorExpr)
	if !ok || innerSel.Sel.Name != "Values" {
		return false
	}
	innerObj := info.Uses[innerSel.Sel]
	return innerObj != nil && innerObj.Pkg() != nil && innerObj.Pkg().Path() == "slices"
}

func isLenStringRuneSlice(call *ast.CallExpr, info *types.Info) bool {
	id, ok := call.Fun.(*ast.Ident)
	if !ok || id.Name != "len" || len(call.Args) != 1 {
		return false
	}
	strConv, ok := call.Args[0].(*ast.CallExpr)
	if !ok || len(strConv.Args) != 1 {
		return false
	}
	if tv, ok := info.Types[strConv.Fun]; !ok || !tv.IsType() || tv.Type.String() != "string" {
		return false
	}
	argTV, ok := info.Types[strConv.Args[0]]
	if !ok || argTV.Type == nil {
		return false
	}
	sl, ok := argTV.Type.Underlying().(*types.Slice)
	if !ok {
		return false
	}
	b, ok := sl.Elem().Underlying().(*types.Basic)
	return ok && b.Kind() == types.Int32
}

func isRuneSliceZeroIndex(ix *ast.IndexExpr, info *types.Info) bool {
	lit, ok := ix.Index.(*ast.BasicLit)
	if !ok || lit.Value != "0" {
		return false
	}
	conv, ok := ix.X.(*ast.CallExpr)
	if !ok || len(conv.Args) != 1 {
		return false
	}
	funTV, ok := info.Types[conv.Fun]
	if !ok || !funTV.IsType() {
		return false
	}
	sl, ok := funTV.Type.Underlying().(*types.Slice)
	if !ok {
		return false
	}
	elem, ok := sl.Elem().Underlying().(*types.Basic)
	if !ok || elem.Kind() != types.Int32 {
		return false
	}
	argTV, ok := info.Types[conv.Args[0]]
	if !ok || argTV.Type == nil {
		return false
	}
	argB, ok := argTV.Type.Underlying().(*types.Basic)
	return ok && argB.Kind() == types.String
}

func isStringBytesRoundtrip(call *ast.CallExpr, info *types.Info) (why, sugg string, ok bool) {
	if len(call.Args) != 1 {
		return "", "", false
	}
	outerTV, exists := info.Types[call.Fun]
	if !exists || !outerTV.IsType() {
		return "", "", false
	}
	inner, isCall := call.Args[0].(*ast.CallExpr)
	if !isCall || len(inner.Args) != 1 {
		return "", "", false
	}
	innerTV, exists := info.Types[inner.Fun]
	if !exists || !innerTV.IsType() {
		return "", "", false
	}
	argTV, exists := info.Types[inner.Args[0]]
	if !exists || argTV.Type == nil {
		return "", "", false
	}
	if isBasicString(outerTV.Type) && isByteSlice(innerTV.Type) && isBasicString(argTV.Type) {
		return "string([]byte(s)) redundantly copies a string to []byte and back to string", "use the string directly (or strings.Clone if detaching a substring)", true
	}
	if isByteSlice(outerTV.Type) && isBasicString(innerTV.Type) && isByteSlice(argTV.Type) {
		return "[]byte(string(b)) redundantly converts []byte to string and back to []byte", "use bytes.Clone(b) or use b directly", true
	}
	return "", "", false
}

func isBasicString(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Kind() == types.String
}

func isByteSlice(t types.Type) bool {
	sl, ok := t.Underlying().(*types.Slice)
	if !ok {
		return false
	}
	b, ok := sl.Elem().Underlying().(*types.Basic)
	return ok && b.Kind() == types.Uint8
}

func isJSONCall(expr ast.Expr, fnName string, info *types.Info) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != fnName {
		return false
	}
	obj := info.Uses[sel.Sel]
	return obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "encoding/json"
}

func isJSONUnmarshalOf(expr ast.Expr, marshaled map[types.Object]bool, info *types.Info) bool {
	if !isJSONCall(expr, "Unmarshal", info) {
		return false
	}
	call := expr.(*ast.CallExpr)
	if len(call.Args) != 2 {
		return false
	}
	id, ok := call.Args[0].(*ast.Ident)
	if !ok {
		return false
	}
	return marshaled[info.Uses[id]]
}

// Rule 15: lock-held-blocking (ERROR).
// Using go/ssa + callgraph, trace calls reachable while holding sync.Mutex / sync.RWMutex
// and flag paths reaching blocking I/O or waits.
func checkLockHeldBlocking(ctx *Context) []model.Finding {
	prog, ssaPkgs := ctx.Mod.SSA()
	if prog == nil {
		return nil
	}
	affectedPaths := make(map[string]bool, len(ctx.Mod.AffectedProd))
	for _, p := range ctx.Mod.AffectedProd {
		affectedPaths[p.PkgPath] = true
	}

	var out []model.Finding
	seen := make(map[string]bool)

	for _, sp := range ssaPkgs {
		if sp == nil || !affectedPaths[sp.Pkg.Path()] {
			continue
		}
		for _, mem := range sp.Members {
			switch m := mem.(type) {
			case *ssa.Function:
				analyzeFuncLocks(ctx, m, &out, seen)
			case *ssa.Type:
				for _, mset := range []*types.MethodSet{
					prog.MethodSets.MethodSet(m.Type()),
					prog.MethodSets.MethodSet(types.NewPointer(m.Type())),
				} {
					for i := 0; i < mset.Len(); i++ {
						if fn := prog.MethodValue(mset.At(i)); fn != nil && fn.Pkg == sp {
							analyzeFuncLocks(ctx, fn, &out, seen)
						}
					}
				}
			}
		}
	}
	return out
}

func analyzeFuncLocks(ctx *Context, fn *ssa.Function, out *[]model.Finding, seen map[string]bool) {
	if fn == nil || len(fn.Blocks) == 0 {
		return
	}
	for _, af := range fn.AnonFuncs {
		analyzeFuncLocks(ctx, af, out, seen)
	}

	// Quick pre-check: does fn call Lock/RLock at all?
	hasLock := false
	for _, blk := range fn.Blocks {
		for _, instr := range blk.Instrs {
			if call, ok := instr.(*ssa.Call); ok {
				if isSyncLockCall(&call.Call) {
					hasLock = true
					break
				}
			}
		}
		if hasLock {
			break
		}
	}
	if !hasLock {
		return
	}

	// Forward dataflow: track which mutex keys are held at the entry of each basic block.
	// Mutex key is the string representation of the receiver SSA value (e.g. FieldAddr or Global).
	inHeld := make(map[*ssa.BasicBlock]map[string]bool, len(fn.Blocks))
	outHeld := make(map[*ssa.BasicBlock]map[string]bool, len(fn.Blocks))
	for _, blk := range fn.Blocks {
		inHeld[blk] = make(map[string]bool)
		outHeld[blk] = make(map[string]bool)
	}

	changed := true
	for iter := 0; changed && iter < 20; iter++ {
		changed = false
		for _, blk := range fn.Blocks {
			// Union of predecessors' outHeld.
			cur := make(map[string]bool)
			for _, pred := range blk.Preds {
				for k := range outHeld[pred] {
					cur[k] = true
				}
			}
			if !mapsEqual(inHeld[blk], cur) {
				inHeld[blk] = cloneStrSet(cur)
			}
			// Simulate block instructions.
			held := cloneStrSet(cur)
			for _, instr := range blk.Instrs {
				if call, ok := instr.(*ssa.Call); ok {
					if key, ok := lockReceiverKey(&call.Call); ok {
						held[key] = true
					} else if key, ok := unlockReceiverKey(&call.Call); ok {
						delete(held, key)
					}
				}
			}
			if !mapsEqual(outHeld[blk], held) {
				outHeld[blk] = held
				changed = true
			}
		}
	}

	// Inspect calls executed while at least one mutex is held.
	for _, blk := range fn.Blocks {
		held := cloneStrSet(inHeld[blk])
		for _, instr := range blk.Instrs {
			switch x := instr.(type) {
			case *ssa.Call:
				if key, ok := lockReceiverKey(&x.Call); ok {
					held[key] = true
					continue
				}
				if key, ok := unlockReceiverKey(&x.Call); ok {
					delete(held, key)
					continue
				}
				if len(held) == 0 {
					continue
				}
				if !ctx.posAdded(x.Pos()) {
					continue
				}
				callee := x.Call.StaticCallee()
				if callee == nil {
					continue
				}
				guardingFile := heldLockGuardsFile(held, fn)
				chain := findBlockingCallChain(ctx, callee, guardingFile, 0, make(map[*ssa.Function]bool))
				if len(chain) == 0 {
					continue
				}
				rel, line, ok := ctx.posRelLine(x.Pos())
				if !ok {
					continue
				}
				key := fmt.Sprintf("%s:%d:%s", rel, line, chain[len(chain)-1])
				if seen[key] {
					continue
				}
				seen[key] = true
				*out = append(*out, model.Finding{
					File:       rel,
					Line:       line,
					Rule:       "lock-held-blocking",
					Severity:   model.SeverityError,
					Why:        fmt.Sprintf("blocking operation reached while holding mutex: %s", strings.Join(chain, " -> ")),
					Suggestion: "copy needed state, unlock the mutex before performing I/O or waiting, then re-lock if needed",
				})
			}
		}
	}
}

func isSyncLockCall(c *ssa.CallCommon) bool {
	_, ok := lockReceiverKey(c)
	return ok
}

func lockReceiverKey(c *ssa.CallCommon) (string, bool) {
	callee := c.StaticCallee()
	if callee == nil || callee.Pkg == nil || callee.Pkg.Pkg.Path() != "sync" {
		return "", false
	}
	if callee.Name() != "Lock" && callee.Name() != "RLock" {
		return "", false
	}
	if len(c.Args) == 0 {
		return "", false
	}
	if !isSyncMutexType(c.Args[0].Type()) {
		return "", false
	}
	return mutexValueKey(c.Args[0]), true
}

func unlockReceiverKey(c *ssa.CallCommon) (string, bool) {
	callee := c.StaticCallee()
	if callee == nil || callee.Pkg == nil || callee.Pkg.Pkg.Path() != "sync" {
		return "", false
	}
	if callee.Name() != "Unlock" && callee.Name() != "RUnlock" {
		return "", false
	}
	if len(c.Args) == 0 {
		return "", false
	}
	if !isSyncMutexType(c.Args[0].Type()) {
		return "", false
	}
	return mutexValueKey(c.Args[0]), true
}

func isSyncMutexType(t types.Type) bool {
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := t.(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Pkg() == nil {
		return false
	}
	return named.Obj().Pkg().Path() == "sync" && (named.Obj().Name() == "Mutex" || named.Obj().Name() == "RWMutex")
}

func mutexValueKey(v ssa.Value) string {
	switch x := v.(type) {
	case *ssa.FieldAddr:
		return fmt.Sprintf("field(%s.%d)", mutexValueKey(x.X), x.Field)
	case *ssa.Global:
		return "global(" + x.String() + ")"
	case *ssa.UnOp:
		if x.Op == token.MUL {
			return "*" + mutexValueKey(x.X)
		}
	}
	return v.Name()
}

func heldLockGuardsFile(_ map[string]bool, fn *ssa.Function) bool {
	if fn == nil || fn.Signature == nil || fn.Signature.Recv() == nil {
		return false
	}
	t := fn.Signature.Recv().Type()
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for i := 0; i < st.NumFields(); i++ {
		ft := st.Field(i).Type()
		if ptr, ok := ft.(*types.Pointer); ok {
			ft = ptr.Elem()
		}
		if named, ok := ft.(*types.Named); ok && named.Obj() != nil && named.Obj().Pkg() != nil {
			p := named.Obj().Pkg().Path()
			nm := named.Obj().Name()
			if (p == "os" && nm == "File") || strings.HasSuffix(p, "/wal") || strings.Contains(strings.ToLower(nm), "segment") || strings.Contains(strings.ToLower(nm), "file") {
				return true
			}
		}
	}
	return false
}

func findBlockingCallChain(ctx *Context, fn *ssa.Function, guardingFile bool, depth int, visited map[*ssa.Function]bool) []string {
	if fn == nil || depth > 3 || visited[fn] {
		return nil
	}
	if label, ok := isBlockingStdFunc(fn, guardingFile); ok {
		return []string{label}
	}
	// Do not walk deep into external/stdlib package internals (e.g. exec.LookPath -> os.Stat).
	pkgPath, _ := ssaFuncPkgAndName(fn)
	if pkgPath == "" || !ctx.Mod.IsInModule(pkgPath) {
		return nil
	}
	if len(fn.Blocks) == 0 {
		return nil
	}
	visited[fn] = true
	for _, blk := range fn.Blocks {
		for _, instr := range blk.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			callee := call.Call.StaticCallee()
			if callee == nil {
				continue
			}
			if sub := findBlockingCallChain(ctx, callee, guardingFile, depth+1, visited); len(sub) > 0 {
				return append([]string{fn.Name()}, sub...)
			}
		}
	}
	return nil
}

func isBlockingStdFunc(fn *ssa.Function, guardingFile bool) (string, bool) {
	if fn == nil || fn.Pkg == nil {
		return "", false
	}
	pkgPath := fn.Pkg.Pkg.Path()
	name := fn.Name()
	recvName := ""
	if sig := fn.Signature; sig != nil && sig.Recv() != nil {
		t := sig.Recv().Type()
		if p, ok := t.(*types.Pointer); ok {
			t = p.Elem()
		}
		if named, ok := t.(*types.Named); ok {
			recvName = named.Obj().Name()
		}
	}

	switch pkgPath {
	case "os":
		switch name {
		case "ReadFile", "WriteFile", "Wait":
			if recvName != "" {
				return fmt.Sprintf("(*os.%s).%s", recvName, name), true
			}
			return "os." + name, true
		case "Open", "OpenFile", "Create", "CreateTemp",
			"Mkdir", "MkdirAll", "MkdirTemp", "Remove", "RemoveAll", "Rename",
			"Stat", "Lstat", "ReadDir", "Chmod", "Chown", "Symlink", "Readlink",
			"Read", "Write", "ReadAt", "WriteAt", "WriteString", "Sync", "Close":
			if guardingFile {
				return "", false
			}
			if recvName != "" {
				return fmt.Sprintf("(*os.%s).%s", recvName, name), true
			}
			return "os." + name, true
		}
	case "os/exec":
		switch name {
		case "Run", "Output", "CombinedOutput", "Wait", "Start":
			return fmt.Sprintf("(*exec.%s).%s", recvName, name), true
		}
	case "net":
		switch name {
		case "Dial", "DialTimeout", "DialContext", "DialTCP", "DialUDP", "DialIP", "DialUnix",
			"Listen", "ListenTCP", "ListenUDP", "ListenUnix", "LookupHost", "LookupIP", "LookupAddr",
			"Accept", "Read", "Write", "ReadFrom", "WriteTo":
			if recvName != "" {
				return fmt.Sprintf("(*net.%s).%s", recvName, name), true
			}
			return "net." + name, true
		}
	case "net/http":
		switch name {
		case "Get", "Post", "PostForm", "Head", "Do", "ListenAndServe", "ListenAndServeTLS":
			if recvName != "" {
				return fmt.Sprintf("(*http.%s).%s", recvName, name), true
			}
			return "http." + name, true
		}
	case "database/sql":
		switch name {
		case "Open", "Query", "QueryContext", "QueryRow", "QueryRowContext",
			"Exec", "ExecContext", "Begin", "BeginTx", "Ping", "PingContext",
			"Prepare", "PrepareContext", "Commit", "Rollback", "Next":
			if recvName != "" {
				return fmt.Sprintf("(*sql.%s).%s", recvName, name), true
			}
			return "sql." + name, true
		}
	case "path/filepath":
		if name == "WalkDir" || name == "Walk" {
			return "filepath." + name, true
		}
	case "sync":
		if recvName == "WaitGroup" && name == "Wait" {
			return "(*sync.WaitGroup).Wait", true
		}
	case "time":
		if name == "Sleep" {
			return "time.Sleep", true
		}
	}
	return "", false
}

func cloneStrSet(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}

func mapsEqual(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// Rule 16: broken-context-chain (ERROR).
// Calling context.Background() or context.TODO() inside a function that already takes
// a context.Context parameter.
func checkBrokenContextChain(ctx *Context) []model.Finding {
	var out []model.Finding
	for _, pkg := range ctx.Mod.AffectedProd {
		if pkg.TypesInfo == nil || len(pkg.Errors) > 0 {
			continue
		}
		info := pkg.TypesInfo
		for _, file := range pkg.Syntax {
			if isGeneratedFile(file) {
				continue
			}
			absPath := ctx.Mod.SyntaxFilePath(file)
			if strings.HasSuffix(absPath, "_test.go") {
				continue
			}
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil || !ctx.nodeInDiff(fn) {
					continue
				}
				ctxParam := findNamedContextParam(fn.Type, info)
				inspectContextChain(ctx, fn.Body, ctxParam, info, &out)
			}
		}
	}
	return out
}

func findNamedContextParam(ft *ast.FuncType, info *types.Info) string {
	if ft == nil || ft.Params == nil {
		return ""
	}
	for _, field := range ft.Params.List {
		tv, ok := info.Types[field.Type]
		if !ok || !isContextType(tv.Type) {
			continue
		}
		for _, nm := range field.Names {
			if nm.Name != "_" {
				return nm.Name
			}
		}
	}
	return ""
}

func inspectContextChain(ctx *Context, node ast.Node, ctxParam string, info *types.Info, out *[]model.Finding) {
	if node == nil {
		return
	}
	ast.Inspect(node, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		if fl, ok := n.(*ast.FuncLit); ok && n != node {
			innerParam := findNamedContextParam(fl.Type, info)
			if innerParam == "" {
				innerParam = ctxParam
			}
			inspectContextChain(ctx, fl.Body, innerParam, info, out)
			return false
		}
		if ctxParam == "" {
			return true
		}
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 0 || !ctx.posAdded(call.Pos()) {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "Background" && sel.Sel.Name != "TODO") {
			return true
		}
		obj := info.Uses[sel.Sel]
		if obj == nil || obj.Pkg() == nil || obj.Pkg().Path() != "context" {
			return true
		}
		rel, line, ok := ctx.posRelLine(call.Pos())
		if ok {
			*out = append(*out, model.Finding{
				File:       rel,
				Line:       line,
				Rule:       "broken-context-chain",
				Severity:   model.SeverityError,
				Why:        fmt.Sprintf("context.%s() breaks cancellation/deadline propagation when %q is already in scope", sel.Sel.Name, ctxParam),
				Suggestion: fmt.Sprintf("propagate %s (or use context.WithoutCancel(%s) if intentional detachment is required)", ctxParam, ctxParam),
			})
		}
		return true
	})
}

// Rule 17: asymmetric-error-handling (ERROR / CHALLENGE).
//  - Same error-returning callee F has its error checked at some call sites and `_ = F()` discarded at others.
//  - `_ = localParam` (blanking an unused parameter/local instead of removing it).
//  - `defer func() { _ = x.Close() }()` closure wrappers (when x is not reassigned).
//  - Newly added `//nolint` / `#nosec` suppressions (CHALLENGE — require reason, verify #nosec matches usage).
func checkAsymmetricErrorHandling(ctx *Context) []model.Finding {
	var out []model.Finding

	for _, pkg := range ctx.Mod.AffectedProd {
		if pkg.TypesInfo == nil || len(pkg.Errors) > 0 {
			continue
		}
		info := pkg.TypesInfo

		// 17a) Collect checked vs discarded error calls per callee across the package.
		checkedCallees := make(map[types.Object]bool)
		type discardedCall struct {
			callee types.Object
			name   string
			pos    token.Pos
		}
		var discarded []discardedCall

		// Collect package imports for #nosec verification.
		pkgImports := make(map[string]bool)
		for impPath := range pkg.Imports {
			pkgImports[impPath] = true
		}

		for _, file := range pkg.Syntax {
			if isGeneratedFile(file) {
				continue
			}
			absPath := ctx.Mod.SyntaxFilePath(file)
			if strings.HasSuffix(absPath, "_test.go") {
				continue
			}

			// 17d) Check newly added //nolint and #nosec comments.
			out = append(out, checkSuppressionComments(ctx, file, pkgImports)...)

			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}

				// Track which variables are reassigned inside fn (for safe defer-close check).
				reassigned := collectReassignedVars(fn.Body, info)

				// Track variable uses inside fn (for _ = localParam detection).
				localUseCount := make(map[types.Object]int)
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					if id, ok := n.(*ast.Ident); ok {
						if obj := info.Uses[id]; obj != nil {
							localUseCount[obj]++
						}
					}
					return true
				})

				ast.Inspect(fn.Body, func(n ast.Node) bool {
					switch x := n.(type) {
					case *ast.AssignStmt:
						// Check error-returning call assignments.
						if len(x.Rhs) == 1 {
							if call, ok := x.Rhs[0].(*ast.CallExpr); ok {
								if callee, cname, errIdx := errorReturningCallee(call, info); callee != nil && errIdx < len(x.Lhs) {
									lhsID, isID := x.Lhs[errIdx].(*ast.Ident)
									if isID && lhsID.Name == "_" {
										if ctx.posAdded(x.Pos()) {
											discarded = append(discarded, discardedCall{callee: callee, name: cname, pos: x.Pos()})
										}
									} else {
										checkedCallees[callee] = true
									}
								}
							}
						}

						// 17b) `_ = localParam` (blanking an unused parameter or local var).
						if x.Tok == token.ASSIGN && len(x.Lhs) == 1 && len(x.Rhs) == 1 && ctx.posAdded(x.Pos()) {
							lhsID, ok1 := x.Lhs[0].(*ast.Ident)
							rhsID, ok2 := x.Rhs[0].(*ast.Ident)
							if ok1 && ok2 && lhsID.Name == "_" {
								if v, ok := info.Uses[rhsID].(*types.Var); ok && !v.IsField() {
									// Must be local/parameter (not package-level var).
									if v.Parent() != nil && pkg.Types != nil && v.Parent() != pkg.Types.Scope() {
										rel, line, ok := ctx.posRelLine(x.Pos())
										if ok {
											out = append(out, model.Finding{
												File:       rel,
												Line:       line,
												Rule:       "asymmetric-error-handling",
												Severity:   model.SeverityError,
												Why:        fmt.Sprintf("`_ = %s` silences an unused local/parameter instead of removing it", rhsID.Name),
												Suggestion: fmt.Sprintf("remove %s (or name unused parameters `_` in the signature)", rhsID.Name),
											})
										}
									}
								}
							}
						}

					case *ast.ReturnStmt:
						// Calls returned directly propagate their error (count as checked).
						for _, r := range x.Results {
							if call, ok := r.(*ast.CallExpr); ok {
								if callee, _, _ := errorReturningCallee(call, info); callee != nil {
									checkedCallees[callee] = true
								}
							}
						}

					case *ast.DeferStmt:
						// 17c) defer func() { _ = x.Close() }()
						if ctx.posAdded(x.Pos()) {
							if target, ok := matchDeferDiscardCloseClosure(x, info, reassigned); ok {
								rel, line, ok := ctx.posRelLine(x.Pos())
								if ok {
									out = append(out, model.Finding{
										File:       rel,
										Line:       line,
										Rule:       "asymmetric-error-handling",
										Severity:   model.SeverityError,
										Why:        fmt.Sprintf("`defer func() { _ = %s.Close() }()` wraps a discard in a redundant closure", target),
										Suggestion: fmt.Sprintf("simplify to `defer %s.Close()` or handle the close error", target),
									})
								}
							}
						}
					}
					return true
				})
			}
		}

		for _, dc := range discarded {
			if checkedCallees[dc.callee] {
				rel, line, ok := ctx.posRelLine(dc.pos)
				if ok {
					out = append(out, model.Finding{
						File:       rel,
						Line:       line,
						Rule:       "asymmetric-error-handling",
						Severity:   model.SeverityChallenge,
						Why:        fmt.Sprintf("error from %s is discarded with `_` here but checked at other call sites in this package", dc.name),
						Suggestion: fmt.Sprintf("handle the error from %s consistently or justify discarding it with // gotaste:allow", dc.name),
					})
				}
			}
		}
	}
	return out
}

func errorReturningCallee(call *ast.CallExpr, info *types.Info) (types.Object, string, int) {
	funTV, ok := info.Types[call.Fun]
	if !ok || funTV.IsType() || funTV.Type == nil {
		return nil, "", -1
	}
	sig, ok := funTV.Type.Underlying().(*types.Signature)
	if !ok || sig.Results().Len() == 0 {
		return nil, "", -1
	}
	errIdx := -1
	for i := sig.Results().Len() - 1; i >= 0; i-- {
		if isErrorType(sig.Results().At(i).Type()) {
			errIdx = i
			break
		}
	}
	if errIdx < 0 {
		return nil, "", -1
	}
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return info.Uses[f], f.Name, errIdx
	case *ast.SelectorExpr:
		return info.Uses[f.Sel], f.Sel.Name, errIdx
	}
	return nil, "", -1
}

func collectReassignedVars(body *ast.BlockStmt, info *types.Info) map[types.Object]bool {
	reassigned := make(map[types.Object]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		if asg, ok := n.(*ast.AssignStmt); ok && asg.Tok == token.ASSIGN {
			for _, lhs := range asg.Lhs {
				if id, ok := lhs.(*ast.Ident); ok {
					if obj := info.Uses[id]; obj != nil {
						reassigned[obj] = true
					}
				}
			}
		}
		return true
	})
	return reassigned
}

func matchDeferDiscardCloseClosure(def *ast.DeferStmt, info *types.Info, reassigned map[types.Object]bool) (string, bool) {
	fl, ok := def.Call.Fun.(*ast.FuncLit)
	if !ok || fl.Body == nil || len(fl.Body.List) != 1 || len(def.Call.Args) != 0 {
		return "", false
	}
	asg, ok := fl.Body.List[0].(*ast.AssignStmt)
	if !ok || asg.Tok != token.ASSIGN || len(asg.Lhs) != 1 || len(asg.Rhs) != 1 {
		return "", false
	}
	lhsID, ok := asg.Lhs[0].(*ast.Ident)
	if !ok || lhsID.Name != "_" {
		return "", false
	}
	call, ok := asg.Rhs[0].(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return "", false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Close" {
		return "", false
	}
	recvID, ok := sel.X.(*ast.Ident)
	if !ok {
		return "", false
	}
	obj := info.Uses[recvID]
	if obj != nil && reassigned[obj] {
		return "", false
	}
	return recvID.Name, true
}

var (
	nolintRe = regexp.MustCompile(`^//\s*nolint(?::([a-zA-Z0-9_,\-]+))?(.*)$`)
	nosecRe  = regexp.MustCompile(`^(?://|/\*)\s*#\s*nosec(?:\s+([G0-9,\s]+?))?(?:\s*--\s*(.+?))?(?:\s*\*/)?$`)
	gosecID  = regexp.MustCompile(`G\d{3}`)
)

func checkSuppressionComments(ctx *Context, file *ast.File, pkgImports map[string]bool) []model.Finding {
	var out []model.Finding
	for _, cg := range file.Comments {
		for _, c := range cg.List {
			if !ctx.posAdded(c.Pos()) {
				continue
			}
			text := c.Text
			rel, line, ok := ctx.posRelLine(c.Pos())
			if !ok {
				continue
			}

			if m := nolintRe.FindStringSubmatch(text); m != nil {
				linters := strings.TrimSpace(m[1])
				tail := strings.TrimSpace(m[2])
				reasonWords := 0
				if idx := strings.Index(tail, "//"); idx >= 0 {
					reasonWords = len(strings.Fields(strings.TrimPrefix(tail[idx:], "//")))
				}
				// Accept targeted `//nolint:<linter> // <concrete >=3-word reason>`.
				if linters != "" && reasonWords >= 3 {
					continue
				}
				why := "newly added //nolint suppression without a concrete explanation"
				if linters == "" {
					why = "bare //nolint suppression without specifying linter or reason"
				}
				out = append(out, model.Finding{
					File:       rel,
					Line:       line,
					Rule:       "asymmetric-error-handling",
					Severity:   model.SeverityChallenge,
					Why:        why,
					Suggestion: "fix the underlying issue instead of suppressing with //nolint, or add `//nolint:<rule> // <concrete reason>`",
				})
				continue
			}

			if m := nosecRe.FindStringSubmatch(text); m != nil {
				codes := gosecID.FindAllString(m[1], -1)
				reason := strings.TrimSpace(m[2])
				if mismatch := mismatchedNosecCode(codes, pkgImports); mismatch != "" {
					out = append(out, model.Finding{
						File:       rel,
						Line:       line,
						Rule:       "asymmetric-error-handling",
						Severity:   model.SeverityChallenge,
						Why:        fmt.Sprintf("#nosec %s does not match any imported package in this package (%s)", mismatch, nosecExpectedHint(mismatch)),
						Suggestion: "remove the cargo-culted #nosec directive",
					})
				} else if len(codes) == 0 || len(strings.Fields(reason)) < 3 {
					why := "newly added #nosec suppression is missing a specific G-code or concrete `-- <reason>` (>= 3 words)"
					out = append(out, model.Finding{
						File:       rel,
						Line:       line,
						Rule:       "asymmetric-error-handling",
						Severity:   model.SeverityChallenge,
						Why:        why,
						Suggestion: "remove #nosec or document `#nosec Gxxx -- <concrete reason>`",
					})
				}
			}
		}
	}
	return out
}

func mismatchedNosecCode(codes []string, pkgImports map[string]bool) string {
	for _, code := range codes {
		switch code {
		case "G204": // Subprocess launched with variable
			if !pkgImports["os/exec"] && !pkgImports["syscall"] {
				return code
			}
		case "G304": // File path provided as taint input
			if !pkgImports["os"] && !pkgImports["io/ioutil"] {
				return code
			}
		case "G201", "G202": // SQL query construction
			if !pkgImports["database/sql"] {
				return code
			}
		case "G401", "G501", "G505": // Weak crypto (MD5/SHA1)
			if !pkgImports["crypto/md5"] && !pkgImports["crypto/sha1"] && !pkgImports["crypto/des"] && !pkgImports["crypto/rc4"] {
				return code
			}
		case "G402": // TLS InsecureSkipVerify
			if !pkgImports["crypto/tls"] && !pkgImports["net/http"] {
				return code
			}
		}
	}
	return ""
}

func nosecExpectedHint(code string) string {
	switch code {
	case "G204":
		return "expected os/exec or syscall"
	case "G304":
		return "expected os"
	case "G201", "G202":
		return "expected database/sql"
	case "G401", "G501", "G505":
		return "expected crypto/md5 or crypto/sha1"
	case "G402":
		return "expected crypto/tls or net/http"
	default:
		return "no matching import"
	}
}
