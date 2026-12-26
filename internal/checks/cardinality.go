package checks

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"math"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/cyiafn-ai/ai-golint/internal/load"
	"github.com/cyiafn-ai/ai-golint/internal/model"
)

func checkCardinality(ctx *Context) []model.Finding {
	if ctx.Mod == nil || len(ctx.Mod.AffectedProd) == 0 {
		return nil
	}

	idx := buildUsageIndex(ctx.Mod)
	ifaces := collectInterfaces(ctx.Mod)

	var out []model.Finding
	zeroRefReported := make(map[types.Object]bool)

	out = append(out, checkZeroRefSymbol(ctx, idx, ifaces, zeroRefReported)...)
	out = append(out, checkUnreachableAndOverexport(ctx, idx, ifaces, zeroRefReported)...)
	out = append(out, checkSingleImplInterface(ctx, ifaces)...)
	out = append(out, checkSingleUseHelper(ctx, idx)...)
	out = append(out, checkAlgebraicReducible(ctx, ifaces)...)
	out = append(out, checkSingletonReturn(ctx, idx, ifaces)...)
	out = append(out, checkIsomorphicStructCopy(ctx)...)
	out = append(out, checkStructuralHygiene(ctx, ifaces)...)
	return out
}

type usageIndex struct {
	prodUses       map[types.Object]int
	extUses        map[types.Object]int // uses from a different production package
	extExposedType map[types.Object]bool
	directCalls    map[types.Object]int
	nonCallUses    map[types.Object]int // uses as function value (not CallExpr.Fun)
	deferInLoop    map[types.Object]bool
	unkeyedFields  map[*types.Var]bool
	nonCmpUses     map[types.Object]int // uses outside errors.Is/As/==/!= comparisons
}

func buildUsageIndex(mod *load.Module) *usageIndex {
	idx := &usageIndex{
		prodUses:       make(map[types.Object]int),
		extUses:        make(map[types.Object]int),
		extExposedType: make(map[types.Object]bool),
		directCalls:    make(map[types.Object]int),
		nonCallUses:    make(map[types.Object]int),
		deferInLoop:    make(map[types.Object]bool),
		unkeyedFields:  make(map[*types.Var]bool),
		nonCmpUses:     make(map[types.Object]int),
	}

	for _, pkg := range mod.ProdPkgs {
		if pkg.TypesInfo == nil {
			continue
		}
		info := pkg.TypesInfo

		// Record all Uses across production files.
		for _, file := range pkg.Syntax {
			absPath := mod.SyntaxFilePath(file)
			if strings.HasSuffix(absPath, "_test.go") {
				continue
			}

			// Walk with parent stack so we know call sites, defer-in-loop, comparisons, and unkeyed struct literals.
			var stack []ast.Node
			loopDepth := 0
			ast.Inspect(file, func(n ast.Node) bool {
				if n == nil {
					top := stack[len(stack)-1]
					switch top.(type) {
					case *ast.ForStmt, *ast.RangeStmt:
						loopDepth--
					}
					stack = stack[:len(stack)-1]
					return false
				}
				switch n.(type) {
				case *ast.ForStmt, *ast.RangeStmt:
					loopDepth++
				}

				switch x := n.(type) {
				case *ast.Ident:
					if obj, ok := info.Uses[x]; ok && obj != nil {
						idx.prodUses[obj]++
						if obj.Pkg() != nil && pkg.Types != nil && obj.Pkg().Path() != pkg.Types.Path() {
							idx.extUses[obj]++
							markExposedTypes(obj.Type(), idx.extExposedType, 0)
						}

						// Check whether this ident is the callee of a direct CallExpr.
						if isDirectCallIdent(stack, x) {
							idx.directCalls[obj]++
							if loopDepth > 0 && isInDeferCall(stack) {
								idx.deferInLoop[obj] = true
							}
						} else if _, isFn := obj.(*types.Func); isFn {
							idx.nonCallUses[obj]++
						}

						if !isErrorComparisonUse(stack, x, info) {
							idx.nonCmpUses[obj]++
						}
					}
				case *ast.CompositeLit:
					// Mark fields initialized via unkeyed composite literals: T{a, b}.
					if len(x.Elts) > 0 {
						if _, isKV := x.Elts[0].(*ast.KeyValueExpr); !isKV {
							if tv, ok := info.Types[x]; ok && tv.Type != nil {
								t := tv.Type
								if ptr, ok := t.(*types.Pointer); ok {
									t = ptr.Elem()
								}
								if st, ok := t.Underlying().(*types.Struct); ok {
									for i := 0; i < st.NumFields() && i < len(x.Elts); i++ {
										idx.unkeyedFields[st.Field(i)] = true
									}
								}
							}
						}
					}
				}

				stack = append(stack, n)
				return true
			})
		}
	}
	return idx
}

func markExposedTypes(t types.Type, exposed map[types.Object]bool, depth int) {
	if t == nil || depth > 5 {
		return
	}
	switch x := t.(type) {
	case *types.Named:
		if obj := x.Obj(); obj != nil && !exposed[obj] {
			exposed[obj] = true
			markExposedTypes(x.Underlying(), exposed, depth+1)
		}
	case *types.Pointer:
		markExposedTypes(x.Elem(), exposed, depth+1)
	case *types.Slice:
		markExposedTypes(x.Elem(), exposed, depth+1)
	case *types.Array:
		markExposedTypes(x.Elem(), exposed, depth+1)
	case *types.Map:
		markExposedTypes(x.Key(), exposed, depth+1)
		markExposedTypes(x.Elem(), exposed, depth+1)
	case *types.Chan:
		markExposedTypes(x.Elem(), exposed, depth+1)
	case *types.Signature:
		if p := x.Params(); p != nil {
			for i := 0; i < p.Len(); i++ {
				markExposedTypes(p.At(i).Type(), exposed, depth+1)
			}
		}
		if r := x.Results(); r != nil {
			for i := 0; i < r.Len(); i++ {
				markExposedTypes(r.At(i).Type(), exposed, depth+1)
			}
		}
	case *types.Struct:
		for i := 0; i < x.NumFields(); i++ {
			f := x.Field(i)
			if f.Exported() {
				markExposedTypes(f.Type(), exposed, depth+1)
			}
		}
	}
}

func isDirectCallIdent(stack []ast.Node, id *ast.Ident) bool {
	if len(stack) == 0 {
		return false
	}
	parent := stack[len(stack)-1]
	switch p := parent.(type) {
	case *ast.CallExpr:
		return p.Fun == id
	case *ast.SelectorExpr:
		if p.Sel == id && len(stack) >= 2 {
			if call, ok := stack[len(stack)-2].(*ast.CallExpr); ok {
				return call.Fun == p
			}
			if ix, ok := stack[len(stack)-2].(*ast.IndexExpr); ok && ix.X == p && len(stack) >= 3 {
				if call, ok := stack[len(stack)-3].(*ast.CallExpr); ok && call.Fun == ix {
					return true
				}
			}
		}
	case *ast.IndexExpr:
		if p.X == id && len(stack) >= 2 {
			if call, ok := stack[len(stack)-2].(*ast.CallExpr); ok {
				return call.Fun == p
			}
		}
	case *ast.IndexListExpr:
		if p.X == id && len(stack) >= 2 {
			if call, ok := stack[len(stack)-2].(*ast.CallExpr); ok {
				return call.Fun == p
			}
		}
	}
	return false
}

func isInDeferCall(stack []ast.Node) bool {
	for i := len(stack) - 1; i >= 0 && i >= len(stack)-4; i-- {
		if def, ok := stack[i].(*ast.DeferStmt); ok && def.Call != nil {
			return true
		}
	}
	return false
}

func isErrorComparisonUse(stack []ast.Node, id *ast.Ident, info *types.Info) bool {
	if len(stack) == 0 {
		return false
	}
	parent := stack[len(stack)-1]
	switch p := parent.(type) {
	case *ast.BinaryExpr:
		return p.Op == token.EQL || p.Op == token.NEQ
	case *ast.CallExpr:
		if sel, ok := p.Fun.(*ast.SelectorExpr); ok {
			if obj := info.Uses[sel.Sel]; obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "errors" {
				return obj.Name() == "Is" || obj.Name() == "As"
			}
		}
	case *ast.SelectorExpr:
		if p.Sel == id && len(stack) >= 2 {
			return isErrorComparisonUse(stack[:len(stack)-1], id, info)
		}
	}
	return false
}

// collectInterfaces gathers all non-empty method-set interfaces defined in ProdPkgs and their direct imports.
func collectInterfaces(mod *load.Module) []*types.Interface {
	seen := make(map[*types.Interface]bool)
	var out []*types.Interface
	addScope := func(scope *types.Scope) {
		if scope == nil {
			return
		}
		for _, name := range scope.Names() {
			tn, ok := scope.Lookup(name).(*types.TypeName)
			if !ok {
				continue
			}
			iface, ok := tn.Type().Underlying().(*types.Interface)
			if !ok || iface.NumMethods() == 0 || !iface.IsMethodSet() {
				continue
			}
			if !seen[iface] {
				seen[iface] = true
				out = append(out, iface)
			}
		}
	}

	// Include universe error interface.
	if errIface, ok := types.Universe.Lookup("error").Type().Underlying().(*types.Interface); ok {
		seen[errIface] = true
		out = append(out, errIface)
	}
	for _, pkg := range mod.ProdPkgs {
		if pkg.Types != nil {
			addScope(pkg.Types.Scope())
		}
		for _, imp := range pkg.Imports {
			if imp != nil && imp.Types != nil {
				addScope(imp.Types.Scope())
			}
		}
	}
	return out
}

// methodSatisfiesAnyInterface reports whether method fn on receiver type satisfies any known interface.
func methodSatisfiesAnyInterface(fn *types.Func, ifaces []*types.Interface) bool {
	if fn == nil {
		return false
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return false
	}
	recvType := sig.Recv().Type()
	baseType := recvType
	if ptr, ok := baseType.(*types.Pointer); ok {
		baseType = ptr.Elem()
	}
	ptrType := types.NewPointer(baseType)

	for _, iface := range ifaces {
		hasMethod := false
		for i := 0; i < iface.NumMethods(); i++ {
			if iface.Method(i).Name() == fn.Name() {
				hasMethod = true
				break
			}
		}
		if !hasMethod {
			continue
		}
		if types.Implements(baseType, iface) || types.Implements(ptrType, iface) {
			return true
		}
	}
	return false
}

// Rule 5: zero-ref-symbol (ERROR).
// Newly added struct field, unexported func/type/var, or With* option with 0 production references.
func checkZeroRefSymbol(ctx *Context, idx *usageIndex, ifaces []*types.Interface, reported map[types.Object]bool) []model.Finding {
	_, hasMain := ctx.Mod.RTA()
	var out []model.Finding

	for _, pkg := range ctx.Mod.AffectedProd {
		if pkg.TypesInfo == nil || len(pkg.Errors) > 0 {
			continue
		}
		info := pkg.TypesInfo
		inInternalOrMain := isInternalPkg(pkg.PkgPath) || isCmdOrMainPkg(pkg)

		for _, file := range pkg.Syntax {
			if isGeneratedFile(file) {
				continue
			}
			absPath := ctx.Mod.SyntaxFilePath(file)
			if strings.HasSuffix(absPath, "_test.go") {
				continue
			}

			for _, decl := range file.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if d.Name == nil || d.Name.Name == "_" || d.Name.Name == "init" || d.Name.Name == "main" {
						continue
					}
					if !ctx.declNameAdded(d.Name.Pos()) {
						continue
					}
					if hasCompilerDirective(d.Doc) {
						continue
					}
					obj, ok := info.Defs[d.Name].(*types.Func)
					if !ok || obj == nil {
						continue
					}
					if idx.prodUses[obj] > 0 {
						continue
					}

					isWithOpt := strings.HasPrefix(d.Name.Name, "With") && d.Recv == nil && (inInternalOrMain || hasMain)
					if !d.Name.IsExported() {
						if d.Recv != nil && methodSatisfiesAnyInterface(obj, ifaces) {
							continue
						}
						rel, line, ok := ctx.posRelLine(d.Name.Pos())
						if !ok {
							continue
						}
						reported[obj] = true
						out = append(out, model.Finding{
							File:       rel,
							Line:       line,
							Rule:       "zero-ref-symbol",
							Severity:   model.SeverityError,
							Why:        fmt.Sprintf("unexported function %q has 0 production references", d.Name.Name),
							Suggestion: "delete the unused function or wire it into production code",
						})
					} else if isWithOpt {
						rel, line, ok := ctx.posRelLine(d.Name.Pos())
						if !ok {
							continue
						}
						reported[obj] = true
						out = append(out, model.Finding{
							File:       rel,
							Line:       line,
							Rule:       "zero-ref-symbol",
							Severity:   model.SeverityError,
							Why:        fmt.Sprintf("option constructor %q has 0 production references in the module", d.Name.Name),
							Suggestion: "remove speculative With* options that have no production callers",
						})
					}

				case *ast.GenDecl:
					if d.Tok == token.IMPORT {
						continue
					}
					if hasCompilerDirective(d.Doc) {
						continue
					}
					for _, spec := range d.Specs {
						switch s := spec.(type) {
						case *ast.TypeSpec:
							if hasCompilerDirective(s.Doc) {
								continue
							}
							// Check unexported type itself.
							if s.Name != nil && !s.Name.IsExported() && s.Name.Name != "_" && ctx.declNameAdded(s.Name.Pos()) {
								if obj := info.Defs[s.Name]; obj != nil && idx.prodUses[obj] == 0 {
									rel, line, ok := ctx.posRelLine(s.Name.Pos())
									if ok {
										reported[obj] = true
										out = append(out, model.Finding{
											File:       rel,
											Line:       line,
											Rule:       "zero-ref-symbol",
											Severity:   model.SeverityError,
											Why:        fmt.Sprintf("unexported type %q has 0 production references", s.Name.Name),
											Suggestion: "delete the unused type declaration",
										})
									}
								}
							}
							// Check newly added struct fields.
							st, ok := s.Type.(*ast.StructType)
							if !ok || st.Fields == nil {
								continue
							}
							structExported := s.Name != nil && s.Name.IsExported()
							for _, field := range st.Fields.List {
								if len(field.Names) == 0 {
									continue // embedded field
								}
								if field.Tag != nil && strings.TrimSpace(field.Tag.Value) != "" {
									continue // serialized / reflected field
								}
								for _, name := range field.Names {
									if name.Name == "_" || !ctx.declNameAdded(name.Pos()) {
										continue
									}
									// Exported fields on public non-internal library structs may be used by external consumers.
									if name.IsExported() && structExported && !inInternalOrMain {
										continue
									}
									fv, ok := info.Defs[name].(*types.Var)
									if !ok || fv == nil {
										continue
									}
									if idx.prodUses[fv] > 0 || idx.unkeyedFields[fv] {
										continue
									}
									rel, line, ok := ctx.posRelLine(name.Pos())
									if !ok {
										continue
									}
									reported[fv] = true
									out = append(out, model.Finding{
										File:       rel,
										Line:       line,
										Rule:       "zero-ref-symbol",
										Severity:   model.SeverityError,
										Why:        fmt.Sprintf("struct field %s.%s has 0 production references", s.Name.Name, name.Name),
										Suggestion: "remove the unused field",
									})
								}
							}

						case *ast.ValueSpec:
							if d.Tok != token.VAR || hasCompilerDirective(s.Doc) {
								continue
							}
							for _, name := range s.Names {
								if name.Name == "_" || name.IsExported() || !ctx.declNameAdded(name.Pos()) {
									continue
								}
								obj := info.Defs[name]
								if obj == nil || idx.prodUses[obj] > 0 {
									continue
								}
								rel, line, ok := ctx.posRelLine(name.Pos())
								if !ok {
									continue
								}
								reported[obj] = true
								out = append(out, model.Finding{
									File:       rel,
									Line:       line,
									Rule:       "zero-ref-symbol",
									Severity:   model.SeverityError,
									Why:        fmt.Sprintf("unexported var %q has 0 production references", name.Name),
									Suggestion: "delete the unused variable",
								})
							}
						}
					}
				}
			}
		}
	}
	return out
}

func hasCompilerDirective(cg *ast.CommentGroup) bool {
	if cg == nil {
		return false
	}
	for _, c := range cg.List {
		if strings.HasPrefix(c.Text, "//go:") || strings.HasPrefix(c.Text, "//export ") {
			return true
		}
	}
	return false
}

// Rule 6: unreachable-from-main (ERROR when main pkgs exist) & internal-overexport (CHALLENGE).
func checkUnreachableAndOverexport(ctx *Context, idx *usageIndex, ifaces []*types.Interface, alreadyReported map[types.Object]bool) []model.Finding {
	var out []model.Finding

	rtaRes, hasMain := ctx.Mod.RTA()
	reachableObjs := make(map[types.Object]bool)
	if hasMain && rtaRes != nil {
		for fn := range rtaRes.Reachable {
			if fn == nil {
				continue
			}
			if obj := fn.Object(); obj != nil {
				reachableObjs[obj] = true
			}
			if orig := fn.Origin(); orig != nil {
				if obj := orig.Object(); obj != nil {
					reachableObjs[obj] = true
				}
			}
		}
	}

	// Build set of packages transitively imported by any main package.
	mainReachablePkgs := computeMainReachablePkgs(ctx.Mod)

	for _, pkg := range ctx.Mod.AffectedProd {
		if pkg.TypesInfo == nil || len(pkg.Errors) > 0 {
			continue
		}
		info := pkg.TypesInfo
		inInternal := isInternalPkg(pkg.PkgPath)
		inCmdOrMain := isCmdOrMainPkg(pkg)

		for _, file := range pkg.Syntax {
			if isGeneratedFile(file) {
				continue
			}
			absPath := ctx.Mod.SyntaxFilePath(file)
			if strings.HasSuffix(absPath, "_test.go") {
				continue
			}
			buildTagged := hasBuildConstraint(file, absPath)

			for _, decl := range file.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if d.Name == nil || d.Name.Name == "_" || d.Name.Name == "init" || d.Name.Name == "main" {
						continue
					}
					if !ctx.declNameAdded(d.Name.Pos()) || hasCompilerDirective(d.Doc) {
						continue
					}
					obj, ok := info.Defs[d.Name].(*types.Func)
					if !ok || obj == nil {
						continue
					}

					// 6a) RTA reachability from main entrypoints (only when RTA is sound for this package).
					if hasMain && rtaRes != nil && ctx.Mod.IsRTASoundFor(pkg.PkgPath) && !buildTagged && !alreadyReported[obj] && !isStandardReflectionMethod(d.Name.Name) {
						isTestLeak := strings.Contains(d.Name.Name, "ForTest") || strings.Contains(d.Name.Name, "ForTesting")
						checkRTA := inInternal || inCmdOrMain || isTestLeak || (!d.Name.IsExported() && mainReachablePkgs[pkg.PkgPath])
						if checkRTA && !reachableObjs[obj] {
							rel, line, ok := ctx.posRelLine(d.Name.Pos())
							if ok {
								alreadyReported[obj] = true
								out = append(out, model.Finding{
									File:       rel,
									Line:       line,
									Rule:       "unreachable-from-main",
									Severity:   model.SeverityError,
									Why:        fmt.Sprintf("function %q is unreachable from any main entrypoint (RTA)", d.Name.Name),
									Suggestion: "remove dead/test-only production code or wire it into the application entrypoint",
								})
								continue
							}
						}
					}

					// 6b) internal-overexport for exported functions/methods in internal/.
					if inInternal && d.Name.IsExported() && !alreadyReported[obj] {
						if d.Recv != nil {
							if isStandardReflectionMethod(d.Name.Name) || methodSatisfiesAnyInterface(obj, ifaces) {
								continue
							}
						}
						if idx.extUses[obj] == 0 {
							rel, line, ok := ctx.posRelLine(d.Name.Pos())
							if ok {
								out = append(out, model.Finding{
									File:       rel,
									Line:       line,
									Rule:       "internal-overexport",
									Severity:   model.SeverityChallenge,
									Why:        fmt.Sprintf("exported symbol %q in internal package has 0 callers outside its own package", d.Name.Name),
									Suggestion: "unexport it (lowercase) unless external internal packages need it",
								})
							}
						}
					}

				case *ast.GenDecl:
					if !inInternal || d.Tok == token.IMPORT || hasCompilerDirective(d.Doc) {
						continue
					}
					for _, spec := range d.Specs {
						switch s := spec.(type) {
						case *ast.TypeSpec:
							if s.Name == nil || !s.Name.IsExported() || !ctx.declNameAdded(s.Name.Pos()) {
								continue
							}
							obj := info.Defs[s.Name]
							if obj == nil || idx.extUses[obj] > 0 || idx.extExposedType[obj] {
								continue
							}
							rel, line, ok := ctx.posRelLine(s.Name.Pos())
							if ok {
								out = append(out, model.Finding{
									File:       rel,
									Line:       line,
									Rule:       "internal-overexport",
									Severity:   model.SeverityChallenge,
									Why:        fmt.Sprintf("exported type %q in internal package has 0 references outside its own package", s.Name.Name),
									Suggestion: "make the type unexported (lowercase)",
								})
							}
						case *ast.ValueSpec:
							for _, name := range s.Names {
								if !name.IsExported() || !ctx.declNameAdded(name.Pos()) {
									continue
								}
								obj := info.Defs[name]
								if obj == nil || idx.extUses[obj] > 0 {
									continue
								}
								rel, line, ok := ctx.posRelLine(name.Pos())
								if ok {
									out = append(out, model.Finding{
										File:       rel,
										Line:       line,
										Rule:       "internal-overexport",
										Severity:   model.SeverityChallenge,
										Why:        fmt.Sprintf("exported %s %q in internal package has 0 references outside its own package", d.Tok, name.Name),
										Suggestion: "make it unexported (lowercase)",
									})
								}
							}
						}
					}
				}
			}
		}
	}
	return out
}

func computeMainReachablePkgs(mod *load.Module) map[string]bool {
	visited := make(map[string]bool)
	var queue []*packages.Package
	for _, p := range mod.ProdPkgs {
		if p.Name == "main" {
			visited[p.PkgPath] = true
			queue = append(queue, p)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for impPath := range cur.Imports {
			if visited[impPath] {
				continue
			}
			if next, ok := mod.ProdByPath[impPath]; ok {
				visited[impPath] = true
				queue = append(queue, next)
			}
		}
	}
	return visited
}

func isStandardReflectionMethod(name string) bool {
	switch name {
	case "String", "Error", "GoString", "Format",
		"MarshalJSON", "UnmarshalJSON", "MarshalText", "UnmarshalText",
		"MarshalBinary", "UnmarshalBinary", "MarshalYAML", "UnmarshalYAML",
		"GobEncode", "GobDecode", "Value", "Scan", "ServeHTTP",
		"Len", "Less", "Swap":
		return true
	}
	return false
}

// Rule 7: single-impl-interface (CHALLENGE for <=1 impl; ERROR for duplicate arg to distinct interface params).
func checkSingleImplInterface(ctx *Context, _ []*types.Interface) []model.Finding {
	// Collect all concrete non-test named types in ProdPkgs.
	var concreteTypes []*types.Named
	seenNamed := make(map[*types.Named]bool)
	for _, pkg := range ctx.Mod.ProdPkgs {
		if pkg.Types == nil {
			continue
		}
		scope := pkg.Types.Scope()
		for _, name := range scope.Names() {
			tn, ok := scope.Lookup(name).(*types.TypeName)
			if !ok {
				continue
			}
			named, ok := tn.Type().(*types.Named)
			if !ok || seenNamed[named] {
				continue
			}
			if _, isIface := named.Underlying().(*types.Interface); isIface {
				continue
			}
			seenNamed[named] = true
			concreteTypes = append(concreteTypes, named)
		}
	}

	// Also collect external concrete types converted/assigned to interfaces in ProdPkgs.
	var externalConcrete []types.Type
	seenExt := make(map[string]bool)
	for _, pkg := range ctx.Mod.ProdPkgs {
		if pkg.TypesInfo == nil {
			continue
		}
		for _, tv := range pkg.TypesInfo.Types {
			if tv.Type == nil || tv.IsType() {
				continue
			}
			t := tv.Type
			if ptr, ok := t.(*types.Pointer); ok {
				t = ptr.Elem()
			}
			named, ok := t.(*types.Named)
			if !ok || seenNamed[named] {
				continue
			}
			if _, isIface := named.Underlying().(*types.Interface); isIface {
				continue
			}
			key := named.String()
			if !seenExt[key] {
				seenExt[key] = true
				externalConcrete = append(externalConcrete, named)
			}
		}
	}

	var out []model.Finding
	for _, pkg := range ctx.Mod.AffectedProd {
		if pkg.TypesInfo == nil || len(pkg.Errors) > 0 {
			continue
		}
		info := pkg.TypesInfo
		isPlugin := ctx.Config.IsPluginPackage(pkg.PkgPath)

		for _, file := range pkg.Syntax {
			if isGeneratedFile(file) {
				continue
			}
			absPath := ctx.Mod.SyntaxFilePath(file)
			if strings.HasSuffix(absPath, "_test.go") {
				continue
			}

			// 7a) Newly added interfaces with <= 1 concrete non-test implementation.
			if !isPlugin {
				for _, decl := range file.Decls {
					gd, ok := decl.(*ast.GenDecl)
					if !ok || gd.Tok != token.TYPE {
						continue
					}
					for _, spec := range gd.Specs {
						ts, ok := spec.(*ast.TypeSpec)
						if !ok || ts.Name == nil || !ctx.declNameAdded(ts.Name.Pos()) {
							continue
						}
						if _, isIfaceAST := ts.Type.(*ast.InterfaceType); !isIfaceAST {
							continue
						}
						obj, ok := info.Defs[ts.Name].(*types.TypeName)
						if !ok || obj == nil {
							continue
						}
						iface, ok := obj.Type().Underlying().(*types.Interface)
						if !ok || iface.NumMethods() == 0 || !iface.IsMethodSet() {
							continue
						}

						implCount := 0
						for _, ct := range concreteTypes {
							if structEmbedsInterface(ct, obj.Type()) {
								continue
							}
							if types.Implements(ct, iface) || types.Implements(types.NewPointer(ct), iface) {
								implCount++
							}
						}
						for _, et := range externalConcrete {
							if types.Implements(et, iface) || types.Implements(types.NewPointer(et), iface) {
								implCount++
							}
						}

						if implCount <= 1 {
							rel, line, ok := ctx.posRelLine(ts.Name.Pos())
							if ok {
								out = append(out, model.Finding{
									File:       rel,
									Line:       line,
									Rule:       "single-impl-interface",
									Severity:   model.SeverityChallenge,
									Why:        fmt.Sprintf("interface %q has %d concrete non-test implementation(s) in the module", ts.Name.Name, implCount),
									Suggestion: "use the concrete type directly until a second production implementation exists",
								})
							}
						}
					}
				}
			}

			// 7b) Call sites passing the exact same identifier to >= 2 distinct interface-typed parameters.
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) < 2 || !ctx.posAdded(call.Pos()) {
					return true
				}
				funTV, ok := info.Types[call.Fun]
				if !ok || funTV.IsType() || funTV.Type == nil {
					return true
				}
				sig, ok := funTV.Type.Underlying().(*types.Signature)
				if !ok || sig.Params() == nil {
					return true
				}
				params := sig.Params()
				nonVarCount := params.Len()
				if sig.Variadic() {
					nonVarCount--
				}

				type argSlot struct {
					paramType types.Type
					identName string
				}
				byObj := make(map[types.Object][]argSlot)
				for i := 0; i < nonVarCount && i < len(call.Args); i++ {
					pt := params.At(i).Type()
					iface, isIface := pt.Underlying().(*types.Interface)
					if !isIface || iface.NumMethods() == 0 {
						continue
					}
					id, ok := call.Args[i].(*ast.Ident)
					if !ok || id.Name == "nil" {
						continue
					}
					obj := info.Uses[id]
					if obj == nil {
						continue
					}
					byObj[obj] = append(byObj[obj], argSlot{paramType: pt, identName: id.Name})
				}

				for _, slots := range byObj {
					if len(slots) < 2 {
						continue
					}
					// Require >= 2 distinct interface parameter types.
					distinct := false
					for i := 0; i < len(slots) && !distinct; i++ {
						for j := i + 1; j < len(slots); j++ {
							if !types.Identical(slots[i].paramType, slots[j].paramType) {
								distinct = true
								break
							}
						}
					}
					if distinct {
						rel, line, ok := ctx.posRelLine(call.Pos())
						if ok {
							out = append(out, model.Finding{
								File:       rel,
								Line:       line,
								Rule:       "single-impl-interface",
								Severity:   model.SeverityError,
								Why:        fmt.Sprintf("same identifier %q passed to %d distinct interface parameters in one call", slots[0].identName, len(slots)),
								Suggestion: "accept a single combined interface or concrete type instead of splitting parameters",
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

func structEmbedsInterface(named *types.Named, targetIface types.Type) bool {
	st, ok := named.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for i := 0; i < st.NumFields(); i++ {
		f := st.Field(i)
		if !f.Embedded() {
			continue
		}
		ft := f.Type()
		if ptr, ok := ft.(*types.Pointer); ok {
			ft = ptr.Elem()
		}
		if types.Identical(ft, targetIface) {
			return true
		}
	}
	return false
}

// Rule 8: single-use-helper (CHALLENGE).
// Newly added unexported function with prod_call_sites == 1, body <= 15 LOC,
// non-recursive, and not passed as a function value.
func checkSingleUseHelper(ctx *Context, idx *usageIndex) []model.Finding {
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
			if strings.HasSuffix(absPath, "_test.go") || hasBuildConstraint(file, absPath) {
				continue
			}
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Recv != nil || fn.Body == nil || fn.Name == nil {
					continue
				}
				if fn.Name.IsExported() || fn.Name.Name == "init" || fn.Name.Name == "main" || fn.Name.Name == "_" {
					continue
				}
				if !ctx.declNameAdded(fn.Name.Pos()) || hasCompilerDirective(fn.Doc) {
					continue
				}
				obj, ok := info.Defs[fn.Name].(*types.Func)
				if !ok || obj == nil {
					continue
				}
				if idx.prodUses[obj] != 1 || idx.directCalls[obj] != 1 || idx.nonCallUses[obj] > 0 {
					continue
				}
				if idx.deferInLoop[obj] {
					continue
				}
				loc := funcLoc(ctx.Mod.Fset, fn.Body)
				if loc > 15 {
					continue
				}
				if funcCallsSelf(fn.Body, info, obj) {
					continue
				}
				rel, line, ok := ctx.posRelLine(fn.Name.Pos())
				if ok {
					out = append(out, model.Finding{
						File:       rel,
						Line:       line,
						Rule:       "single-use-helper",
						Severity:   model.SeverityChallenge,
						Why:        fmt.Sprintf("unexported helper %q (%d LOC) has only 1 production call site", fn.Name.Name, loc),
						Suggestion: "inline the helper at its single call site unless abstraction clarity justifies it",
					})
				}
			}
		}
	}
	return out
}

func funcCallsSelf(body *ast.BlockStmt, info *types.Info, self types.Object) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		if id, ok := n.(*ast.Ident); ok && info.Uses[id] == self {
			found = true
			return false
		}
		return true
	})
	return found
}

// Rule 9: algebraic-reducible (ERROR).
// Zero-information-gain wrappers & closures:
//  1) Non-go/non-defer IIFEs (excluding IIFEs containing defer/recover).
//  2) Zero-arg closure factories returning a FuncLit capturing 0 outer variables.
//  3) Trivial eta-wrappers: func(a, b) { return f(a, b) } with identical signature.
//  4) Identity functions: func(x T) T { return x }.
//  5) 1-line getters on exported struct fields (excluding interface implementations).
func checkAlgebraicReducible(ctx *Context, ifaces []*types.Interface) []model.Finding {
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

			// 9.1) Non-go/non-defer IIFEs.
			var stack []ast.Node
			ast.Inspect(file, func(n ast.Node) bool {
				if n == nil {
					stack = stack[:len(stack)-1]
					return false
				}
				if call, ok := n.(*ast.CallExpr); ok {
					if fl, ok := call.Fun.(*ast.FuncLit); ok && ctx.posAdded(call.Pos()) {
						var parent ast.Node
						if len(stack) > 0 {
							parent = stack[len(stack)-1]
						}
						_, isGo := parent.(*ast.GoStmt)
						_, isDefer := parent.(*ast.DeferStmt)
						if !isGo && !isDefer && !blockContainsDeferOrRecover(fl.Body) {
							rel, line, ok := ctx.posRelLine(call.Pos())
							if ok {
								out = append(out, model.Finding{
									File:       rel,
									Line:       line,
									Rule:       "algebraic-reducible",
									Severity:   model.SeverityError,
									Why:        "immediately invoked function literal (IIFE) outside go/defer adds no scoping benefit",
									Suggestion: "execute the statements directly in the enclosing block",
								})
							}
						}
					}
				}
				stack = append(stack, n)
				return true
			})

			// 9.2 - 9.5) Function declarations.
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil || fn.Name == nil || !ctx.declNameAdded(fn.Name.Pos()) {
					continue
				}
				obj, _ := info.Defs[fn.Name].(*types.Func)
				isIfaceMethod := obj != nil && fn.Recv != nil && methodSatisfiesAnyInterface(obj, ifaces)

				// 9.2) Zero-arg closure factory returning a FuncLit capturing 0 outer variables.
				if isZeroArgClosureFactory(fn, pkg, info) {
					rel, line, ok := ctx.posRelLine(fn.Name.Pos())
					if ok {
						out = append(out, model.Finding{
							File:       rel,
							Line:       line,
							Rule:       "algebraic-reducible",
							Severity:   model.SeverityError,
							Why:        fmt.Sprintf("zero-arg factory %q returns a closure capturing 0 outer variables", fn.Name.Name),
							Suggestion: "replace the factory with a plain function directly",
						})
					}
					continue
				}

				if isIfaceMethod {
					continue
				}

				// 9.4) Identity function: func(x T) T { return x }.
				if isIdentityFunc(fn, info) {
					rel, line, ok := ctx.posRelLine(fn.Name.Pos())
					if ok {
						out = append(out, model.Finding{
							File:       rel,
							Line:       line,
							Rule:       "algebraic-reducible",
							Severity:   model.SeverityError,
							Why:        fmt.Sprintf("identity function %q returns its single argument unchanged", fn.Name.Name),
							Suggestion: "use the value directly and delete the identity wrapper",
						})
					}
					continue
				}

				// 9.5) 1-line getter on exported struct field.
				if fieldName, ok := isExportedFieldGetter(fn, info); ok {
					rel, line, ok := ctx.posRelLine(fn.Name.Pos())
					if ok {
						out = append(out, model.Finding{
							File:       rel,
							Line:       line,
							Rule:       "algebraic-reducible",
							Severity:   model.SeverityError,
							Why:        fmt.Sprintf("getter %q trivially returns exported struct field %q", fn.Name.Name, fieldName),
							Suggestion: fmt.Sprintf("access .%s directly and remove the getter", fieldName),
						})
					}
					continue
				}

				// 9.3) Trivial eta-wrapper: func(a, b) { return f(a, b) }.
				if calleeName, ok := isTrivialEtaWrapper(fn, pkg, info); ok {
					rel, line, ok := ctx.posRelLine(fn.Name.Pos())
					if ok {
						out = append(out, model.Finding{
							File:       rel,
							Line:       line,
							Rule:       "algebraic-reducible",
							Severity:   model.SeverityError,
							Why:        fmt.Sprintf("trivial eta-wrapper %q forwards identical signature directly to %s", fn.Name.Name, calleeName),
							Suggestion: fmt.Sprintf("call %s directly and delete the pass-through wrapper", calleeName),
						})
					}
				}
			}
		}
	}
	return out
}

func blockContainsDeferOrRecover(body *ast.BlockStmt) bool {
	if body == nil {
		return false
	}
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		switch x := n.(type) {
		case *ast.DeferStmt:
			found = true
			return false
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "recover" {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func isZeroArgClosureFactory(fn *ast.FuncDecl, pkg *packages.Package, info *types.Info) bool {
	if fn.Recv != nil {
		return false
	}
	if fn.Type.Params != nil && len(fn.Type.Params.List) > 0 {
		return false
	}
	if len(fn.Body.List) != 1 {
		return false
	}
	ret, ok := fn.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	fl, ok := ret.Results[0].(*ast.FuncLit)
	if !ok {
		return false
	}
	// Exclude exported public library constructors returning a named function type (e.g. VerticalChunkSeriesMergeFunc).
	if fn.Name.IsExported() && !isInternalPkg(pkg.PkgPath) && !isCmdOrMainPkg(pkg) {
		if fnObj, ok := info.Defs[fn.Name].(*types.Func); ok {
			if sig, ok := fnObj.Type().(*types.Signature); ok && sig.Results().Len() == 1 {
				if _, isNamed := sig.Results().At(0).Type().(*types.Named); isNamed {
					return false
				}
			}
		}
	}
	// Since fn has no params, no recv, and only the return statement, any local var
	// inside fl must be declared inside fl itself; verify fl captures 0 vars from fn's scope.
	fnScope := info.Scopes[fn.Type]
	if fnScope == nil {
		return true
	}
	capturesOuter := false
	ast.Inspect(fl.Body, func(n ast.Node) bool {
		if capturesOuter {
			return false
		}
		if id, ok := n.(*ast.Ident); ok {
			if obj := info.Uses[id]; obj != nil && obj.Parent() == fnScope {
				capturesOuter = true
				return false
			}
		}
		return true
	})
	return !capturesOuter
}

func isIdentityFunc(fn *ast.FuncDecl, info *types.Info) bool {
	if fn.Recv != nil || len(fn.Body.List) != 1 {
		return false
	}
	obj, ok := info.Defs[fn.Name].(*types.Func)
	if !ok || obj == nil {
		return false
	}
	sig, ok := obj.Type().(*types.Signature)
	if !ok || sig.Params().Len() != 1 || sig.Results().Len() != 1 {
		return false
	}
	if !types.Identical(sig.Params().At(0).Type(), sig.Results().At(0).Type()) {
		return false
	}
	ret, ok := fn.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	id, ok := ret.Results[0].(*ast.Ident)
	if !ok {
		return false
	}
	return info.Uses[id] == sig.Params().At(0)
}

func isExportedFieldGetter(fn *ast.FuncDecl, info *types.Info) (string, bool) {
	if fn.Recv == nil || len(fn.Recv.List) != 1 || len(fn.Recv.List[0].Names) != 1 {
		return "", false
	}
	if fn.Type.Params != nil && len(fn.Type.Params.List) > 0 {
		return "", false
	}
	if fn.Type.Results == nil || len(fn.Type.Results.List) != 1 || len(fn.Body.List) != 1 {
		return "", false
	}
	ret, ok := fn.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return "", false
	}
	sel, ok := ret.Results[0].(*ast.SelectorExpr)
	if !ok || sel.Sel == nil || !sel.Sel.IsExported() {
		return "", false
	}
	recvID, ok := sel.X.(*ast.Ident)
	if !ok {
		return "", false
	}
	recvObj := info.Defs[fn.Recv.List[0].Names[0]]
	if recvObj == nil || info.Uses[recvID] != recvObj {
		return "", false
	}
	// Ensure sel.Sel is actually a struct field (not a method value).
	fieldObj, ok := info.Uses[sel.Sel].(*types.Var)
	if !ok || !fieldObj.IsField() {
		return "", false
	}
	return sel.Sel.Name, true
}

func isTrivialEtaWrapper(fn *ast.FuncDecl, pkg *packages.Package, info *types.Info) (string, bool) {
	if len(fn.Body.List) != 1 {
		return "", false
	}
	fnObj, ok := info.Defs[fn.Name].(*types.Func)
	if !ok || fnObj == nil {
		return "", false
	}
	fnSig, ok := fnObj.Type().(*types.Signature)
	if !ok {
		return "", false
	}

	var call *ast.CallExpr
	switch stmt := fn.Body.List[0].(type) {
	case *ast.ReturnStmt:
		if len(stmt.Results) != 1 {
			return "", false
		}
		call, ok = stmt.Results[0].(*ast.CallExpr)
		if !ok {
			return "", false
		}
	case *ast.ExprStmt:
		if fnSig.Results().Len() != 0 {
			return "", false
		}
		call, ok = stmt.X.(*ast.CallExpr)
		if !ok {
			return "", false
		}
	default:
		return "", false
	}

	funTV, ok := info.Types[call.Fun]
	if !ok || funTV.IsType() || funTV.Type == nil {
		return "", false
	}
	calleeSig, ok := funTV.Type.Underlying().(*types.Signature)
	if !ok {
		return "", false
	}

	// Exclude calling a method on a receiver field/variable when wrapper has no receiver
	// (e.g., defaultClient.Do(a, b) is a package-level facade on a singleton).
	var calleeObj types.Object
	calleeName := ""
	switch f := call.Fun.(type) {
	case *ast.Ident:
		calleeObj = info.Uses[f]
		calleeName = f.Name
	case *ast.SelectorExpr:
		// Only consider pkg.Func (not expr.Method where expr is a non-receiver field/global).
		if pkgIdent, ok := f.X.(*ast.Ident); ok {
			if _, isPkg := info.Uses[pkgIdent].(*types.PkgName); isPkg {
				calleeObj = info.Uses[f.Sel]
				calleeName = pkgIdent.Name + "." + f.Sel.Name
			} else {
				return "", false
			}
		} else {
			return "", false
		}
	default:
		return "", false
	}
	if calleeObj == nil || calleeObj == fnObj {
		return "", false
	}

	// Allow an exported public API function to re-export an unexported or internal function.
	if fn.Name.IsExported() && !isInternalPkg(pkg.PkgPath) {
		if !calleeObj.Exported() {
			return "", false
		}
		if calleeObj.Pkg() != nil && isInternalPkg(calleeObj.Pkg().Path()) {
			return "", false
		}
	}

	// Signatures must match (params, results, variadic).
	if fnSig.Variadic() != calleeSig.Variadic() ||
		fnSig.Params().Len() != calleeSig.Params().Len() ||
		fnSig.Results().Len() != calleeSig.Results().Len() ||
		len(call.Args) != fnSig.Params().Len() {
		return "", false
	}
	if fnSig.Variadic() && !call.Ellipsis.IsValid() {
		return "", false
	}
	for i := 0; i < fnSig.Params().Len(); i++ {
		if !types.Identical(fnSig.Params().At(i).Type(), calleeSig.Params().At(i).Type()) {
			return "", false
		}
		argID, ok := call.Args[i].(*ast.Ident)
		if !ok || info.Uses[argID] != fnSig.Params().At(i) {
			return "", false
		}
	}
	for i := 0; i < fnSig.Results().Len(); i++ {
		if !types.Identical(fnSig.Results().At(i).Type(), calleeSig.Results().At(i).Type()) {
			return "", false
		}
	}
	return calleeName, true
}

// Rule 10: singleton-return (ERROR).
// Non-interface function/method whose return slot (especially error) evaluates to a single
// constant across all CFG paths — including errgroup.Go closures whose every return is nil.
// Also flag unreturned err* = errors.New(...) sentinels.
func checkSingletonReturn(ctx *Context, idx *usageIndex, ifaces []*types.Interface) []model.Finding {
	var out []model.Finding

	for _, pkg := range ctx.Mod.AffectedProd {
		if pkg.TypesInfo == nil || len(pkg.Errors) > 0 {
			continue
		}
		info := pkg.TypesInfo
		inInternal := isInternalPkg(pkg.PkgPath)

		for _, file := range pkg.Syntax {
			if isGeneratedFile(file) {
				continue
			}
			absPath := ctx.Mod.SyntaxFilePath(file)
			if strings.HasSuffix(absPath, "_test.go") {
				continue
			}
			buildTagged := hasBuildConstraint(file, absPath)

			for _, decl := range file.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if d.Body == nil || d.Name == nil {
						continue
					}
					// Check errgroup.Go closures inside any function whose lines were added.
					out = append(out, checkErrgroupClosures(ctx, d.Body, info)...)

					if buildTagged || !ctx.declNameAdded(d.Name.Pos()) || hasCompilerDirective(d.Doc) {
						continue
					}
					obj, ok := info.Defs[d.Name].(*types.Func)
					if !ok || obj == nil {
						continue
					}
					if idx.nonCallUses[obj] > 0 {
						continue // function passed as a callback must satisfy callback signature
					}
					if d.Recv != nil && (methodSatisfiesAnyInterface(obj, ifaces) || isStandardReflectionMethod(d.Name.Name)) {
						continue
					}
					sig, ok := obj.Type().(*types.Signature)
					if !ok || sig.Results().Len() == 0 {
						continue
					}

					if slotIdx, constVal, isErr, ok := findSingletonReturnSlot(d.Body, sig, info); ok {
						rel, line, ok := ctx.posRelLine(d.Name.Pos())
						if ok {
							why := fmt.Sprintf("function %q return slot #%d always evaluates to %s across all paths", d.Name.Name, slotIdx+1, constVal)
							sugg := "remove the constant return value from the signature"
							if isErr {
								why = fmt.Sprintf("function %q error return always evaluates to nil across all paths", d.Name.Name)
								sugg = "remove the unused error return from the function signature"
							}
							out = append(out, model.Finding{
								File:       rel,
								Line:       line,
								Rule:       "singleton-return",
								Severity:   model.SeverityError,
								Why:        why,
								Suggestion: sugg,
							})
						}
					}

				case *ast.GenDecl:
					// Check unreturned err* = errors.New(...) / fmt.Errorf(...) sentinels.
					if d.Tok != token.VAR {
						continue
					}
					for _, spec := range d.Specs {
						vs, ok := spec.(*ast.ValueSpec)
						if !ok {
							continue
						}
						for i, name := range vs.Names {
							if name.Name == "_" || !ctx.declNameAdded(name.Pos()) {
								continue
							}
							if i >= len(vs.Values) || !isErrorSentinelInit(vs.Values[i], info) {
								continue
							}
							// For exported Err* in public library packages, external callers might use/wrap it;
							// check unexported err* everywhere and exported Err* in internal/main packages.
							if name.IsExported() && !inInternal && !isCmdOrMainPkg(pkg) {
								continue
							}
							obj := info.Defs[name]
							if obj == nil {
								continue
							}
							if idx.nonCmpUses[obj] == 0 {
								rel, line, ok := ctx.posRelLine(name.Pos())
								if ok {
									out = append(out, model.Finding{
										File:       rel,
										Line:       line,
										Rule:       "singleton-return",
										Severity:   model.SeverityError,
										Why:        fmt.Sprintf("sentinel error %q is never returned or wrapped in production code", name.Name),
										Suggestion: "delete the unreturned sentinel error or return it on the failure path",
									})
								}
							}
						}
					}
				}
			}
		}
	}
	return out
}

func checkErrgroupClosures(ctx *Context, body *ast.BlockStmt, info *types.Info) []model.Finding {
	var out []model.Finding
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 || !ctx.posAdded(call.Pos()) {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Go" {
			return true
		}
		obj := info.Uses[sel.Sel]
		if obj == nil || obj.Pkg() == nil || !strings.HasSuffix(obj.Pkg().Path(), "/errgroup") {
			return true
		}
		fl, ok := call.Args[0].(*ast.FuncLit)
		if !ok || fl.Body == nil {
			return true
		}
		tv, ok := info.Types[fl]
		if !ok || tv.Type == nil {
			return true
		}
		sig, ok := tv.Type.(*types.Signature)
		if !ok || sig.Results().Len() != 1 || !isErrorType(sig.Results().At(0).Type()) {
			return true
		}
		if _, _, isErr, ok := findSingletonReturnSlot(fl.Body, sig, info); ok && isErr {
			rel, line, ok := ctx.posRelLine(call.Pos())
			if ok {
				out = append(out, model.Finding{
					File:       rel,
					Line:       line,
					Rule:       "singleton-return",
					Severity:   model.SeverityError,
					Why:        "errgroup.Go closure always returns literal nil",
					Suggestion: "use sync.WaitGroup (or wg.Go) instead of errgroup when tasks cannot fail",
				})
			}
		}
		return true
	})
	return out
}

// findSingletonReturnSlot checks whether a return slot of body/sig always evaluates to a single constant.
func findSingletonReturnSlot(body *ast.BlockStmt, sig *types.Signature, info *types.Info) (slotIdx int, val string, isErr bool, found bool) {
	// Collect direct ReturnStmts of this function (do NOT descend into nested FuncLits).
	var returns []*ast.ReturnStmt
	hasRecover := false
	var walk func(n ast.Node)
	walk = func(n ast.Node) {
		if n == nil {
			return
		}
		if _, isFL := n.(*ast.FuncLit); isFL {
			return
		}
		if ret, ok := n.(*ast.ReturnStmt); ok {
			returns = append(returns, ret)
			return
		}
		if call, ok := n.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "recover" {
				hasRecover = true
			}
		}
		ast.Inspect(n, func(child ast.Node) bool {
			if child == n {
				return true
			}
			walk(child)
			return false
		})
	}
	for _, stmt := range body.List {
		walk(stmt)
	}
	if len(returns) == 0 || hasRecover {
		return 0, "", false, false
	}

	// Collect named result vars that are ever written to anywhere in the body (including deferred closures).
	assignedNamedResult := make(map[types.Object]bool)
	namedResults := make([]*types.Var, sig.Results().Len())
	for i := 0; i < sig.Results().Len(); i++ {
		r := sig.Results().At(i)
		if r.Name() != "" {
			namedResults[i] = r
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range x.Lhs {
				if id, ok := lhs.(*ast.Ident); ok {
					if obj := info.ObjectOf(id); obj != nil {
						assignedNamedResult[obj] = true
					}
				}
			}
		case *ast.UnaryExpr:
			if x.Op == token.AND {
				if id, ok := x.X.(*ast.Ident); ok {
					if obj := info.ObjectOf(id); obj != nil {
						assignedNamedResult[obj] = true
					}
				}
			}
		}
		return true
	})

	for slot := 0; slot < sig.Results().Len(); slot++ {
		errSlot := isErrorType(sig.Results().At(slot).Type())
		// For non-error slots, require >= 2 return statements so 1-line constant accessors
		// like `func (T) Kind() string { return "foo" }` are not flagged.
		if !errSlot && len(returns) < 2 {
			continue
		}
		// If named result is mutated anywhere (e.g. deferred err assignment), skip.
		if nr := namedResults[slot]; nr != nil && assignedNamedResult[nr] {
			continue
		}

		firstConst := ""
		allSame := true
		for _, ret := range returns {
			var c string
			var ok bool
			if len(ret.Results) == 0 {
				// Naked return: if named result was never assigned, it is always zero value (nil for error).
				if errSlot && namedResults[slot] != nil {
					c, ok = "nil", true
				}
			} else if len(ret.Results) == 1 && sig.Results().Len() > 1 {
				// Multi-value forwarding call: return f() -> not a constant.
				ok = false
			} else if slot < len(ret.Results) {
				c, ok = constExprKey(ret.Results[slot], info)
			}
			if !ok {
				allSame = false
				break
			}
			if firstConst == "" {
				firstConst = c
			} else if firstConst != c {
				allSame = false
				break
			}
		}
		if allSame && firstConst != "" {
			if errSlot && firstConst != "nil" {
				continue
			}
			return slot, firstConst, errSlot, true
		}
	}
	return 0, "", false, false
}

func constExprKey(e ast.Expr, info *types.Info) (string, bool) {
	if id, ok := e.(*ast.Ident); ok && id.Name == "nil" {
		if obj := info.Uses[id]; obj != nil && obj.Pkg() == nil {
			return "nil", true
		}
	}
	tv, ok := info.Types[e]
	if !ok || tv.Value == nil {
		return "", false
	}
	if tv.Value.Kind() == constant.Unknown {
		return "", false
	}
	return tv.Value.ExactString(), true
}

func isErrorSentinelInit(expr ast.Expr, info *types.Info) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	obj := info.Uses[sel.Sel]
	if obj == nil || obj.Pkg() == nil {
		return false
	}
	pkgPath := obj.Pkg().Path()
	return (pkgPath == "errors" && obj.Name() == "New") || (pkgPath == "fmt" && obj.Name() == "Errorf")
}

// Rule 11: isomorphic-struct-copy (CHALLENGE).
// Newly added struct sharing >= 70% identical (fieldName, underlyingType) overlap with
// an existing struct in the same module when paired with a pure field-copying function.
type structInfo struct {
	named  *types.Named
	name   string
	pkg    string
	fields map[string]string // fieldName -> canonical underlying type string
	rel    string
	line   int
	isNew  bool
}

func checkIsomorphicStructCopy(ctx *Context) []model.Finding {
	var allStructs []structInfo
	byNamed := make(map[*types.Named]structInfo)

	for _, pkg := range ctx.Mod.ProdPkgs {
		if pkg.TypesInfo == nil || len(pkg.Errors) > 0 {
			continue
		}
		for _, file := range pkg.Syntax {
			if isGeneratedFile(file) {
				continue
			}
			absPath := ctx.Mod.SyntaxFilePath(file)
			if strings.HasSuffix(absPath, "_test.go") {
				continue
			}
			for _, decl := range file.Decls {
				gd, ok := decl.(*ast.GenDecl)
				if !ok || gd.Tok != token.TYPE {
					continue
				}
				for _, spec := range gd.Specs {
					ts, ok := spec.(*ast.TypeSpec)
					if !ok || ts.Name == nil {
						continue
					}
					if _, isSt := ts.Type.(*ast.StructType); !isSt {
						continue
					}
					tn, ok := pkg.TypesInfo.Defs[ts.Name].(*types.TypeName)
					if !ok || tn == nil {
						continue
					}
					named, ok := tn.Type().(*types.Named)
					if !ok {
						continue
					}
					st, ok := named.Underlying().(*types.Struct)
					if !ok || st.NumFields() < 3 {
						continue
					}
					fields := make(map[string]string, st.NumFields())
					for i := 0; i < st.NumFields(); i++ {
						f := st.Field(i)
						fields[f.Name()] = f.Type().Underlying().String()
					}
					rel, line, _ := ctx.posRelLine(ts.Name.Pos())
					si := structInfo{
						named:  named,
						name:   ts.Name.Name,
						pkg:    pkg.PkgPath,
						fields: fields,
						rel:    rel,
						line:   line,
						isNew:  ctx.declNameAdded(ts.Name.Pos()),
					}
					allStructs = append(allStructs, si)
					byNamed[named] = si
				}
			}
		}
	}

	// Find pure field-copying functions in affected packages (or module) between pairs of named structs.
	type pair struct{ a, b *types.Named }
	copyFuncs := make(map[pair]string)
	for _, pkg := range ctx.Mod.AffectedProd {
		if pkg.TypesInfo == nil || len(pkg.Errors) > 0 {
			continue
		}
		info := pkg.TypesInfo
		for _, file := range pkg.Syntax {
			if isGeneratedFile(file) {
				continue
			}
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil || fn.Name == nil {
					continue
				}
				srcT, dstT, ok := matchPureFieldCopier(fn, info)
				if ok && srcT != dstT {
					copyFuncs[pair{srcT, dstT}] = fn.Name.Name
					copyFuncs[pair{dstT, srcT}] = fn.Name.Name
				}
			}
		}
	}

	var out []model.Finding
	for _, s := range allStructs {
		if !s.isNew {
			continue
		}
		for _, other := range allStructs {
			if other.named == s.named {
				continue
			}
			// Require a paired field-copying function between them.
			fnName, hasCopier := copyFuncs[pair{s.named, other.named}]
			if !hasCopier {
				continue
			}
			overlap := structFieldOverlap(s.fields, other.fields)
			if overlap >= 0.70 {
				out = append(out, model.Finding{
					File:       s.rel,
					Line:       s.line,
					Rule:       "isomorphic-struct-copy",
					Severity:   model.SeverityChallenge,
					Why:        fmt.Sprintf("new struct %q shares %.0f%% identical fields with %q and is paired with field-copying function %q", s.name, math.Round(overlap*100), other.name, fnName),
					Suggestion: "reuse the existing struct or embed it instead of duplicating fields and mapping boilerplate",
				})
				break
			}
		}
	}
	return out
}

func structFieldOverlap(a, b map[string]string) float64 {
	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}
	if maxLen == 0 {
		return 0
	}
	shared := 0
	for k, ta := range a {
		if tb, ok := b[k]; ok && ta == tb {
			shared++
		}
	}
	return float64(shared) / float64(maxLen)
}

func matchPureFieldCopier(fn *ast.FuncDecl, info *types.Info) (src, dst *types.Named, ok bool) {
	obj, ok := info.Defs[fn.Name].(*types.Func)
	if !ok || obj == nil {
		return nil, nil, false
	}
	sig, ok := obj.Type().(*types.Signature)
	if !ok {
		return nil, nil, false
	}

	var srcVar *types.Var
	if sig.Recv() != nil && sig.Params().Len() == 0 {
		srcVar = sig.Recv()
	} else if sig.Recv() == nil && sig.Params().Len() == 1 {
		srcVar = sig.Params().At(0)
	} else {
		return nil, nil, false
	}
	if sig.Results().Len() != 1 {
		return nil, nil, false
	}

	src = unwrapNamedStruct(srcVar.Type())
	dst = unwrapNamedStruct(sig.Results().At(0).Type())
	if src == nil || dst == nil || src == dst {
		return nil, nil, false
	}

	// Check body returns a CompositeLit of dst whose fields are primarily copied from src.
	copiedFields := 0
	totalFields := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		tv, ok := info.Types[cl]
		if !ok || unwrapNamedStruct(tv.Type) != dst {
			return true
		}
		for _, elt := range cl.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			totalFields++
			if sel, ok := kv.Value.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && info.Uses[id] == srcVar {
					copiedFields++
				}
			}
		}
		return true
	})

	if totalFields >= 3 && float64(copiedFields)/float64(totalFields) >= 0.70 {
		return src, dst, true
	}
	return nil, nil, false
}

func unwrapNamedStruct(t types.Type) *types.Named {
	if t == nil {
		return nil
	}
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := t.(*types.Named)
	if !ok {
		return nil
	}
	if _, ok := named.Underlying().(*types.Struct); !ok {
		return nil
	}
	return named
}

// Rule 12: structural-hygiene (ERROR / CHALLENGE).
// ERROR:
//  - Non-zero-cost `var _ I = fnCall()`.
//  - Tautological `var _ I = (*T)(nil)` where T directly embeds I.
//  - Empty `go func() { <-ch }()` with no side effects.
//  - Value-receiver field mutation (`r.f = v` on non-pointer receiver that doesn't escape/return).
// CHALLENGE:
//  - Mixed value + pointer receivers on the same struct (>= 2 methods each).
//  - Struct accumulating >= 5 unsynchronized single-assignment `Set*` mutators across >= 3 files.
//  - Function with >= 3 consecutive parameters of the exact same type.
func checkStructuralHygiene(ctx *Context, ifaces []*types.Interface) []model.Finding {
	var out []model.Finding

	for _, pkg := range ctx.Mod.AffectedProd {
		if pkg.TypesInfo == nil || len(pkg.Errors) > 0 {
			continue
		}
		info := pkg.TypesInfo

		// Per-struct receiver & Set* mutator tallies across the package.
		type structStats struct {
			valMethods int
			ptrMethods int
			setCount   int
			setFiles   map[string]bool
			touched    bool
			firstRel   string
			firstLine  int
			name       string
			newSetRel  string
			newSetLine int
		}
		stats := make(map[*types.Named]*structStats)
		getStats := func(n *types.Named) *structStats {
			s := stats[n]
			if s == nil {
				s = &structStats{
					setFiles: make(map[string]bool),
					name:     n.Obj().Name(),
				}
				stats[n] = s
			}
			return s
		}

		for _, file := range pkg.Syntax {
			if isGeneratedFile(file) {
				continue
			}
			absPath := ctx.Mod.SyntaxFilePath(file)
			if strings.HasSuffix(absPath, "_test.go") {
				continue
			}

			for _, decl := range file.Decls {
				switch d := decl.(type) {
				case *ast.GenDecl:
					if d.Tok != token.VAR {
						continue
					}
					for _, spec := range d.Specs {
						vs, ok := spec.(*ast.ValueSpec)
						if !ok || len(vs.Names) != 1 || vs.Names[0].Name != "_" || len(vs.Values) != 1 {
							continue
						}
						if !ctx.posAdded(vs.Pos()) {
							continue
						}
						// Must have explicit interface type: var _ I = ...
						if vs.Type == nil {
							continue
						}
						lhsTV, ok := info.Types[vs.Type]
						if !ok || lhsTV.Type == nil {
							continue
						}
						if _, isIface := lhsTV.Type.Underlying().(*types.Interface); !isIface {
							continue
						}

						// 12a) Non-zero-cost var _ I = fnCall().
						if call, ok := vs.Values[0].(*ast.CallExpr); ok {
							if funTV, ok := info.Types[call.Fun]; ok && !funTV.IsType() {
								rel, line, ok := ctx.posRelLine(vs.Pos())
								if ok {
									out = append(out, model.Finding{
										File:       rel,
										Line:       line,
										Rule:       "structural-hygiene",
										Severity:   model.SeverityError,
										Why:        "interface compliance check executes a function call at init time",
										Suggestion: "use a zero-cost typed nil assertion: var _ I = (*T)(nil)",
									})
								}
								continue
							}
						}

						// 12b) Tautological var _ I = (*T)(nil) where T directly embeds I.
						if rhsTV, ok := info.Types[vs.Values[0]]; ok && rhsTV.Type != nil {
							if named := unwrapNamedStruct(rhsTV.Type); named != nil && structEmbedsInterface(named, lhsTV.Type) {
								rel, line, ok := ctx.posRelLine(vs.Pos())
								if ok {
									out = append(out, model.Finding{
										File:       rel,
										Line:       line,
										Rule:       "structural-hygiene",
										Severity:   model.SeverityError,
										Why:        fmt.Sprintf("tautological interface check: %s directly embeds %s", named.Obj().Name(), lhsTV.Type),
										Suggestion: "delete the redundant compile-time assertion",
									})
								}
							}
						}
					}

				case *ast.FuncDecl:
					if d.Body != nil {
						// 12c) Empty go func() { <-ch }().
						out = append(out, checkEmptyChannelDrainGoroutine(ctx, d.Body)...)
					}

					// Tally receiver kinds and Set* mutators across all methods in the package.
					if d.Recv != nil && len(d.Recv.List) == 1 && d.Name != nil {
						recvTypeExpr := d.Recv.List[0].Type
						recvTV, ok := info.Types[recvTypeExpr]
						if ok && recvTV.Type != nil {
							_, isPtr := recvTV.Type.(*types.Pointer)
							if named := unwrapNamedStruct(recvTV.Type); named != nil {
								st := getStats(named)
								if isPtr {
									st.ptrMethods++
								} else {
									st.valMethods++
								}
								isNewDecl := ctx.declNameAdded(d.Name.Pos())
								if isNewDecl && !st.touched {
									st.touched = true
									st.firstRel, st.firstLine, _ = ctx.posRelLine(d.Name.Pos())
								}
								if isUnsyncSingleAssignSetter(d, info) {
									st.setCount++
									st.setFiles[absPath] = true
									if isNewDecl && st.newSetRel == "" {
										st.newSetRel, st.newSetLine, _ = ctx.posRelLine(d.Name.Pos())
									}
								}
								// 12d) Value-receiver field mutation that doesn't escape.
								if !isPtr && d.Body != nil && ctx.nodeInDiff(d) {
									out = append(out, checkValueReceiverMutation(ctx, d, info)...)
								}
							}
						}
					}

					// 12g) Function with >= 3 consecutive parameters of exact same type (>= 4 for numeric primitives).
					if d.Name != nil && ctx.declNameAdded(d.Name.Pos()) {
						obj, _ := info.Defs[d.Name].(*types.Func)
						isIface := obj != nil && d.Recv != nil && methodSatisfiesAnyInterface(obj, ifaces)
						if !isIface {
							if runLen, typeStr, ok := findSuspiciousSameTypeParamRun(d.Type, info); ok {
								rel, line, ok := ctx.posRelLine(d.Name.Pos())
								if ok {
									out = append(out, model.Finding{
										File:       rel,
										Line:       line,
										Rule:       "structural-hygiene",
										Severity:   model.SeverityChallenge,
										Why:        fmt.Sprintf("function %q has %d consecutive parameters of identical type %s", d.Name.Name, runLen, typeStr),
										Suggestion: "group related parameters into a typed options/params struct or distinct domain types to prevent transposition bugs",
									})
								}
							}
						}
					}
				}
			}
		}

		// Emit per-struct receiver mix and Set* sprawl findings.
		for _, st := range stats {
			if st.touched && st.valMethods >= 2 && st.ptrMethods >= 2 && st.firstRel != "" {
				out = append(out, model.Finding{
					File:       st.firstRel,
					Line:       st.firstLine,
					Rule:       "structural-hygiene",
					Severity:   model.SeverityChallenge,
					Why:        fmt.Sprintf("struct %q mixes %d value receivers and %d pointer receivers", st.name, st.valMethods, st.ptrMethods),
					Suggestion: "standardize receiver kind (usually pointer receivers) across methods of the same struct",
				})
			}
			if st.newSetRel != "" && st.setCount >= 5 && len(st.setFiles) >= 3 {
				out = append(out, model.Finding{
					File:       st.newSetRel,
					Line:       st.newSetLine,
					Rule:       "structural-hygiene",
					Severity:   model.SeverityChallenge,
					Why:        fmt.Sprintf("struct %q accumulated %d unsynchronized Set* mutators across %d files", st.name, st.setCount, len(st.setFiles)),
					Suggestion: "consolidate configuration into constructor/struct fields instead of sprawling Set* mutators",
				})
			}
		}
	}

	return out
}

func checkEmptyChannelDrainGoroutine(ctx *Context, body *ast.BlockStmt) []model.Finding {
	var out []model.Finding
	ast.Inspect(body, func(n ast.Node) bool {
		goStmt, ok := n.(*ast.GoStmt)
		if !ok || !ctx.posAdded(goStmt.Pos()) {
			return true
		}
		fl, ok := goStmt.Call.Fun.(*ast.FuncLit)
		if !ok || fl.Body == nil || len(fl.Body.List) != 1 {
			return true
		}
		isPureRecv := false
		switch stmt := fl.Body.List[0].(type) {
		case *ast.ExprStmt:
			if u, ok := stmt.X.(*ast.UnaryExpr); ok && u.Op == token.ARROW {
				isPureRecv = true
			}
		case *ast.AssignStmt:
			if len(stmt.Lhs) == 1 && len(stmt.Rhs) == 1 {
				if id, ok := stmt.Lhs[0].(*ast.Ident); ok && id.Name == "_" {
					if u, ok := stmt.Rhs[0].(*ast.UnaryExpr); ok && u.Op == token.ARROW {
						isPureRecv = true
					}
				}
			}
		}
		if isPureRecv {
			rel, line, ok := ctx.posRelLine(goStmt.Pos())
			if ok {
				out = append(out, model.Finding{
					File:       rel,
					Line:       line,
					Rule:       "structural-hygiene",
					Severity:   model.SeverityError,
					Why:        "empty goroutine `go func() { <-ch }()` drains a channel with no side effects",
					Suggestion: "remove the no-op goroutine or properly handle the channel lifecycle",
				})
			}
		}
		return true
	})
	return out
}

func checkValueReceiverMutation(ctx *Context, fn *ast.FuncDecl, info *types.Info) []model.Finding {
	if fn.Recv == nil || len(fn.Recv.List) != 1 || len(fn.Recv.List[0].Names) != 1 {
		return nil
	}
	recvObj := info.Defs[fn.Recv.List[0].Names[0]]
	if recvObj == nil {
		return nil
	}

	// If receiver itself is returned, passed as a call arg, taken by address, or assigned to another var,
	// the mutation on the value copy may be intentional (e.g. value builder pattern).
	recvEscapes := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if recvEscapes {
			return false
		}
		switch x := n.(type) {
		case *ast.ReturnStmt:
			for _, r := range x.Results {
				if exprUsesObjDirect(r, recvObj, info) {
					recvEscapes = true
					return false
				}
			}
		case *ast.CallExpr:
			for _, a := range x.Args {
				if exprUsesObjDirect(a, recvObj, info) {
					recvEscapes = true
					return false
				}
			}
		case *ast.UnaryExpr:
			if x.Op == token.AND && exprUsesObjDirect(x.X, recvObj, info) {
				recvEscapes = true
				return false
			}
		case *ast.AssignStmt:
			for _, r := range x.Rhs {
				if exprUsesObjDirect(r, recvObj, info) {
					recvEscapes = true
					return false
				}
			}
		}
		return true
	})
	if recvEscapes {
		return nil
	}

	var out []model.Finding
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		var mutatedLHS ast.Expr
		var pos token.Pos
		switch x := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range x.Lhs {
				if isDirectRecvField(lhs, recvObj, info) {
					mutatedLHS = lhs
					pos = x.Pos()
					break
				}
			}
		case *ast.IncDecStmt:
			if isDirectRecvField(x.X, recvObj, info) {
				mutatedLHS = x.X
				pos = x.Pos()
			}
		}
		if mutatedLHS != nil && ctx.posAdded(pos) {
			rel, line, ok := ctx.posRelLine(pos)
			if ok {
				out = append(out, model.Finding{
					File:       rel,
					Line:       line,
					Rule:       "structural-hygiene",
					Severity:   model.SeverityError,
					Why:        "mutating a field on a value receiver has no effect on the caller",
					Suggestion: "switch the method to a pointer receiver or return the modified value",
				})
			}
		}
		return true
	})
	return out
}

func exprUsesObjDirect(e ast.Expr, obj types.Object, info *types.Info) bool {
	switch x := e.(type) {
	case *ast.Ident:
		return info.Uses[x] == obj
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			return exprUsesObjDirect(x.X, obj, info)
		}
	case *ast.ParenExpr:
		return exprUsesObjDirect(x.X, obj, info)
	}
	return false
}

func isDirectRecvField(e ast.Expr, recvObj types.Object, info *types.Info) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok || info.Uses[id] != recvObj {
		return false
	}
	// Ensure the field is a direct field on the value struct (not dereferencing a pointer field).
	fv, ok := info.Uses[sel.Sel].(*types.Var)
	return ok && fv.IsField()
}

func isUnsyncSingleAssignSetter(fn *ast.FuncDecl, info *types.Info) bool {
	if fn.Body == nil || fn.Name == nil || !strings.HasPrefix(fn.Name.Name, "Set") {
		return false
	}
	if len(fn.Body.List) != 1 {
		return false
	}
	asg, ok := fn.Body.List[0].(*ast.AssignStmt)
	if !ok || asg.Tok != token.ASSIGN || len(asg.Lhs) != 1 {
		return false
	}
	if fn.Recv == nil || len(fn.Recv.List) != 1 || len(fn.Recv.List[0].Names) != 1 {
		return false
	}
	recvObj := info.Defs[fn.Recv.List[0].Names[0]]
	return recvObj != nil && isDirectRecvField(asg.Lhs[0], recvObj, info)
}

func findSuspiciousSameTypeParamRun(ft *ast.FuncType, info *types.Info) (int, string, bool) {
	if ft == nil || ft.Params == nil {
		return 0, "", false
	}
	var paramTypes []types.Type
	for _, field := range ft.Params.List {
		tv, ok := info.Types[field.Type]
		if !ok || tv.Type == nil {
			continue
		}
		n := len(field.Names)
		if n == 0 {
			n = 1
		}
		for i := 0; i < n; i++ {
			paramTypes = append(paramTypes, tv.Type)
		}
	}
	curRun := 0
	var prev types.Type
	for _, pt := range paramTypes {
		if prev != nil && types.Identical(prev, pt) {
			curRun++
		} else {
			prev = pt
			curRun = 1
		}
		threshold := 3
		if isNumericBasicType(pt) {
			threshold = 4
		}
		if curRun >= threshold {
			return curRun, pt.String(), true
		}
	}
	return 0, "", false
}

func isNumericBasicType(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	if !ok {
		return false
	}
	return (b.Info() & (types.IsInteger | types.IsFloat)) != 0
}
