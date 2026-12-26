package checks

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/tools/go/packages"

	"github.com/cyiafn-ai/ai-golint/internal/model"
)

const (
	maxShrinkProbes = 25
	overlayTimeout  = 30 * time.Second
)

func checkOverlay(ctx *Context) []model.Finding {
	if ctx.Mod == nil || len(ctx.Mod.AffectedProd) == 0 {
		return nil
	}

	tmpDir, err := os.MkdirTemp("", "gotaste-overlay-*")
	if err != nil {
		return nil
	}
	defer os.RemoveAll(tmpDir)

	var out []model.Finding
	out = append(out, checkDiffMutationTheater(ctx, tmpDir)...)
	out = append(out, checkShrinkProbeUnproven(ctx, tmpDir)...)
	return out
}

type overlaySpec struct {
	Replace map[string]string `json:"Replace"`
}

type textEdit struct {
	absPath string
	relPath string
	pkgPath string
	line    int
	start   int
	end     int
	repl    string
	label   string
	dropPkg string // optional import path to blank-import if unused after edit
}

type overlayRunResult struct {
	err         error
	buildFailed bool
	passedTests map[string]bool
	failedTests map[string]bool
}

func writeOverlayForEdit(tmpDir, id string, edit textEdit) (string, error) {
	origBytes, err := os.ReadFile(edit.absPath)
	if err != nil {
		return "", err
	}
	if edit.start < 0 || edit.end > len(origBytes) || edit.start > edit.end {
		return "", fmt.Errorf("invalid edit offsets [%d:%d]", edit.start, edit.end)
	}
	var modified []byte
	modified = append(modified, origBytes[:edit.start]...)
	modified = append(modified, []byte(edit.repl)...)
	modified = append(modified, origBytes[edit.end:]...)

	if edit.dropPkg != "" {
		modified = blankUnusedImport(modified, edit.dropPkg)
	}

	modFile := filepath.Join(tmpDir, id+".go")
	if err := os.WriteFile(modFile, modified, 0o600); err != nil {
		return "", err
	}

	// Include canonical path so macOS /var -> /private/var symlinks match go test -overlay.
	replace := map[string]string{
		edit.absPath: modFile,
	}
	if resolved, err := filepath.EvalSymlinks(edit.absPath); err == nil && resolved != edit.absPath {
		replace[resolved] = modFile
	}

	specBytes, err := json.Marshal(overlaySpec{Replace: replace})
	if err != nil {
		return "", err
	}
	overlayPath := filepath.Join(tmpDir, id+".json")
	if err := os.WriteFile(overlayPath, specBytes, 0o600); err != nil {
		return "", err
	}
	return overlayPath, nil
}

// blankUnusedImport rewrites `import "pkg"` to `import _ "pkg"` if the package identifier
// is no longer referenced anywhere in src after a shrink-probe edit.
func blankUnusedImport(src []byte, importPath string) []byte {
	fset := token.NewFileSet()
	af, err := parser.ParseFile(fset, "", src, 0)
	if err != nil {
		return src
	}
	var targetSpec *ast.ImportSpec
	pkgIdent := filepath.Base(importPath)
	for _, imp := range af.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil || p != importPath {
			continue
		}
		if imp.Name != nil {
			if imp.Name.Name == "_" || imp.Name.Name == "." {
				return src
			}
			pkgIdent = imp.Name.Name
		}
		targetSpec = imp
		break
	}
	if targetSpec == nil {
		return src
	}

	// Check if pkgIdent still appears as an identifier outside import specs.
	stillUsed := false
	for _, decl := range af.Decls {
		if gd, ok := decl.(*ast.GenDecl); ok && gd.Tok == token.IMPORT {
			continue
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			if stillUsed {
				return false
			}
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == pkgIdent {
					stillUsed = true
					return false
				}
			}
			return true
		})
	}
	if stillUsed {
		return src
	}

	// Insert `_ ` before the import path (or replace existing alias with `_`).
	startOff := fset.Position(targetSpec.Pos()).Offset
	endOff := fset.Position(targetSpec.Path.Pos()).Offset
	if startOff < 0 || endOff > len(src) || startOff > endOff {
		return src
	}
	var out []byte
	out = append(out, src[:startOff]...)
	out = append(out, []byte("_ ")...)
	out = append(out, src[endOff:]...)
	return out
}

func runGoTestOverlay(modDir, pkgPath, overlayPath, runPattern string, withRace bool) overlayRunResult {
	args := []string{"test", "-count=1", "-json"}
	if withRace {
		args = append(args, "-race")
	}
	if overlayPath != "" {
		args = append(args, "-overlay="+overlayPath)
	}
	if runPattern != "" {
		args = append(args, "-run="+runPattern)
	}
	args = append(args, pkgPath)

	runCtx, cancel := context.WithTimeout(context.Background(), overlayTimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "go", args...)
	cmd.Dir = modDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()

	res := overlayRunResult{
		err:         err,
		passedTests: make(map[string]bool),
		failedTests: make(map[string]bool),
	}

	if strings.Contains(stderr.String(), "build failed") {
		res.buildFailed = true
	}

	scanner := bufio.NewScanner(&stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		var ev goTestEvent
		if json.Unmarshal(scanner.Bytes(), &ev) != nil {
			continue
		}
		if ev.Action == "build-fail" || strings.Contains(ev.Output, "[build failed]") {
			res.buildFailed = true
		}
		if ev.Test == "" || strings.Contains(ev.Test, "/") {
			continue
		}
		switch ev.Action {
		case "pass":
			res.passedTests[ev.Test] = true
		case "fail":
			res.failedTests[ev.Test] = true
		}
	}
	return res
}

func overlayWorkers() int {
	n := runtime.GOMAXPROCS(0)
	if n > 4 {
		n = 4
	}
	if n < 1 {
		n = 1
	}
	return n
}

// Rule 23: diff-mutation-theater (CHALLENGE).
// Generate focused AST mutants ONLY on newly added/modified production lines,
// run newly added Test* functions via -overlay, and flag:
//  - Any newly added Test* that kills 0 mutants on the diff.
//  - Any newly added Test* whose killed-mutant set is a strict subset of another test in the same diff.
func checkDiffMutationTheater(ctx *Context, tmpDir string) []model.Finding {
	newTestsByPkg := collectNewTestsByPkg(ctx)
	if len(newTestsByPkg) == 0 {
		return nil
	}

	maxMut := ctx.Config.MaxMutants
	if maxMut <= 0 {
		maxMut = 40
	}

	// Collect mutants across affected prod packages that have newly added tests.
	mutantsByPkg := make(map[string][]textEdit)
	totalMut := 0
	for _, pkg := range ctx.Mod.AffectedProd {
		if len(newTestsByPkg[pkg.PkgPath]) == 0 {
			continue
		}
		ms := generatePkgMutants(ctx, pkg, maxMut-totalMut)
		if len(ms) == 0 {
			continue
		}
		mutantsByPkg[pkg.PkgPath] = ms
		totalMut += len(ms)
		if totalMut >= maxMut {
			break
		}
	}
	if totalMut == 0 {
		return nil
	}

	var out []model.Finding
	for _, pkg := range ctx.Mod.AffectedProd {
		mutants := mutantsByPkg[pkg.PkgPath]
		tests := newTestsByPkg[pkg.PkgPath]
		if len(mutants) == 0 || len(tests) == 0 {
			continue
		}

		// Build -run regex covering all newly added Test* functions in this package.
		testNames := make([]string, 0, len(tests))
		for _, t := range tests {
			testNames = append(testNames, t.name)
		}
		sort.Strings(testNames)
		runPattern := "^(" + strings.Join(testNames, "|") + ")$"

		// Confirm baseline passes before mutating.
		baseRes := runGoTestOverlay(ctx.Mod.Dir, pkg.PkgPath, "", runPattern, false)
		if baseRes.err != nil || baseRes.buildFailed || len(baseRes.passedTests) == 0 {
			continue
		}

		// Evaluate all mutants in parallel with bounded concurrency.
		type mutOutcome struct {
			idx         int
			valid       bool
			failedTests map[string]bool
		}
		outcomes := make([]mutOutcome, len(mutants))
		sem := make(chan struct{}, overlayWorkers())
		var wg sync.WaitGroup

		for i, mut := range mutants {
			wg.Add(1)
			go func(i int, m textEdit) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				id := fmt.Sprintf("mut_%d_%d", i, time.Now().UnixNano())
				ovPath, err := writeOverlayForEdit(tmpDir, id, m)
				if err != nil {
					return
				}
				res := runGoTestOverlay(ctx.Mod.Dir, pkg.PkgPath, ovPath, runPattern, false)
				if res.buildFailed {
					return
				}
				outcomes[i] = mutOutcome{
					idx:         i,
					valid:       true,
					failedTests: res.failedTests,
				}
			}(i, mut)
		}
		wg.Wait()

		validMutants := 0
		killedBy := make(map[string]map[int]bool, len(tests))
		for _, t := range tests {
			killedBy[t.name] = make(map[int]bool)
		}
		for _, oc := range outcomes {
			if !oc.valid {
				continue
			}
			validMutants++
			for tName := range oc.failedTests {
				if killedBy[tName] != nil {
					killedBy[tName][oc.idx] = true
				}
			}
		}
		if validMutants == 0 {
			continue
		}

		// Flag 0-mutant-killing tests and strict-subset redundant tests.
		for _, t := range tests {
			kills := killedBy[t.name]
			if len(kills) == 0 {
				out = append(out, model.Finding{
					File:       t.rel,
					Line:       t.line,
					Rule:       "diff-mutation-theater",
					Severity:   model.SeverityChallenge,
					Why:        fmt.Sprintf("newly added test %s killed 0 of %d diff mutants", t.name, validMutants),
					Suggestion: "strengthen assertions to verify diff behavior, delete the non-testing test, or justify with // gotaste:allow",
				})
				continue
			}

			// Check if kills is a strict subset of another newly added test in the same package.
			for _, other := range tests {
				if other.name == t.name {
					continue
				}
				otherKills := killedBy[other.name]
				if len(kills) < len(otherKills) && isSubsetInt(kills, otherKills) {
					out = append(out, model.Finding{
						File:       t.rel,
						Line:       t.line,
						Rule:       "diff-mutation-theater",
						Severity:   model.SeverityChallenge,
						Why:        fmt.Sprintf("newly added test %s is subsumed: its %d killed mutant(s) are a strict subset of %s (%d)", t.name, len(kills), other.name, len(otherKills)),
						Suggestion: fmt.Sprintf("merge unique edge-case assertions into %s or remove the redundant test", other.name),
					})
					break
				}
			}
		}
	}

	return out
}

func collectNewTestsByPkg(ctx *Context) map[string][]newTestInfo {
	affectedSet := make(map[string]bool, len(ctx.Mod.AffectedProd))
	for _, p := range ctx.Mod.AffectedProd {
		affectedSet[p.PkgPath] = true
	}
	res := make(map[string][]newTestInfo)
	for _, tp := range ctx.Mod.TestPkgs {
		basePkg := strings.TrimSuffix(tp.PkgPath, "_test")
		if !affectedSet[basePkg] || len(tp.Errors) > 0 {
			continue
		}
		for _, file := range tp.Syntax {
			absPath := ctx.Mod.SyntaxFilePath(file)
			if !strings.HasSuffix(absPath, "_test.go") || isGeneratedFile(file) {
				continue
			}
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Recv != nil || fn.Body == nil || fn.Name == nil {
					continue
				}
				if !strings.HasPrefix(fn.Name.Name, "Test") || fn.Name.Name == "TestMain" {
					continue
				}
				if !ctx.declNameAdded(fn.Name.Pos()) {
					continue
				}
				rel, line, ok := ctx.posRelLine(fn.Name.Pos())
				if !ok {
					continue
				}
				res[basePkg] = append(res[basePkg], newTestInfo{
					pkgPath: basePkg,
					name:    fn.Name.Name,
					rel:     rel,
					line:    line,
				})
			}
		}
	}
	return res
}

func generatePkgMutants(ctx *Context, pkg *packages.Package, limit int) []textEdit {
	if limit <= 0 {
		return nil
	}
	var out []textEdit
	for _, file := range pkg.Syntax {
		if isGeneratedFile(file) {
			continue
		}
		absPath := ctx.Mod.SyntaxFilePath(file)
		if strings.HasSuffix(absPath, "_test.go") {
			continue
		}
		relPath, ok := ctx.Diff.RelPath(absPath)
		if !ok {
			continue
		}
		src, err := os.ReadFile(absPath)
		if err != nil {
			continue
		}
		fset := token.NewFileSet()
		af, err := parser.ParseFile(fset, absPath, src, 0)
		if err != nil {
			continue
		}

		for _, decl := range af.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if len(out) >= limit {
					return false
				}
				if n == nil || !n.Pos().IsValid() || !n.End().IsValid() {
					return false
				}
				pos := fset.Position(n.Pos())
				if !ctx.Diff.IsLineAdded(absPath, pos.Line) {
					return true
				}
				addMut := func(startPos, endPos token.Pos, repl, label string) {
					if len(out) >= limit {
						return
					}
					sOff := fset.Position(startPos).Offset
					eOff := fset.Position(endPos).Offset
					if sOff >= 0 && eOff <= len(src) && sOff < eOff {
						out = append(out, textEdit{
							absPath: absPath,
							relPath: relPath,
							pkgPath: pkg.PkgPath,
							line:    pos.Line,
							start:   sOff,
							end:     eOff,
							repl:    repl,
							label:   label,
						})
					}
				}

				switch x := n.(type) {
				case *ast.BinaryExpr:
					var flipped string
					switch x.Op {
					case token.LAND:
						flipped = "||"
					case token.LOR:
						flipped = "&&"
					case token.EQL:
						flipped = "!="
					case token.NEQ:
						flipped = "=="
					case token.LSS:
						flipped = ">="
					case token.LEQ:
						flipped = ">"
					case token.GTR:
						flipped = "<="
					case token.GEQ:
						flipped = "<"
					}
					if flipped != "" {
						opEnd := token.Pos(int(x.OpPos) + len(x.Op.String()))
						addMut(x.OpPos, opEnd, flipped, "flip "+x.Op.String()+" -> "+flipped)
					}

				case *ast.UnaryExpr:
					if x.Op == token.NOT {
						// Drop `!`: `!expr` -> `(expr)`
						xStart := fset.Position(x.X.Pos()).Offset
						xEnd := fset.Position(x.X.End()).Offset
						if xStart >= 0 && xEnd <= len(src) {
							addMut(x.Pos(), x.End(), "("+string(src[xStart:xEnd])+")", "remove unary !")
						}
					}

				case *ast.IfStmt:
					if x.Cond != nil {
						cStart := fset.Position(x.Cond.Pos()).Offset
						cEnd := fset.Position(x.Cond.End()).Offset
						if cStart >= 0 && cEnd <= len(src) {
							condText := string(src[cStart:cEnd])
							if x.Else == nil && blockStartsWithReturn(x.Body) {
								// Drop early-return guard while keeping variables referenced.
								addMut(x.Cond.Pos(), x.Cond.End(), "false && ("+condText+")", "drop if-guard return")
							} else {
								addMut(x.Cond.Pos(), x.Cond.End(), "!("+condText+")", "invert if condition")
							}
						}
					}

				case *ast.ReturnStmt:
					for _, r := range x.Results {
						if lit, ok := r.(*ast.BasicLit); ok && lit.Kind == token.INT && lit.Value != "0" {
							addMut(lit.Pos(), lit.End(), "0", "zero return int literal "+lit.Value)
						}
					}
				}
				return true
			})
		}
	}
	return out
}

func blockStartsWithReturn(body *ast.BlockStmt) bool {
	if body == nil || len(body.List) == 0 {
		return false
	}
	_, ok := body.List[len(body.List)-1].(*ast.ReturnStmt)
	return ok
}

func isSubsetInt(a, b map[int]bool) bool {
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// Rule 24: shrink-probe-unproven (CHALLENGE).
// Identify newly added defensive/optimizing AST constructs in the diff:
//  - slices.Clone(x) -> x
//  - maps.Clone(x) -> x
//  - bytes.Clone(x) -> x
//  - append([]T(nil), x...) / append([]T{}, x...) -> x
//  - strings.TrimSpace(x) -> x
//  - make([]T, 0, cap) -> ([]T)(nil)
//  - newly added recover() defer blocks -> disabled via `if false { ... }`
//  - newly added guard `if` statements -> `if false && (<cond>)`
// Apply each simplified AST via -overlay and run `go test -race <pkg>`.
// If all tests still pass with -race, emit CHALLENGE.
func checkShrinkProbeUnproven(ctx *Context, tmpDir string) []model.Finding {
	var out []model.Finding
	probesRemaining := maxShrinkProbes

	for _, pkg := range ctx.Mod.AffectedProd {
		if probesRemaining <= 0 || pkg.TypesInfo == nil || len(pkg.Errors) > 0 {
			continue
		}
		probes := collectPkgShrinkProbes(ctx, pkg, probesRemaining)
		if len(probes) == 0 {
			continue
		}

		// Require baseline tests to exist and pass with -race so shrink-probing never fires vacuously.
		baseRes := runGoTestOverlay(ctx.Mod.Dir, pkg.PkgPath, "", "", true)
		if baseRes.err != nil || baseRes.buildFailed || len(baseRes.passedTests) == 0 {
			continue
		}

		probesRemaining -= len(probes)

		type probeOutcome struct {
			probe  textEdit
			passed bool
		}
		outcomes := make([]probeOutcome, len(probes))
		sem := make(chan struct{}, overlayWorkers())
		var wg sync.WaitGroup

		for i, pr := range probes {
			wg.Add(1)
			go func(i int, p textEdit) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				id := fmt.Sprintf("shrink_%d_%d", i, time.Now().UnixNano())
				ovPath, err := writeOverlayForEdit(tmpDir, id, p)
				if err != nil {
					return
				}
				res := runGoTestOverlay(ctx.Mod.Dir, pkg.PkgPath, ovPath, "", true)
				if res.err == nil && !res.buildFailed && len(res.passedTests) >= len(baseRes.passedTests) {
					outcomes[i] = probeOutcome{probe: p, passed: true}
				}
			}(i, pr)
		}
		wg.Wait()

		for _, oc := range outcomes {
			if !oc.passed {
				continue
			}
			out = append(out, model.Finding{
				File:       oc.probe.relPath,
				Line:       oc.probe.line,
				Rule:       "shrink-probe-unproven",
				Severity:   model.SeverityChallenge,
				Why:        fmt.Sprintf("Removing %s passes `go test -race`", oc.probe.label),
				Suggestion: "Delete it, add a test that fails without it, or justify with // gotaste:allow shrink-probe-unproven <reason>",
			})
		}
	}

	return out
}

func collectPkgShrinkProbes(ctx *Context, pkg *packages.Package, limit int) []textEdit {
	if limit <= 0 {
		return nil
	}
	info := pkg.TypesInfo
	var out []textEdit

	for _, file := range pkg.Syntax {
		if isGeneratedFile(file) {
			continue
		}
		absPath := ctx.Mod.SyntaxFilePath(file)
		if strings.HasSuffix(absPath, "_test.go") {
			continue
		}
		relPath, ok := ctx.Diff.RelPath(absPath)
		if !ok {
			continue
		}
		src, err := os.ReadFile(absPath)
		if err != nil {
			continue
		}

		// Use the package's Fset offsets directly (matches file bytes from disk).
		tokFile := ctx.Mod.Fset.File(file.Pos())
		if tokFile == nil {
			continue
		}
		sliceSrc := func(p, e token.Pos) (int, int, string, bool) {
			sOff := tokFile.Offset(p)
			eOff := tokFile.Offset(e)
			if sOff < 0 || eOff > len(src) || sOff >= eOff {
				return 0, 0, "", false
			}
			return sOff, eOff, string(src[sOff:eOff]), true
		}

		seenLine := make(map[int]bool)

		ast.Inspect(file, func(n ast.Node) bool {
			if len(out) >= limit {
				return false
			}
			if n == nil || !n.Pos().IsValid() || !ctx.posAdded(n.Pos()) {
				return true
			}
			line := ctx.Mod.Fset.Position(n.Pos()).Line
			if seenLine[line] {
				return true
			}

			switch x := n.(type) {
			case *ast.CallExpr:
				// 1-3) slices.Clone(x), maps.Clone(x), bytes.Clone(x), strings.TrimSpace(x) -> x.
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && len(x.Args) == 1 {
					if obj := info.Uses[sel.Sel]; obj != nil && obj.Pkg() != nil {
						pkgPath := obj.Pkg().Path()
						fnName := obj.Name()
						var label string
						switch {
						case fnName == "Clone" && (pkgPath == "slices" || pkgPath == "maps" || pkgPath == "bytes"):
							label = fmt.Sprintf("`%s.Clone(...)`", pkgPath)
						case fnName == "TrimSpace" && pkgPath == "strings":
							label = "`strings.TrimSpace(...)`"
						}
						if label != "" {
							sOff, eOff, _, ok1 := sliceSrc(x.Pos(), x.End())
							_, _, argSrc, ok2 := sliceSrc(x.Args[0].Pos(), x.Args[0].End())
							if ok1 && ok2 {
								seenLine[line] = true
								out = append(out, textEdit{
									absPath: absPath,
									relPath: relPath,
									pkgPath: pkg.PkgPath,
									line:    line,
									start:   sOff,
									end:     eOff,
									repl:    "(" + argSrc + ")",
									label:   label,
									dropPkg: pkgPath,
								})
								return false
							}
						}
					}
				}

				// 4) append([]T(nil), x...) or append([]T{}, x...) -> x.
				if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "append" && len(x.Args) == 2 && x.Ellipsis.IsValid() {
					if isASTEmptySliceExpr(x.Args[0]) {
						sOff, eOff, _, ok1 := sliceSrc(x.Pos(), x.End())
						_, _, argSrc, ok2 := sliceSrc(x.Args[1].Pos(), x.Args[1].End())
						if ok1 && ok2 {
							seenLine[line] = true
							out = append(out, textEdit{
								absPath: absPath,
								relPath: relPath,
								pkgPath: pkg.PkgPath,
								line:    line,
								start:   sOff,
								end:     eOff,
								repl:    "(" + argSrc + ")",
								label:   "`append([]T(nil), x...)`",
							})
							return false
						}
					}
				}

				// 5) make([]T, 0, cap) -> ([]T)(nil) (when cap is a simple non-declaring expression).
				if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "make" && len(x.Args) == 3 {
					if lit, ok := x.Args[1].(*ast.BasicLit); ok && lit.Value == "0" {
						if _, isSlice := x.Args[0].(*ast.ArrayType); isSlice {
							sOff, eOff, _, ok1 := sliceSrc(x.Pos(), x.End())
							_, _, typeSrc, ok2 := sliceSrc(x.Args[0].Pos(), x.Args[0].End())
							// Only replace when capacity arg doesn't introduce the sole reference to a local var.
							if ok1 && ok2 && isPureCapExpr(x.Args[2]) {
								seenLine[line] = true
								out = append(out, textEdit{
									absPath: absPath,
									relPath: relPath,
									pkgPath: pkg.PkgPath,
									line:    line,
									start:   sOff,
									end:     eOff,
									repl:    "(" + typeSrc + ")(nil)",
									label:   "`make(" + typeSrc + ", 0, cap)` preallocation",
								})
								return false
							}
						}
					}
				}

			case *ast.DeferStmt:
				// 6) Newly added defer func() { ... recover() ... }() block.
				if fl, ok := x.Call.Fun.(*ast.FuncLit); ok && fl.Body != nil && blockContainsRecover(fl.Body) {
					sOff, eOff, bodySrc, ok1 := sliceSrc(fl.Body.Lbrace+1, fl.Body.Rbrace)
					if ok1 {
						seenLine[line] = true
						out = append(out, textEdit{
							absPath: absPath,
							relPath: relPath,
							pkgPath: pkg.PkgPath,
							line:    line,
							start:   sOff,
							end:     eOff,
							repl:    " if false { " + bodySrc + " } ",
							label:   "`recover()` guard",
						})
						return false
					}
				}

			case *ast.IfStmt:
				// 7) Newly added guard `if` statements (nil/empty/len early-return guards without else).
				if x.Else == nil && x.Init == nil && blockStartsWithReturn(x.Body) && isDefensiveGuardCond(x.Cond, info) {
					sOff, eOff, condSrc, ok1 := sliceSrc(x.Cond.Pos(), x.Cond.End())
					if ok1 {
						seenLine[line] = true
						out = append(out, textEdit{
							absPath: absPath,
							relPath: relPath,
							pkgPath: pkg.PkgPath,
							line:    line,
							start:   sOff,
							end:     eOff,
							repl:    "false && (" + condSrc + ")",
							label:   fmt.Sprintf("guard `if %s`", condSrc),
						})
						return true
					}
				}
			}
			return true
		})
	}
	return out
}

func isASTEmptySliceExpr(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.CallExpr:
		// []T(nil)
		if len(x.Args) == 1 {
			if id, ok := x.Args[0].(*ast.Ident); ok && id.Name == "nil" {
				if _, isArr := x.Fun.(*ast.ArrayType); isArr {
					return true
				}
			}
		}
	case *ast.CompositeLit:
		// []T{}
		if len(x.Elts) == 0 {
			if _, isArr := x.Type.(*ast.ArrayType); isArr {
				return true
			}
		}
	}
	return false
}

func isPureCapExpr(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok && (id.Name == "len" || id.Name == "cap") {
			return true
		}
	}
	return false
}

func isDefensiveGuardCond(cond ast.Expr, info *types.Info) bool {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok {
		return false
	}
	switch bin.Op {
	case token.EQL:
		// x == nil, x == "", len(x) == 0
		if isNilIdent(bin.Y, info) || isNilIdent(bin.X, info) {
			return true
		}
		if isZeroLit(bin.Y) || isZeroLit(bin.X) {
			return true
		}
	case token.LEQ:
		if isZeroLit(bin.Y) {
			return true
		}
	}
	return false
}
