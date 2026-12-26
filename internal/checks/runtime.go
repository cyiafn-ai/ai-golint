package checks

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/tools/go/packages"

	"github.com/cyiafn-ai/ai-golint/internal/load"
	"github.com/cyiafn-ai/ai-golint/internal/model"
)

func checkRuntime(ctx *Context) []model.Finding {
	if ctx.Mod == nil || len(ctx.Mod.AffectedAll) == 0 {
		return nil
	}

	var out []model.Finding

	// Collect newly added Test* functions across affected test packages.
	newTests, sleepFindings := inspectNewTests(ctx)
	out = append(out, sleepFindings...)

	// Rule 20: whitebox-test-coupling (static AST/types on newly added tests).
	out = append(out, checkWhiteboxTestCoupling(ctx)...)

	// Rule 18 & 19: Run go test -race -shuffle=on -count=3 -coverprofile -json.
	runFindings, coverFile := runGoTestSuite(ctx, newTests)
	if coverFile != "" {
		defer os.Remove(coverFile)
	}
	out = append(out, runFindings...)

	if coverFile != "" {
		out = append(out, checkDiffUncoveredBranches(ctx, coverFile)...)
	}

	return out
}

type newTestInfo struct {
	pkgPath string
	name    string
	rel     string
	line    int
}

func inspectNewTests(ctx *Context) (map[string]newTestInfo, []model.Finding) {
	affectedSet := make(map[string]bool, len(ctx.Mod.AffectedAll))
	for _, p := range ctx.Mod.AffectedAll {
		affectedSet[p.PkgPath] = true
	}

	newTests := make(map[string]newTestInfo)
	var findings []model.Finding

	for _, tp := range ctx.Mod.TestPkgs {
		basePkg := strings.TrimSuffix(tp.PkgPath, "_test")
		if !affectedSet[basePkg] || tp.TypesInfo == nil || len(tp.Errors) > 0 {
			continue
		}
		info := tp.TypesInfo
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
				key := basePkg + "::" + fn.Name.Name
				newTests[key] = newTestInfo{
					pkgPath: basePkg,
					name:    fn.Name.Name,
					rel:     rel,
					line:    line,
				}

				// Check time.Sleep calls inside newly added Test* functions.
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok || !ctx.posAdded(call.Pos()) {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "Sleep" {
						return true
					}
					obj := info.Uses[sel.Sel]
					if obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "time" {
						sRel, sLine, ok := ctx.posRelLine(call.Pos())
						if ok {
							findings = append(findings, model.Finding{
								File:       sRel,
								Line:       sLine,
								Rule:       "test-runtime-hygiene",
								Severity:   model.SeverityChallenge,
								Why:        fmt.Sprintf("newly added test %s calls time.Sleep", fn.Name.Name),
								Suggestion: "use deterministic synchronization (channels, WaitGroup, testing/synctest) instead of time.Sleep",
							})
						}
					}
					return true
				})
			}
		}
	}
	return newTests, findings
}

type goTestEvent struct {
	Action  string  `json:"Action"`
	Package string  `json:"Package"`
	Test    string  `json:"Test"`
	Elapsed float64 `json:"Elapsed"`
	Output  string  `json:"Output"`
}

func runGoTestSuite(ctx *Context, newTests map[string]newTestInfo) ([]model.Finding, string) {
	tmpCover, err := os.CreateTemp("", "gotaste-cover-*.out")
	if err != nil {
		return nil, ""
	}
	coverPath := tmpCover.Name()
	_ = tmpCover.Close()

	pkgArgs := make([]string, 0, len(ctx.Mod.AffectedAll))
	for _, p := range ctx.Mod.AffectedAll {
		pkgArgs = append(pkgArgs, p.PkgPath)
	}

	args := append([]string{
		"test",
		"-race",
		"-shuffle=on",
		"-count=3",
		"-coverprofile=" + coverPath,
		"-json",
	}, pkgArgs...)

	runCtx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "go", args...)
	cmd.Dir = ctx.Mod.Dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	var findings []model.Finding
	testOutput := make(map[string][]string)
	failedTests := make(map[string]bool)
	maxElapsedMs := make(map[string]float64)
	failedPkgs := make(map[string]bool)

	scanner := bufio.NewScanner(&stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		var ev goTestEvent
		if err := json.Unmarshal(scanner.Bytes(), &ev); err != nil {
			continue
		}
		if ev.Test != "" {
			// Normalize subtests to top-level test for matching, while preserving exact test for failure reporting.
			key := ev.Package + "::" + ev.Test
			switch ev.Action {
			case "output":
				line := strings.TrimSpace(ev.Output)
				if line != "" && !strings.HasPrefix(line, "=== RUN") && !strings.HasPrefix(line, "--- PASS") && !strings.HasPrefix(line, "=== PAUSE") && !strings.HasPrefix(line, "=== CONT") {
					testOutput[key] = append(testOutput[key], line)
				}
			case "fail":
				if !strings.Contains(ev.Test, "/") {
					failedTests[key] = true
				}
			case "pass":
				if !strings.Contains(ev.Test, "/") {
					ms := ev.Elapsed * 1000.0
					if ms > maxElapsedMs[key] {
						maxElapsedMs[key] = ms
					}
				}
			}
		} else if ev.Action == "fail" && ev.Package != "" {
			failedPkgs[ev.Package] = true
		}
	}

	// Report failed/flaky/racy tests as ERROR.
	var failKeys []string
	for k := range failedTests {
		failKeys = append(failKeys, k)
	}
	sort.Strings(failKeys)
	for _, k := range failKeys {
		pkgPath, testName, _ := strings.Cut(k, "::")
		rel, line := locateTestPos(ctx, pkgPath, testName, newTests)
		detail := summarizeFailureOutput(testOutput[k])
		why := fmt.Sprintf("test %s failed under `go test -race -shuffle=on -count=3`", testName)
		if detail != "" {
			why += ": " + detail
		}
		findings = append(findings, model.Finding{
			File:       rel,
			Line:       line,
			Rule:       "test-runtime-hygiene",
			Severity:   model.SeverityError,
			Why:        why,
			Suggestion: "fix the race condition, ordering dependency, or test failure before finishing",
		})
	}

	// If command failed without per-test fail events (e.g., build/setup/panic/timeout), emit package-level ERROR.
	if runErr != nil && len(failedTests) == 0 {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = runErr.Error()
		}
		if len(msg) > 200 {
			msg = msg[:200] + "..."
		}
		file := firstChangedFile(ctx)
		findings = append(findings, model.Finding{
			File:       file,
			Line:       1,
			Rule:       "test-runtime-hygiene",
			Severity:   model.SeverityError,
			Why:        fmt.Sprintf("`go test -race -shuffle=on -count=3` failed: %s", msg),
			Suggestion: "ensure affected packages compile and pass tests cleanly under -race and -shuffle=on",
		})
	}

	// Flag newly added unit tests exceeding MaxTestMs (default 200ms).
	maxMs := float64(ctx.Config.MaxTestMs)
	if maxMs <= 0 {
		maxMs = 200
	}
	var slowKeys []string
	for k := range newTests {
		if maxElapsedMs[k] > maxMs {
			slowKeys = append(slowKeys, k)
		}
	}
	sort.Strings(slowKeys)
	for _, k := range slowKeys {
		info := newTests[k]
		findings = append(findings, model.Finding{
			File:       info.rel,
			Line:       info.line,
			Rule:       "test-runtime-hygiene",
			Severity:   model.SeverityChallenge,
			Why:        fmt.Sprintf("newly added test %s took %.0fms (limit %dms)", info.name, maxElapsedMs[k], int(maxMs)),
			Suggestion: "speed up the test (remove sleeps/heavy I/O/large loops) or justify with // gotaste:allow",
		})
	}

	if fi, err := os.Stat(coverPath); err != nil || fi.Size() == 0 {
		_ = os.Remove(coverPath)
		return findings, ""
	}
	return findings, coverPath
}

func locateTestPos(ctx *Context, pkgPath, testName string, newTests map[string]newTestInfo) (string, int) {
	if info, ok := newTests[pkgPath+"::"+testName]; ok {
		return info.rel, info.line
	}
	for _, tp := range ctx.Mod.TestPkgs {
		if strings.TrimSuffix(tp.PkgPath, "_test") != pkgPath {
			continue
		}
		for _, file := range tp.Syntax {
			for _, decl := range file.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name != nil && fn.Name.Name == testName {
					if rel, line, ok := ctx.posRelLine(fn.Name.Pos()); ok {
						return rel, line
					}
				}
			}
		}
	}
	return firstChangedFile(ctx), 1
}

func firstChangedFile(ctx *Context) string {
	files := ctx.Diff.ChangedGoFiles()
	if len(files) == 0 {
		return "."
	}
	sort.Strings(files)
	return files[0]
}

func summarizeFailureOutput(lines []string) string {
	for _, l := range lines {
		if strings.Contains(l, "WARNING: DATA RACE") {
			return "data race detected"
		}
	}
	if len(lines) == 0 {
		return ""
	}
	// Take last meaningful failure line.
	for i := len(lines) - 1; i >= 0; i-- {
		if !strings.HasPrefix(lines[i], "--- FAIL") && !strings.HasPrefix(lines[i], "FAIL") {
			s := lines[i]
			if len(s) > 140 {
				s = s[:140] + "..."
			}
			return s
		}
	}
	return lines[len(lines)-1]
}

// Rule 19: diff-uncovered-branch (CHALLENGE).
// Intersect -coverprofile with newly added production branches from git diff.
type coverBlock struct {
	startLine int
	endLine   int
	numStmt   int
	count     int
}

func checkDiffUncoveredBranches(ctx *Context, coverPath string) []model.Finding {
	blocksByRel, err := parseCoverProfile(ctx, coverPath)
	if err != nil || len(blocksByRel) == 0 {
		return nil
	}

	var out []model.Finding
	for _, pkg := range ctx.Mod.AffectedProd {
		for _, file := range pkg.Syntax {
			if isGeneratedFile(file) {
				continue
			}
			absPath := ctx.Mod.SyntaxFilePath(file)
			if strings.HasSuffix(absPath, "_test.go") {
				continue
			}
			rel, ok := ctx.Diff.RelPath(absPath)
			if !ok {
				continue
			}
			blocks := blocksByRel[rel]
			if len(blocks) == 0 {
				continue
			}
			fd := ctx.Diff.Files[rel]
			if fd == nil {
				continue
			}

			// Collect newly added branch bodies (if, else, case, select case, recover).
			type branchSpan struct {
				kind  string
				start int
				end   int
			}
			var branches []branchSpan
			ast.Inspect(file, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.IfStmt:
					if x.Body != nil && len(x.Body.List) > 0 {
						s := ctx.Mod.Fset.Position(x.Body.Lbrace).Line
						e := ctx.Mod.Fset.Position(x.Body.Rbrace).Line
						if hasAddedInRange(fd.AddedLines, s, e) {
							kind := "if branch"
							if blockContainsRecover(x.Body) {
								kind = "recover() fallback branch"
							}
							branches = append(branches, branchSpan{kind: kind, start: s, end: e})
						}
					}
					if x.Else != nil {
						if blk, ok := x.Else.(*ast.BlockStmt); ok && len(blk.List) > 0 {
							s := ctx.Mod.Fset.Position(blk.Lbrace).Line
							e := ctx.Mod.Fset.Position(blk.Rbrace).Line
							if hasAddedInRange(fd.AddedLines, s, e) {
								branches = append(branches, branchSpan{kind: "else branch", start: s, end: e})
							}
						}
					}
				case *ast.CaseClause:
					if len(x.Body) > 0 {
						s := ctx.Mod.Fset.Position(x.Pos()).Line
						e := ctx.Mod.Fset.Position(x.End()).Line
						if hasAddedInRange(fd.AddedLines, s, e) {
							kind := "switch case branch"
							if x.List == nil {
								kind = "default fallback branch"
							}
							branches = append(branches, branchSpan{kind: kind, start: s, end: e})
						}
					}
				case *ast.CommClause:
					if len(x.Body) > 0 {
						s := ctx.Mod.Fset.Position(x.Pos()).Line
						e := ctx.Mod.Fset.Position(x.End()).Line
						if hasAddedInRange(fd.AddedLines, s, e) {
							branches = append(branches, branchSpan{kind: "select case branch", start: s, end: e})
						}
					}
				}
				return true
			})

			reportedLine := make(map[int]bool)
			for _, br := range branches {
				for _, blk := range blocks {
					if blk.count > 0 || blk.numStmt == 0 {
						continue
					}
					// Block must lie inside this branch and intersect added lines.
					if blk.startLine >= br.start && blk.endLine <= br.end && hasAddedInRange(fd.AddedLines, blk.startLine, blk.endLine) {
						if !reportedLine[br.start] {
							reportedLine[br.start] = true
							out = append(out, model.Finding{
								File:       rel,
								Line:       br.start,
								Rule:       "diff-uncovered-branch",
								Severity:   model.SeverityChallenge,
								Why:        fmt.Sprintf("newly added %s (lines %d-%d) has 0 hits in test coverage", br.kind, blk.startLine, blk.endLine),
								Suggestion: "add a test exercising this branch, delete dead defensive code, or justify with // gotaste:allow",
							})
						}
						break
					}
				}
			}
		}
	}
	return out
}

func blockContainsRecover(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "recover" {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func parseCoverProfile(ctx *Context, path string) (map[string][]coverBlock, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// Map "<pkgPath>/<base>" -> repo-relative file path.
	coverNameToRel := make(map[string]string)
	for _, pkg := range ctx.Mod.ProdPkgs {
		for _, abs := range pkg.CompiledGoFiles {
			if rel, ok := ctx.Diff.RelPath(abs); ok {
				coverNameToRel[pkg.PkgPath+"/"+filepath.Base(abs)] = rel
			}
		}
	}

	byRel := make(map[string][]coverBlock)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "mode:") {
			continue
		}
		// Format: file:startLine.startCol,endLine.endCol numStmt count
		colon := strings.LastIndexByte(line, ':')
		if colon < 0 {
			continue
		}
		fileKey := line[:colon]
		rel, ok := coverNameToRel[fileKey]
		if !ok {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) != 3 {
			continue
		}
		startPart, endPart, ok := strings.Cut(fields[0], ",")
		if !ok {
			continue
		}
		startLineStr, _, _ := strings.Cut(startPart, ".")
		endLineStr, _, _ := strings.Cut(endPart, ".")
		startLine, err1 := strconv.Atoi(startLineStr)
		endLine, err2 := strconv.Atoi(endLineStr)
		numStmt, err3 := strconv.Atoi(fields[1])
		count, err4 := strconv.Atoi(fields[2])
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			continue
		}
		byRel[rel] = append(byRel[rel], coverBlock{
			startLine: startLine,
			endLine:   endLine,
			numStmt:   numStmt,
			count:     count,
		})
	}
	return byRel, scanner.Err()
}

// Rule 20: whitebox-test-coupling (CHALLENGE).
//  1) Newly added Test* functions that only assert/mutate unexported struct fields
//     without exercising exported package behavior (e.g. constructor field-echo tests).
//  2) Newly added/modified *_test.go importing go/ast, go/parser, or go/types in a non-analyzer repo.
func checkWhiteboxTestCoupling(ctx *Context) []model.Finding {
	affectedSet := make(map[string]bool, len(ctx.Mod.AffectedAll))
	for _, p := range ctx.Mod.AffectedAll {
		affectedSet[p.PkgPath] = true
	}

	isAnalyzerRepo := repoUsesGoASTInProd(ctx.Mod)
	var out []model.Finding

	for _, tp := range ctx.Mod.TestPkgs {
		basePkg := strings.TrimSuffix(tp.PkgPath, "_test")
		if !affectedSet[basePkg] || tp.TypesInfo == nil || len(tp.Errors) > 0 {
			continue
		}
		info := tp.TypesInfo
		isInternalTest := !strings.HasSuffix(tp.PkgPath, "_test")

		for _, file := range tp.Syntax {
			absPath := ctx.Mod.SyntaxFilePath(file)
			if !strings.HasSuffix(absPath, "_test.go") || isGeneratedFile(file) {
				continue
			}

			// 20b) *_test.go importing go/ast, go/parser, or go/types in a non-analyzer repo.
			if !isAnalyzerRepo {
				for _, imp := range file.Imports {
					if !ctx.posAdded(imp.Pos()) {
						continue
					}
					p, err := strconv.Unquote(imp.Path.Value)
					if err != nil {
						continue
					}
					if p == "go/ast" || p == "go/parser" || p == "go/types" {
						rel, line, ok := ctx.posRelLine(imp.Pos())
						if ok {
							out = append(out, model.Finding{
								File:       rel,
								Line:       line,
								Rule:       "whitebox-test-coupling",
								Severity:   model.SeverityChallenge,
								Why:        fmt.Sprintf("test file imports %q in a non-analyzer repository", p),
								Suggestion: "test observable runtime behavior instead of inspecting source code ASTs in unit tests",
							})
						}
					}
				}
			}

			// 20a) White-box Test* functions only checking/mutating unexported fields.
			if !isInternalTest || tp.Types == nil {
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
				if isFieldEchoOnlyTest(fn.Body, tp, info) {
					rel, line, ok := ctx.posRelLine(fn.Name.Pos())
					if ok {
						out = append(out, model.Finding{
							File:       rel,
							Line:       line,
							Rule:       "whitebox-test-coupling",
							Severity:   model.SeverityChallenge,
							Why:        fmt.Sprintf("test %s only reads/mutates unexported struct fields without exercising exported package behavior", fn.Name.Name),
							Suggestion: "assert observable behavior through exported functions/methods instead of echoing struct internals",
						})
					}
				}
			}
		}
	}
	return out
}

func repoUsesGoASTInProd(mod *load.Module) bool {
	for _, p := range mod.ProdPkgs {
		for impPath := range p.Imports {
			if impPath == "go/ast" || impPath == "go/parser" || impPath == "go/types" {
				return true
			}
		}
	}
	return false
}

func isFieldEchoOnlyTest(body *ast.BlockStmt, tp *packages.Package, info *types.Info) bool {
	touchesUnexportedField := false
	exercisesBehavior := false

	ast.Inspect(body, func(n ast.Node) bool {
		if exercisesBehavior {
			return false
		}
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if obj := info.Uses[x.Sel]; obj != nil {
				if fv, ok := obj.(*types.Var); ok && fv.IsField() && !fv.Exported() && fv.Pkg() == tp.Types {
					touchesUnexportedField = true
				}
			}
		case *ast.CallExpr:
			// Inspect calls to functions/methods belonging to the package under test.
			var fnObj *types.Func
			switch f := x.Fun.(type) {
			case *ast.Ident:
				fnObj, _ = info.Uses[f].(*types.Func)
			case *ast.SelectorExpr:
				fnObj, _ = info.Uses[f.Sel].(*types.Func)
			}
			if fnObj == nil || fnObj.Pkg() != tp.Types {
				return true
			}
			// Ignore pure constructors (`New*`) and test helpers (`new*Test*`, `test*`).
			sig, _ := fnObj.Type().(*types.Signature)
			if sig != nil && sig.Recv() != nil {
				// Any method call on a package type exercises behavior.
				exercisesBehavior = true
				return false
			}
			name := fnObj.Name()
			if !strings.HasPrefix(name, "New") && !strings.HasPrefix(name, "new") && !strings.HasPrefix(name, "make") {
				exercisesBehavior = true
				return false
			}
		}
		return true
	})

	return touchesUnexportedField && !exercisesBehavior
}
