package checks

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cyiafn-ai/ai-golint/internal/model"
)

var escapeDiagRe = regexp.MustCompile(`^(.+?):(\d+):(?:\d+:)?\s+(.+)$`)

// Rule 25: loop-heap-escape (CHALLENGE).
// Run `go build -gcflags="-m"` on affected production packages and flag newly introduced
// heap allocations inside for/range loops or comparator callbacks (slices.SortFunc, sort.Slice, etc.).
func checkEscape(ctx *Context) []model.Finding {
	if ctx.Mod == nil || len(ctx.Mod.AffectedProd) == 0 {
		return nil
	}

	// Precompute lines inside loops or comparator callbacks for each affected production file.
	hotLinesByRel := make(map[string]map[int]string) // relPath -> line -> context label ("loop" / "comparator")
	for _, pkg := range ctx.Mod.AffectedProd {
		if pkg.TypesInfo == nil {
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
			rel, ok := ctx.Diff.RelPath(absPath)
			if !ok {
				continue
			}
			hot := collectLoopAndComparatorLines(ctx, file, pkg.TypesInfo)
			if len(hot) > 0 {
				hotLinesByRel[rel] = hot
			}
		}
	}
	if len(hotLinesByRel) == 0 {
		return nil
	}

	pkgArgs := make([]string, 0, len(ctx.Mod.AffectedProd))
	for _, p := range ctx.Mod.AffectedProd {
		pkgArgs = append(pkgArgs, p.PkgPath)
	}

	runCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Use -a? No, -gcflags="-m" without -a still compiles affected packages if we pass their explicit pattern,
	// or force compiler output for those specific packages via -gcflags="<pkg>=-m" / -count equivalent.
	// Using `-gcflags=all` is slow; `-gcflags=-m` on Go builds emits diagnostics for the target packages
	// when rebuilding; adding `-o /dev/null` isn't valid for multiple packages, so pass `-gcflags=-m` with
	// a unique `-tags`? No — `go build -gcflags=-m <pkgs>` uses build cache unless `-a` or uncached flags!
	// Passing `-gcflags="-m -l=4"` or unique cache-busting? Actually Go caches `-gcflags="-m"` stdout/stderr
	// per action in Go 1.24+ and replays stderr automatically! Let's invoke `go build -gcflags=-m <pkgs>`.
	args := append([]string{"build", "-gcflags=-m"}, pkgArgs...)
	cmd := exec.CommandContext(runCtx, "go", args...)
	cmd.Dir = ctx.Mod.Dir
	var combined bytes.Buffer
	cmd.Stdout = &combined
	cmd.Stderr = &combined
	_ = cmd.Run()

	var out []model.Finding
	seen := make(map[string]bool)

	scanner := bufio.NewScanner(&combined)
	for scanner.Scan() {
		lineText := strings.TrimSpace(scanner.Text())
		m := escapeDiagRe.FindStringSubmatch(lineText)
		if m == nil {
			continue
		}
		filePart := m[1]
		lineNum, err := strconv.Atoi(m[2])
		if err != nil {
			continue
		}
		msg := strings.TrimSpace(m[3])
		if !isHeapAllocationDiag(msg) {
			continue
		}

		// Resolve filePart relative to ctx.Mod.Dir.
		absFile := filePart
		if !filepath.IsAbs(absFile) {
			absFile = filepath.Join(ctx.Mod.Dir, filepath.FromSlash(filePart))
		}
		rel, ok := ctx.Diff.RelPath(absFile)
		if !ok {
			continue
		}
		if !ctx.Diff.IsLineAdded(absFile, lineNum) {
			continue
		}
		hotLabel, isHot := hotLinesByRel[rel][lineNum]
		if !isHot {
			continue
		}

		key := fmt.Sprintf("%s:%d", rel, lineNum)
		if seen[key] {
			continue
		}
		seen[key] = true

		out = append(out, model.Finding{
			File:       rel,
			Line:       lineNum,
			Rule:       "loop-heap-escape",
			Severity:   model.SeverityChallenge,
			Why:        fmt.Sprintf("newly added heap allocation inside %s: %s", hotLabel, msg),
			Suggestion: "hoist/reuse buffer outside the loop, avoid interface boxing/closures in hot paths, or justify with // gotaste:allow",
		})
	}
	return out
}

func isHeapAllocationDiag(msg string) bool {
	if strings.Contains(msg, "does not escape") || strings.Contains(msg, "leaking param") {
		return false
	}
	return strings.Contains(msg, "escapes to heap") || strings.Contains(msg, "moved to heap")
}

func collectLoopAndComparatorLines(ctx *Context, file *ast.File, info *types.Info) map[int]string {
	hot := make(map[int]string)

	// Mark lines inside early-return error branches inside loops so we don't flag `return fmt.Errorf(...)`.
	errorExitLines := make(map[int]bool)
	ast.Inspect(file, func(n ast.Node) bool {
		ifStmt, ok := n.(*ast.IfStmt)
		if !ok || ifStmt.Body == nil || !blockStartsWithReturn(ifStmt.Body) {
			return true
		}
		if isErrNotNilCond(ifStmt.Cond) {
			s := ctx.Mod.Fset.Position(ifStmt.Body.Lbrace).Line
			e := ctx.Mod.Fset.Position(ifStmt.Body.Rbrace).Line
			for l := s; l <= e; l++ {
				errorExitLines[l] = true
			}
		}
		return true
	})

	markRange := func(startPos, endPos token.Pos, label string) {
		if !startPos.IsValid() || !endPos.IsValid() {
			return
		}
		s := ctx.Mod.Fset.Position(startPos).Line
		e := ctx.Mod.Fset.Position(endPos).Line
		for l := s; l <= e; l++ {
			if !errorExitLines[l] {
				if _, exists := hot[l]; !exists {
					hot[l] = label
				}
			}
		}
	}

	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ForStmt:
			if x.Body != nil {
				markRange(x.Body.Lbrace, x.Body.Rbrace, "for loop")
			}
		case *ast.RangeStmt:
			if x.Body != nil {
				markRange(x.Body.Lbrace, x.Body.Rbrace, "range loop")
			}
		case *ast.CallExpr:
			if isComparatorCall(x, info) {
				for _, arg := range x.Args {
					if fl, ok := arg.(*ast.FuncLit); ok && fl.Body != nil {
						markRange(fl.Body.Lbrace, fl.Body.Rbrace, "comparator callback")
					}
				}
			}
		}
		return true
	})
	return hot
}

func isErrNotNilCond(cond ast.Expr) bool {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok || bin.Op != token.NEQ {
		return false
	}
	id, ok := bin.X.(*ast.Ident)
	if !ok || id.Name != "err" {
		return false
	}
	rhs, ok := bin.Y.(*ast.Ident)
	return ok && rhs.Name == "nil"
}

func isComparatorCall(call *ast.CallExpr, info *types.Info) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	obj := info.Uses[sel.Sel]
	if obj == nil || obj.Pkg() == nil {
		return false
	}
	pkgPath := obj.Pkg().Path()
	name := obj.Name()
	switch pkgPath {
	case "slices":
		return name == "SortFunc" || name == "SortStableFunc" ||
			name == "BinarySearchFunc" || name == "MinFunc" || name == "MaxFunc"
	case "sort":
		return name == "Slice" || name == "SliceStable" || name == "Search"
	}
	return false
}
