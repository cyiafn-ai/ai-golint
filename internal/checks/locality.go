package checks

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/cyiafn-ai/ai-golint/internal/allow"
	"github.com/cyiafn-ai/ai-golint/internal/diff"
	"github.com/cyiafn-ai/ai-golint/internal/model"
)

func checkLocality(ctx *Context) []model.Finding {
	var out []model.Finding
	if ctx.Mode == model.ModeFix {
		out = append(out, checkDisconnectedDiffScope(ctx)...)
		out = append(out, checkFixScopeCreep(ctx)...)
	}
	out = append(out, checkZeroSemanticHunk(ctx)...)
	out = append(out, checkASTSubtreeClone(ctx)...)
	return out
}

// Rule 1: disconnected-diff-scope (CHALLENGE, --mode=fix).
// Project modified Go packages onto the module's import reachability graph and
// flag if modified packages form > 1 weakly connected component.
func checkDisconnectedDiffScope(ctx *Context) []model.Finding {
	if ctx.Mod == nil || len(ctx.Mod.AffectedAll) <= 1 {
		return nil
	}

	// Build internal import adjacency list (including test-package edges so an
	// integration test package importing a fixed package stays connected to it).
	imports := make(map[string]map[string]bool)
	addEdge := func(from, to string) {
		if from == "" || to == "" || from == to {
			return
		}
		if imports[from] == nil {
			imports[from] = make(map[string]bool)
		}
		imports[from][to] = true
	}

	for _, p := range ctx.Mod.ProdPkgs {
		for impPath := range p.Imports {
			if ctx.Mod.IsInModule(impPath) {
				addEdge(p.PkgPath, impPath)
			}
		}
	}
	for _, tp := range ctx.Mod.TestPkgs {
		from := strings.TrimSuffix(tp.PkgPath, "_test")
		for impPath := range tp.Imports {
			if ctx.Mod.IsInModule(impPath) {
				addEdge(from, impPath)
			}
		}
	}

	// Compute transitive reachability from each affected package so A -> mid -> B
	// connects A and B when both are modified in the same fix.
	affected := make([]string, 0, len(ctx.Mod.AffectedAll))
	affectedSet := make(map[string]bool, len(ctx.Mod.AffectedAll))
	for _, p := range ctx.Mod.AffectedAll {
		affected = append(affected, p.PkgPath)
		affectedSet[p.PkgPath] = true
	}

	undirected := make(map[string]map[string]bool, len(affected))
	for _, a := range affected {
		undirected[a] = make(map[string]bool)
	}
	for _, start := range affected {
		visited := make(map[string]bool)
		queue := []string{start}
		visited[start] = true
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for nxt := range imports[cur] {
				if visited[nxt] {
					continue
				}
				visited[nxt] = true
				if affectedSet[nxt] {
					undirected[start][nxt] = true
					undirected[nxt][start] = true
				}
				queue = append(queue, nxt)
			}
		}
	}

	// Find weakly connected components among affected packages.
	seen := make(map[string]bool, len(affected))
	var components [][]string
	for _, start := range affected {
		if seen[start] {
			continue
		}
		var comp []string
		queue := []string{start}
		seen[start] = true
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			comp = append(comp, shortPkg(ctx.Mod.ModulePath, cur))
			for nxt := range undirected[cur] {
				if !seen[nxt] {
					seen[nxt] = true
					queue = append(queue, nxt)
				}
			}
		}
		sort.Strings(comp)
		components = append(components, comp)
	}

	if len(components) <= 1 {
		return nil
	}

	// Anchor finding on the first changed Go file in the second component.
	file := ""
	if files := ctx.Diff.ChangedGoFiles(); len(files) > 0 {
		sort.Strings(files)
		file = files[0]
	}
	var compStrs []string
	for _, c := range components {
		compStrs = append(compStrs, "["+strings.Join(c, ", ")+"]")
	}
	return []model.Finding{{
		File:       file,
		Line:       1,
		Rule:       "disconnected-diff-scope",
		Severity:   model.SeverityChallenge,
		Why:        fmt.Sprintf("fix modifies %d disconnected package components: %s", len(components), strings.Join(compStrs, " | ")),
		Suggestion: "split unrelated subsystems into separate commits/PRs, or run with --mode=feat/--mode=refactor",
	}}
}

func shortPkg(modPath, pkgPath string) string {
	if modPath == "" {
		return pkgPath
	}
	if pkgPath == modPath {
		return "."
	}
	return strings.TrimPrefix(pkgPath, modPath+"/")
}

// Rule 2: zero-semantic-hunk (ERROR in fix, CHALLENGE in feat).
// Compare before/after AST on modified .go files; flag hunks outside functionally
// changed declarations whose AST delta is empty (comment-only rewrites on untouched
// code, or fractured stdlib import blocks split across blank lines).
func checkZeroSemanticHunk(ctx *Context) []model.Finding {
	sev := model.SeverityChallenge
	if ctx.Mode == model.ModeFix {
		sev = model.SeverityError
	}

	type parsedModFile struct {
		rel            string
		fd             *diff.FileDiff
		beforeBytes    []byte
		afterBytes     []byte
		fsetBefore     *token.FileSet
		astBefore      *ast.File
		fsetAfter      *token.FileSet
		astAfter       *ast.File
		changedRanges  []lineRange
		importsChanged bool
		pkgChanged     bool
	}

	// Pre-parse modified Go files and detect whether the diff has any semantic Go changes at all.
	// Pure doc/comment/gofmt/license-header commits (0 semantic Go changes across the diff) are skipped.
	anySemanticGoChange := false
	for _, rel := range ctx.Diff.ChangedGoFiles() {
		if fd := ctx.Diff.Files[rel]; fd != nil && fd.Status == diff.StatusAdded {
			anySemanticGoChange = true
		}
	}

	var parsed []parsedModFile
	for _, rel := range ctx.Diff.ChangedGoFiles() {
		fd := ctx.Diff.Files[rel]
		if fd == nil || fd.Status != diff.StatusModified {
			continue
		}
		beforeBytes, err := ctx.Diff.BeforeFile(rel)
		if err != nil {
			continue
		}
		afterPath := filepath.Join(ctx.Diff.WorkDir, filepath.FromSlash(rel))
		afterBytes, err := os.ReadFile(afterPath)
		if err != nil {
			continue
		}
		fsetBefore := token.NewFileSet()
		astBefore, errB := parser.ParseFile(fsetBefore, rel, beforeBytes, parser.ParseComments)
		fsetAfter := token.NewFileSet()
		astAfter, errA := parser.ParseFile(fsetAfter, rel, afterBytes, parser.ParseComments)
		if errB != nil || errA != nil || isGeneratedFile(astAfter) {
			continue
		}
		beforeDecls := indexDeclFingerprints(astBefore)
		changedRanges := changedSemanticRanges(fsetAfter, astAfter, beforeDecls)
		importsChanged := canonicalImports(astBefore) != canonicalImports(astAfter)
		pkgChanged := astBefore.Name.Name != astAfter.Name.Name
		if len(changedRanges) > 0 || importsChanged || pkgChanged {
			anySemanticGoChange = true
		}
		parsed = append(parsed, parsedModFile{
			rel:            rel,
			fd:             fd,
			beforeBytes:    beforeBytes,
			afterBytes:     afterBytes,
			fsetBefore:     fsetBefore,
			astBefore:      astBefore,
			fsetAfter:      fsetAfter,
			astAfter:       astAfter,
			changedRanges:  changedRanges,
			importsChanged: importsChanged,
			pkgChanged:     pkgChanged,
		})
	}

	var out []model.Finding
	for _, pf := range parsed {
		rel := pf.rel
		fd := pf.fd
		fsetBefore, astBefore := pf.fsetBefore, pf.astBefore
		fsetAfter, astAfter := pf.fsetAfter, pf.astAfter
		afterBytes := pf.afterBytes
		changedRanges := pf.changedRanges
		importsChanged := pf.importsChanged
		pkgChanged := pf.pkgChanged

		// 1) Check fractured stdlib import block introduced in this diff.
		if line := findNewFracturedStdlibImport(fsetBefore, astBefore, fsetAfter, astAfter, fd); line > 0 {
			out = append(out, model.Finding{
				File:       rel,
				Line:       line,
				Rule:       "zero-semantic-hunk",
				Severity:   sev,
				Why:        "stdlib imports are fractured across blank lines inside the import block",
				Suggestion: "keep standard library imports in one contiguous group (gofmt/goimports style)",
			})
		}

		// Skip comment-only checks on pure doc/gofmt/license commits.
		if !anySemanticGoChange {
			continue
		}
		// In feat/refactor mode, allow deliberate doc-only edits in separate documentation files
		// (files that have no semantic code changes of their own).
		if ctx.Mode != model.ModeFix && len(changedRanges) == 0 && !importsChanged && !pkgChanged {
			continue
		}

		// 2a) Detect comment-only rewrites attached to declarations whose stripped AST is unchanged
		// (handles cases where git coalesces a neighboring addition with a comment edit on an untouched decl).
		reportedLines := make(map[int]bool)
		beforeByKey := indexDeclsByKey(astBefore)
		for _, decl := range astAfter.Decls {
			if gd, ok := decl.(*ast.GenDecl); ok && gd.Tok == token.IMPORT {
				continue
			}
			dStart := fsetAfter.Position(decl.Pos()).Line
			dEnd := fsetAfter.Position(decl.End()).Line
			if overlapsAnyRange(changedRanges, dStart, dEnd) {
				continue
			}
			doc := declDoc(decl)
			if doc == nil {
				continue
			}
			// Compare doc comment text against matching unchanged declaration in before file.
			beforeDoc := matchingDeclDoc(beforeByKey[declKey(decl)], decl)
			if commentGroupText(doc) == commentGroupText(beforeDoc) {
				continue
			}
			docLine := fsetAfter.Position(doc.Pos()).Line
			docEnd := fsetAfter.Position(doc.End()).Line
			if !hasAddedInRange(fd.AddedLines, docLine, docEnd) {
				continue
			}
			afterLinesTmp := strings.Split(string(afterBytes), "\n")
			var docLines []int
			for l := docLine; l <= docEnd; l++ {
				if fd.AddedLines[l] {
					docLines = append(docLines, l)
				}
			}
			if hunkHasDirective(afterLinesTmp, docLines) {
				continue
			}
			reportedLines[docLine] = true
			out = append(out, model.Finding{
				File:       rel,
				Line:       docLine,
				Rule:       "zero-semantic-hunk",
				Severity:   sev,
				Why:        "comment-only hunk outside any semantically changed declaration",
				Suggestion: "revert cosmetic comment churn on untouched code so the diff stays focused",
			})
		}

		afterLines := strings.Split(string(afterBytes), "\n")
		for _, h := range fd.Hunks {
			if len(h.AddedLines) == 0 {
				continue
			}
			hStart := h.AddedLines[0]
			hEnd := h.AddedLines[len(h.AddedLines)-1]
			if reportedLines[hStart] {
				continue
			}

			// Ignore hunks that add/modify // gotaste:allow or compiler directives.
			if hunkHasDirective(afterLines, h.AddedLines) {
				continue
			}

			// Ignore hunks touching imports/package when they semantically changed.
			if pkgChanged && hStart <= fsetAfter.Position(astAfter.Name.End()).Line {
				continue
			}
			if importsChanged && overlapsImportBlock(fsetAfter, astAfter, hStart, hEnd) {
				continue
			}

			// Ignore hunks that overlap (or immediately attach as doc comment to) a semantically changed decl.
			if overlapsAnyRange(changedRanges, hStart, hEnd) {
				continue
			}

			// Verify the hunk actually touches only comments/whitespace (no code tokens added)
			// OR lies completely inside an unchanged declaration whose stripped AST is identical.
			if isPureCommentOrWhitespaceHunk(afterLines, h.AddedLines) {
				// Ignore pure blank-line adjustments without any comment text.
				if !hunkHasCommentText(afterLines, h.AddedLines) {
					continue
				}
				out = append(out, model.Finding{
					File:       rel,
					Line:       hStart,
					Rule:       "zero-semantic-hunk",
					Severity:   sev,
					Why:        "comment-only hunk outside any semantically changed declaration",
					Suggestion: "revert cosmetic comment churn on untouched code so the diff stays focused",
				})
			}
		}
	}
	return out
}

type lineRange struct {
	start int
	end   int
}

func indexDeclFingerprints(file *ast.File) map[string][]string {
	m := make(map[string][]string)
	for _, decl := range file.Decls {
		if gd, ok := decl.(*ast.GenDecl); ok && gd.Tok == token.IMPORT {
			continue
		}
		key := declKey(decl)
		fp := declASTFingerprint(decl)
		m[key] = append(m[key], fp)
	}
	return m
}

func changedSemanticRanges(fset *token.FileSet, file *ast.File, beforeDecls map[string][]string) []lineRange {
	// Consume matching fingerprints so duplicates are handled accurately.
	remaining := make(map[string][]string, len(beforeDecls))
	for k, v := range beforeDecls {
		cp := make([]string, len(v))
		copy(cp, v)
		remaining[k] = cp
	}

	var ranges []lineRange
	for _, decl := range file.Decls {
		if gd, ok := decl.(*ast.GenDecl); ok && gd.Tok == token.IMPORT {
			continue
		}
		key := declKey(decl)
		fp := declASTFingerprint(decl)

		matched := false
		list := remaining[key]
		for i, bfp := range list {
			if bfp == fp {
				remaining[key] = append(list[:i], list[i+1:]...)
				matched = true
				break
			}
		}
		if !matched {
			startLine := fset.Position(decl.Pos()).Line
			if doc := declDoc(decl); doc != nil {
				if dl := fset.Position(doc.Pos()).Line; dl < startLine {
					startLine = dl
				}
			}
			endLine := fset.Position(decl.End()).Line
			ranges = append(ranges, lineRange{start: startLine - 1, end: endLine + 1})
		}
	}
	return ranges
}

func declDoc(d ast.Decl) *ast.CommentGroup {
	switch x := d.(type) {
	case *ast.FuncDecl:
		return x.Doc
	case *ast.GenDecl:
		return x.Doc
	}
	return nil
}

func indexDeclsByKey(file *ast.File) map[string][]ast.Decl {
	m := make(map[string][]ast.Decl)
	for _, d := range file.Decls {
		if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.IMPORT {
			continue
		}
		k := declKey(d)
		m[k] = append(m[k], d)
	}
	return m
}

func matchingDeclDoc(beforeList []ast.Decl, afterDecl ast.Decl) *ast.CommentGroup {
	afp := declASTFingerprint(afterDecl)
	for _, bd := range beforeList {
		if declASTFingerprint(bd) == afp {
			return declDoc(bd)
		}
	}
	return nil
}

func commentGroupText(cg *ast.CommentGroup) string {
	if cg == nil {
		return ""
	}
	var b strings.Builder
	for _, c := range cg.List {
		b.WriteString(strings.TrimSpace(c.Text))
		b.WriteByte('\n')
	}
	return b.String()
}

func declKey(d ast.Decl) string {
	switch x := d.(type) {
	case *ast.FuncDecl:
		recv := ""
		if x.Recv != nil && len(x.Recv.List) > 0 {
			recv = exprTypeName(x.Recv.List[0].Type) + "."
		}
		return "func:" + recv + x.Name.Name
	case *ast.GenDecl:
		var names []string
		for _, spec := range x.Specs {
			switch s := spec.(type) {
			case *ast.TypeSpec:
				names = append(names, s.Name.Name)
			case *ast.ValueSpec:
				for _, id := range s.Names {
					names = append(names, id.Name)
				}
			}
		}
		return x.Tok.String() + ":" + strings.Join(names, ",")
	}
	return "other"
}

func exprTypeName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.StarExpr:
		return "*" + exprTypeName(x.X)
	case *ast.Ident:
		return x.Name
	case *ast.IndexExpr:
		return exprTypeName(x.X)
	case *ast.IndexListExpr:
		return exprTypeName(x.X)
	}
	return ""
}

func declASTFingerprint(decl ast.Decl) string {
	// Format the decl with a clean fileset (no comments attached) to compare pure AST.
	var buf bytes.Buffer
	stripped := stripDeclComments(decl)
	_ = format.Node(&buf, token.NewFileSet(), stripped)
	return buf.String()
}

func stripDeclComments(decl ast.Decl) ast.Decl {
	// Shallow-copy top-level Doc = nil and clear comment fields in GenDecl specs.
	// Using a fresh token.FileSet with format.Node omits free-floating comments from file.Comments.
	switch x := decl.(type) {
	case *ast.FuncDecl:
		cp := *x
		cp.Doc = nil
		return &cp
	case *ast.GenDecl:
		cp := *x
		cp.Doc = nil
		specs := make([]ast.Spec, len(x.Specs))
		for i, sp := range x.Specs {
			switch s := sp.(type) {
			case *ast.TypeSpec:
				sc := *s
				sc.Doc = nil
				sc.Comment = nil
				if st, ok := s.Type.(*ast.StructType); ok && st.Fields != nil {
					stc := *st
					fl := *st.Fields
					fields := make([]*ast.Field, len(st.Fields.List))
					for j, f := range st.Fields.List {
						fc := *f
						fc.Doc = nil
						fc.Comment = nil
						fields[j] = &fc
					}
					fl.List = fields
					stc.Fields = &fl
					sc.Type = &stc
				}
				specs[i] = &sc
			case *ast.ValueSpec:
				vc := *s
				vc.Doc = nil
				vc.Comment = nil
				specs[i] = &vc
			default:
				specs[i] = sp
			}
		}
		cp.Specs = specs
		return &cp
	}
	return decl
}

func canonicalImports(file *ast.File) string {
	var paths []string
	for _, imp := range file.Imports {
		name := ""
		if imp.Name != nil {
			name = imp.Name.Name + " "
		}
		paths = append(paths, name+imp.Path.Value)
	}
	sort.Strings(paths)
	return strings.Join(paths, "\n")
}

func overlapsImportBlock(fset *token.FileSet, file *ast.File, hStart, hEnd int) bool {
	for _, d := range file.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.IMPORT {
			continue
		}
		s := fset.Position(gd.Pos()).Line
		e := fset.Position(gd.End()).Line
		if hEnd >= s && hStart <= e {
			return true
		}
	}
	return false
}

func findNewFracturedStdlibImport(fsetBefore *token.FileSet, before *ast.File, fsetAfter *token.FileSet, after *ast.File, fd *diff.FileDiff) int {
	hadBefore := hasFracturedStdlibImport(fsetBefore, before, nil) > 0
	if hadBefore {
		return 0
	}
	return hasFracturedStdlibImport(fsetAfter, after, fd.AddedLines)
}

func hasFracturedStdlibImport(fset *token.FileSet, file *ast.File, added map[int]bool) int {
	for _, d := range file.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.IMPORT || !gd.Lparen.IsValid() {
			continue
		}
		prevStdLine := 0
		seenNonStdAfterStd := false
		for _, spec := range gd.Specs {
			imp, ok := spec.(*ast.ImportSpec)
			if !ok {
				continue
			}
			pathVal, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			line := fset.Position(imp.Pos()).Line
			if isStdlibImport(pathVal) {
				if prevStdLine > 0 && !seenNonStdAfterStd && line-prevStdLine > 1 {
					if added == nil || hasAddedInRange(added, prevStdLine, line) {
						return line
					}
				}
				prevStdLine = line
			} else if prevStdLine > 0 {
				seenNonStdAfterStd = true
			}
		}
	}
	return 0
}

func isStdlibImport(importPath string) bool {
	if importPath == "C" {
		return false
	}
	first := importPath
	if idx := strings.IndexByte(importPath, '/'); idx >= 0 {
		first = importPath[:idx]
	}
	return !strings.Contains(first, ".")
}

func hasAddedInRange(added map[int]bool, start, end int) bool {
	for l := start; l <= end; l++ {
		if added[l] {
			return true
		}
	}
	return false
}

func overlapsAnyRange(ranges []lineRange, start, end int) bool {
	for _, r := range ranges {
		if end >= r.start && start <= r.end {
			return true
		}
	}
	return false
}

func hunkHasDirective(lines []string, added []int) bool {
	for _, ln := range added {
		if ln < 1 || ln > len(lines) {
			continue
		}
		t := strings.TrimSpace(lines[ln-1])
		if allow.IsAllowCommentLine(t) ||
			strings.HasPrefix(t, "//go:") ||
			strings.HasPrefix(t, "// +build") ||
			strings.HasPrefix(t, "//export ") ||
			strings.HasPrefix(t, "// Deprecated:") ||
			strings.HasPrefix(t, "//nolint") ||
			strings.HasPrefix(t, "// nolint") ||
			strings.HasPrefix(t, "// #nosec") ||
			strings.HasPrefix(t, "//#nosec") ||
			strings.HasPrefix(t, "// TODO") ||
			strings.HasPrefix(t, "// FIXME") ||
			strings.Contains(t, "Copyright") ||
			strings.Contains(t, "SPDX-License-Identifier") {
			return true
		}
	}
	return false
}

func isPureCommentOrWhitespaceHunk(lines []string, added []int) bool {
	inBlock := false
	for _, ln := range added {
		if ln < 1 || ln > len(lines) {
			continue
		}
		t := strings.TrimSpace(lines[ln-1])
		if t == "" {
			continue
		}
		if inBlock {
			if idx := strings.Index(t, "*/"); idx >= 0 {
				inBlock = false
				rest := strings.TrimSpace(t[idx+2:])
				if rest != "" && !strings.HasPrefix(rest, "//") {
					return false
				}
			}
			continue
		}
		if strings.HasPrefix(t, "//") {
			continue
		}
		if strings.HasPrefix(t, "/*") {
			if idx := strings.Index(t[2:], "*/"); idx >= 0 {
				rest := strings.TrimSpace(t[idx+4:])
				if rest != "" && !strings.HasPrefix(rest, "//") {
					return false
				}
			} else {
				inBlock = true
			}
			continue
		}
		return false
	}
	return true
}

func hunkHasCommentText(lines []string, added []int) bool {
	for _, ln := range added {
		if ln < 1 || ln > len(lines) {
			continue
		}
		t := strings.TrimSpace(lines[ln-1])
		if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "/*") {
			return true
		}
	}
	return false
}

// Rule 3: fix-scope-creep (CHALLENGE, --mode=fix).
// Flags:
//  1) Non-code churn (.md, AGENTS.md, CONTEXT.md, CLAUDE.md, SKILL.md, go.mod) mixed with Go fixes.
//  2) New production .go files or new struct/interface declarations (excluding pure moves).
//  3) Creating a new *_test.go file in a package that already has one.
func checkFixScopeCreep(ctx *Context) []model.Finding {
	if len(ctx.Diff.ChangedGoFiles()) == 0 {
		return nil
	}

	var out []model.Finding

	// Collect all removed struct/interface names across the diff to detect pure moves.
	removedTypes := collectRemovedTypeDecls(ctx.Diff)

	// 1) Non-code churn mixed with Go fixes.
	for rel, fd := range ctx.Diff.Files {
		if fd.Status == diff.StatusDeleted {
			continue
		}
		base := filepath.Base(rel)
		if strings.HasSuffix(strings.ToLower(base), ".md") ||
			base == "AGENTS.md" || base == "CONTEXT.md" || base == "CLAUDE.md" || base == "SKILL.md" ||
			base == "go.mod" {
			out = append(out, model.Finding{
				File:       rel,
				Line:       1,
				Rule:       "fix-scope-creep",
				Severity:   model.SeverityChallenge,
				Why:        fmt.Sprintf("non-code file %s modified inside a bugfix diff alongside Go code", base),
				Suggestion: "keep bugfix diffs focused on Go code; move doc/dependency edits to a separate commit or use --mode=feat",
			})
		}
	}

	// 2) New production .go files and 3) new *_test.go in a package that already had one.
	for _, rel := range ctx.Diff.ChangedGoFiles() {
		fd := ctx.Diff.Files[rel]
		if fd == nil || fd.Status != diff.StatusAdded {
			continue
		}
		if strings.HasSuffix(rel, "_test.go") {
			if dirHadTestFileBefore(ctx.Diff, filepath.Dir(rel), rel) {
				out = append(out, model.Finding{
					File:       rel,
					Line:       1,
					Rule:       "fix-scope-creep",
					Severity:   model.SeverityChallenge,
					Why:        "new *_test.go file created in a package that already has test files",
					Suggestion: "add the regression test to an existing *_test.go file in this package",
				})
			}
			continue
		}

		// New production .go file: check if it's purely moved declarations.
		full := filepath.Join(ctx.Diff.WorkDir, filepath.FromSlash(rel))
		fset := token.NewFileSet()
		af, err := parser.ParseFile(fset, full, nil, parser.ParseComments)
		if err == nil && isGeneratedFile(af) {
			continue
		}
		if err == nil && isPureMovedFile(af, removedTypes) {
			continue
		}
		out = append(out, model.Finding{
			File:       rel,
			Line:       1,
			Rule:       "fix-scope-creep",
			Severity:   model.SeverityChallenge,
			Why:        "new production .go file added during a bugfix",
			Suggestion: "apply the fix in existing files or pass --mode=feat if adding new architecture",
		})
	}

	// 2b) New struct/interface declarations added in existing production files.
	for _, rel := range ctx.Diff.ChangedProdGoFiles() {
		fd := ctx.Diff.Files[rel]
		if fd == nil || fd.Status != diff.StatusModified {
			continue
		}
		beforeBytes, err := ctx.Diff.BeforeFile(rel)
		if err != nil {
			continue
		}
		afterPath := filepath.Join(ctx.Diff.WorkDir, filepath.FromSlash(rel))
		afterBytes, err := os.ReadFile(afterPath)
		if err != nil {
			continue
		}
		beforeNames := parseStructInterfaceNames(beforeBytes)
		fset := token.NewFileSet()
		af, err := parser.ParseFile(fset, rel, afterBytes, parser.ParseComments)
		if err != nil || isGeneratedFile(af) {
			continue
		}
		for _, decl := range af.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, spec := range gd.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				var kind string
				switch ts.Type.(type) {
				case *ast.StructType:
					kind = "struct"
				case *ast.InterfaceType:
					kind = "interface"
				default:
					continue
				}
				if beforeNames[ts.Name.Name] || removedTypes[ts.Name.Name] {
					continue
				}
				line := fset.Position(ts.Name.Pos()).Line
				if !fd.AddedLines[line] {
					continue
				}
				out = append(out, model.Finding{
					File:       rel,
					Line:       line,
					Rule:       "fix-scope-creep",
					Severity:   model.SeverityChallenge,
					Why:        fmt.Sprintf("new %s %q introduced in a bugfix", kind, ts.Name.Name),
					Suggestion: "reuse existing types for bugfixes, justify with // gotaste:allow, or use --mode=feat",
				})
			}
		}
	}

	return out
}

func collectRemovedTypeDecls(d *diff.Diff) map[string]bool {
	removed := make(map[string]bool)
	for rel, fd := range d.Files {
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			continue
		}
		if fd.Status == diff.StatusAdded {
			continue
		}
		beforeBytes, err := d.BeforeFile(rel)
		if err != nil {
			continue
		}
		beforeTypes := parseStructInterfaceNames(beforeBytes)
		if fd.Status == diff.StatusDeleted {
			for name := range beforeTypes {
				removed[name] = true
			}
			continue
		}
		afterBytes, err := os.ReadFile(filepath.Join(d.WorkDir, filepath.FromSlash(rel)))
		if err != nil {
			continue
		}
		afterTypes := parseStructInterfaceNames(afterBytes)
		for name := range beforeTypes {
			if !afterTypes[name] {
				removed[name] = true
			}
		}
	}
	return removed
}

func parseStructInterfaceNames(src []byte) map[string]bool {
	out := make(map[string]bool)
	fset := token.NewFileSet()
	af, err := parser.ParseFile(fset, "", src, 0)
	if err != nil {
		return out
	}
	for _, d := range af.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.TYPE {
			continue
		}
		for _, spec := range gd.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			switch ts.Type.(type) {
			case *ast.StructType, *ast.InterfaceType:
				out[ts.Name.Name] = true
			}
		}
	}
	return out
}

func isPureMovedFile(af *ast.File, removedTypes map[string]bool) bool {
	if len(removedTypes) == 0 {
		return false
	}
	typesFound := 0
	for _, d := range af.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.TYPE {
			continue
		}
		for _, spec := range gd.Specs {
			if ts, ok := spec.(*ast.TypeSpec); ok {
				typesFound++
				if !removedTypes[ts.Name.Name] {
					return false
				}
			}
		}
	}
	return typesFound > 0
}

func dirHadTestFileBefore(d *diff.Diff, relDir, excludeRel string) bool {
	absDir := filepath.Join(d.WorkDir, filepath.FromSlash(relDir))
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		candidate := filepath.ToSlash(filepath.Join(relDir, e.Name()))
		if candidate == excludeRel {
			continue
		}
		if fd, ok := d.Files[candidate]; ok && fd.Status == diff.StatusAdded {
			continue
		}
		return true
	}
	return false
}

// Rule 4: ast-subtree-clone (CHALLENGE).
// Alpha-rename local identifiers/literals and hash normalized AST subtrees (>= 25 AST nodes)
// across newly added code and the enclosing package (excluding mutually exclusive build-tag files).
const minCloneASTNodes = 25

type cloneSubtree struct {
	hash     string
	nodes    int
	stmts    int
	enclFunc token.Pos
	isIfStmt bool
	file     *ast.File
	absPath  string
	relPath  string
	startLn  int
	endLn    int
	pos      token.Pos
	end      token.Pos
	inDiff   bool
}

func checkASTSubtreeClone(ctx *Context) []model.Finding {
	if ctx.Mod == nil {
		return nil
	}
	var out []model.Finding
	for _, pkg := range ctx.Mod.AffectedProd {
		out = append(out, checkPkgASTClones(ctx, pkg)...)
	}
	return out
}

func checkPkgASTClones(ctx *Context, pkg *packages.Package) []model.Finding {
	byHash := make(map[string][]cloneSubtree)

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

		// Collect candidate statement/function subtrees.
		var enclStack []token.Pos
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil {
				if len(enclStack) > 0 {
					enclStack = enclStack[:len(enclStack)-1]
				}
				return false
			}
			curFunc := token.NoPos
			if len(enclStack) > 0 {
				curFunc = enclStack[len(enclStack)-1]
			}
			if fn, ok := n.(*ast.FuncDecl); ok {
				curFunc = fn.Pos()
			}
			enclStack = append(enclStack, curFunc)

			var target ast.Node
			isIf := false
			switch x := n.(type) {
			case *ast.FuncDecl:
				if x.Body != nil {
					target = x.Body
				}
			case *ast.FuncLit:
				if x.Body != nil {
					target = x.Body
				}
			case *ast.IfStmt:
				target = x
				isIf = true
			case *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt:
				target = x
			}
			if target == nil {
				return true
			}
			count := countASTNodes(target)
			if count < minCloneASTNodes {
				return true
			}
			// Require meaningful statement complexity (>= 4 statements) so small 2-3 line checks don't collide.
			stmts := countStatements(target)
			if stmts < 4 {
				return true
			}

			startLn := ctx.Mod.Fset.Position(target.Pos()).Line
			endLn := ctx.Mod.Fset.Position(target.End()).Line
			h := hashNormalizedSubtree(target, pkg.TypesInfo)
			byHash[h] = append(byHash[h], cloneSubtree{
				hash:     h,
				nodes:    count,
				stmts:    stmts,
				enclFunc: curFunc,
				isIfStmt: isIf,
				file:     file,
				absPath:  absPath,
				relPath:  relPath,
				startLn:  startLn,
				endLn:    endLn,
				pos:      target.Pos(),
				end:      target.End(),
				inDiff:   ctx.Diff.IntersectsAdded(absPath, startLn, endLn),
			})
			return true
		})
	}

	// Collect matched clones where at least one instance is in the diff, preferring maximal subtrees.
	type match struct {
		target cloneSubtree
		other  cloneSubtree
	}
	var matches []match
	for _, group := range byHash {
		if len(group) < 2 {
			continue
		}
		for i := range group {
			if !group[i].inDiff {
				continue
			}
			// Find a valid clone partner (disjoint position, not mutually exclusive build tags).
			for j := range group {
				if i == j {
					continue
				}
				a, b := group[i], group[j]
				if a.absPath == b.absPath && !(a.end < b.pos || b.end < a.pos) {
					continue
				}
				if mutuallyExclusiveBuildTags(a.file, a.absPath, b.file, b.absPath) {
					continue
				}
				// Small sibling if-guards inside the same function are normal Go, not copy-pasted logic.
				if a.isIfStmt && b.isIfStmt && a.absPath == b.absPath && a.enclFunc != token.NoPos && a.enclFunc == b.enclFunc && a.stmts < 6 {
					continue
				}
				// If both are in diff, only report the later one so we don't double-report the pair.
				if b.inDiff && (a.relPath < b.relPath || (a.relPath == b.relPath && a.startLn < b.startLn)) {
					continue
				}
				matches = append(matches, match{target: a, other: b})
				break
			}
		}
	}

	// Sort largest AST subtrees first and suppress matches strictly nested inside a larger reported match.
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].target.nodes != matches[j].target.nodes {
			return matches[i].target.nodes > matches[j].target.nodes
		}
		if matches[i].target.relPath != matches[j].target.relPath {
			return matches[i].target.relPath < matches[j].target.relPath
		}
		return matches[i].target.startLn < matches[j].target.startLn
	})

	var reported []cloneSubtree
	var out []model.Finding
	for _, m := range matches {
		nested := false
		for _, prev := range reported {
			if prev.absPath == m.target.absPath && prev.pos <= m.target.pos && m.target.end <= prev.end {
				nested = true
				break
			}
		}
		if nested {
			continue
		}
		reported = append(reported, m.target)
		out = append(out, model.Finding{
			File:       m.target.relPath,
			Line:       m.target.startLn,
			Rule:       "ast-subtree-clone",
			Severity:   model.SeverityChallenge,
			Why:        fmt.Sprintf("duplicated logic (%d AST nodes) structurally identical to %s:%d-%d", m.target.nodes, m.other.relPath, m.other.startLn, m.other.endLn),
			Suggestion: "extract the shared logic into a parameterized helper or reuse the existing implementation",
		})
	}
	return out
}

func countASTNodes(root ast.Node) int {
	n := 0
	ast.Inspect(root, func(node ast.Node) bool {
		if node != nil {
			n++
		}
		return true
	})
	return n
}

func countStatements(root ast.Node) int {
	n := 0
	ast.Inspect(root, func(node ast.Node) bool {
		switch node.(type) {
		case *ast.AssignStmt, *ast.ReturnStmt, *ast.IfStmt, *ast.ForStmt,
			*ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.ExprStmt,
			*ast.DeferStmt, *ast.GoStmt, *ast.SendStmt, *ast.IncDecStmt:
			n++
		}
		return true
	})
	return n
}

func hashNormalizedSubtree(root ast.Node, info *types.Info) string {
	var b strings.Builder
	localMap := make(map[string]string)
	nextLocal := 0
	canonLocal := func(key string) string {
		if v, ok := localMap[key]; ok {
			return v
		}
		v := fmt.Sprintf("$v%d", nextLocal)
		nextLocal++
		localMap[key] = v
		return v
	}

	var walk func(n ast.Node)
	walk = func(n ast.Node) {
		if n == nil {
			b.WriteString("nil;")
			return
		}
		switch x := n.(type) {
		case *ast.Ident:
			if x.Name == "_" || x.Name == "nil" || x.Name == "true" || x.Name == "false" {
				b.WriteString("ID:" + x.Name + ";")
				return
			}
			if info != nil {
				obj := info.ObjectOf(x)
				switch o := obj.(type) {
				case *types.Var:
					if !o.IsField() && o.Parent() != nil && o.Pkg() != nil && o.Parent() != o.Pkg().Scope() {
						b.WriteString("L:" + canonLocal(fmt.Sprintf("%p", o)) + ";")
						return
					}
				}
			}
			b.WriteString("ID:" + x.Name + ";")
		case *ast.BasicLit:
			b.WriteString("LIT:" + x.Kind.String() + ";")
		case *ast.SelectorExpr:
			b.WriteString("SEL(")
			walk(x.X)
			b.WriteString("." + x.Sel.Name + ");")
		case *ast.BinaryExpr:
			b.WriteString("BIN(" + x.Op.String() + ",")
			walk(x.X)
			walk(x.Y)
			b.WriteString(");")
		case *ast.UnaryExpr:
			b.WriteString("UN(" + x.Op.String() + ",")
			walk(x.X)
			b.WriteString(");")
		case *ast.AssignStmt:
			b.WriteString("ASG(" + x.Tok.String() + ",")
			for _, l := range x.Lhs {
				walk(l)
			}
			b.WriteString("=")
			for _, r := range x.Rhs {
				walk(r)
			}
			b.WriteString(");")
		case *ast.CallExpr:
			b.WriteString("CALL(")
			walk(x.Fun)
			for _, arg := range x.Args {
				walk(arg)
			}
			b.WriteString(");")
		case *ast.IfStmt:
			b.WriteString("IF(")
			walk(x.Init)
			walk(x.Cond)
			walk(x.Body)
			walk(x.Else)
			b.WriteString(");")
		case *ast.ForStmt:
			b.WriteString("FOR(")
			walk(x.Init)
			walk(x.Cond)
			walk(x.Post)
			walk(x.Body)
			b.WriteString(");")
		case *ast.RangeStmt:
			b.WriteString("RNG(")
			walk(x.Key)
			walk(x.Value)
			walk(x.X)
			walk(x.Body)
			b.WriteString(");")
		case *ast.SwitchStmt:
			b.WriteString("SW(")
			walk(x.Init)
			walk(x.Tag)
			walk(x.Body)
			b.WriteString(");")
		case *ast.TypeSwitchStmt:
			b.WriteString("TSW(")
			walk(x.Init)
			walk(x.Assign)
			walk(x.Body)
			b.WriteString(");")
		case *ast.CaseClause:
			b.WriteString("CASE(")
			for _, e := range x.List {
				walk(e)
			}
			for _, s := range x.Body {
				walk(s)
			}
			b.WriteString(");")
		case *ast.BlockStmt:
			b.WriteString("BLK(")
			for _, s := range x.List {
				walk(s)
			}
			b.WriteString(");")
		case *ast.ReturnStmt:
			b.WriteString("RET(")
			for _, r := range x.Results {
				walk(r)
			}
			b.WriteString(");")
		case *ast.ExprStmt:
			b.WriteString("EX(")
			walk(x.X)
			b.WriteString(");")
		case *ast.DeferStmt:
			b.WriteString("DEF(")
			walk(x.Call)
			b.WriteString(");")
		case *ast.GoStmt:
			b.WriteString("GO(")
			walk(x.Call)
			b.WriteString(");")
		case *ast.IndexExpr:
			b.WriteString("IDX(")
			walk(x.X)
			walk(x.Index)
			b.WriteString(");")
		case *ast.SliceExpr:
			b.WriteString("SLC(")
			walk(x.X)
			walk(x.Low)
			walk(x.High)
			walk(x.Max)
			b.WriteString(");")
		case *ast.CompositeLit:
			b.WriteString("CLIT(")
			walk(x.Type)
			for _, e := range x.Elts {
				walk(e)
			}
			b.WriteString(");")
		case *ast.KeyValueExpr:
			b.WriteString("KV(")
			walk(x.Key)
			walk(x.Value)
			b.WriteString(");")
		case *ast.TypeAssertExpr:
			b.WriteString("TA(")
			walk(x.X)
			walk(x.Type)
			b.WriteString(");")
		case *ast.FuncLit:
			b.WriteString("FLIT(")
			walk(x.Body)
			b.WriteString(");")
		case *ast.BranchStmt:
			b.WriteString("BR(" + x.Tok.String() + ");")
		case *ast.IncDecStmt:
			b.WriteString("INC(" + x.Tok.String() + ",")
			walk(x.X)
			b.WriteString(");")
		case *ast.DeclStmt:
			b.WriteString("DECL(")
			if gd, ok := x.Decl.(*ast.GenDecl); ok {
				for _, sp := range gd.Specs {
					if vs, ok := sp.(*ast.ValueSpec); ok {
						for _, nm := range vs.Names {
							walk(nm)
						}
						walk(vs.Type)
						for _, v := range vs.Values {
							walk(v)
						}
					}
				}
			}
			b.WriteString(");")
		default:
			b.WriteString(fmt.Sprintf("%T;", n))
		}
	}
	walk(root)
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:16])
}
