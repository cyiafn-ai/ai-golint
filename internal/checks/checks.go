package checks

import (
	"go/ast"
	"go/build/constraint"
	"go/token"
	"go/types"
	"path/filepath"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/cyiafn-ai/ai-golint/internal/diff"
	"github.com/cyiafn-ai/ai-golint/internal/load"
	"github.com/cyiafn-ai/ai-golint/internal/model"
)

// Context bundles all inputs shared across checks.
type Context struct {
	Diff   *diff.Diff
	Mod    *load.Module
	Mode   model.Mode
	Tier   model.Tier
	Config model.Config
}

// Run executes all enabled checks up to ctx.Tier.
func Run(ctx *Context) []model.Finding {
	var all []model.Finding
	add := func(fs []model.Finding) {
		for _, f := range fs {
			if ctx.Config.IsDisabled(f.Rule) {
				continue
			}
			all = append(all, f)
		}
	}

	// Tier 1: Fast static & diff-graph checks.
	add(checkLocality(ctx))
	add(checkCardinality(ctx))
	add(checkDataflow(ctx))

	if ctx.Tier == model.TierFast {
		return all
	}

	// Tier 2: Runtime, coverage, dependency, binary delta & modernize.
	add(checkRuntime(ctx))
	add(checkBuild(ctx))

	if ctx.Tier == model.TierVerify {
		return all
	}

	// Tier 3: Overlay mutation testing, shrink-probing & escape analysis.
	add(checkOverlay(ctx))
	add(checkEscape(ctx))

	return all
}

// posRelLine converts a token.Pos to (repo-relative path, line, ok).
func (ctx *Context) posRelLine(pos token.Pos) (string, int, bool) {
	if !pos.IsValid() || ctx.Mod == nil || ctx.Mod.Fset == nil {
		return "", 0, false
	}
	p := ctx.Mod.Fset.Position(pos)
	if p.Filename == "" {
		return "", 0, false
	}
	rel, ok := ctx.Diff.RelPath(p.Filename)
	if !ok {
		return "", 0, false
	}
	return rel, p.Line, true
}

// nodeInDiff reports whether any line of node was added/modified in the diff.
func (ctx *Context) nodeInDiff(n ast.Node) bool {
	if n == nil || !n.Pos().IsValid() || !n.End().IsValid() {
		return false
	}
	start := ctx.Mod.Fset.Position(n.Pos())
	end := ctx.Mod.Fset.Position(n.End())
	return ctx.Diff.IntersectsAdded(start.Filename, start.Line, end.Line)
}

// posAdded reports whether the exact line of pos was added/modified in the diff.
func (ctx *Context) posAdded(pos token.Pos) bool {
	if !pos.IsValid() {
		return false
	}
	p := ctx.Mod.Fset.Position(pos)
	return ctx.Diff.IsLineAdded(p.Filename, p.Line)
}

// declNameAdded reports whether a declaration's defining line (or whole file) was added in the diff.
func (ctx *Context) declNameAdded(pos token.Pos) bool {
	if !pos.IsValid() {
		return false
	}
	p := ctx.Mod.Fset.Position(pos)
	if ctx.Diff.IsNewFile(p.Filename) {
		return true
	}
	return ctx.Diff.IsLineAdded(p.Filename, p.Line)
}

// isGeneratedFile reports whether a Go file contains the standard generated-code header.
func isGeneratedFile(file *ast.File) bool {
	if file == nil {
		return false
	}
	for _, cg := range file.Comments {
		if cg.Pos() > file.Package {
			break
		}
		for _, c := range cg.List {
			if strings.HasPrefix(c.Text, "// Code generated ") && strings.HasSuffix(c.Text, " DO NOT EDIT.") {
				return true
			}
		}
	}
	return false
}

// isInternalPkg reports whether pkgPath is an internal package.
func isInternalPkg(pkgPath string) bool {
	return pkgPath == "internal" ||
		strings.HasPrefix(pkgPath, "internal/") ||
		strings.Contains(pkgPath, "/internal/") ||
		strings.HasSuffix(pkgPath, "/internal")
}

// isCmdOrMainPkg reports whether a package is a main or cmd/ package.
func isCmdOrMainPkg(p *packages.Package) bool {
	if p == nil {
		return false
	}
	if p.Name == "main" {
		return true
	}
	return strings.HasPrefix(p.PkgPath, "cmd/") || strings.Contains(p.PkgPath, "/cmd/")
}

// hasBuildConstraint reports whether file has a //go:build or // +build tag or OS/arch filename suffix.
func hasBuildConstraint(file *ast.File, filename string) bool {
	if extractBuildExpr(file) != nil {
		return true
	}
	osTag, archTag := filenameOSArch(filename)
	return osTag != "" || archTag != ""
}

func extractBuildExpr(file *ast.File) constraint.Expr {
	if file == nil {
		return nil
	}
	for _, cg := range file.Comments {
		if cg.Pos() > file.Package {
			break
		}
		for _, c := range cg.List {
			if constraint.IsGoBuild(c.Text) || constraint.IsPlusBuild(c.Text) {
				if expr, err := constraint.Parse(c.Text); err == nil {
					return expr
				}
			}
		}
	}
	return nil
}

var knownGOOS = map[string]bool{
	"aix": true, "android": true, "darwin": true, "dragonfly": true, "freebsd": true,
	"hurd": true, "illumos": true, "ios": true, "js": true, "linux": true,
	"netbsd": true, "openbsd": true, "plan9": true, "solaris": true, "wasip1": true,
	"windows": true, "unix": true,
}

var knownGOARCH = map[string]bool{
	"386": true, "amd64": true, "arm": true, "arm64": true, "loong64": true,
	"mips": true, "mips64": true, "mips64le": true, "mipsle": true,
	"ppc64": true, "ppc64le": true, "riscv64": true, "s390x": true, "wasm": true,
}

func filenameOSArch(path string) (goos, goarch string) {
	base := strings.TrimSuffix(filepath.Base(path), ".go")
	base = strings.TrimSuffix(base, "_test")
	parts := strings.Split(base, "_")
	if len(parts) < 2 {
		return "", ""
	}
	last := parts[len(parts)-1]
	if knownGOARCH[last] {
		goarch = last
		if len(parts) >= 3 && knownGOOS[parts[len(parts)-2]] {
			goos = parts[len(parts)-2]
		}
		return goos, goarch
	}
	if knownGOOS[last] {
		return last, ""
	}
	return "", ""
}

// mutuallyExclusiveBuildTags reports whether two files cannot be compiled together.
func mutuallyExclusiveBuildTags(f1 *ast.File, name1 string, f2 *ast.File, name2 string) bool {
	if name1 == name2 {
		return false
	}
	os1, arch1 := filenameOSArch(name1)
	os2, arch2 := filenameOSArch(name2)
	if os1 != "" && os2 != "" && os1 != os2 {
		return true
	}
	if arch1 != "" && arch2 != "" && arch1 != arch2 {
		return true
	}
	e1 := extractBuildExpr(f1)
	e2 := extractBuildExpr(f2)
	if e1 == nil && e2 == nil {
		return false
	}
	// Check simple exact negation: e1 == !e2 or e2 == !e1, or disjoint single tags from GOOS/GOARCH.
	if e1 != nil && e2 != nil {
		if n1, ok := e1.(*constraint.NotExpr); ok && n1.X.String() == e2.String() {
			return true
		}
		if n2, ok := e2.(*constraint.NotExpr); ok && n2.X.String() == e1.String() {
			return true
		}
		// Check if both are single OS or arch tags that differ.
		if t1, ok := e1.(*constraint.TagExpr); ok {
			if t2, ok := e2.(*constraint.TagExpr); ok {
				if knownGOOS[t1.Tag] && knownGOOS[t2.Tag] && t1.Tag != t2.Tag {
					if !((t1.Tag == "unix" && t2.Tag != "windows" && t2.Tag != "plan9") ||
						(t2.Tag == "unix" && t1.Tag != "windows" && t1.Tag != "plan9")) {
						return true
					}
				}
				if knownGOARCH[t1.Tag] && knownGOARCH[t2.Tag] && t1.Tag != t2.Tag {
					return true
				}
			}
		}
	}
	return false
}

// isErrorType reports whether t is the built-in error interface.
func isErrorType(t types.Type) bool {
	if t == nil {
		return false
	}
	return types.Identical(t, types.Universe.Lookup("error").Type())
}

// isContextType reports whether t is context.Context.
func isContextType(t types.Type) bool {
	if t == nil {
		return false
	}
	named, ok := t.(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Pkg() == nil {
		return false
	}
	return named.Obj().Pkg().Path() == "context" && named.Obj().Name() == "Context"
}

// funcLoc counts non-empty, non-comment lines inside a function body.
func funcLoc(fset *token.FileSet, body *ast.BlockStmt) int {
	if body == nil || !body.Lbrace.IsValid() || !body.Rbrace.IsValid() {
		return 0
	}
	s := fset.Position(body.Lbrace).Line
	e := fset.Position(body.Rbrace).Line
	if e <= s {
		return 1
	}
	return e - s - 1
}

// Stubs for Tier 2 and Tier 3 checks until implemented in Milestones 2 & 3.
