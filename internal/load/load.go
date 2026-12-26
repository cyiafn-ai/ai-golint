package load

import (
	"fmt"
	"go/ast"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"golang.org/x/tools/go/callgraph/rta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"

	"github.com/cyiafn-ai/ai-golint/internal/diff"
)

// Module holds the loaded Go packages, ASTs, types, and lazily constructed SSA/RTA graphs.
type Module struct {
	Dir          string
	ModulePath   string
	GoVersion    string
	Fset         *token.FileSet
	AllPkgs      []*packages.Package // all packages loaded (including test variants)
	ProdPkgs     []*packages.Package // deduplicated production packages only (no _test.go, no .test)
	TestPkgs     []*packages.Package // test variant packages (pkg [pkg.test] and pkg_test [pkg.test])
	AffectedProd []*packages.Package // ProdPkgs containing >=1 changed prod .go file
	AffectedAll  []*packages.Package // ProdPkgs containing >=1 changed .go file (prod or test)
	FileToPkg    map[string]*packages.Package // abs path -> owning package
	ProdByPath   map[string]*packages.Package // PkgPath -> ProdPkg
	LoadErrors   []string

	ssaOnce sync.Once
	ssaProg *ssa.Program
	ssaPkgs []*ssa.Package

	rtaOnce   sync.Once
	rtaResult *rta.Result
	hasMain   bool
}

// Load loads the module rooted at workDir (or nearest go.mod directory).
func Load(workDir string, d *diff.Diff) (*Module, error) {
	goModDir := findGoModDir(workDir, d)
	modPath, goVer := parseGoMod(filepath.Join(goModDir, "go.mod"))

	fset := token.NewFileSet()
	cfg := &packages.Config{
		Mode: packages.NeedName |
			packages.NeedFiles |
			packages.NeedCompiledGoFiles |
			packages.NeedImports |
			packages.NeedDeps |
			packages.NeedTypes |
			packages.NeedTypesSizes |
			packages.NeedSyntax |
			packages.NeedTypesInfo |
			packages.NeedModule,
		Dir:   goModDir,
		Fset:  fset,
		Tests: true,
	}

	pkgs, err := packages.Load(cfg, "./...")
	if err != nil {
		return nil, fmt.Errorf("packages.Load: %w", err)
	}

	m := &Module{
		Dir:        goModDir,
		ModulePath: modPath,
		GoVersion:  goVer,
		Fset:       fset,
		AllPkgs:    pkgs,
		FileToPkg:  make(map[string]*packages.Package),
		ProdByPath: make(map[string]*packages.Package),
	}

	seenProd := make(map[string]bool)
	for _, p := range pkgs {
		for _, e := range p.Errors {
			m.LoadErrors = append(m.LoadErrors, fmt.Sprintf("%s: %s", p.PkgPath, e.Msg))
		}
		if m.ModulePath == "" && p.Module != nil {
			m.ModulePath = p.Module.Path
		}
		if m.GoVersion == "" && p.Module != nil && p.Module.GoVersion != "" {
			m.GoVersion = p.Module.GoVersion
		}

		switch {
		case isTestBinaryMain(p):
			continue
		case isTestVariant(p):
			m.TestPkgs = append(m.TestPkgs, p)
			for _, f := range p.CompiledGoFiles {
				if strings.HasSuffix(f, "_test.go") {
					m.FileToPkg[cleanPath(f)] = p
				}
			}
		default:
			if !seenProd[p.PkgPath] {
				seenProd[p.PkgPath] = true
				m.ProdPkgs = append(m.ProdPkgs, p)
				m.ProdByPath[p.PkgPath] = p
			}
			for _, f := range p.CompiledGoFiles {
				m.FileToPkg[cleanPath(f)] = p
			}
		}
	}

	// Compute affected packages from diff.
	affectedProdSet := make(map[string]bool)
	affectedAllSet := make(map[string]bool)
	if d != nil {
		for _, rel := range d.ChangedGoFiles() {
			abs := cleanPath(filepath.Join(d.WorkDir, filepath.FromSlash(rel)))
			isTest := strings.HasSuffix(rel, "_test.go")
			if p, ok := m.FileToPkg[abs]; ok {
				basePath := strings.TrimSuffix(p.PkgPath, "_test")
				if prod, ok := m.ProdByPath[basePath]; ok {
					affectedAllSet[prod.PkgPath] = true
					if !isTest {
						affectedProdSet[prod.PkgPath] = true
					}
				}
			}
		}
	}

	for _, p := range m.ProdPkgs {
		if affectedProdSet[p.PkgPath] {
			m.AffectedProd = append(m.AffectedProd, p)
		}
		if affectedAllSet[p.PkgPath] {
			m.AffectedAll = append(m.AffectedAll, p)
		}
	}
	sort.Slice(m.ProdPkgs, func(i, j int) bool { return m.ProdPkgs[i].PkgPath < m.ProdPkgs[j].PkgPath })
	sort.Slice(m.AffectedProd, func(i, j int) bool { return m.AffectedProd[i].PkgPath < m.AffectedProd[j].PkgPath })
	sort.Slice(m.AffectedAll, func(i, j int) bool { return m.AffectedAll[i].PkgPath < m.AffectedAll[j].PkgPath })

	return m, nil
}

// SSA lazily builds the SSA program for all error-free production packages.
func (m *Module) SSA() (*ssa.Program, []*ssa.Package) {
	m.ssaOnce.Do(func() {
		var clean []*packages.Package
		for _, p := range m.ProdPkgs {
			if len(p.Errors) == 0 && p.Types != nil && p.TypesInfo != nil {
				clean = append(clean, p)
			}
		}
		if len(clean) == 0 {
			return
		}
		defer func() {
			if recover() != nil {
				m.ssaProg = nil
				m.ssaPkgs = nil
			}
		}()
		prog, ssaPkgs := ssautil.AllPackages(clean, ssa.InstantiateGenerics)
		prog.Build()
		m.ssaProg = prog
		m.ssaPkgs = ssaPkgs
	})
	return m.ssaProg, m.ssaPkgs
}

// RTA lazily computes Rapid Type Analysis reachability from all main package entrypoints.
// Returns (result, hasMain).
func (m *Module) RTA() (*rta.Result, bool) {
	m.rtaOnce.Do(func() {
		prog, ssaPkgs := m.SSA()
		if prog == nil {
			return
		}
		var roots []*ssa.Function
		for _, sp := range ssaPkgs {
			if sp == nil || sp.Pkg.Name() != "main" {
				continue
			}
			if mainFn := sp.Func("main"); mainFn != nil {
				roots = append(roots, mainFn)
				m.hasMain = true
			}
			if initFn := sp.Func("init"); initFn != nil {
				roots = append(roots, initFn)
			}
		}
		if len(roots) == 0 {
			return
		}
		defer func() {
			if recover() != nil {
				m.rtaResult = nil
			}
		}()
		m.rtaResult = rta.Analyze(roots, true)
	})
	return m.rtaResult, m.hasMain
}

// IsRTASoundFor reports whether RTA reachability is sound for pkgPath:
// all main packages in the module (and their transitive imports) must have
// loaded without errors, and no erroring package in the module may import pkgPath.
func (m *Module) IsRTASoundFor(pkgPath string) bool {
	if !m.hasMain || m.rtaResult == nil {
		return false
	}
	var mainPkgs []*packages.Package
	for _, p := range m.ProdPkgs {
		if p.Name == "main" {
			if p.IllTyped || len(p.Errors) > 0 {
				return false
			}
			mainPkgs = append(mainPkgs, p)
		} else if p.IllTyped || len(p.Errors) > 0 {
			if _, importsTarget := p.Imports[pkgPath]; importsTarget {
				return false
			}
		}
	}
	if len(mainPkgs) == 0 {
		return false
	}
	sound := true
	packages.Visit(mainPkgs, func(p *packages.Package) bool {
		if p.IllTyped || len(p.Errors) > 0 {
			sound = false
			return false
		}
		return sound
	}, nil)
	return sound
}

// SyntaxFilePath returns the cleaned absolute path for an AST file.
func (m *Module) SyntaxFilePath(file *ast.File) string {
	if file == nil || !file.Pos().IsValid() {
		return ""
	}
	return cleanPath(m.Fset.File(file.Pos()).Name())
}

// IsInModule reports whether pkgPath belongs to the loaded Go module.
func (m *Module) IsInModule(pkgPath string) bool {
	if m.ModulePath == "" {
		return false
	}
	return pkgPath == m.ModulePath || strings.HasPrefix(pkgPath, m.ModulePath+"/")
}

func isTestBinaryMain(p *packages.Package) bool {
	return strings.HasSuffix(p.ID, ".test")
}

func isTestVariant(p *packages.Package) bool {
	return strings.Contains(p.ID, " [") && strings.HasSuffix(p.ID, "]")
}

func cleanPath(p string) string {
	c := filepath.Clean(p)
	if r, err := filepath.EvalSymlinks(c); err == nil {
		return r
	}
	return c
}

func findGoModDir(workDir string, d *diff.Diff) string {
	if _, err := os.Stat(filepath.Join(workDir, "go.mod")); err == nil {
		return workDir
	}
	// If the repo has a go.mod in a subdirectory matching changed Go files, pick it.
	if d != nil {
		for _, rel := range d.ChangedGoFiles() {
			dir := filepath.Dir(filepath.Join(workDir, filepath.FromSlash(rel)))
			for {
				if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
					return dir
				}
				parent := filepath.Dir(dir)
				if parent == dir || !strings.HasPrefix(parent, workDir) {
					break
				}
				dir = parent
			}
		}
	}
	return workDir
}

var (
	modLineRe = regexp.MustCompile(`(?m)^module\s+(\S+)`)
	goLineRe  = regexp.MustCompile(`(?m)^go\s+(\d+\.\d+(?:\.\d+)?)`)
)

func parseGoMod(path string) (modPath, goVer string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", ""
	}
	s := string(data)
	if m := modLineRe.FindStringSubmatch(s); m != nil {
		modPath = strings.Trim(m[1], `"`)
	}
	if m := goLineRe.FindStringSubmatch(s); m != nil {
		goVer = m[1]
	}
	return modPath, goVer
}
