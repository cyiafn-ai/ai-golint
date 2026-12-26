package checks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/mod/modfile"
	"golang.org/x/tools/go/analysis/checker"
	"golang.org/x/tools/go/analysis/passes/modernize"
	"golang.org/x/tools/go/packages"

	"github.com/cyiafn-ai/ai-golint/internal/model"
)

func checkBuild(ctx *Context) []model.Finding {
	if ctx.Mod == nil {
		return nil
	}
	var out []model.Finding
	out = append(out, checkDependencyAndBinaryDelta(ctx)...)
	out = append(out, checkGoModernize(ctx)...)
	return out
}

// Rule 21: dependency-and-binary-delta (CHALLENGE).
//  - Compare `go list -json ./...` before vs after:
//    1) New cross-package edges between previously independent internal packages.
//    2) Increased max internal import depth.
//    3) New external direct go.mod dependencies.
//  - If --binary-pkg is set, compare stripped binary size before vs after and flag jumps >5% or >500KB.
func checkDependencyAndBinaryDelta(ctx *Context) []model.Finding {
	if ctx.Diff == nil || ctx.Diff.BaseRef == "" {
		return nil
	}

	// Determine module subpath relative to git repo root (usually ".").
	modSubDir, err := filepath.Rel(ctx.Diff.WorkDir, ctx.Mod.Dir)
	if err != nil || strings.HasPrefix(modSubDir, "..") {
		modSubDir = "."
	}

	// Create temporary detached worktree at BaseRef to run `go list` and optional `go build`.
	tmpWT, err := os.MkdirTemp("", "gotaste-base-*")
	if err != nil {
		return nil
	}
	defer func() {
		cmd := exec.Command("git", "worktree", "remove", "--force", tmpWT)
		cmd.Dir = ctx.Diff.RepoRoot
		_ = cmd.Run()
		_ = os.RemoveAll(tmpWT)
	}()

	addCmd := exec.Command("git", "worktree", "add", "--detach", "--force", tmpWT, ctx.Diff.BaseRef)
	addCmd.Dir = ctx.Diff.RepoRoot
	if err := addCmd.Run(); err != nil {
		return nil
	}

	beforeModDir := filepath.Join(tmpWT, modSubDir)
	if _, err := os.Stat(filepath.Join(beforeModDir, "go.mod")); err != nil {
		return nil
	}

	var findings []model.Finding

	// 21a) Compare go.mod direct external requires.
	beforeReqs := parseDirectRequires(filepath.Join(beforeModDir, "go.mod"))
	afterReqs := parseDirectRequires(filepath.Join(ctx.Mod.Dir, "go.mod"))
	var newDeps []string
	for modPath := range afterReqs {
		if !beforeReqs[modPath] {
			newDeps = append(newDeps, modPath)
		}
	}
	sort.Strings(newDeps)
	if len(newDeps) > 0 {
		goModRel := "go.mod"
		if modSubDir != "." {
			goModRel = filepath.ToSlash(filepath.Join(modSubDir, "go.mod"))
		}
		findings = append(findings, model.Finding{
			File:       goModRel,
			Line:       1,
			Rule:       "dependency-and-binary-delta",
			Severity:   model.SeverityChallenge,
			Why:        fmt.Sprintf("diff adds %d new external module dependency(ies): %s", len(newDeps), strings.Join(newDeps, ", ")),
			Suggestion: "prefer the Go standard library when feasible, or justify the new dependency with // gotaste:allow",
		})
	}

	// 21b) Compare internal import graphs via `go list -json ./...`.
	beforeGraph, errB := loadImportGraph(beforeModDir, ctx.Mod.ModulePath)
	afterGraph, errA := loadImportGraph(ctx.Mod.Dir, ctx.Mod.ModulePath)
	if errB == nil && errA == nil {
		// Check new cross-package edges between previously independent internal packages.
		type edge struct{ from, to string }
		var newCrossEdges []edge
		for from, targets := range afterGraph {
			if _, existedFrom := beforeGraph[from]; !existedFrom {
				continue
			}
			for to := range targets {
				if _, existedTo := beforeGraph[to]; !existedTo {
					continue
				}
				if !isInternalPkg(from) || !isInternalPkg(to) {
					continue
				}
				if !graphReaches(beforeGraph, from, to) && !graphReaches(beforeGraph, to, from) {
					newCrossEdges = append(newCrossEdges, edge{from: from, to: to})
				}
			}
		}
		sort.Slice(newCrossEdges, func(i, j int) bool {
			if newCrossEdges[i].from != newCrossEdges[j].from {
				return newCrossEdges[i].from < newCrossEdges[j].from
			}
			return newCrossEdges[i].to < newCrossEdges[j].to
		})
		for _, e := range newCrossEdges {
			file := findFirstFileInPkg(ctx, e.from)
			findings = append(findings, model.Finding{
				File:       file,
				Line:       1,
				Rule:       "dependency-and-binary-delta",
				Severity:   model.SeverityChallenge,
				Why:        fmt.Sprintf("new dependency edge %s -> %s couples previously independent internal packages", shortPkg(ctx.Mod.ModulePath, e.from), shortPkg(ctx.Mod.ModulePath, e.to)),
				Suggestion: "keep internal packages decoupled or pass minimal values across the caller boundary",
			})
		}

		// Check increased max internal import depth.
		beforeDepth := maxImportDepth(beforeGraph)
		afterDepth := maxImportDepth(afterGraph)
		if beforeDepth > 0 && afterDepth > beforeDepth {
			findings = append(findings, model.Finding{
				File:       firstChangedFile(ctx),
				Line:       1,
				Rule:       "dependency-and-binary-delta",
				Severity:   model.SeverityChallenge,
				Why:        fmt.Sprintf("module internal import depth increased from %d to %d", beforeDepth, afterDepth),
				Suggestion: "flatten unnecessary layering so the package graph stays shallow",
			})
		}
	}

	// 21c) Optional binary-size delta when --binary-pkg is specified.
	if binPkg := strings.TrimSpace(ctx.Config.BinaryPkg); binPkg != "" {
		if f, ok := checkBinarySizeDelta(ctx, beforeModDir, ctx.Mod.Dir, binPkg); ok {
			findings = append(findings, f)
		}
	}

	return findings
}

func parseDirectRequires(goModPath string) map[string]bool {
	out := make(map[string]bool)
	data, err := os.ReadFile(goModPath)
	if err != nil {
		return out
	}
	mf, err := modfile.Parse(goModPath, data, nil)
	if err != nil {
		return out
	}
	for _, r := range mf.Require {
		if !r.Indirect {
			out[r.Mod.Path] = true
		}
	}
	return out
}

type goListPkg struct {
	ImportPath string   `json:"ImportPath"`
	Imports    []string `json:"Imports"`
}

func loadImportGraph(modDir, modPath string) (map[string]map[string]bool, error) {
	runCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "go", "list", "-json", "./...")
	cmd.Dir = modDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go list: %v (%s)", err, strings.TrimSpace(stderr.String()))
	}

	graph := make(map[string]map[string]bool)
	dec := json.NewDecoder(&stdout)
	for {
		var p goListPkg
		if err := dec.Decode(&p); err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
		if p.ImportPath == "" {
			continue
		}
		if graph[p.ImportPath] == nil {
			graph[p.ImportPath] = make(map[string]bool)
		}
		for _, imp := range p.Imports {
			if imp == modPath || strings.HasPrefix(imp, modPath+"/") {
				graph[p.ImportPath][imp] = true
			}
		}
	}
	return graph, nil
}

func graphReaches(graph map[string]map[string]bool, start, target string) bool {
	if start == target {
		return true
	}
	visited := map[string]bool{start: true}
	queue := []string{start}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for nxt := range graph[cur] {
			if nxt == target {
				return true
			}
			if !visited[nxt] {
				visited[nxt] = true
				queue = append(queue, nxt)
			}
		}
	}
	return false
}

func maxImportDepth(graph map[string]map[string]bool) int {
	memo := make(map[string]int, len(graph))
	visiting := make(map[string]bool)
	var dfs func(node string) int
	dfs = func(node string) int {
		if d, ok := memo[node]; ok {
			return d
		}
		if visiting[node] {
			return 0
		}
		visiting[node] = true
		best := 0
		for nxt := range graph[node] {
			if d := 1 + dfs(nxt); d > best {
				best = d
			}
		}
		delete(visiting, node)
		memo[node] = best
		return best
	}
	maxD := 0
	for n := range graph {
		if d := dfs(n); d > maxD {
			maxD = d
		}
	}
	return maxD
}

func findFirstFileInPkg(ctx *Context, pkgPath string) string {
	if p, ok := ctx.Mod.ProdByPath[pkgPath]; ok {
		for _, abs := range p.CompiledGoFiles {
			if rel, ok := ctx.Diff.RelPath(abs); ok && ctx.Diff.Files[rel] != nil {
				return rel
			}
		}
		for _, abs := range p.CompiledGoFiles {
			if rel, ok := ctx.Diff.RelPath(abs); ok {
				return rel
			}
		}
	}
	return firstChangedFile(ctx)
}

func checkBinarySizeDelta(ctx *Context, beforeDir, afterDir, binPkg string) (model.Finding, bool) {
	tmpDir, err := os.MkdirTemp("", "gotaste-binsize-*")
	if err != nil {
		return model.Finding{}, false
	}
	defer os.RemoveAll(tmpDir)

	beforeBin := filepath.Join(tmpDir, "before.bin")
	afterBin := filepath.Join(tmpDir, "after.bin")

	if err := buildStripped(beforeDir, binPkg, beforeBin); err != nil {
		return model.Finding{}, false
	}
	if err := buildStripped(afterDir, binPkg, afterBin); err != nil {
		return model.Finding{}, false
	}

	fiBefore, err1 := os.Stat(beforeBin)
	fiAfter, err2 := os.Stat(afterBin)
	if err1 != nil || err2 != nil || fiBefore.Size() <= 0 {
		return model.Finding{}, false
	}

	beforeSz := fiBefore.Size()
	afterSz := fiAfter.Size()
	delta := afterSz - beforeSz
	pct := float64(delta) / float64(beforeSz) * 100.0

	// Flag > 5% or > 500KB binary size jumps.
	if delta > 0 && (pct > 5.0 || delta > 500*1024) {
		return model.Finding{
			File:       firstChangedFile(ctx),
			Line:       1,
			Rule:       "dependency-and-binary-delta",
			Severity:   model.SeverityChallenge,
			Why:        fmt.Sprintf("stripped binary %q grew by +%dKB (+%.1f%%, %dKB -> %dKB)", binPkg, delta/1024, pct, beforeSz/1024, afterSz/1024),
			Suggestion: "inspect newly pulled-in transitive packages (e.g. reflection/net/http/heavy deps) or justify with // gotaste:allow",
		}, true
	}
	return model.Finding{}, false
}

func buildStripped(dir, pkg, outPath string) error {
	runCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "go", "build", "-ldflags=-s -w", "-o", outPath, pkg)
	cmd.Dir = dir
	return cmd.Run()
}

// Rule 22: go-modernize (CHALLENGE).
// Run Go's official modernize.Suite anchored to go.mod's Go version, scoped strictly to diff lines.
func checkGoModernize(ctx *Context) []model.Finding {
	affectedSet := make(map[string]bool, len(ctx.Mod.AffectedAll))
	for _, p := range ctx.Mod.AffectedAll {
		affectedSet[p.PkgPath] = true
	}

	var targetPkgs []*packages.Package
	for _, p := range ctx.Mod.AffectedAll {
		if len(p.Errors) == 0 && p.Types != nil && p.TypesInfo != nil {
			targetPkgs = append(targetPkgs, p)
		}
	}
	for _, tp := range ctx.Mod.TestPkgs {
		base := strings.TrimSuffix(tp.PkgPath, "_test")
		if affectedSet[base] && len(tp.Errors) == 0 && tp.Types != nil && tp.TypesInfo != nil {
			targetPkgs = append(targetPkgs, tp)
		}
	}
	if len(targetPkgs) == 0 {
		return nil
	}

	graph, err := checker.Analyze(modernize.Suite, targetPkgs, nil)
	if err != nil || graph == nil {
		return nil
	}

	var out []model.Finding
	for act := range graph.All() {
		if act.Err != nil || !act.IsRoot {
			continue
		}
		for _, diag := range act.Diagnostics {
			if !ctx.posAdded(diag.Pos) {
				continue
			}
			rel, line, ok := ctx.posRelLine(diag.Pos)
			if !ok {
				continue
			}
			sugg := fmt.Sprintf("apply Go modernize/%s simplification", act.Analyzer.Name)
			if len(diag.SuggestedFixes) > 0 && diag.SuggestedFixes[0].Message != "" {
				sugg = diag.SuggestedFixes[0].Message
			}
			out = append(out, model.Finding{
				File:       rel,
				Line:       line,
				Rule:       "go-modernize",
				Severity:   model.SeverityChallenge,
				Why:        fmt.Sprintf("modernize/%s: %s", act.Analyzer.Name, diag.Message),
				Suggestion: sugg,
			})
		}
	}
	return out
}
