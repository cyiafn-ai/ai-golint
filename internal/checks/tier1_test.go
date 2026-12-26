package checks_test

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cyiafn-ai/ai-golint/internal/allow"
	"github.com/cyiafn-ai/ai-golint/internal/checks"
	"github.com/cyiafn-ai/ai-golint/internal/diff"
	"github.com/cyiafn-ai/ai-golint/internal/load"
	"github.com/cyiafn-ai/ai-golint/internal/model"
)

func runFixture(t *testing.T, fixtureName, afterDir string, mode model.Mode, tier model.Tier, cfg model.Config) []model.Finding {
	t.Helper()
	repoRoot := findRepoRoot(t)
	baseSrc := filepath.Join(repoRoot, "testdata", fixtureName, "base")
	afterSrc := filepath.Join(repoRoot, "testdata", fixtureName, afterDir)

	work := t.TempDir()
	copyTree(t, baseSrc, work)

	runGitCmd(t, work, "init", "-b", "main")
	runGitCmd(t, work, "config", "user.email", "test@example.com")
	runGitCmd(t, work, "config", "user.name", "Test")
	runGitCmd(t, work, "add", ".")
	runGitCmd(t, work, "commit", "-m", "initial")

	copyTree(t, afterSrc, work)

	d, err := diff.Collect(diff.Options{Dir: work, Base: "HEAD"})
	if err != nil {
		t.Fatalf("diff.Collect: %v", err)
	}
	defer d.Close()

	mod, err := load.Load(d.WorkDir, d)
	if err != nil {
		t.Fatalf("load.Load: %v", err)
	}
	for _, p := range mod.AffectedAll {
		if len(p.Errors) > 0 {
			t.Fatalf("fixture %s/%s compile errors in %s: %v", fixtureName, afterDir, p.PkgPath, p.Errors)
		}
	}

	raw := checks.Run(&checks.Context{
		Diff:   d,
		Mod:    mod,
		Mode:   mode,
		Tier:   tier,
		Config: cfg,
	})
	idx := allow.ParseFiles(d)
	return idx.Apply(raw)
}

func TestTier1Locality(t *testing.T) {
	pos := runFixture(t, "tier1_locality", "after_pos", model.ModeFix, model.TierFast, model.DefaultConfig())
	assertHasRule(t, pos, "disconnected-diff-scope", model.SeverityChallenge, "")
	assertHasRule(t, pos, "zero-semantic-hunk", model.SeverityError, "stdlib imports are fractured")
	assertHasRule(t, pos, "zero-semantic-hunk", model.SeverityError, "comment-only hunk")
	assertHasRule(t, pos, "fix-scope-creep", model.SeverityChallenge, "AGENTS.md")
	assertHasRule(t, pos, "fix-scope-creep", model.SeverityChallenge, "new production .go file")
	assertHasRule(t, pos, "fix-scope-creep", model.SeverityChallenge, "new struct")
	assertHasRule(t, pos, "fix-scope-creep", model.SeverityChallenge, "new *_test.go file")
	assertHasRule(t, pos, "ast-subtree-clone", model.SeverityChallenge, "duplicated logic")

	neg := runFixture(t, "tier1_locality", "after_neg", model.ModeFix, model.TierFast, model.DefaultConfig())
	assertNoUnresolved(t, neg)
}

func TestTier1LocalityBuildTagExclusion(t *testing.T) {
	work := t.TempDir()
	writeText(t, filepath.Join(work, "go.mod"), "module example.com/tags\n\ngo 1.24\n")
	writeText(t, filepath.Join(work, "plat_linux.go"), `//go:build linux

package tags

import "strings"

func Process(in string) string {
	s := strings.TrimSpace(in)
	if s == "" {
		return "empty"
	}
	out := strings.ToUpper(s)
	if len(out) > 10 {
		out = out[:10]
	}
	return "linux:" + out
}
`)
	runGitCmd(t, work, "init", "-b", "main")
	runGitCmd(t, work, "config", "user.email", "test@example.com")
	runGitCmd(t, work, "config", "user.name", "Test")
	runGitCmd(t, work, "add", ".")
	runGitCmd(t, work, "commit", "-m", "init")

	writeText(t, filepath.Join(work, "plat_darwin.go"), `//go:build darwin

package tags

import "strings"

func Process(in string) string {
	s := strings.TrimSpace(in)
	if s == "" {
		return "empty"
	}
	out := strings.ToUpper(s)
	if len(out) > 10 {
		out = out[:10]
	}
	return "darwin:" + out
}
`)

	d, err := diff.Collect(diff.Options{Dir: work, Base: "HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	mod, err := load.Load(d.WorkDir, d)
	if err != nil {
		t.Fatal(err)
	}
	findings := checks.Run(&checks.Context{Diff: d, Mod: mod, Mode: model.ModeFeat, Tier: model.TierFast, Config: model.DefaultConfig()})
	for _, f := range findings {
		if f.Rule == "ast-subtree-clone" {
			t.Fatalf("unexpected clone finding across mutually exclusive build tags: %+v", f)
		}
	}
}

func TestTier1Cardinality(t *testing.T) {
	pos := runFixture(t, "tier1_cardinality", "after_pos", model.ModeFeat, model.TierFast, model.DefaultConfig())

	// Rule 5: zero-ref-symbol
	assertHasRule(t, pos, "zero-ref-symbol", model.SeverityError, "deadFld")
	assertHasRule(t, pos, "zero-ref-symbol", model.SeverityError, "deadHelper")
	assertHasRule(t, pos, "zero-ref-symbol", model.SeverityError, "deadType")
	assertHasRule(t, pos, "zero-ref-symbol", model.SeverityError, "deadVar")
	assertHasRule(t, pos, "zero-ref-symbol", model.SeverityError, "WithUnusedOption")

	// Rule 6: unreachable-from-main & internal-overexport
	assertHasRule(t, pos, "unreachable-from-main", model.SeverityError, "DeadForTest")
	assertHasRule(t, pos, "internal-overexport", model.SeverityChallenge, "OverExportedInternal")

	// Rule 7: single-impl-interface (CHALLENGE + ERROR)
	assertHasRule(t, pos, "single-impl-interface", model.SeverityChallenge, "OneImpl")
	assertHasRule(t, pos, "single-impl-interface", model.SeverityError, "same identifier")

	// Rule 8: single-use-helper
	assertHasRule(t, pos, "single-use-helper", model.SeverityChallenge, "tinyOnce")

	// Rule 9: algebraic-reducible (5 variants)
	assertHasRule(t, pos, "algebraic-reducible", model.SeverityError, "IIFE")
	assertHasRule(t, pos, "algebraic-reducible", model.SeverityError, "makeZeroFactory")
	assertHasRule(t, pos, "algebraic-reducible", model.SeverityError, "etaWrap")
	assertHasRule(t, pos, "algebraic-reducible", model.SeverityError, "identityInt")
	assertHasRule(t, pos, "algebraic-reducible", model.SeverityError, "GetName")

	// Rule 10: singleton-return (func, errgroup.Go, sentinel)
	assertHasRule(t, pos, "singleton-return", model.SeverityError, "alwaysNilErr")
	assertHasRule(t, pos, "singleton-return", model.SeverityError, "errgroup.Go")
	assertHasRule(t, pos, "singleton-return", model.SeverityError, "errNeverReturned")

	// Rule 11: isomorphic-struct-copy
	assertHasRule(t, pos, "isomorphic-struct-copy", model.SeverityChallenge, "UserDTO")

	// Rule 12: structural-hygiene (ERROR + CHALLENGE variants)
	assertHasRule(t, pos, "structural-hygiene", model.SeverityError, "init time")
	assertHasRule(t, pos, "structural-hygiene", model.SeverityError, "tautological")
	assertHasRule(t, pos, "structural-hygiene", model.SeverityError, "<-ch")
	assertHasRule(t, pos, "structural-hygiene", model.SeverityError, "value receiver")
	assertHasRule(t, pos, "structural-hygiene", model.SeverityChallenge, "mixes")
	assertHasRule(t, pos, "structural-hygiene", model.SeverityChallenge, "Set* mutators")
	assertHasRule(t, pos, "structural-hygiene", model.SeverityChallenge, "consecutive parameters")

	neg := runFixture(t, "tier1_cardinality", "after_neg", model.ModeFeat, model.TierFast, model.DefaultConfig())
	assertNoUnresolved(t, neg)
}

func TestTier1Dataflow(t *testing.T) {
	pos := runFixture(t, "tier1_dataflow", "after_pos", model.ModeFeat, model.TierFast, model.DefaultConfig())

	// Rule 13: dead-or-readonly-copy
	assertHasRule(t, pos, "dead-or-readonly-copy", model.SeverityError, "freshly owned local")
	assertHasRule(t, pos, "dead-or-readonly-copy", model.SeverityChallenge, "neither the original nor the copy is mutated")
	assertHasRule(t, pos, "dead-or-readonly-copy", model.SeverityChallenge, "DeleteFunc")

	// Rule 14: redundant-guard-or-roundtrip
	assertHasRule(t, pos, "redundant-guard-or-roundtrip", model.SeverityError, "for range")
	assertHasRule(t, pos, "redundant-guard-or-roundtrip", model.SeverityError, "duplicate identical bounds clamp")
	assertHasRule(t, pos, "redundant-guard-or-roundtrip", model.SeverityError, "freshly zero-initialized")
	assertHasRule(t, pos, "redundant-guard-or-roundtrip", model.SeverityError, "slices.Sorted(slices.Values")
	assertHasRule(t, pos, "redundant-guard-or-roundtrip", model.SeverityError, "len(string(runes))")
	assertHasRule(t, pos, "redundant-guard-or-roundtrip", model.SeverityError, "[]rune(s)[0]")
	assertHasRule(t, pos, "redundant-guard-or-roundtrip", model.SeverityError, "string([]byte(s))")
	assertHasRule(t, pos, "redundant-guard-or-roundtrip", model.SeverityError, "json.Marshal followed by json.Unmarshal")

	// Rule 15: lock-held-blocking
	assertHasRule(t, pos, "lock-held-blocking", model.SeverityError, "os.ReadFile")

	// Rule 16: broken-context-chain
	assertHasRule(t, pos, "broken-context-chain", model.SeverityError, "context.Background")

	// Rule 17: asymmetric-error-handling
	assertHasRule(t, pos, "asymmetric-error-handling", model.SeverityError, "_ = unused")
	assertHasRule(t, pos, "asymmetric-error-handling", model.SeverityError, "Close()")
	assertHasRule(t, pos, "asymmetric-error-handling", model.SeverityChallenge, "discarded with `_`")
	assertHasRule(t, pos, "asymmetric-error-handling", model.SeverityChallenge, "//nolint")
	assertHasRule(t, pos, "asymmetric-error-handling", model.SeverityChallenge, "#nosec G204")

	neg := runFixture(t, "tier1_dataflow", "after_neg", model.ModeFeat, model.TierFast, model.DefaultConfig())
	assertNoUnresolved(t, neg)
}

func assertHasRule(t *testing.T, findings []model.Finding, rule string, sev model.Severity, whySubstr string) {
	t.Helper()
	for _, f := range findings {
		if f.Rule == rule && f.Severity == sev && (whySubstr == "" || strings.Contains(f.Why, whySubstr)) {
			return
		}
	}
	var lines []string
	for _, f := range findings {
		lines = append(lines, f.File+":"+f.Rule+":"+string(f.Severity)+":"+f.Why)
	}
	t.Errorf("missing expected finding rule=%q sev=%q substr=%q\ngot findings:\n  %s",
		rule, sev, whySubstr, strings.Join(lines, "\n  "))
}

func assertNoUnresolved(t *testing.T, findings []model.Finding) {
	t.Helper()
	var bad []model.Finding
	for _, f := range findings {
		if !f.Suppressed {
			bad = append(bad, f)
		}
	}
	if len(bad) > 0 {
		t.Fatalf("expected 0 unresolved findings on negative fixture, got %d:\n%+v", len(bad), bad)
	}
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not find repo root with go.mod")
		}
		dir = parent
	}
}

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		t.Fatalf("copyTree %s -> %s: %v", src, dst, err)
	}
}

func runGitCmd(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, string(out))
	}
}

func writeText(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
