package checks_test

import (
	"path/filepath"
	"testing"

	"github.com/cyiafn-ai/ai-golint/internal/allow"
	"github.com/cyiafn-ai/ai-golint/internal/checks"
	"github.com/cyiafn-ai/ai-golint/internal/diff"
	"github.com/cyiafn-ai/ai-golint/internal/load"
	"github.com/cyiafn-ai/ai-golint/internal/model"
)

func runTempRepo(t *testing.T, baseFiles, afterFiles map[string]string, mode model.Mode, tier model.Tier, cfg model.Config) []model.Finding {
	t.Helper()
	work := t.TempDir()
	for rel, content := range baseFiles {
		writeText(t, filepath.Join(work, filepath.FromSlash(rel)), content)
	}
	runGitCmd(t, work, "init", "-b", "main")
	runGitCmd(t, work, "config", "user.email", "test@example.com")
	runGitCmd(t, work, "config", "user.name", "Test")
	runGitCmd(t, work, "add", ".")
	runGitCmd(t, work, "commit", "-m", "initial")

	for rel, content := range afterFiles {
		writeText(t, filepath.Join(work, filepath.FromSlash(rel)), content)
	}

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
			t.Fatalf("compile errors in %s: %v", p.PkgPath, p.Errors)
		}
	}

	raw := checks.Run(&checks.Context{
		Diff:   d,
		Mod:    mod,
		Mode:   mode,
		Tier:   tier,
		Config: cfg,
	})
	return allow.ParseFiles(d).Apply(raw)
}

func TestTier2RuntimeCoverageAndWhitebox(t *testing.T) {
	base := map[string]string{
		"go.mod": "module example.com/t2\n\ngo 1.24\n",
		"calc/calc.go": `package calc

type Box struct {
	val int
}

func NewBox(v int) *Box {
	return &Box{val: v}
}

func (b *Box) Value() int {
	return b.val
}
`,
		"calc/calc_test.go": `package calc

import "testing"

func TestBaseBox(t *testing.T) {
	if NewBox(5).Value() != 5 {
		t.Fatal("bad")
	}
}
`,
	}

	// Positive case: uncovered branch, time.Sleep + slow test, whitebox field-echo test, go/parser import in test.
	afterPos := map[string]string{
		"calc/calc.go": `package calc

type Box struct {
	val int
}

func NewBox(v int) *Box {
	return &Box{val: v}
}

func (b *Box) Value() int {
	return b.val
}

func Clamp(x int) int {
	if x < 0 {
		return 0
	}
	if x > 100 {
		return 100
	}
	return x
}
`,
		"calc/calc_test.go": `package calc

import (
	"go/parser"
	"testing"
	"time"
)

func TestBaseBox(t *testing.T) {
	if NewBox(5).Value() != 5 {
		t.Fatal("bad")
	}
}

func TestClampPositiveOnly(t *testing.T) {
	time.Sleep(60 * time.Millisecond)
	if Clamp(10) != 10 {
		t.Fatal("bad")
	}
	_ = parser.AllErrors
}

func TestBoxFieldEcho(t *testing.T) {
	b := NewBox(42)
	if b.val != 42 {
		t.Fatal("mismatch")
	}
}
`,
	}

	cfg := model.DefaultConfig()
	cfg.MaxTestMs = 40
	pos := runTempRepo(t, base, afterPos, model.ModeFeat, model.TierVerify, cfg)

	assertHasRule(t, pos, "test-runtime-hygiene", model.SeverityChallenge, "time.Sleep")
	assertHasRule(t, pos, "test-runtime-hygiene", model.SeverityChallenge, "took")
	assertHasRule(t, pos, "diff-uncovered-branch", model.SeverityChallenge, "0 hits")
	assertHasRule(t, pos, "whitebox-test-coupling", model.SeverityChallenge, "only reads/mutates unexported struct fields")
	assertHasRule(t, pos, "whitebox-test-coupling", model.SeverityChallenge, "go/parser")

	// Negative case: all branches covered, fast deterministic test, behavioral assertion.
	afterNeg := map[string]string{
		"calc/calc.go": afterPos["calc/calc.go"],
		"calc/calc_test.go": `package calc

import "testing"

func TestBaseBox(t *testing.T) {
	if NewBox(5).Value() != 5 {
		t.Fatal("bad")
	}
}

func TestClampAllBranches(t *testing.T) {
	if Clamp(-5) != 0 || Clamp(50) != 50 || Clamp(200) != 100 {
		t.Fatal("bad clamp")
	}
}
`,
	}
	neg := runTempRepo(t, base, afterNeg, model.ModeFeat, model.TierVerify, model.DefaultConfig())
	assertNoUnresolved(t, neg)
}

func TestTier2RaceFailureDetection(t *testing.T) {
	base := map[string]string{
		"go.mod":     "module example.com/racy\n\ngo 1.24\n",
		"racy.go":    "package racy\n\nfunc OK() int { return 1 }\n",
		"racy_test.go": "package racy\n\nimport \"testing\"\n\nfunc TestOK(t *testing.T) {\n\tif OK() != 1 { t.Fatal() }\n}\n",
	}
	afterPos := map[string]string{
		"racy.go": `package racy

import "sync"

func OK() int { return 1 }

func RacyCounter() int {
	x := 0
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); x++ }()
	go func() { defer wg.Done(); x++ }()
	wg.Wait()
	return x
}
`,
		"racy_test.go": `package racy

import "testing"

func TestOK(t *testing.T) {
	if OK() != 1 { t.Fatal() }
}

func TestRacyCounter(t *testing.T) {
	_ = RacyCounter()
}
`,
	}
	pos := runTempRepo(t, base, afterPos, model.ModeFeat, model.TierVerify, model.DefaultConfig())
	assertHasRule(t, pos, "test-runtime-hygiene", model.SeverityError, "TestRacyCounter")
}

func TestTier2DependencyBinaryAndModernize(t *testing.T) {
	base := map[string]string{
		"go.mod": "module example.com/t2build\n\ngo 1.24\n",
		"internal/a/a.go": `package a

func A() int { return 1 }
`,
		"internal/b/b.go": `package b

func B() int { return 2 }
`,
		"cmd/app/main.go": `package main

import (
	"example.com/t2build/internal/a"
	"example.com/t2build/internal/b"
)

func legacy(x interface{}) int {
	return a.A() + b.B()
}

func main() {
	_ = legacy(nil)
}
`,
	}

	// Positive: internal/a now imports internal/b (new cross-package edge + increased import depth),
	// cmd/app pulls in net/http (binary size jump >500KB), and adds pre-1.24 interface{} + hand-rolled min.
	afterPos := map[string]string{
		"internal/a/a.go": `package a

import "example.com/t2build/internal/b"

func A() int {
	return 1 + b.B()
}

func OldStyle(v interface{}, x, y int) int {
	_ = v
	if x < y {
		return x
	}
	return y
}
`,
		"cmd/app/main.go": `package main

import (
	"net/http"

	"example.com/t2build/internal/a"
	"example.com/t2build/internal/b"
)

func legacy(x interface{}) int {
	return a.A() + b.B()
}

func main() {
	_ = http.DefaultClient
	_ = legacy(a.OldStyle(1, 2, 3))
}
`,
	}

	cfg := model.DefaultConfig()
	cfg.BinaryPkg = "./cmd/app"
	pos := runTempRepo(t, base, afterPos, model.ModeFeat, model.TierVerify, cfg)

	assertHasRule(t, pos, "dependency-and-binary-delta", model.SeverityChallenge, "couples previously independent internal packages")
	assertHasRule(t, pos, "dependency-and-binary-delta", model.SeverityChallenge, "import depth increased")
	assertHasRule(t, pos, "dependency-and-binary-delta", model.SeverityChallenge, "stripped binary")
	assertHasRule(t, pos, "go-modernize", model.SeverityChallenge, "modernize/any")

	// Verify untouched `legacy(x interface{})` in base commit was NOT flagged by go-modernize.
	for _, f := range pos {
		if f.Rule == "go-modernize" && f.File == "cmd/app/main.go" {
			t.Errorf("untouched legacy line in cmd/app/main.go should not be flagged by go-modernize: %+v", f)
		}
	}

	// Negative: modern code, no new internal edges, no binary size jump.
	afterNeg := map[string]string{
		"internal/a/a.go": `package a

func A() int { return 1 }

func ModernStyle(x, y int) int {
	return min(x, y) + 1
}
`,
		"cmd/app/main.go": `package main

import (
	"example.com/t2build/internal/a"
	"example.com/t2build/internal/b"
)

func legacy(x interface{}) int {
	return a.A() + b.B()
}

func main() {
	_ = legacy(a.ModernStyle(2, 3))
}
`,
	}
	neg := runTempRepo(t, base, afterNeg, model.ModeFeat, model.TierVerify, cfg)
	assertNoUnresolved(t, neg)
}
