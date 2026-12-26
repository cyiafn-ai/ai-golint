package checks_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cyiafn-ai/ai-golint/internal/allow"
	"github.com/cyiafn-ai/ai-golint/internal/checks"
	"github.com/cyiafn-ai/ai-golint/internal/diff"
	"github.com/cyiafn-ai/ai-golint/internal/load"
	"github.com/cyiafn-ai/ai-golint/internal/model"
)

func TestTier3ShrinkProbeAndZeroWorkingTreeModification(t *testing.T) {
	base := map[string]string{
		"go.mod": "module example.com/t3shrink\n\ngo 1.24\n",
		"svc.go": "package svc\n\nfunc Init() int { return 1 }\n",
		"svc_test.go": `package svc

import "testing"

func TestInit(t *testing.T) {
	if Init() != 1 {
		t.Fatal("bad")
	}
}
`,
	}

	// Positive: slices.Clone(in) where test NEVER mutates the returned slice -> shrink probe passes -> CHALLENGE!
	afterPosSrc := `package svc

import "slices"

func Init() int { return 1 }

func CopyItems(in []int) []int {
	out := slices.Clone(in)
	return out
}
`
	afterPos := map[string]string{
		"svc.go": afterPosSrc,
		"svc_test.go": `package svc

import "testing"

func TestInit(t *testing.T) {
	if Init() != 1 {
		t.Fatal("bad")
	}
}

func TestCopyItemsReadOnly(t *testing.T) {
	src := []int{1, 2, 3}
	got := CopyItems(src)
	if len(got) != 3 || got[0] != 1 {
		t.Fatal("bad copy")
	}
}
`,
	}

	// Verify working tree files are byte-identical before and after Tier 3 overlay runs.
	work := t.TempDir()
	for rel, content := range base {
		writeText(t, filepath.Join(work, filepath.FromSlash(rel)), content)
	}
	runGitCmd(t, work, "init", "-b", "main")
	runGitCmd(t, work, "config", "user.email", "test@example.com")
	runGitCmd(t, work, "config", "user.name", "Test")
	runGitCmd(t, work, "add", ".")
	runGitCmd(t, work, "commit", "-m", "initial")
	for rel, content := range afterPos {
		writeText(t, filepath.Join(work, filepath.FromSlash(rel)), content)
	}

	d, err := diff.Collect(diff.Options{Dir: work, Base: "HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	mod, err := load.Load(d.WorkDir, d)
	if err != nil {
		t.Fatal(err)
	}

	findings := allow.ParseFiles(d).Apply(checks.Run(&checks.Context{
		Diff:   d,
		Mod:    mod,
		Mode:   model.ModeFeat,
		Tier:   model.TierDeep,
		Config: model.DefaultConfig(),
	}))

	assertHasRule(t, findings, "shrink-probe-unproven", model.SeverityChallenge, "slices.Clone")

	// Confirm working tree was NOT touched by -overlay.
	gotDisk, err := os.ReadFile(filepath.Join(work, "svc.go"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotDisk) != afterPosSrc {
		t.Fatalf("working tree svc.go was modified by Tier 3 overlay!\ngot:\n%s", string(gotDisk))
	}

	// Negative: test DOES mutate the returned slice and verifies src is untouched -> shrink probe FAILS -> silent!
	afterNeg := map[string]string{
		"svc.go": afterPosSrc,
		"svc_test.go": `package svc

import "testing"

func TestInit(t *testing.T) {
	if Init() != 1 {
		t.Fatal("bad")
	}
}

func TestCopyItemsIsolated(t *testing.T) {
	src := []int{1, 2, 3}
	got := CopyItems(src)
	got[0] = 999
	if src[0] != 1 {
		t.Fatal("CopyItems aliased caller slice")
	}
}
`,
	}
	neg := runTempRepo(t, base, afterNeg, model.ModeFeat, model.TierDeep, model.DefaultConfig())
	for _, f := range neg {
		if f.Rule == "shrink-probe-unproven" {
			t.Fatalf("unexpected shrink-probe-unproven when test proves isolation: %+v", f)
		}
	}
}

func TestTier3MutationTheater(t *testing.T) {
	base := map[string]string{
		"go.mod":    "module example.com/t3mut\n\ngo 1.24\n",
		"math.go":   "package mathx\n\nfunc Base() int { return 1 }\n",
		"math_test.go": "package mathx\n\nimport \"testing\"\n\nfunc TestBase(t *testing.T) {\n\tif Base() != 1 { t.Fatal() }\n}\n",
	}

	// Positive: TestTheater kills 0 mutants; TestPartial is a strict subset of TestFull.
	afterPos := map[string]string{
		"math.go": `package mathx

func Base() int { return 1 }

func Classify(x int) int {
	if x < 0 {
		return -1
	}
	if x > 10 {
		return 2
	}
	return 1
}
`,
		"math_test.go": `package mathx

import "testing"

func TestBase(t *testing.T) {
	if Base() != 1 { t.Fatal() }
}

func TestTheater(t *testing.T) {
	_ = Classify(5)
}

func TestPartial(t *testing.T) {
	if Classify(-3) != -1 {
		t.Fatal("want -1")
	}
}

func TestFull(t *testing.T) {
	if Classify(-3) != -1 || Classify(5) != 1 || Classify(20) != 2 {
		t.Fatal("bad classify")
	}
}
`,
	}

	pos := runTempRepo(t, base, afterPos, model.ModeFeat, model.TierDeep, model.DefaultConfig())
	assertHasRule(t, pos, "diff-mutation-theater", model.SeverityChallenge, "TestTheater killed 0")
	assertHasRule(t, pos, "diff-mutation-theater", model.SeverityChallenge, "TestPartial is subsumed")

	// Negative: only TestFull exists -> kills mutants and isn't subsumed -> silent!
	afterNeg := map[string]string{
		"math.go": afterPos["math.go"],
		"math_test.go": `package mathx

import "testing"

func TestBase(t *testing.T) {
	if Base() != 1 { t.Fatal() }
}

func TestFull(t *testing.T) {
	if Classify(-3) != -1 || Classify(5) != 1 || Classify(20) != 2 {
		t.Fatal("bad classify")
	}
}
`,
	}
	neg := runTempRepo(t, base, afterNeg, model.ModeFeat, model.TierDeep, model.DefaultConfig())
	for _, f := range neg {
		if f.Rule == "diff-mutation-theater" {
			t.Fatalf("unexpected diff-mutation-theater on real behavioral test: %+v", f)
		}
	}
}

func TestTier3LoopHeapEscape(t *testing.T) {
	base := map[string]string{
		"go.mod": "module example.com/t3esc\n\ngo 1.24\n",
		"esc.go": "package esc\n\nfunc Init() int { return 1 }\n",
	}

	// Positive: newly added pointer allocation escaping to heap inside a for loop and inside slices.SortFunc.
	afterPos := map[string]string{
		"esc.go": `package esc

import (
	"cmp"
	"fmt"
	"slices"
)

func Init() int { return 1 }

func AllocInLoop(n int) []*int {
	var out []*int
	for i := 0; i < n; i++ {
		v := i
		out = append(out, &v)
	}
	return out
}

func AllocInComparator(xs []int) {
	slices.SortFunc(xs, func(a, b int) int {
		_ = fmt.Sprint(a)
		return cmp.Compare(a, b)
	})
}
`,
	}

	pos := runTempRepo(t, base, afterPos, model.ModeFeat, model.TierDeep, model.DefaultConfig())
	assertHasRule(t, pos, "loop-heap-escape", model.SeverityChallenge, "for loop")
	assertHasRule(t, pos, "loop-heap-escape", model.SeverityChallenge, "comparator callback")

	// Negative: stack-only arithmetic in loop -> no heap escape!
	afterNeg := map[string]string{
		"esc.go": `package esc

func Init() int { return 1 }

func SumStack(xs []int) int {
	total := 0
	for _, x := range xs {
		total += x
	}
	return total
}
`,
	}
	neg := runTempRepo(t, base, afterNeg, model.ModeFeat, model.TierDeep, model.DefaultConfig())
	for _, f := range neg {
		if f.Rule == "loop-heap-escape" {
			t.Fatalf("unexpected loop-heap-escape on stack-only loop: %+v", f)
		}
	}
}
