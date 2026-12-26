package allow

import (
	"testing"

	"github.com/cyiafn-ai/ai-golint/internal/model"
)

func TestParseSourceAndApply(t *testing.T) {
	src := `package demo

// gotaste:allow single-use-helper keeps parsing logic readable in one helper
func parse() {}

// gotaste:allow single-use-helper too short
func badShort() {}

// gotaste:allow
func badBare() {}

// gotaste:allow broken-context-chain trying to silence a real bug
func broken() {}

func inline() {
	x := 1 // gotaste:allow dead-or-readonly-copy caller mutates returned slice elsewhere
	_ = x
}
`
	dirs := ParseSource("demo.go", src)
	if len(dirs) != 5 {
		t.Fatalf("expected 5 directives, got %d", len(dirs))
	}
	if !dirs[0].Valid || dirs[0].Rule != "single-use-helper" {
		t.Fatalf("dir[0] unexpected: %+v", dirs[0])
	}
	if dirs[1].Valid {
		t.Fatalf("dir[1] with 2-word reason should be invalid: %+v", dirs[1])
	}
	if dirs[2].Valid {
		t.Fatalf("dir[2] bare allow should be invalid: %+v", dirs[2])
	}
	if !dirs[3].Valid || dirs[3].Rule != "broken-context-chain" {
		t.Fatalf("dir[3] unexpected: %+v", dirs[3])
	}
	if !dirs[4].Valid || len(dirs[4].TargetLines) != 1 || dirs[4].TargetLines[0] != 16 {
		t.Fatalf("dir[4] inline target unexpected: %+v", dirs[4])
	}

	idx := &Index{
		ByFile: map[string][]Directive{"demo.go": dirs},
	}
	for _, d := range dirs {
		if !d.Valid {
			idx.Invalid = append(idx.Invalid, model.Finding{
				File:     d.File,
				Line:     d.Line,
				Rule:     "invalid-allow",
				Severity: model.SeverityError,
				Why:      d.InvalidWhy,
			})
		}
	}

	findings := []model.Finding{
		{File: "demo.go", Line: 4, Rule: "single-use-helper", Severity: model.SeverityChallenge, Why: "single use"},
		{File: "demo.go", Line: 13, Rule: "broken-context-chain", Severity: model.SeverityError, Why: "ctx broken"},
		{File: "demo.go", Line: 16, Rule: "dead-or-readonly-copy", Severity: model.SeverityChallenge, Why: "ro copy"},
	}

	applied := idx.Apply(findings)

	var suppressed, errors, challenges int
	for _, f := range applied {
		if f.Suppressed {
			suppressed++
			continue
		}
		if f.Severity == model.SeverityError {
			errors++
		} else {
			challenges++
		}
	}
	if suppressed != 2 {
		t.Fatalf("expected 2 suppressed challenges, got %d: %+v", suppressed, applied)
	}
	if challenges != 0 {
		t.Fatalf("expected 0 unresolved challenges, got %d: %+v", challenges, applied)
	}
	// 2 invalid-allow from short/bare + 1 broken-context-chain + 1 invalid-allow for attempting to suppress ERROR.
	if errors != 4 {
		t.Fatalf("expected 4 errors, got %d: %+v", errors, applied)
	}
}
