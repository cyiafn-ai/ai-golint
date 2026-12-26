package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/cyiafn-ai/ai-golint/internal/model"
)

func TestBuildAndWriteFormats(t *testing.T) {
	findings := []model.Finding{
		{File: "b.go", Line: 10, Rule: "r2", Severity: model.SeverityChallenge, Why: "why2", Suggestion: "fix2"},
		{File: "a.go", Line: 5, Rule: "r1", Severity: model.SeverityError, Why: "why1", Suggestion: "fix1"},
		{File: "a.go", Line: 5, Rule: "r1", Severity: model.SeverityError, Why: "why1", Suggestion: "fix1"}, // dup
		{File: "c.go", Line: 1, Rule: "r3", Severity: model.SeverityChallenge, Why: "why3", Suggestion: "fix3", Suppressed: true, AllowNote: "valid reason here"},
	}

	rep := Build(model.ModeFix, model.TierFast, findings, 42*time.Millisecond)
	if rep.Summary.Errors != 1 || rep.Summary.Challenges != 1 || rep.Summary.Suppressed != 1 {
		t.Fatalf("unexpected summary: %+v", rep.Summary)
	}
	if !rep.HasUnresolved() {
		t.Fatal("expected HasUnresolved=true")
	}

	var agentBuf bytes.Buffer
	if err := Write(&agentBuf, rep, model.FormatAgent); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(agentBuf.String(), "[ERROR] a.go:5 r1: why1 -> fix1") {
		t.Fatalf("unexpected agent output:\n%s", agentBuf.String())
	}

	var jsonBuf bytes.Buffer
	if err := Write(&jsonBuf, rep, model.FormatJSON); err != nil {
		t.Fatal(err)
	}
	var decoded Report
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if len(decoded.Findings) != 3 {
		t.Fatalf("expected 3 deduplicated findings, got %d", len(decoded.Findings))
	}
}
