package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/cyiafn-ai/ai-golint/internal/model"
)

// Summary aggregates counts for reporting and exit code determination.
type Summary struct {
	Errors     int   `json:"errors"`
	Challenges int   `json:"challenges"`
	Suppressed int   `json:"suppressed"`
	DurationMs int64 `json:"duration_ms"`
}

// Report is the complete output payload.
type Report struct {
	Mode     model.Mode      `json:"mode"`
	Tier     model.Tier      `json:"tier"`
	Findings []model.Finding `json:"findings"`
	Summary  Summary         `json:"summary"`
}

// Build normalizes, deduplicates, sorts findings, and computes summary counts.
func Build(mode model.Mode, tier model.Tier, findings []model.Finding, dur time.Duration) Report {
	seen := make(map[string]bool, len(findings))
	deduped := make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		key := fmt.Sprintf("%s:%d:%s:%s", f.File, f.Line, f.Rule, f.Why)
		if seen[key] {
			continue
		}
		seen[key] = true
		deduped = append(deduped, f)
	}
	sort.Slice(deduped, func(i, j int) bool {
		a, b := deduped[i], deduped[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Severity != b.Severity {
			return a.Severity == model.SeverityError
		}
		return a.Rule < b.Rule
	})

	var sum Summary
	sum.DurationMs = dur.Milliseconds()
	for _, f := range deduped {
		if f.Suppressed {
			sum.Suppressed++
			continue
		}
		if f.Severity == model.SeverityError {
			sum.Errors++
		} else {
			sum.Challenges++
		}
	}

	return Report{
		Mode:     mode,
		Tier:     tier,
		Findings: deduped,
		Summary:  sum,
	}
}

// HasUnresolved reports whether the report should exit with code 1.
func (r Report) HasUnresolved() bool {
	return r.Summary.Errors > 0 || r.Summary.Challenges > 0
}

// Write renders the report to w in the requested format.
func Write(w io.Writer, r Report, format model.Format) error {
	switch format {
	case model.FormatJSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	case model.FormatText:
		return writeText(w, r)
	default:
		return writeAgent(w, r)
	}
}

func writeAgent(w io.Writer, r Report) error {
	for _, f := range r.Findings {
		if f.Suppressed {
			continue
		}
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		if _, err := fmt.Fprintf(w, "[%s] %s %s: %s -> %s\n", f.Severity, loc, f.Rule, f.Why, f.Suggestion); err != nil {
			return err
		}
	}
	unresolved := r.Summary.Errors + r.Summary.Challenges
	if unresolved == 0 {
		if r.Summary.Suppressed > 0 {
			_, err := fmt.Fprintf(w, "gotaste: clean (%d suppressed, %dms)\n", r.Summary.Suppressed, r.Summary.DurationMs)
			return err
		}
		_, err := fmt.Fprintf(w, "gotaste: clean (%dms)\n", r.Summary.DurationMs)
		return err
	}
	_, err := fmt.Fprintf(w, "---\ngotaste: %d error(s), %d challenge(s) (%d suppressed, %dms)\n",
		r.Summary.Errors, r.Summary.Challenges, r.Summary.Suppressed, r.Summary.DurationMs)
	return err
}

func writeText(w io.Writer, r Report) error {
	for _, f := range r.Findings {
		if f.Suppressed {
			continue
		}
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		if _, err := fmt.Fprintf(w, "%s  [%s]  %s\n  why: %s\n  fix: %s\n\n",
			loc, f.Severity, f.Rule, f.Why, f.Suggestion); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(w, "Summary (mode=%s tier=%s): %d error(s), %d challenge(s), %d suppressed (%dms)\n",
		r.Mode, r.Tier, r.Summary.Errors, r.Summary.Challenges, r.Summary.Suppressed, r.Summary.DurationMs)
	return err
}
