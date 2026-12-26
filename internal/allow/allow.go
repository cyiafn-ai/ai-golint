package allow

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cyiafn-ai/ai-golint/internal/diff"
	"github.com/cyiafn-ai/ai-golint/internal/model"
)

const DirectivePrefix = "gotaste:allow"

// Directive represents a parsed `// gotaste:allow <rule-id> <reason>` comment.
type Directive struct {
	File        string // repo-relative path
	Line        int    // line of the comment
	TargetLines []int  // lines this directive covers (same line + line immediately following its comment block)
	Rule        string
	Reason      string
	Valid       bool
	InvalidWhy  string
}

// Index stores parsed allow directives per repo-relative file.
type Index struct {
	ByFile  map[string][]Directive
	Invalid []model.Finding
}

// ParseFiles parses `// gotaste:allow` directives across all changed Go files.
func ParseFiles(d *diff.Diff) *Index {
	idx := &Index{
		ByFile: make(map[string][]Directive),
	}
	for _, rel := range d.ChangedGoFiles() {
		full := filepath.Join(d.WorkDir, filepath.FromSlash(rel))
		data, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		fd := d.Files[rel]
		dirs := ParseSource(rel, string(data))
		for _, dir := range dirs {
			idx.ByFile[rel] = append(idx.ByFile[rel], dir)
			if !dir.Valid && (fd == nil || fd.AddedLines[dir.Line]) {
				idx.Invalid = append(idx.Invalid, model.Finding{
					File:       rel,
					Line:       dir.Line,
					Rule:       "invalid-allow",
					Severity:   model.SeverityError,
					Why:        dir.InvalidWhy,
					Suggestion: "use format: // gotaste:allow <rule-id> <concrete reason with >=3 words>",
				})
			}
		}
	}
	return idx
}

// ParseSource parses all `// gotaste:allow` directives in Go source text.
func ParseSource(relFile, src string) []Directive {
	lines := strings.Split(src, "\n")
	var out []Directive
	inRawStr := false

	for i, raw := range lines {
		lineNum := i + 1
		var commentIdx int
		commentIdx, inRawStr = findLineComment(raw, inRawStr)
		if commentIdx < 0 {
			continue
		}
		commentText := strings.TrimSpace(raw[commentIdx+2:])
		if !strings.HasPrefix(commentText, DirectivePrefix) {
			continue
		}
		// Ensure word boundary after "gotaste:allow".
		rest := strings.TrimPrefix(commentText, DirectivePrefix)
		if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
			continue
		}
		rest = strings.TrimSpace(rest)

		dir := Directive{
			File: relFile,
			Line: lineNum,
		}

		// Determine covered target lines:
		// 1) Same line if there is code before the comment (inline trailing comment).
		// 2) Otherwise, the line immediately after the contiguous comment block containing this line.
		codeBefore := strings.TrimSpace(raw[:commentIdx])
		if codeBefore != "" {
			dir.TargetLines = []int{lineNum}
		} else {
			nextCodeLine := lineNum + 1
			for nextCodeLine <= len(lines) {
				t := strings.TrimSpace(lines[nextCodeLine-1])
				if strings.HasPrefix(t, "//") {
					nextCodeLine++
					continue
				}
				break
			}
			dir.TargetLines = []int{lineNum, nextCodeLine}
		}

		fields := strings.Fields(rest)
		if len(fields) == 0 {
			dir.Valid = false
			dir.InvalidWhy = "bare // gotaste:allow directive is missing <rule-id> and reason"
		} else {
			dir.Rule = fields[0]
			reasonWords := fields[1:]
			dir.Reason = strings.Join(reasonWords, " ")
			if len(reasonWords) < 3 {
				dir.Valid = false
				dir.InvalidWhy = fmt.Sprintf("// gotaste:allow %s requires a concrete reason (>= 3 words)", dir.Rule)
			} else {
				dir.Valid = true
			}
		}
		out = append(out, dir)
	}
	return out
}

// Apply evaluates findings against parsed directives.
// Valid directives suppress CHALLENGE findings on matching file+line+rule.
// Directives targeting an ERROR finding do not suppress it and produce an ERROR finding.
func (idx *Index) Apply(findings []model.Finding) []model.Finding {
	if idx == nil {
		return findings
	}
	out := make([]model.Finding, 0, len(findings)+len(idx.Invalid))
	out = append(out, idx.Invalid...)

	for _, f := range findings {
		if f.Rule == "invalid-allow" {
			out = append(out, f)
			continue
		}
		match := idx.findMatch(f.File, f.Line, f.Rule)
		if match == nil {
			out = append(out, f)
			continue
		}
		if f.Severity == model.SeverityError {
			// ERROR findings cannot be suppressed.
			out = append(out, f)
			out = append(out, model.Finding{
				File:       match.File,
				Line:       match.Line,
				Rule:       "invalid-allow",
				Severity:   model.SeverityError,
				Why:        fmt.Sprintf("ERROR rule %q cannot be suppressed with // gotaste:allow", f.Rule),
				Suggestion: "fix the underlying ERROR finding and remove the // gotaste:allow comment",
			})
			continue
		}
		if match.Valid {
			f.Suppressed = true
			f.AllowNote = match.Reason
		}
		out = append(out, f)
	}
	return out
}

func (idx *Index) findMatch(relFile string, line int, rule string) *Directive {
	dirs := idx.ByFile[filepath.ToSlash(relFile)]
	for i := range dirs {
		d := &dirs[i]
		if d.Rule != rule {
			continue
		}
		if line <= 1 && d.Line == 1 {
			return d
		}
		for _, tl := range d.TargetLines {
			if tl == line {
				return d
			}
		}
	}
	return nil
}

// IsAllowCommentLine reports whether a comment text is a gotaste:allow directive.
func IsAllowCommentLine(comment string) bool {
	s := strings.TrimSpace(strings.TrimPrefix(comment, "//"))
	return s == DirectivePrefix || strings.HasPrefix(s, DirectivePrefix+" ") || strings.HasPrefix(s, DirectivePrefix+"\t")
}

// findLineComment finds the byte index of `//` outside string/rune literals,
// tracking multi-line raw backtick string state across lines.
func findLineComment(line string, inBacktick bool) (int, bool) {
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inBacktick {
			if ch == '`' {
				inBacktick = false
			}
			continue
		}
		if inDouble {
			if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if ch == '\\' {
				escaped = true
			} else if ch == '\'' {
				inSingle = false
			}
			continue
		}
		switch ch {
		case '"':
			inDouble = true
		case '`':
			inBacktick = true
		case '\'':
			inSingle = true
		case '/':
			if i+1 < len(line) && line[i+1] == '/' {
				return i, false
			}
		}
	}
	return -1, inBacktick
}
