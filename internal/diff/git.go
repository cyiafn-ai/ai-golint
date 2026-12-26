package diff

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/cyiafn-ai/ai-golint/internal/model"
)

// FileStatus represents how a file changed in the diff.
type FileStatus string

const (
	StatusAdded    FileStatus = "A"
	StatusModified FileStatus = "M"
	StatusDeleted  FileStatus = "D"
	StatusRenamed  FileStatus = "R"
)

// Hunk represents a single unified diff hunk.
type Hunk struct {
	OldStart     int
	OldCount     int
	NewStart     int
	NewCount     int
	AddedLines   []int
	DeletedLines []int
}

// FileDiff tracks line-level changes for one repo-relative file.
type FileDiff struct {
	Path         string
	OldPath      string
	Status       FileStatus
	AddedLines   map[int]bool
	DeletedLines map[int]bool
	Hunks        []Hunk
}

// Options configures how the diff is collected.
type Options struct {
	Dir     string
	Base    string
	Commits string
	Staged  bool
}

// Diff holds all diff metadata and lazily loads base-ref file contents.
type Diff struct {
	RepoRoot   string
	WorkDir    string // directory where target tree lives (RepoRoot or temp worktree)
	BaseRef    string
	HeadRef    string // empty when analyzing working tree
	Staged     bool
	Files      map[string]*FileDiff
	ModeHint   model.Mode
	cleanup    func()
	beforeMu   sync.Mutex
	beforeData map[string][]byte
}

// Close cleans up any temporary worktree created for historical commit ranges.
func (d *Diff) Close() {
	if d != nil && d.cleanup != nil {
		d.cleanup()
	}
}

// Collect gathers the git diff according to opts.
func Collect(opts Options) (*Diff, error) {
	dir := opts.Dir
	if dir == "" {
		dir = "."
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve dir: %w", err)
	}
	repoRoot, err := gitOutput(absDir, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, fmt.Errorf("not a git repository (%s): %w", absDir, err)
	}
	repoRoot = strings.TrimSpace(repoRoot)
	if resolved, err := filepath.EvalSymlinks(repoRoot); err == nil {
		repoRoot = resolved
	}

	d := &Diff{
		RepoRoot:   repoRoot,
		WorkDir:    repoRoot,
		Staged:     opts.Staged,
		Files:      make(map[string]*FileDiff),
		beforeData: make(map[string][]byte),
	}

	rangeSpec := strings.TrimSpace(opts.Commits)
	baseSpec := strings.TrimSpace(opts.Base)
	if rangeSpec == "" && strings.Contains(baseSpec, "..") {
		rangeSpec = baseSpec
	}

	if rangeSpec != "" {
		if err := d.collectRange(rangeSpec); err != nil {
			d.Close()
			return nil, err
		}
		return d, nil
	}

	if baseSpec == "" {
		baseSpec = "HEAD"
	}
	baseSHA, err := gitOutput(repoRoot, "rev-parse", "--verify", baseSpec)
	if err != nil {
		// Handle unborn HEAD (brand new repo with no commits yet).
		if baseSpec == "HEAD" {
			return d.collectUnborn(repoRoot)
		}
		return nil, fmt.Errorf("resolve base ref %q: %w", baseSpec, err)
	}
	d.BaseRef = strings.TrimSpace(baseSHA)

	var diffArgs []string
	if opts.Staged {
		diffArgs = []string{"diff", "--cached", "--unified=0", "--find-renames", d.BaseRef}
	} else {
		diffArgs = []string{"diff", "--unified=0", "--find-renames", d.BaseRef}
	}
	rawDiff, err := gitOutput(repoRoot, diffArgs...)
	if err != nil {
		return nil, fmt.Errorf("git diff: %w", err)
	}
	parseUnifiedDiff(rawDiff, d.Files)

	if !opts.Staged {
		if err := d.addUntrackedFiles(); err != nil {
			return nil, err
		}
	}

	d.ModeHint = inferMode(repoRoot, "", "")
	return d, nil
}

func (d *Diff) collectUnborn(repoRoot string) (*Diff, error) {
	// Treat all tracked staged + untracked files as added.
	out, err := gitOutput(repoRoot, "ls-files", "--cached", "--others", "--exclude-standard")
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		rel := strings.TrimSpace(line)
		if rel == "" {
			continue
		}
		if err := d.recordAddedFile(filepath.ToSlash(rel)); err != nil {
			return nil, err
		}
	}
	d.ModeHint = inferMode(repoRoot, "", "")
	return d, nil
}

func (d *Diff) collectRange(rangeSpec string) error {
	var baseExpr, headExpr string
	switch {
	case strings.Contains(rangeSpec, "..."):
		parts := strings.SplitN(rangeSpec, "...", 2)
		baseExpr = parts[0]
		headExpr = parts[1]
		if headExpr == "" {
			headExpr = "HEAD"
		}
		mb, err := gitOutput(d.RepoRoot, "merge-base", baseExpr, headExpr)
		if err != nil {
			return fmt.Errorf("merge-base %s %s: %w", baseExpr, headExpr, err)
		}
		baseExpr = strings.TrimSpace(mb)
	case strings.Contains(rangeSpec, ".."):
		parts := strings.SplitN(rangeSpec, "..", 2)
		baseExpr = parts[0]
		headExpr = parts[1]
		if headExpr == "" {
			headExpr = "HEAD"
		}
	default:
		// Single commit SHA -> compare against its first parent.
		baseExpr = rangeSpec + "^"
		headExpr = rangeSpec
	}

	baseSHA, err := gitOutput(d.RepoRoot, "rev-parse", "--verify", baseExpr)
	if err != nil {
		return fmt.Errorf("resolve range base %q: %w", baseExpr, err)
	}
	headSHA, err := gitOutput(d.RepoRoot, "rev-parse", "--verify", headExpr)
	if err != nil {
		return fmt.Errorf("resolve range head %q: %w", headExpr, err)
	}
	d.BaseRef = strings.TrimSpace(baseSHA)
	d.HeadRef = strings.TrimSpace(headSHA)

	rawDiff, err := gitOutput(d.RepoRoot, "diff", "--unified=0", "--find-renames", d.BaseRef, d.HeadRef)
	if err != nil {
		return fmt.Errorf("git diff %s..%s: %w", d.BaseRef, d.HeadRef, err)
	}
	parseUnifiedDiff(rawDiff, d.Files)
	d.ModeHint = inferMode(d.RepoRoot, d.BaseRef, d.HeadRef)

	// If HeadRef != current HEAD (or working tree is dirty), check out a temporary
	// detached worktree so static & runtime analysis reads exact HeadRef files.
	currentHead, _ := gitOutput(d.RepoRoot, "rev-parse", "--verify", "HEAD")
	dirty, _ := gitOutput(d.RepoRoot, "status", "--porcelain")
	if strings.TrimSpace(currentHead) != d.HeadRef || strings.TrimSpace(dirty) != "" {
		tmpDir, err := os.MkdirTemp("", "gotaste-wt-*")
		if err != nil {
			return fmt.Errorf("create temp worktree dir: %w", err)
		}
		if _, err := gitOutput(d.RepoRoot, "worktree", "add", "--detach", "--force", tmpDir, d.HeadRef); err != nil {
			_ = os.RemoveAll(tmpDir)
			return fmt.Errorf("git worktree add %s: %w", d.HeadRef, err)
		}
		resolved := tmpDir
		if r, err := filepath.EvalSymlinks(tmpDir); err == nil {
			resolved = r
		}
		d.WorkDir = resolved
		d.cleanup = func() {
			_, _ = gitOutput(d.RepoRoot, "worktree", "remove", "--force", tmpDir)
			_ = os.RemoveAll(tmpDir)
		}
	}
	return nil
}

func (d *Diff) addUntrackedFiles() error {
	out, err := gitOutput(d.RepoRoot, "ls-files", "--others", "--exclude-standard")
	if err != nil {
		return fmt.Errorf("list untracked files: %w", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		rel := strings.TrimSpace(line)
		if rel == "" {
			continue
		}
		rel = filepath.ToSlash(rel)
		if _, exists := d.Files[rel]; exists {
			continue
		}
		if err := d.recordAddedFile(rel); err != nil {
			return err
		}
	}
	return nil
}

func (d *Diff) recordAddedFile(rel string) error {
	full := filepath.Join(d.WorkDir, filepath.FromSlash(rel))
	info, err := os.Stat(full)
	if err != nil || info.IsDir() {
		return nil
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return err
	}
	lineCount := bytes.Count(data, []byte{'\n'})
	if len(data) > 0 && data[len(data)-1] != '\n' {
		lineCount++
	}
	added := make(map[int]bool, lineCount)
	lines := make([]int, 0, lineCount)
	for i := 1; i <= lineCount; i++ {
		added[i] = true
		lines = append(lines, i)
	}
	d.Files[rel] = &FileDiff{
		Path:         rel,
		Status:       StatusAdded,
		AddedLines:   added,
		DeletedLines: make(map[int]bool),
		Hunks: []Hunk{{
			OldStart:   0,
			OldCount:   0,
			NewStart:   1,
			NewCount:   lineCount,
			AddedLines: lines,
		}},
	}
	return nil
}

// BeforeFile returns the file contents at BaseRef. Returns os.ErrNotExist if absent.
func (d *Diff) BeforeFile(relPath string) ([]byte, error) {
	relPath = filepath.ToSlash(relPath)
	d.beforeMu.Lock()
	if data, ok := d.beforeData[relPath]; ok {
		d.beforeMu.Unlock()
		if data == nil {
			return nil, os.ErrNotExist
		}
		return data, nil
	}
	d.beforeMu.Unlock()

	if d.BaseRef == "" {
		return nil, os.ErrNotExist
	}

	target := relPath
	if fd, ok := d.Files[relPath]; ok && fd.OldPath != "" {
		target = fd.OldPath
	}

	cmd := exec.Command("git", "show", d.BaseRef+":"+target)
	cmd.Dir = d.RepoRoot
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()

	d.beforeMu.Lock()
	defer d.beforeMu.Unlock()
	if err != nil {
		d.beforeData[relPath] = nil
		return nil, os.ErrNotExist
	}
	out := stdout.Bytes()
	d.beforeData[relPath] = out
	return out, nil
}

// RelPath converts an absolute file path inside WorkDir to a slash-normalized repo-relative path.
func (d *Diff) RelPath(absPath string) (string, bool) {
	if absPath == "" {
		return "", false
	}
	clean := filepath.Clean(absPath)
	if rel, err := filepath.Rel(d.WorkDir, clean); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel), true
	}
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		if rel, err := filepath.Rel(d.WorkDir, resolved); err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel), true
		}
	}
	return "", false
}

// FileForAbs returns the FileDiff for an absolute path in WorkDir, if present.
func (d *Diff) FileForAbs(absPath string) *FileDiff {
	rel, ok := d.RelPath(absPath)
	if !ok {
		return nil
	}
	return d.Files[rel]
}

// IsLineAdded reports whether line (1-indexed) in absPath was added/modified in the diff.
func (d *Diff) IsLineAdded(absPath string, line int) bool {
	fd := d.FileForAbs(absPath)
	if fd == nil {
		return false
	}
	return fd.AddedLines[line]
}

// IntersectsAdded reports whether [startLine, endLine] contains any added line in absPath.
func (d *Diff) IntersectsAdded(absPath string, startLine, endLine int) bool {
	fd := d.FileForAbs(absPath)
	if fd == nil {
		return false
	}
	if fd.Status == StatusAdded {
		return true
	}
	for l := startLine; l <= endLine; l++ {
		if fd.AddedLines[l] {
			return true
		}
	}
	return false
}

// IsNewFile reports whether absPath is newly added in the diff.
func (d *Diff) IsNewFile(absPath string) bool {
	fd := d.FileForAbs(absPath)
	return fd != nil && fd.Status == StatusAdded
}

// ChangedGoFiles returns all non-deleted changed .go files (repo-relative).
func (d *Diff) ChangedGoFiles() []string {
	var out []string
	for rel, fd := range d.Files {
		if fd.Status == StatusDeleted {
			continue
		}
		if strings.HasSuffix(rel, ".go") {
			out = append(out, rel)
		}
	}
	return out
}

// ChangedProdGoFiles returns all non-deleted changed non-test .go files (repo-relative).
func (d *Diff) ChangedProdGoFiles() []string {
	var out []string
	for rel, fd := range d.Files {
		if fd.Status == StatusDeleted {
			continue
		}
		if strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go") {
			out = append(out, rel)
		}
	}
	return out
}

var hunkHeaderRe = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

func parseUnifiedDiff(raw string, files map[string]*FileDiff) {
	var cur *FileDiff
	var curHunk *Hunk
	oldLine, newLine := 0, 0
	var pendingOldPath string

	flushHunk := func() {
		if cur != nil && curHunk != nil {
			cur.Hunks = append(cur.Hunks, *curHunk)
			curHunk = nil
		}
	}

	for _, line := range strings.Split(raw, "\n") {
		switch {
		case strings.HasPrefix(line, "diff --git "):
			flushHunk()
			cur = nil
			pendingOldPath = ""
			// Parse "diff --git a/<old> b/<new>" as fallback for empty/binary/rename files.
			rest := strings.TrimPrefix(line, "diff --git ")
			if aPath, bPath, ok := splitDiffGitPaths(rest); ok {
				pendingOldPath = aPath
				cur = ensureFile(files, bPath)
				if aPath != bPath {
					cur.OldPath = aPath
				}
			}
		case strings.HasPrefix(line, "new file mode "):
			if cur != nil {
				cur.Status = StatusAdded
			}
		case strings.HasPrefix(line, "deleted file mode "):
			if cur != nil {
				cur.Status = StatusDeleted
			}
		case strings.HasPrefix(line, "rename from "):
			pendingOldPath = unquoteGitPath(strings.TrimPrefix(line, "rename from "))
			if cur != nil {
				cur.OldPath = pendingOldPath
				cur.Status = StatusRenamed
			}
		case strings.HasPrefix(line, "rename to "):
			newPath := unquoteGitPath(strings.TrimPrefix(line, "rename to "))
			if cur != nil && cur.Path != newPath {
				delete(files, cur.Path)
				cur.Path = newPath
				files[newPath] = cur
			} else if cur == nil {
				cur = ensureFile(files, newPath)
			}
			cur.Status = StatusRenamed
			if pendingOldPath != "" {
				cur.OldPath = pendingOldPath
			}
		case strings.HasPrefix(line, "--- "):
			p := strings.TrimPrefix(line, "--- ")
			if p == "/dev/null" {
				if cur != nil {
					cur.Status = StatusAdded
				}
			} else if strings.HasPrefix(p, "a/") {
				pendingOldPath = unquoteGitPath(strings.TrimPrefix(p, "a/"))
			}
		case strings.HasPrefix(line, "+++ "):
			p := strings.TrimPrefix(line, "+++ ")
			if p == "/dev/null" {
				if cur != nil {
					cur.Status = StatusDeleted
				}
				continue
			}
			if strings.HasPrefix(p, "b/") {
				newPath := unquoteGitPath(strings.TrimPrefix(p, "b/"))
				if cur == nil {
					cur = ensureFile(files, newPath)
				} else if cur.Path != newPath {
					delete(files, cur.Path)
					cur.Path = newPath
					files[newPath] = cur
				}
				if pendingOldPath != "" && pendingOldPath != newPath {
					cur.OldPath = pendingOldPath
				}
			}
		case strings.HasPrefix(line, "@@ "):
			flushHunk()
			if cur == nil {
				continue
			}
			m := hunkHeaderRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			oldStart, _ := strconv.Atoi(m[1])
			oldCount := 1
			if m[2] != "" {
				oldCount, _ = strconv.Atoi(m[2])
			}
			newStart, _ := strconv.Atoi(m[3])
			newCount := 1
			if m[4] != "" {
				newCount, _ = strconv.Atoi(m[4])
			}
			curHunk = &Hunk{
				OldStart: oldStart,
				OldCount: oldCount,
				NewStart: newStart,
				NewCount: newCount,
			}
			oldLine = oldStart
			newLine = newStart
		case curHunk != nil && strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++"):
			cur.AddedLines[newLine] = true
			curHunk.AddedLines = append(curHunk.AddedLines, newLine)
			newLine++
		case curHunk != nil && strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---"):
			cur.DeletedLines[oldLine] = true
			curHunk.DeletedLines = append(curHunk.DeletedLines, oldLine)
			oldLine++
		case curHunk != nil && strings.HasPrefix(line, " "):
			oldLine++
			newLine++
		}
	}
	flushHunk()
}

func ensureFile(files map[string]*FileDiff, rel string) *FileDiff {
	rel = filepath.ToSlash(rel)
	if fd, ok := files[rel]; ok {
		return fd
	}
	fd := &FileDiff{
		Path:         rel,
		Status:       StatusModified,
		AddedLines:   make(map[int]bool),
		DeletedLines: make(map[int]bool),
	}
	files[rel] = fd
	return fd
}

func splitDiffGitPaths(rest string) (string, string, bool) {
	// Standard form: a/foo/bar b/foo/bar
	idx := strings.Index(rest, " b/")
	if idx < 0 || !strings.HasPrefix(rest, "a/") {
		return "", "", false
	}
	a := unquoteGitPath(strings.TrimPrefix(rest[:idx], "a/"))
	b := unquoteGitPath(strings.TrimPrefix(rest[idx+1:], "b/"))
	return a, b, true
}

func unquoteGitPath(p string) string {
	p = strings.TrimSpace(p)
	if len(p) >= 2 && p[0] == '"' && p[len(p)-1] == '"' {
		if u, err := strconv.Unquote(p); err == nil {
			p = u
		}
	}
	return filepath.ToSlash(p)
}

func inferMode(repoRoot, baseRef, headRef string) model.Mode {
	if baseRef != "" && headRef != "" {
		msg, err := gitOutput(repoRoot, "log", "--format=%s", baseRef+".."+headRef)
		if err == nil {
			if m := classifyText(msg); m != "" {
				return m
			}
		}
	}
	branch, err := gitOutput(repoRoot, "rev-parse", "--abbrev-ref", "HEAD")
	if err == nil {
		if m := classifyBranch(strings.TrimSpace(branch)); m != "" {
			return m
		}
	}
	return model.ModeFeat
}

var (
	fixMsgRe      = regexp.MustCompile(`(?i)(^|\n)\s*(fix|bugfix|hotfix)(\([^)]*\))?[:\s]`)
	refactorMsgRe = regexp.MustCompile(`(?i)(^|\n)\s*refactor(\([^)]*\))?[:\s]`)
)

func classifyText(msg string) model.Mode {
	if fixMsgRe.MatchString(msg) {
		return model.ModeFix
	}
	if refactorMsgRe.MatchString(msg) {
		return model.ModeRefactor
	}
	return ""
}

func classifyBranch(branch string) model.Mode {
	low := strings.ToLower(branch)
	if strings.HasPrefix(low, "fix/") || strings.HasPrefix(low, "fix-") ||
		strings.HasPrefix(low, "bugfix/") || strings.HasPrefix(low, "hotfix/") {
		return model.ModeFix
	}
	if strings.HasPrefix(low, "refactor/") || strings.HasPrefix(low, "refactor-") {
		return model.ModeRefactor
	}
	return ""
}

func gitOutput(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", errors.New(msg)
	}
	return stdout.String(), nil
}
