package diff

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/cyiafn-ai/ai-golint/internal/model"
)

func TestParseUnifiedDiffAndCollect(t *testing.T) {
	dir := t.TempDir()
	runGit(t, dir, "init", "-b", "main")
	runGit(t, dir, "config", "user.email", "test@example.com")
	runGit(t, dir, "config", "user.name", "Test")

	writeFile(t, filepath.Join(dir, "a.go"), "package p\n\nfunc A() int {\n\treturn 1\n}\n")
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-m", "init")

	// Modify a.go and add untracked b.go.
	writeFile(t, filepath.Join(dir, "a.go"), "package p\n\nfunc A() int {\n\treturn 2\n}\n")
	writeFile(t, filepath.Join(dir, "b.go"), "package p\n\nfunc B() int { return 3 }\n")

	d, err := Collect(Options{Dir: dir, Base: "HEAD"})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	defer d.Close()

	if !d.Files["a.go"].AddedLines[4] {
		t.Fatalf("expected line 4 added in a.go, got %+v", d.Files["a.go"].AddedLines)
	}
	if d.Files["b.go"] == nil || d.Files["b.go"].Status != StatusAdded {
		t.Fatalf("expected untracked b.go as StatusAdded, got %+v", d.Files["b.go"])
	}
	before, err := d.BeforeFile("a.go")
	if err != nil || string(before) != "package p\n\nfunc A() int {\n\treturn 1\n}\n" {
		t.Fatalf("unexpected BeforeFile: %q err=%v", string(before), err)
	}

	// Commit with a fix message and test --commits range.
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-m", "fix: return 2 from A")

	d2, err := Collect(Options{Dir: dir, Commits: "HEAD~1..HEAD"})
	if err != nil {
		t.Fatalf("Collect range: %v", err)
	}
	defer d2.Close()

	if d2.ModeHint != model.ModeFix {
		t.Fatalf("expected ModeHint=fix, got %s", d2.ModeHint)
	}
	if len(d2.ChangedGoFiles()) != 2 {
		t.Fatalf("expected 2 changed go files, got %v", d2.ChangedGoFiles())
	}
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, string(out))
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
