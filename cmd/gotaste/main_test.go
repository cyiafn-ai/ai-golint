package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIEndToEndExitCodes(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "go.mod"), "module example.com/cli\n\ngo 1.24\n")
	mustWrite(t, filepath.Join(dir, "app.go"), "package app\n\nfunc Hello() string { return \"hi\" }\n")
	runGit(t, dir, "init", "-b", "main")
	runGit(t, dir, "config", "user.email", "test@example.com")
	runGit(t, dir, "config", "user.name", "Test")
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-m", "init")

	// Clean working tree -> exit 0.
	var out, errBuf bytes.Buffer
	if code := run([]string{"--tier=fast", dir}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 on clean repo, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}

	// Introduce an ERROR finding -> exit 1.
	mustWrite(t, filepath.Join(dir, "app.go"), `package app

import "context"

func Hello(ctx context.Context) context.Context {
	return context.Background()
}
`)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--tier=fast", "--format=agent", dir}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on ERROR finding, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "broken-context-chain") {
		t.Fatalf("expected broken-context-chain in output:\n%s", out.String())
	}

	// Invalid flag value -> exit 2.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--tier=bogus", dir}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on invalid flag, got %d", code)
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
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
