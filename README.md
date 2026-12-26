# `gotaste` — Deterministic, Diff-Scoped Go Analyzer for AI Coding-Agent Loops

`gotaste` is a fast, standalone Go CLI that deterministically detects AI-generated Go code smells — over-abstraction, dead/test-only production code, unnecessary defensive copies and guards, lock-held blocking I/O, diff bloat, and test theater — using compiler theory (`go/types`, `go/ssa`, RTA callgraphs), graph theory (`git diff` + import graphs), and behavioral oracles (`go test -overlay -race`, diff-scoped mutation testing, `-gcflags="-m"`).

It is designed specifically to sit inside AI coding-agent feedback loops, pre-commit hooks, and CI gates without punishing legacy code or pushing agents into Goodharted compliance.

## Philosophy

1. **Generalized invariants over whack-a-mole regexes:** Every check is rooted in AST/type/SSA/RTA dataflow, import-graph structure, or behavioral execution (`go test -overlay -race`).
2. **Diff-scoped by default:** Analyzes only newly added/modified declarations, hunks, and tests relative to `--base <git-ref>` or `--commits <range>`. Untouched legacy code is never flagged.
3. **Zero reliance on repo `HEAD` statistics:** Never learns percentile thresholds from `HEAD` (which may already contain AI slop). Go idioms are anchored strictly to `go.mod`'s Go version via Go's official `modernize` suite.
4. **Anti-Goodhart design:** Explicitly excludes noisy stylistic rules (`wrapcheck`, strict `funlen`, raw comment-density limits, nil-receiver bans, raw coverage % targets) that drive agents to shatter structs into micro-files or spam `//nolint`.
5. **Challenge Gate (`ERROR` vs `CHALLENGE`):**
   - `ERROR` (hard fail, non-suppressible): provably dead, broken, racy, or algebraically redundant code.
   - `CHALLENGE` (justify-or-delete): gray-area constructs that fail unless removed **or** justified inline with `// gotaste:allow <rule-id> <concrete reason>`.

## Install & Quickstart

```bash
go install ./cmd/gotaste
```

Or build locally:

```bash
go build -o gotaste ./cmd/gotaste
```

Run against uncommitted working-tree changes against `HEAD`:

```bash
gotaste                           # Tier 1 (--tier=fast, --format=agent)
gotaste --tier=verify             # Tier 1 + race/shuffle/coverage/import-delta/modernize
gotaste --tier=deep               # Tier 1 + 2 + overlay mutation/shrink-probing/escape
gotaste --mode=fix --staged       # Strict bugfix locality checks on staged changes
gotaste --commits=main..HEAD      # Validate a commit range in CI
gotaste --tier=verify --binary-pkg=./cmd/myapp
```

### Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--base <ref>` | `HEAD` | Git base ref (or `A..B` range) for diff scoping |
| `--commits <range>` | `""` | Commit range (`A..B`, `A...B`, or single SHA) for CI/history validation |
| `--staged` | `false` | Analyze staged changes against `--base` |
| `--mode <auto\|fix\|feat\|refactor>` | `auto` | Controls diff-locality strictness (`auto` infers `fix`/`refactor` from commit message or branch name, defaulting to `feat`) |
| `--tier <fast\|verify\|deep\|all>` | `fast` | Execution tier (`all` aliases `deep`) |
| `--format <agent\|text\|json>` | `agent` | Output format (`agent` emits compact one-line LLM-actionable feedback) |
| `--binary-pkg <pkg>` | `""` | Optional `main` package to measure stripped binary-size delta in `verify` tier |
| `--disable <rule,...>` | `""` | Comma-separated rule IDs to disable |
| `--config <path>` | `""` | Minimal YAML or JSON config file (`disable`, `plugin_packages`, `max_test_ms`, `max_mutants`, `binary_pkg`) |

**Exit codes:** `0` = clean, `1` = unresolved `ERROR` or `CHALLENGE` finding(s), `2` = usage, git, or build error.

### Inline Justification (`// gotaste:allow`)

Gray-area `CHALLENGE` findings can be resolved either by simplifying the code or by adding an inline justification directly above the declaration/statement or as a trailing comment:

```go
// gotaste:allow single-use-helper isolates lock acquisition scope cleanly
func readLocked(s *Store) int { ... }
```

- A bare `// gotaste:allow <rule-id>` or a reason shorter than 3 words is rejected as an `ERROR` (`invalid-allow`).
- `ERROR` rules cannot be suppressed; attempting to allow an `ERROR` rule leaves the finding active and emits an `invalid-allow` `ERROR`.

## Rule Reference

### Tier 1 — Fast Static & Diff-Graph (`--tier=fast`)

| # | Rule ID | Severity | What It Detects |
| --- | --- | --- | --- |
| 1 | `disconnected-diff-scope` | `CHALLENGE` (`fix`) | Modified packages form `> 1` weakly connected component in the module's import reachability graph |
| 2 | `zero-semantic-hunk` | `ERROR` (`fix`) / `CHALLENGE` (`feat`) | Comment-only hunks on untouched declarations alongside code edits, or fractured stdlib `import` blocks |
| 3 | `fix-scope-creep` | `CHALLENGE` (`fix`) | Non-code churn (`.md`, `AGENTS.md`, `CLAUDE.md`, `go.mod`), new prod `.go` files or structs/interfaces (excluding pure moves), or extra `*_test.go` files in a bugfix |
| 4 | `ast-subtree-clone` | `CHALLENGE` | Alpha-renamed normalized AST subtree clones (`>= 25` AST nodes, `>= 4` statements) in the enclosing package (excluding mutually exclusive build tags) |
| 5 | `zero-ref-symbol` | `ERROR` | Newly added struct field, unexported func/type/var, or `With*` option with 0 production references |
| 6 | `unreachable-from-main` / `internal-overexport` | `ERROR` / `CHALLENGE` | RTA dead/test-only production functions unreachable from `main` (when `main` packages load cleanly); exported symbols in `internal/` with 0 external callers |
| 7 | `single-impl-interface` | `CHALLENGE` / `ERROR` | Newly added interface with `<= 1` concrete non-test implementation (`CHALLENGE`), or passing the exact same identifier to `>= 2` distinct interface parameters (`ERROR`) |
| 8 | `single-use-helper` | `CHALLENGE` | Newly added unexported helper (`<= 15` LOC, non-recursive, not passed as func value, not build-tagged) with 1 production call site |
| 9 | `algebraic-reducible` | `ERROR` | Non-`go`/non-`defer` IIFEs (without `defer`/`recover`), zero-arg closure factories capturing 0 vars, trivial eta-wrappers, identity functions, 1-line getters on exported fields |
| 10 | `singleton-return` | `ERROR` | Non-interface function whose return slot (notably `error`) always evaluates to a single constant across all paths, `errgroup.Go` closures always returning `nil`, and unreturned sentinel errors |
| 11 | `isomorphic-struct-copy` | `CHALLENGE` | Newly added struct sharing `>= 70%` identical `(fieldName, underlyingType)` fields with an existing struct paired with a field-copying function |
| 12 | `structural-hygiene` | `ERROR` / `CHALLENGE` | `var _ I = fnCall()`, tautological `var _ I = (*T)(nil)` on embedded `I`, empty `go func() { <-ch }()`, dead value-receiver mutation (`ERROR`); mixed receivers (`>= 2` each), `>= 5` `Set*` mutators across `>= 3` files, `>= 3` consecutive same-type params (`CHALLENGE`) |
| 13 | `dead-or-readonly-copy` | `ERROR` / `CHALLENGE` | SSA detection of `slices.Clone`/`maps.Clone`/`bytes.Clone`/`copy`/`append([]T(nil), s...)` on freshly owned locals with no live use (`ERROR`) or local copies where neither copy nor source is mutated (`CHALLENGE`) |
| 14 | `redundant-guard-or-roundtrip` | `ERROR` | Redundant `if x != nil { for range x }` on slices/maps, duplicate bounds clamps, zero-init field guards, `slices.Sorted(slices.Values(s))`, `json.Marshal` -> `json.Unmarshal`, `len(string(rs))`, `[]rune(s)[0]`, `string([]byte(s))` |
| 15 | `lock-held-blocking` | `ERROR` | SSA dataflow + intra-module callgraph paths holding `sync.Mutex`/`sync.RWMutex` into blocking I/O or waits (`os.*`, `net.*`, `net/http.*`, `database/sql.*`, `os/exec.*`, `filepath.WalkDir`, `WaitGroup.Wait`, `time.Sleep`) |
| 16 | `broken-context-chain` | `ERROR` | Calling `context.Background()` or `context.TODO()` inside a function that already has a `context.Context` parameter |
| 17 | `asymmetric-error-handling` | `ERROR` / `CHALLENGE` | `_ = localParam` and `defer func() { _ = x.Close() }()` (`ERROR`); inconsistent `_ = F()` vs checked `F()` in same package, bare `//nolint`, and unexplained/mismatched `#nosec` (`CHALLENGE`) |

### Tier 2 — Runtime, Coverage & Dependency Gates (`--tier=verify`)

| # | Rule ID | Severity | What It Detects |
| --- | --- | --- | --- |
| 18 | `test-runtime-hygiene` | `ERROR` / `CHALLENGE` | Runs `go test -race -shuffle=on -count=3 -coverprofile -json` on affected packages (`ERROR` on race/flake/failure); flags newly added tests taking `> 200ms` or calling `time.Sleep` (`CHALLENGE`) |
| 19 | `diff-uncovered-branch` | `CHALLENGE` | Intersects `-coverprofile` with newly added production branches (`if`, `else`, `switch`/`select` cases, `recover()`) having 0 hits |
| 20 | `whitebox-test-coupling` | `CHALLENGE` | Newly added tests that only inspect/mutate unexported fields (constructor field-echo tests), or `*_test.go` importing `go/ast`/`go/parser`/`go/types` in non-analyzer repos |
| 21 | `dependency-and-binary-delta` | `CHALLENGE` | New cross-package edges between previously independent internal packages, increased max internal import depth, new external `go.mod` direct requires, and `--binary-pkg` stripped binary jumps `> 5%` or `> 500KB` |
| 22 | `go-modernize` | `CHALLENGE` | Runs Go's official `golang.org/x/tools/go/analysis/passes/modernize` suite anchored to `go.mod`'s Go version, strictly on diff lines |

### Tier 3 — Deep Behavioral Oracles (`--tier=deep`)

All Tier 3 probes use `go test -overlay=<tmp.json>` in bounded parallel worker pools so the user's working tree is **never modified**.

| # | Rule ID | Severity | What It Detects |
| --- | --- | --- | --- |
| 23 | `diff-mutation-theater` | `CHALLENGE` | Generates focused AST mutants strictly on diff lines (capped at 40) and runs newly added `Test*` functions via `-overlay`; flags tests killing `0` mutants or strictly subsumed by another test in the diff |
| 24 | `shrink-probe-unproven` | `CHALLENGE` | Simplifies newly added `slices.Clone`/`maps.Clone`/`bytes.Clone`/`append([]T(nil), x...)`/`strings.TrimSpace`/`make([]T,0,cap)`/`recover()`/guard `if` via `-overlay` and runs `go test -race`; challenges constructs whose removal still passes all tests |
| 25 | `loop-heap-escape` | `CHALLENGE` | Parses `go build -gcflags="-m"` escape diagnostics intersecting newly added lines inside `for`/`range` loops or sort comparators (`slices.SortFunc`, `sort.Slice`, etc.) |

### Explicitly Excluded Checks

- No nil-receiver bans (`if r == nil` is idiomatic in Go systems code)
- No raw comment-to-code percentage thresholds
- No strict `funlen` or tiny-function bans
- No `wrapcheck` enforcement
- No `HEAD`-derived statistical baselines

## Empirical Precision & Recall Calibration

Calibrated on historical non-merge Go commits across **28 real-world repositories**:
- **Clean Human Go baseline (pre-Nov 2022):** 12 repositories (`age`, `bbolt`, `bubbletea`, `caddy`, `cli`, `cobra`, `fzf`, `nats-server`, `prometheus`, `raft`, `restic`, `tailscale`), **112/112 commits** evaluated cleanly.
- **2026 AI-generated Go corpus:** 16 repositories (`vibebot`, `keelgate`, `onedrive-go`, `go-product-search`, `krouter`, `gh-manager`, `git-kura`, `skaldi`, `Nook`, `vibecockpit`, `Filebrowser`, `pr-autolabeler`, `sops-tui`, `advp`, `claude-code-tiny-vm`, `claude-code-go`), **74 commits** evaluated cleanly under Go 1.26 (46 commits from `go 1.27`-only modules skipped as build-incompatible with Go 1.26).

### Tier 1 (`--tier=fast`) Summary

| Metric | Pre-2022 Human (112 commits) | 2026 AI (74 commits) | AI / Human Ratio |
| --- | --- | --- | --- |
| **Hard `ERROR` commit rate** | **1.8%** (2 / 112) | **36.5%** (27 / 74) | **20.4×** |
| **`CHALLENGE` commit rate** | 19.6% (22 / 112) | 63.5% (47 / 74) | 3.2× |
| **Mean findings per commit** | 0.52 (58 total) | 6.55 (485 total) | **12.6×** |
| **Median latency** | 2.2s | 2.1s | — |

*(11 of 12 human repositories had **0.0%** `ERROR` findings; the 2 human `ERROR` commits were both in `prometheus/tsdb` compaction mutex paths and a genuinely tautological `var _ chunkenc.Chunk = &boundedChunk{}` embedding check.)*

### Tier 1 Per-Rule Breakdown

| Rule | Severity | Human Commits (n=112) | Human Hits | AI Commits (n=74) | AI Hits |
| --- | --- | --- | --- | --- | --- |
| `zero-ref-symbol` | `ERROR` | 0.0% (0) | 0 | 12.2% (9) | 15 |
| `unreachable-from-main` | `ERROR` | 0.0% (0) | 0 | 10.8% (8) | 40 |
| `zero-semantic-hunk` | `ERROR` | 0.0% (0) | 0 | 6.8% (5) | 18 |
| `algebraic-reducible` | `ERROR` | 0.0% (0) | 0 | 6.8% (5) | 8 |
| `asymmetric-error-handling` | `ERROR` | 0.0% (0) | 0 | 6.8% (5) | 8 |
| `singleton-return` | `ERROR` | 0.0% (0) | 0 | 6.8% (5) | 6 |
| `redundant-guard-or-roundtrip` | `ERROR` | 0.0% (0) | 0 | 2.7% (2) | 2 |
| `structural-hygiene` | `ERROR` | 0.9% (1) | 2 | 1.4% (1) | 4 |
| `lock-held-blocking` | `ERROR` | 1.8% (2) | 6 | 4.1% (3) | 3 |
| `internal-overexport` | `CHALLENGE` | 0.9% (1) | 1 | 31.1% (23) | 93 |
| `structural-hygiene` | `CHALLENGE` | 2.7% (3) | 3 | 21.6% (16) | 20 |
| `zero-semantic-hunk` | `CHALLENGE` | 2.7% (3) | 10 | 17.6% (13) | 41 |
| `fix-scope-creep` | `CHALLENGE` | 1.8% (2) | 2 | 9.5% (7) | 78 |
| `ast-subtree-clone` | `CHALLENGE` | 3.6% (4) | 8 | 12.2% (9) | 20 |
| `single-use-helper` | `CHALLENGE` | 11.6% (13) | 17 | 33.8% (25) | 113 |
| `asymmetric-error-handling` | `CHALLENGE` | 2.7% (3) | 6 | 6.8% (5) | 8 |
| `single-impl-interface` | `CHALLENGE` | 2.7% (3) | 3 | 4.1% (3) | 3 |
| `dead-or-readonly-copy` | `CHALLENGE` | 0.0% (0) | 0 | 2.7% (2) | 2 |
| `isomorphic-struct-copy` | `CHALLENGE` | 0.0% (0) | 0 | 1.4% (1) | 2 |
| `disconnected-diff-scope` | `CHALLENGE` | 0.0% (0) | 0 | 1.4% (1) | 1 |

### Tier 2 (`--tier=verify`, Tier-2 Rules Only) Calibration

Measured across 34 fast-testing commits (16 human across `age`, `bubbletea`, `cli`, `cobra`, `fzf`, `restic`; 18 AI across `vibecockpit`, `pr-autolabeler`, `advp`, `gh-manager`, `Nook`, `claude-code-go`):

| Rule | Severity | Human Commits (n=16) | Human Hits | AI Commits (n=18) | AI Hits |
| --- | --- | --- | --- | --- | --- |
| `test-runtime-hygiene` | `ERROR` | **0.0%** (0) | 0 | **11.1%** (2) | 4 |
| `test-runtime-hygiene` | `CHALLENGE` | **0.0%** (0) | 0 | **11.1%** (2) | 7 |
| `go-modernize` | `CHALLENGE` | 6.2% (1) | 3 | **33.3%** (6) | 14 |
| `dependency-and-binary-delta` | `CHALLENGE` | 6.2% (1) | 1 | **11.1%** (2) | 2 |
| `diff-uncovered-branch` | `CHALLENGE` | 43.8% (7) | 124 (7.8/commit) | **66.7%** (12) | 1080 (60.0/commit) |

## Drop-In Agent & CI Hook Configurations

### Claude Code (`.claude/settings.json`)

Run Tier 1 (`fast`) after every file edit and Tier 2 (`verify`) before stopping:

```json
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Edit|Write",
        "hooks": [
          {
            "type": "command",
            "command": "gotaste --tier=fast --format=agent"
          }
        ]
      }
    ],
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "gotaste --tier=verify --format=agent"
          }
        ]
      }
    ]
  }
}
```

### Codex / `AGENTS.md` Loop Instruction

```markdown
## Go Quality Gate
- After editing Go files, run `gotaste --tier=fast --format=agent` and resolve all findings.
- Before finalizing a task, run `gotaste --tier=verify --format=agent` (and `--tier=deep` before opening a PR).
- Resolve `CHALLENGE` items by simplifying the code or justifying inline with `// gotaste:allow <rule-id> <concrete reason>`.
```

### Git `pre-commit` Hook (`.git/hooks/pre-commit`)

```sh
#!/bin/sh
set -e
gotaste --staged --tier=verify --format=text
```

### GitHub Actions (`.github/workflows/gotaste.yml`)

```yaml
name: gotaste
on: [pull_request]
jobs:
  analyze:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod
      - run: go install github.com/cyiafn-ai/ai-golint/cmd/gotaste@latest
      - run: gotaste --commits "${{ github.event.pull_request.base.sha }}..${{ github.sha }}" --tier=deep --format=text
```

## Configuration Example (`.gotaste.yaml`)

```yaml
disable:
  - single-use-helper
plugin_packages:
  - pkg/plugin
max_test_ms: 250
max_mutants: 40
binary_pkg: ./cmd/myapp
```
