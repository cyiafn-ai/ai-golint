package df

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"sync"
)

type Config struct {
	Name string
	Port int
}

func BaseWork() int {
	return 1
}

// Rule 13: dead-or-readonly-copy (ERROR: clone fresh local before return; CHALLENGE: readonly clone; CHALLENGE: deleteFunc(clone)).
func DeadCloneLocal() []int {
	out := make([]int, 0, 4)
	out = append(out, 1, 2, 3)
	return slices.Clone(out)
}

func ReadonlyClone(in []int) int {
	cp := slices.Clone(in)
	total := 0
	for _, v := range cp {
		total += v
	}
	return total
}

func OverwriteClone(items []int) []int {
	items = slices.DeleteFunc(slices.Clone(items), func(v int) bool { return v < 0 })
	return items
}

// Rule 14: redundant-guard-or-roundtrip (nil+range, dup clamp, zero-init field guard, Sorted(Values), json roundtrip, len(string(rs)), []rune(s)[0], string([]byte(s))).
func RedundantChecks(s []int, n int, name string, rs []rune, txt string, c Config) (int, rune, string, Config, error) {
	sum := 0
	if s != nil {
		for _, v := range s {
			sum += v
		}
	}
	if n < 0 {
		n = 0
	}
	if n < 0 {
		n = 0
	}
	dst := Config{}
	if name != "" {
		dst.Name = name
	}
	sorted := slices.Sorted(slices.Values(s))
	sum += len(sorted) + len(string(rs[:1])) + n
	first := []rune(txt)[0]
	dupStr := string([]byte(txt))

	raw, err := json.Marshal(c)
	if err != nil {
		return 0, 0, "", dst, err
	}
	var out Config
	if err := json.Unmarshal(raw, &out); err != nil {
		return 0, 0, "", dst, err
	}
	return sum, first, dupStr, out, nil
}

// Rule 15: lock-held-blocking (mutex held across helper reaching os.ReadFile).
type Store struct {
	mu   sync.Mutex
	path string
}

func (s *Store) readDisk() ([]byte, error) {
	return os.ReadFile(s.path)
}

func (s *Store) LoadLocked() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readDisk()
}

// Rule 16: broken-context-chain.
func BrokenCtx(ctx context.Context) context.Context {
	return context.Background()
}

// Rule 17: asymmetric-error-handling (checked vs discarded, _ = param, defer func(){_ = f.Close()}(), bare //nolint, mismatched #nosec G204).
func saveData(v int) error {
	if v < 0 {
		return errors.New("bad")
	}
	return nil
}

func AsymmetricErrors(unused int, rc io.ReadCloser) error {
	_ = unused
	defer func() { _ = rc.Close() }() //nolint
	// #nosec G204 -- bogus subprocess suppression
	if err := saveData(1); err != nil {
		return err
	}
	_ = saveData(2)
	return nil
}
