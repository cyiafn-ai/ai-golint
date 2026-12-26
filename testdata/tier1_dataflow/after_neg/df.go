package df

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"sync"
	"unicode/utf8"
)

type Config struct {
	Name string
	Port int
}

func BaseWork() int {
	return 1
}

// Cloning a caller-provided slice before sorting it in place MUST NOT be flagged.
func SafeSortedCopy(in []int) []int {
	cp := slices.Clone(in)
	slices.Sort(cp)
	return cp
}

// Nil guard on a channel before for-range MUST NOT be flagged (nil channel blocks forever).
func SafeChanRange(ch <-chan int) int {
	sum := 0
	if ch != nil {
		for v := range ch {
			sum += v
		}
	}
	return sum
}

// Idiomatic UTF-8 decoding MUST NOT be flagged.
func FirstRune(s string) rune {
	r, _ := utf8.DecodeRuneInString(s)
	return r
}

// Unlocking mutex BEFORE blocking I/O MUST NOT be flagged.
type Store struct {
	mu   sync.Mutex
	path string
}

func (s *Store) LoadUnlocked() ([]byte, error) {
	s.mu.Lock()
	p := s.path
	s.mu.Unlock()
	return os.ReadFile(p)
}

type traceKey struct{}

// Detached context using context.WithoutCancel MUST NOT be flagged.
func DetachedCtx(ctx context.Context) context.Context {
	detached := context.WithoutCancel(ctx)
	return context.WithValue(detached, traceKey{}, 1)
}

// Consistent error handling and direct defer rc.Close() MUST NOT be flagged.
func saveData(v int) error {
	if v < 0 {
		return errors.New("bad")
	}
	return nil
}

func ConsistentErrors(rc io.ReadCloser) error {
	defer rc.Close()
	if err := saveData(1); err != nil {
		return err
	}
	if err := saveData(2); err != nil {
		return err
	}
	return nil
}
