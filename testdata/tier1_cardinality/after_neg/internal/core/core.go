package core

import (
	"errors"
	"fmt"
	"sync"
)

type User struct {
	ID    int
	Name  string
	Email string
	Role  string
	Tag   string `json:"tag"`
}

type Counter struct {
	Count int
	mu    sync.Mutex
}

func (c *Counter) Inc() { c.Count++ }
func (c *Counter) Dec() { c.Count-- }

// Excluded check: nil-receiver guard MUST NOT be flagged.
func (c *Counter) safeCount() int {
	if c == nil {
		return 0
	}
	return c.Count
}

// Value builder returning modified receiver MUST NOT be flagged.
func (u User) withRole(r string) User {
	u.Role = r
	return u
}

type Sprawl struct {
	a, b, c, d, e int
}

func (s *Sprawl) SetA(v int) { s.a = v }
func (s *Sprawl) SetB(v int) { s.b = v }

// Multi-impl interface (2 concrete types) MUST NOT be flagged.
type formatter interface {
	format() string
}

type plainFmt struct{ text string }
type upperFmt struct{ text string }

func (p plainFmt) format() string { return p.text }
func (u upperFmt) format() string { return u.text }

var _ formatter = (*plainFmt)(nil)

// Helper called twice MUST NOT be flagged by single-use-helper.
func doubleVal(x int) int {
	return x * 2
}

// Real error sentinel that is actually returned MUST NOT be flagged.
var errNegative = errors.New("negative")

// gotaste:allow single-use-helper keeps error validation isolated from formatting logic
func checkedWork(x int) (int, error) {
	if x < 0 {
		return 0, errNegative
	}
	return doubleVal(x) + doubleVal(1), nil
}

// IIFE containing defer MUST NOT be flagged by algebraic-reducible.
// gotaste:allow single-use-helper demonstrates scoped lock helper with valid justification
func scopedLock(c *Counter) int {
	return func() int {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.Count
	}()
}

// UseAll keeps everything wired cleanly.
func UseAll(u User, c *Counter) string {
	u = u.withRole("ops")
	var f1 formatter = plainFmt{text: u.Name}
	var f2 formatter = upperFmt{text: u.Role}
	n, err := checkedWork(scopedLock(c) + c.safeCount())
	if err != nil {
		return err.Error()
	}
	return fmt.Sprintf("%s:%s:%d", f1.format(), f2.format(), n)
}
