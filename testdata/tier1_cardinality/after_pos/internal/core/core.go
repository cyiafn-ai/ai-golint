package core

import (
	"errors"
	"fmt"

	"example.com/card/internal/errgroup"
)

type User struct {
	ID      int
	Name    string
	Email   string
	Role    string
	deadFld int
}

type Counter struct {
	Count int
}

func (c *Counter) Inc()    { c.Count++ }
func (c *Counter) Dec()    { c.Count-- }
func (c Counter) ValA() int { return c.Count + 1 }
func (c Counter) ValB() int {
	c.Count = 99
	return 1
}

type Sprawl struct {
	a, b, c, d, e int
}

func (s *Sprawl) SetA(v int) { s.a = v }
func (s *Sprawl) SetB(v int) { s.b = v }

// Rule 5: zero-ref-symbol (unexported func, type, var, With* option).
func deadHelper() int { return 1 }

type deadType struct{ x int }

var deadVar = 7

func WithUnusedOption(v int) func(*Counter) {
	return func(c *Counter) { c.Count = v }
}

// Rule 6: unreachable-from-main & internal-overexport.
func DeadForTest() int { return 123 }

func OverExportedInternal(x int) int { return x + 1 }

// Rule 7: single-impl-interface (CHALLENGE) + duplicate arg to distinct iface params (ERROR).
type OneImpl interface {
	Do() string
}

type ReaderA interface{ ReadA() string }
type ReaderB interface{ ReadB() string }

type ConcreteImpl struct{}

func (ConcreteImpl) Do() string    { return "ok" }
func (ConcreteImpl) ReadA() string { return "a" }
func (ConcreteImpl) ReadB() string { return "b" }

func consumeSplit(a ReaderA, b ReaderB) string {
	return a.ReadA() + b.ReadB()
}

// Rule 8: single-use-helper.
func tinyOnce(x int) int {
	return x*2 + 1
}

// Rule 9: algebraic-reducible (IIFE, zero-arg closure factory, eta-wrapper, identity, exported field getter).
func makeZeroFactory() func(int) int {
	return func(x int) int { return x + 1 }
}

func etaTarget(a int, b string) string {
	return fmt.Sprintf("%d:%s", a, b)
}

func etaWrap(a int, b string) string {
	return etaTarget(a, b)
}

func identityInt(x int) int {
	return x
}

func (u User) GetName() string {
	return u.Name
}

// Rule 10: singleton-return (always-nil error, errgroup.Go always nil, unreturned sentinel).
var errNeverReturned = errors.New("never returned")

func alwaysNilErr(x int) (int, error) {
	if x > 0 {
		return x + 1, nil
	}
	return 0, nil
}

// Rule 11: isomorphic-struct-copy.
type UserDTO struct {
	ID    int
	Name  string
	Email string
	Role  string
}

func ToUserDTO(u User) UserDTO {
	return UserDTO{
		ID:    u.ID,
		Name:  u.Name,
		Email: u.Email,
		Role:  u.Role,
	}
}

// Rule 12: structural-hygiene (var _ I = fn(), tautological embed, empty <-ch, 3 same-type params).
func newConcrete() OneImpl { return ConcreteImpl{} }

var _ OneImpl = newConcrete()

type EmbedsOne struct {
	OneImpl
}

var _ OneImpl = (*EmbedsOne)(nil)

func ThreeSameParams(a, b, c string) string {
	return a + b + c
}

// Entry keeps active code reachable from main while leaving dead symbols unreachable.
func RunAll(u User, c *Counter) string {
	_ = OverExportedInternal(1)
	ci := ConcreteImpl{}
	s := consumeSplit(ci, ci)
	v := tinyOnce(2)
	fn := makeZeroFactory()
	v += fn(v)
	s += etaWrap(v, u.GetName())
	v = identityInt(v)
	_, _ = alwaysNilErr(v)
	dto := ToUserDTO(u)
	ch := make(chan struct{})
	go func() { <-ch }()
	close(ch)
	var g errgroup.Group
	g.Go(func() error {
		fmt.Sprint(dto.Name)
		return nil
	})
	res := func() string {
		return ThreeSameParams(u.Name, u.Email, u.Role)
	}()
	c.ValA()
	c.ValB()
	return s + res + fmt.Sprint(errNeverReturned == nil)
}
