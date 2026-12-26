package core

type User struct {
	ID    int
	Name  string
	Email string
	Role  string
}

type Counter struct {
	Count int
}

func (c *Counter) Inc() { c.Count++ }
func (c *Counter) Dec() { c.Count-- }

type Sprawl struct {
	a, b, c, d, e int
}

func (s *Sprawl) SetA(v int) { s.a = v }
func (s *Sprawl) SetB(v int) { s.b = v }
