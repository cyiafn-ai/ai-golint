package main

import (
	"fmt"

	"example.com/card/internal/core"
)

func main() {
	u := core.User{ID: 1, Name: "a", Email: "a@b", Role: "admin"}
	c := &core.Counter{}
	c.Inc()
	c.Dec()
	s := &core.Sprawl{}
	s.SetA(1)
	s.SetB(2)
	s.SetC(3)
	s.SetD(4)
	s.SetE(5)
	fmt.Println(core.RunAll(u, c), s)
}
