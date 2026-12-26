package alpha

import (
	"fmt"
	"strings"
)

type SharedMove struct {
	ID string
}

func Existing(in string) string {
	s := strings.TrimSpace(in)
	if s == "" {
		return "empty"
	}
	out := strings.ToUpper(s)
	if len(out) > 10 {
		out = out[:10]
	}
	return fmt.Sprintf("alpha:%s", out)
}

func Untouched(x int) int {
	return x + 1
}
