package alpha

import (
	"fmt"
	"strings"
)

// Comment inside semantically changed function is allowed.
func Existing(in string) string {
	s := strings.TrimSpace(in)
	if s == "" {
		return "empty-fixed"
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
