package alpha

import (
	"fmt"

	"strings"
)

type SharedMove struct {
	ID string
}

type ExtraFixStruct struct {
	Name string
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

func Duplicated(val string) string {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return "none"
	}
	res := strings.ToUpper(trimmed)
	if len(res) > 10 {
		res = res[:10]
	}
	return fmt.Sprintf("beta:%s", res)
}

// Rewritten comment on completely untouched function.
func Untouched(x int) int {
	return x + 1
}
