package gamma

import "example.com/loc/alpha"

func Wrap(s string) string {
	return "wrapped:" + alpha.Existing(s)
}
