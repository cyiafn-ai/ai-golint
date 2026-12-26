package alpha

import "testing"

func TestExisting(t *testing.T) {
	if Existing("hi") != "alpha:HI" {
		t.Fatal("bad")
	}
}
