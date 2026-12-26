package alpha

import "testing"

func TestRegressionExtra(t *testing.T) {
	if Duplicated("a") == "" {
		t.Fatal("empty")
	}
}
