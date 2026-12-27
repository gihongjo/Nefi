package main

import "testing"

func TestSmallCPUQuota(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  bool
	}{
		{"50000 100000\n", true}, {"25000 100000", true}, {"5000 10000", true},
		{"50001 100000", false}, {"100000 100000", false}, {"max 100000", false},
		{"", false}, {"-1 100000", false}, {"0 100000", false}, {"1 0", false},
		{"50000", false}, {"50000 100000 trailing", false},
	} {
		if smallCPUQuota(tc.input) != tc.want {
			t.Errorf("unexpected quota decision for %q", tc.input)
		}
	}
}
