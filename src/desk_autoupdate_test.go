package main

import "testing"

func TestExeVersion(t *testing.T) {
	if v := exeVersion([]byte("x MCPWINVER=\x00 y MCPWINVER=0.3.3; z")); v != "0.3.3" {
		t.Error(v)
	}
	if v := exeVersion([]byte("an old build")); v != "" {
		t.Error(v)
	}
	for _, c := range []struct {
		a, b string
		want bool
	}{{"0.3.2", "0.3.3", true}, {"0.2.9", "0.3.0", true}, {"0.3.10", "0.3.9", false}, {"0.3.3", "0.3.3", false}, {"0.3.3", "", false}, {"", "0.3.3", false}} {
		if olderVer(c.a, c.b) != c.want {
			t.Error(c)
		}
	}
}
