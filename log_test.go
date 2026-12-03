package main

import "testing"

func TestDebugMode(t *testing.T) {
	for value, want := range map[string]bool{
		"": false, "0": false, "false": false, "no": false, "off": false,
		"1": true, "true": true, "yes": true, "on": true, "verbose": true,
	} {
		t.Setenv("DEBUG_MODE", value)
		if got := debugMode(); got != want {
			t.Errorf("DEBUG_MODE=%q: got %v, want %v", value, got, want)
		}
	}
}
