package monitor

import (
	"testing"
	"time"
)

func TestGreeting(t *testing.T) {
	state := State{Saved: start}
	if got := Greeting(state, start.Add(time.Minute)); got != "Open problems: none, seen at 2027-01-10 12:00 UTC\n" {
		t.Errorf("%q", got)
	}
	state.Problems = []Problem{{Level: Critical, Text: "disk almost full", Next: "xraykeeper doctor <server>"}}
	if got := Greeting(state, start.Add(time.Minute)); got != "Open problems: 1, seen at 2027-01-10 12:00 UTC\n  - critical: disk almost full\n    Next: xraykeeper doctor <server>\n" {
		t.Errorf("%q", got)
	}
	for _, state := range []State{state, {}} {
		if got := Greeting(state, start.Add(time.Hour)); got != "The monitoring does not run.\n" {
			t.Errorf("%q", got)
		}
	}
}
