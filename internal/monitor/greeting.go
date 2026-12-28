package monitor

import (
	"fmt"
	"strings"
	"time"
)

// Silent is how long the service can write nothing before it counts as stopped.
const Silent = 5 * time.Minute

// Greeting is what somebody reads after a login on the server.
func Greeting(state State, now time.Time) string {
	if age := now.Sub(state.Saved); age > Silent || age < -Silent {
		return "The monitoring does not run.\n"
	}
	if len(state.Problems) == 0 {
		return "Open problems: none, seen at " + clock(state.Saved) + "\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Open problems: %d, seen at %s\n", len(state.Problems), clock(state.Saved))
	for _, p := range state.Problems {
		fmt.Fprintf(&b, "  - %s: %s\n", p.Level, p.Text)
		if p.Next != "" {
			fmt.Fprintf(&b, "    Next: %s\n", p.Next)
		}
	}
	return b.String()
}
