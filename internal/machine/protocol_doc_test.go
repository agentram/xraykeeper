package machine

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// docs/machine.md is the contract for other programs: it has every method, capability and refusal.
func TestProtocolIsDescribed(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "machine.md"))
	if err != nil {
		t.Fatal(err)
	}
	guide := string(raw)
	named := map[string]bool{}
	for _, file := range []string{"server.go", "control.go", "desk.go"} {
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range regexp.MustCompile(`"([a-z]+(?:\.[a-z]+)+)"`).FindAllStringSubmatch(string(source), -1) {
			named[name[1]] = true
		}
	}
	if len(named) < 35 {
		t.Fatalf("found only %d names in the source", len(named))
	}
	for name := range named {
		if !strings.Contains(guide, "`"+name+"`") {
			t.Errorf("docs/machine.md does not have %s", name)
		}
	}
	// The table has no method that is gone.
	for _, row := range regexp.MustCompile("(?m)^\\| (`.*?`) \\|").FindAllStringSubmatch(guide, -1) {
		for _, name := range regexp.MustCompile("`([a-z]+\\.[a-z]+)`").FindAllStringSubmatch(row[1], -1) {
			if !named[name[1]] {
				t.Errorf("docs/machine.md has %s, which nothing answers", name[1])
			}
		}
	}
	// The example is the real exchange.
	responses := serveFixture(t, `{"id":"1","method":"engine.hello","params":{"protocolVersion":1}}
{"id":"2","method":"workspace.summary","params":{"unknown":1}}`, &fakeBackend{})
	if responses[0].Error != nil || responses[1].Error == nil || responses[1].Error.Code != "INVALID_PARAMS" || !strings.Contains(guide, "`INVALID_PARAMS`") {
		t.Fatalf("%+v", responses)
	}
}
