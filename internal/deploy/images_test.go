package deploy

import (
	"os/exec"
	"strings"
	"testing"
)

func TestImageScriptsAreValidShell(t *testing.T) {
	for _, script := range []string{oldImagesScript, OldImagesCommand(true), buildDeployPullCommand(RemoteStageDir)} {
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%v: %s\n%s", err, out, script)
		}
	}
}

func TestParseOldImages(t *testing.T) {
	got := ParseOldImages("DF=/,100,90,10,90%\nOLD 210 one:1\nOLD x two:1\nOLD\n")
	if len(got) != 1 || got[0] != (OldImage{Name: "one:1", Bytes: 210}) {
		t.Fatalf("%+v", got)
	}
}
