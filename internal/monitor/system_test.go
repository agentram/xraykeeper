package monitor

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSystemChecks(t *testing.T) {
	s := newServer(t, nil)
	s.in.Host.CPU = &CPU{Busy: 95, Stolen: 40}
	s.want(16, "16m0s started cpu warning")
	if text := s.engine.State.Problems[0].Text; text != "the processor is 95% busy; the provider takes 40% of it for other servers" {
		t.Fatal(text)
	}
	s.in.Host.CPU = nil
	s.in.Host.ChangeErrors = 2
	s.want(1, "17m0s started change-errors warning")
	s.in.Host.ChangeErrors = 0
	s.want(2, "19m0s ended change-errors warning")
	s.in.Host.RestartDue = 7*24*time.Hour - time.Minute
	s.want(2)
	s.in.Host.RestartDue += time.Minute
	s.want(1, "22m0s started restart-due warning")
	s.in.Host.RestartDue = 0
	s.want(2, "24m0s ended restart-due warning")

	// Without names nobody can say anything about the target.
	s.in.Names, s.in.Target = &Try{}, &Try{}
	s.want(20, "35m0s started names critical")
}

func TestServicesBehindXray(t *testing.T) {
	s := newServer(t, nil)
	s.in.Facts.Containers = append(s.in.Facts.Containers, Container{Service: serviceWeb}, Container{Service: serviceDelivery})
	s.in.Facts.Answers = map[string]bool{serviceWeb: false} // nobody can ask the delivery then
	s.want(5, "4m0s started web critical")
	delete(s.in.Facts.Answers, serviceWeb) // not known
	s.want(3)
	s.in.Facts.Containers = s.in.Facts.Containers[:2] // no web page any more
	s.want(2, "10m0s ended web critical")
}

func TestCPUBetweenTwoRounds(t *testing.T) {
	proc := t.TempDir()
	read := func(line string) cpuTimes {
		t.Helper()
		if err := os.WriteFile(filepath.Join(proc, "stat"), []byte(line+"\ncpu0 1 1 1 1 1 1 1 1 0 0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		times, known := readCPU(proc)
		if !known {
			t.Fatal("not known")
		}
		return times
	}
	before := read("cpu  100 0 100 800 0 0 0 0 0 0")
	after := read("cpu  130 0 110 815 5 0 0 40 0 0")
	if got := after.since(before); got == nil || got.Busy != 80 || got.Stolen != 40 {
		t.Fatalf("%+v", got)
	}
	if after.since(cpuTimes{}) != nil || before.since(after) != nil {
		t.Fatal("the first round knows nothing")
	}
}

func TestUpdatesAndRestart(t *testing.T) {
	root := t.TempDir()
	day := 24 * time.Hour
	write := func(name, text string, at time.Time) {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	const settings = "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"
	write("etc/apt/apt.conf.d/20auto-upgrades", settings, start)
	if age := updatesAge(root, start); age != nil {
		t.Fatalf("no run yet, but %s", *age)
	}
	write("var/lib/apt/periodic/update-stamp", "", start.Add(-day))
	write("var/lib/apt/periodic/upgrade-stamp", "", start.Add(-4*day))
	if age := updatesAge(root, start); age == nil || *age != 4*day {
		t.Fatalf("%v", age)
	}
	write("etc/apt/apt.conf.d/52weekly", "APT::Periodic::Unattended-Upgrade \"3\";\n", start)
	if age := updatesAge(root, start); age == nil || *age != 2*day {
		t.Fatalf("every third day: %v", age)
	}
	write("etc/apt/apt.conf.d/99off", "// APT::Periodic::Unattended-Upgrade \"1\";\nAPT::Periodic::Unattended-Upgrade \"0\";\n", start)
	if age := updatesAge(root, start); age != nil {
		t.Fatalf("turned off, but %s", *age)
	}

	if since := restartDue(root, start, start); !since.IsZero() {
		t.Fatal("no restart is due")
	}
	write("run/reboot-required", "", start.Add(-day))
	since := restartDue(root, time.Time{}, start)
	write("run/reboot-required", "", start.Add(day)) // the next update touches the file
	if since = restartDue(root, since, start.Add(day)); !since.Equal(start.Add(-day)) {
		t.Fatalf("since %s", since)
	}
}

func TestErrorsOfTheAgentWithinTheWindow(t *testing.T) {
	var readings []counted
	var got float64
	for i, n := range []float64{5, 5, 6, 7, 1} { // the last after a restart of the agent
		readings, got = grown(readings, start.Add(time.Duration(i)*Every), n)
	}
	if got != 3 {
		t.Fatalf("%v", got)
	}
	if _, got = grown(readings, start.Add(4*Every+changeErrorsWindow), 1); got != 0 {
		t.Fatalf("old errors count: %v", got)
	}
}
