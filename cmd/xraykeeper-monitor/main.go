// Command xraykeeper-monitor finds problems of a server by itself. `facts` runs from a timer as root and
// writes one small file; `watch` is a service without rights that judges it; `repair` runs as root when a
// service hangs, and restarts it; `test` sends one message.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"xraykeeper/internal/logx"
	"xraykeeper/internal/monitor"
	"xraykeeper/internal/version"
)

const usage = "usage: xraykeeper-monitor facts|repair|test|watch|version"

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "facts":
		err = facts()
	case "repair":
		err = repair()
	case "test":
		err = test()
	case "watch":
		err = watch()
	case "version":
		fmt.Println(version.Current())
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "xraykeeper-monitor:", err)
		os.Exit(1)
	}
}

func facts() error {
	config, limits, err := monitor.ReadConfig(monitor.ConfigFile)
	if err != nil {
		return err
	}
	previous, _ := monitor.ReadFacts(monitor.FactsFile) // none in the first round
	collector := monitor.Collector{Dir: "/opt/xraykeeper", DockerSocket: "/run/docker.sock", Proc: "/proc", Answer: limits.Time("answer"), Now: time.Now, Systemctl: systemctl}
	facts := collector.Collect(context.Background(), previous)
	if err := monitor.WriteFacts(monitor.FactsFile, facts); err != nil || config.NoRepair {
		return err
	}
	return monitor.RequestRepairs(facts, []string{monitor.RepairsFile, monitor.RepairsKept}, monitor.RequestFile)
}

func repair() error {
	logger, err := newLogger()
	if err != nil {
		return err
	}
	return monitor.Repairer{
		DockerSocket: "/run/docker.sock", RequestPath: monitor.RequestFile, RepairsPath: monitor.RepairsFile, KeptPath: monitor.RepairsKept, LockPath: monitor.LockFile,
		LogsDir: monitor.LogsDir, DockerDisk: "/var/lib", PackageLocks: []string{"/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock"},
		Systemctl: systemctl, Now: time.Now, Logger: logger,
	}.Run(context.Background())
}

func systemctl(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "systemctl", args...).Output() // #nosec G204 -- fixed arguments.
	return string(out), err
}

func newLogger() (*slog.Logger, error) {
	level, err := logx.ParseLevel("info")
	if err != nil {
		return nil, err
	}
	return logx.NewTextLogger(level).With("component", "xraykeeper-monitor"), nil
}

func test() error {
	config, _, err := monitor.ReadConfig(monitor.ConfigFile)
	if err != nil {
		return err
	}
	sender, err := monitor.ReadSender(config, monitor.TokenFile, monitor.MuteFile)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(sender.Test(context.Background()))
}

func watch() error {
	logger, err := newLogger()
	if err != nil {
		return err
	}
	config, limits, err := monitor.ReadConfig(monitor.ConfigFile)
	if err != nil {
		return err
	}
	sender, err := monitor.ReadSender(config, monitor.TokenFile, monitor.MuteFile)
	if err != nil {
		return err
	}
	paths := []string{monitor.StateCopy, monitor.StateFile}
	state, _ := monitor.LoadState(paths...) // none at the first start
	state.Version = version.Current()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	watcher := monitor.Watcher{
		Engine: monitor.Engine{State: state, Limits: limits}, Logger: logger, FactsPath: monitor.FactsFile, StatePath: paths,
		// Docker keeps its images in /var/lib, which can be a disk of its own.
		Proc: "/proc", Disks: []string{"/", "/var/lib"}, Now: time.Now, Dial: monitor.DialTarget,
		Lookup: monitor.LookupName, RepairsPaths: []string{monitor.RepairsFile, monitor.RepairsKept}, Root: "/", Sender: sender,
	}
	logger.Info("started", "version", version.Current(), "open_problems", len(state.Problems))
	watcher.Run(ctx)
	return nil
}
