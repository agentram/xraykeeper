// Command xraykeeper-monitor finds problems of a server by itself. `facts` runs from a timer as root and
// writes one small file; `watch` is a service without rights that judges it.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"xraykeeper/internal/logx"
	"xraykeeper/internal/monitor"
	"xraykeeper/internal/version"
)

const usage = "usage: xraykeeper-monitor facts|watch|version"

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "facts":
		err = facts()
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
	_, limits, err := monitor.ReadConfig(monitor.ConfigFile)
	if err != nil {
		return err
	}
	collector := monitor.Collector{Dir: "/opt/xraykeeper", DockerSocket: "/run/docker.sock", Proc: "/proc", Answer: limits.Time("answer"), Now: time.Now}
	return monitor.WriteFacts(monitor.FactsFile, collector.Collect(context.Background()))
}

func watch() error {
	level, err := logx.ParseLevel("info")
	if err != nil {
		return err
	}
	logger := logx.NewTextLogger(level).With("component", "xraykeeper-monitor")
	_, limits, err := monitor.ReadConfig(monitor.ConfigFile)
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
	}
	logger.Info("started", "version", version.Current(), "open_problems", len(state.Problems))
	watcher.Run(ctx)
	return nil
}
