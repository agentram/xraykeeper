// Command xraykeeper-monitor finds problems of a server by itself. `facts` runs from a timer as root and
// writes one small file; `watch` is a service without rights that judges it; `repair` runs as root when a
// service hangs, and restarts it; `order` runs as root when somebody pressed a button in the chat; `test` sends one
// message; `leave` takes the buttons out of the chat before the monitoring is removed; `greeting` prints
// the open problems for somebody who logs in.
package main

import (
	"context"
	"encoding/json"
	"errors"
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

const usage = "usage: xraykeeper-monitor facts|greeting|leave|order|repair|test|watch|version"

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "facts":
		err = facts()
	case "greeting":
		state, _ := monitor.LoadState(monitor.StateCopy, monitor.StateFile)
		fmt.Print(monitor.Greeting(state, time.Now()))
	case "leave":
		err = leave()
	case "order":
		err = order()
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
	facts := collector(limits).Collect(context.Background(), previous)
	if err := monitor.WriteFacts(monitor.FactsFile, facts); err != nil {
		return err
	}
	if !config.NoRepair {
		err = monitor.RequestRepairs(facts, []string{monitor.RepairsFile, monitor.RepairsKept}, monitor.RequestFile)
	}
	return errors.Join(err, monitor.CleanAnswers(monitor.AnswersDir, time.Now().Add(-monitor.AnswersKept)))
}

func collector(limits monitor.Limits) monitor.Collector {
	return monitor.Collector{Dir: "/opt/xraykeeper", DockerSocket: "/run/docker.sock", Proc: "/proc", Answer: limits.Time("answer"), Now: time.Now, Systemctl: systemctl}
}

func repair() error {
	logger, err := newLogger()
	if err != nil {
		return err
	}
	return repairer(logger).Run(context.Background())
}

func repairer(logger *slog.Logger) monitor.Repairer {
	return monitor.Repairer{
		DockerSocket: "/run/docker.sock", RequestPath: monitor.RequestFile, RepairsPath: monitor.RepairsFile, KeptPath: monitor.RepairsKept, LockPath: monitor.LockFile,
		LogsDir: monitor.LogsDir, DockerDisk: "/var/lib", PackageLocks: []string{"/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock"},
		Systemctl: systemctl, Now: time.Now, Logger: logger,
	}
}

func order() error {
	logger, err := newLogger()
	if err != nil {
		return err
	}
	config, limits, err := monitor.ReadConfig(monitor.ConfigFile)
	if err != nil {
		return err
	}
	owner, err := monitor.OrdersOwner(monitor.OrdersDir)
	if err != nil {
		return err
	}
	return monitor.Orderer{
		Repairer: repairer(logger), Config: config, Owner: owner,
		People: monitor.Peoples{Collector: collector(limits), ServerPath: monitor.ServerFile, AddressesPath: monitor.AddressesFile, Undeployed: config.Undeployed},
		Orders: monitor.OrdersDir, Answers: monitor.AnswersDir, Done: monitor.DoneFile,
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
	phone, err := monitor.ReadPhone(config, monitor.KeyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "xraykeeper-monitor: no buttons:", err)
	}
	return json.NewEncoder(os.Stdout).Encode(sender.Test(context.Background(), phone))
}

func leave() error {
	config, _, err := monitor.ReadConfig(monitor.ConfigFile)
	if err != nil {
		return err
	}
	sender, err := monitor.ReadSender(config, monitor.TokenFile, monitor.MuteFile)
	if err != nil {
		return err
	}
	state, _ := monitor.LoadState(monitor.StateCopy, monitor.StateFile)
	if state.Phone.LinksLeft() {
		fmt.Println(monitor.LinkInChat) // before it is tried: the caller does not wait for ever
	}
	if monitor.Leave(context.Background(), state, sender) {
		fmt.Println(monitor.ChatClean)
	}
	return nil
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
	phone, err := monitor.ReadPhone(config, monitor.KeyFile)
	if err != nil {
		logger.Error("the buttons in the chat do not work", "error", err) // the rest does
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
		Lookup: monitor.LookupName, RepairsPaths: []string{monitor.RepairsFile, monitor.RepairsKept}, Root: "/", Sender: sender, Phone: phone,
	}
	logger.Info("started", "version", version.Current(), "open_problems", len(state.Problems))
	watcher.Run(ctx)
	return nil
}
