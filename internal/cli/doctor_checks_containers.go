package cli

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"xraykeeper/internal/deploy"
	"xraykeeper/internal/doctor"
	"xraykeeper/internal/model"
	"xraykeeper/internal/ssh"
)

const (
	monitoringCheckName = "Monitoring services"
	otherCheckName      = "Other services"

	telegramBotService = "xraykeeper-telegram-bot"
)

// monitoringServices are the services of the monitoring stack. The bot is there only with a token.
var monitoringServices = []string{"prometheus", "alertmanager", "grafana", "node-exporter", "cadvisor", telegramBotService}

// monitoringSettle is how long containers run before a crash at the start shows.
const monitoringSettle = 30 * time.Second

// recentRestart is how long after its last restart a running container still counts as one that keeps
// restarting: Docker waits up to a minute between the attempts.
const recentRestart = 90 * time.Second

// containerStatesCommand prints the containers of XrayKeeper, of all its compose files. SMALL stands for the monitoring
// without containers.
const containerStatesCommand = `set -e; ids=$(sudo -n docker ps -aq --filter label=com.docker.compose.project=xraykeeper --filter label=com.docker.compose.oneoff=False); echo "NOW=$(date +%s)"; if [ -n "$ids" ]; then sudo -n docker inspect -f 'CONTAINER={{index .Config.Labels "com.docker.compose.service"}} {{.State.Status}} {{.RestartCount}} {{.State.StartedAt}}' $ids; fi; if sudo -n test -e ` + deploy.MonitorMark + `; then echo SMALL=1; fi; echo END=1`

// containerProblems tells what is wrong with each container of XrayKeeper; an empty text is a container
// that runs.
func (a *App) containerProblems(runner *ssh.Runner, cfg ssh.Config) (map[string]string, error) {
	res, err := a.execRemote(runner, cfg, 25*time.Second, withRemoteTimeout(15, containerStatesCommand))
	if err != nil {
		return nil, err
	}
	return parseContainerStates(res.Stdout)
}

func parseContainerStates(output string) (map[string]string, error) {
	kv := doctor.ParseKV(output)
	now, err := strconv.ParseInt(kv["NOW"], 10, 64)
	if err != nil || kv["END"] != "1" {
		return nil, errors.New("the server did not list its containers")
	}
	problems := map[string]string{}
	for line := range strings.Lines(output) {
		text, found := strings.CutPrefix(strings.TrimSpace(line), "CONTAINER=")
		fields := strings.Fields(text)
		if !found || len(fields) != 4 {
			continue
		}
		problem := ""
		switch restarts, _ := strconv.Atoi(fields[2]); fields[1] {
		case "running":
			started, err := time.Parse(time.RFC3339Nano, fields[3])
			if restarts > 0 && err == nil && time.Unix(now, 0).Sub(started) < recentRestart {
				problem = "keeps restarting"
			}
		case "restarting":
			problem = "keeps restarting"
		default:
			problem = "is not running (" + fields[1] + ")"
		}
		problems[fields[0]] = problem
	}
	if kv["SMALL"] == "1" { // what is left of the old monitoring does not have to run; checkMonitor names it
		for _, service := range monitoringServices {
			delete(problems, service)
		}
	}
	return problems, nil
}

// brokenMonitoring names the monitoring containers that do not run. It returns nothing for a server
// without monitoring, or where somebody stopped all of it.
func brokenMonitoring(containers map[string]string) (broken []string, on bool) {
	stopped := true
	for _, service := range monitoringServices {
		problem, there := containers[service]
		on = on || there
		stopped = stopped && (!there || strings.HasPrefix(problem, "is not running"))
		switch {
		case !there && service != telegramBotService:
			broken = append(broken, service+" "+serviceMissing)
		case problem != "":
			broken = append(broken, service+" "+problem)
		}
	}
	if !on || stopped {
		return nil, false
	}
	return broken, true
}

// requiredServices are the services without which a server does not work. checkComposeState looks at them.
func requiredServices(srv model.Server) []string {
	required := []string{"xray", "xraykeeper-agent"}
	if srv.IsTransportProfileEnabled(model.TransportProfileTLSSelfSNIWeb) {
		required = append(required, "xraykeeper-web")
	}
	if srv.IsProxy() {
		required = append(required, "haproxy")
	}
	return required
}

// checkContainers looks at the containers that the VPN can work without. They only warn: an update must
// not stop because of them.
func (a *App) checkContainers(runner *ssh.Runner, cfg ssh.Config, srv model.Server) []doctor.Check {
	containers, err := a.containerProblems(runner, cfg)
	if err != nil {
		return []doctor.Check{{Name: monitoringCheckName, Status: doctor.StatusSkip, Message: "not known: the containers could not be listed"}}
	}
	var checks []doctor.Check
	if broken, on := brokenMonitoring(containers); len(broken) > 0 {
		service, _, _ := strings.Cut(broken[0], " ")
		hint := fmt.Sprintf("Run `xraykeeper deploy %s`. If it stays like this, see `xraykeeper server logs %s --service %s`.", srv.Name, srv.Name, service)
		checks = append(checks, doctor.Check{Name: monitoringCheckName, Status: doctor.StatusWarn, Message: strings.Join(broken, ", ") + "; the VPN works without them, but alerts may not come", Hint: hint})
	} else if on {
		checks = append(checks, doctor.Check{Name: monitoringCheckName, Status: doctor.StatusPass, Message: "all of them run"})
	}
	var other []string
	for _, service := range sortedKeys(containers) {
		if problem := containers[service]; problem != "" && !slices.Contains(monitoringServices, service) && !slices.Contains(requiredServices(srv), service) {
			other = append(other, service+" "+problem)
		}
	}
	if len(other) > 0 {
		checks = append(checks, doctor.Check{Name: otherCheckName, Status: doctor.StatusWarn, Message: strings.Join(other, ", "),
			Hint: fmt.Sprintf("Run `xraykeeper deploy %s`. If it stays like this, see `xraykeeper server logs %s`.", srv.Name, srv.Name)})
	}
	return checks
}

// watchMonitoring ends a deploy or an update of a server with monitoring: it looks whether the monitoring
// stays up. The VPN works without it, so a problem is only named.
func (a *App) watchMonitoring(srv model.Server) {
	runner, cfg := a.newRunner("monitoring.watch"), sshFromServer(srv)
	containers, err := a.containerProblems(runner, cfg)
	if err == nil {
		if _, on := brokenMonitoring(containers); !on {
			return
		}
		a.say(srv.Name, "checking that the monitoring stays up")
		a.sleep(monitoringSettle)
		containers, err = a.containerProblems(runner, cfg)
	}
	if err != nil {
		a.log().Debug("look at the monitoring", "server", srv.Name, "error", err)
		return
	}
	if broken, _ := brokenMonitoring(containers); len(broken) > 0 {
		service, _, _ := strings.Cut(broken[0], " ")
		a.warn(srv.Name, "warning: the monitoring does not stay up: %s. The VPN works, but alerts may not come; see `xraykeeper server logs %s --service %s`", strings.Join(broken, ", "), srv.Name, service)
	}
}
