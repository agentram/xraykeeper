package cli

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"xraykeeper/internal/deploy"
	"xraykeeper/internal/errtext"
	"xraykeeper/internal/logx"
	"xraykeeper/internal/machine/protocol"
	"xraykeeper/internal/model"
)

// Guesses: enough to see the last minutes, and enough to find an error in a day.
const (
	logTail       = 100
	logTailFollow = 10
	logTailSearch = 5000
)

type logLine struct {
	server, service, at, text string
}

type serverLogs struct {
	lines []logLine
	cut   []string // services that can have older lines
	err   error
}

// logsCmd builds `logs`: the lines of all servers and services in one list.
func (a *App) logsCmd() *cobra.Command {
	var services []string
	var since string
	var tail int
	var onlyErrors, follow, plain bool
	cmd := &cobra.Command{
		Use:   "logs [server...]",
		Short: "Show the logs of all servers in one list",
		Long: `Show the logs of the named servers, or of every server in use, sorted by time.

Each line starts with the server and the service. Addresses, IDs and names of people are hidden.
With --since you also see lines from before the last deploys: a server keeps the last lines of each service for 7 days.`,
		Example: "  xraykeeper logs --since 1h --errors\n  xraykeeper logs main --service xray --follow",
		RunE: func(cmd *cobra.Command, args []string) error {
			query := deploy.LogQuery{Follow: follow, Tail: tail}
			for _, service := range services {
				name, err := validateComposeService(service)
				if err != nil || name == "" {
					return usageError{cmp.Or(err, errors.New("--service needs a name"))}
				}
				query.Services = append(query.Services, strings.TrimSpace(name))
			}
			var err error
			if query.Ago, query.Since, err = parseSince(since); err != nil {
				return usageError{err}
			}
			switch {
			case cmd.Flags().Changed("tail") && tail <= 0:
				return usagef("--tail must be more than 0")
			case cmd.Flags().Changed("tail"):
			case since != "" || onlyErrors:
				query.Tail = logTailSearch
			case follow:
				query.Tail = logTailFollow
			}
			servers, err := a.monitorTargets(args, len(args) == 0)
			if err != nil {
				return err
			}
			clean := func(text string) string {
				if plain {
					return text
				}
				return logx.HidePeople(logx.HideIPv6(logx.Sanitize(text)))
			}
			show := func(line logLine) string {
				if onlyErrors && !isErrorLine(line.text) {
					return ""
				}
				return fmt.Sprintf("%s %s %s %s\n", line.server, line.service, shortTime(line.at), clean(line.text))
			}
			if follow {
				return a.followLogs(servers, query, show)
			}
			return a.printLogs(servers, query, show, clean, onlyErrors, since != "" || onlyErrors)
		},
	}
	cmd.Flags().StringSliceVar(&services, "service", nil, "Only these services, for example xray or xraykeeper-agent (default: all)")
	cmd.Flags().StringVar(&since, "since", "", "Only lines since then: 30m, 2h, 3d, or a time in UTC such as 2026-12-27T18:00")
	cmd.Flags().IntVar(&tail, "tail", logTail, fmt.Sprintf("Last lines of each service (with --since or --errors %d, with --follow %d)", logTailSearch, logTailFollow))
	cmd.Flags().BoolVar(&onlyErrors, "errors", false, "Only errors")
	cmd.Flags().BoolVar(&follow, "follow", false, "Go on with new lines until Ctrl-C or the next deploy")
	cmd.Flags().BoolVar(&plain, "show-private", false, "Show addresses, IDs and names of people too")
	markFlag(cmd, "show-private", terminalFlag)
	markFlag(cmd, "follow", terminalFlag)
	return cmd
}

// sharedLogs is what Desk gets. A server that does not answer costs the lines of the others nothing.
type sharedLogs struct {
	Lines []sharedLogLine `json:"lines"`
	// Older is set when older lines were left out.
	Older  bool         `json:"older"`
	Failed []failedLogs `json:"failed"`
}

type sharedLogLine struct {
	Server  string `json:"server"`
	Service string `json:"service"`
	At      string `json:"at"`
	Text    string `json:"text"`
	Error   bool   `json:"error,omitempty"`
}

type failedLogs struct {
	Server string `json:"server"`
	Code   string `json:"code,omitempty"`
	Text   string `json:"text"`
}

// maxSharedLogs is half of what one answer of the worker can have (protocol.MaxMessageBytes).
const maxSharedLogs = protocol.MaxMessageBytes / 2

// shareLogs keeps the newest lines when there are too many.
func (a *App) shareLogs(servers []model.Server, all []serverLogs, lines []logLine, clean func(string) string, onlyErrors bool) error {
	out := sharedLogs{Lines: []sharedLogLine{}, Failed: []failedLogs{}}
	for i, logs := range all {
		if logs.err != nil {
			out.Failed = append(out.Failed, failedLogs{servers[i].Name, errtext.Code(logs.err), logx.Sanitize(errtext.Message(logs.err))})
		}
		out.Older = out.Older || len(logs.cut) > 0
	}
	size := 0
	for _, line := range slices.Backward(lines) {
		isError := isErrorLine(line.text)
		if onlyErrors && !isError {
			continue
		}
		shared := sharedLogLine{line.server, line.service, shortTime(line.at), clean(line.text), isError}
		raw, err := json.Marshal(shared)
		if err != nil {
			return err
		}
		if size += len(raw) + 1; size > maxSharedLogs {
			out.Older = true
			break
		}
		out.Lines = append(out.Lines, shared)
	}
	slices.Reverse(out.Lines)
	var err error
	a.sharedData, err = json.Marshal(out)
	return err
}

func (a *App) printLogs(servers []model.Server, query deploy.LogQuery, show func(logLine) string, clean func(string) string, onlyErrors, search bool) error {
	jobs := make([]func() serverLogs, len(servers))
	for i, srv := range servers {
		jobs[i] = func() serverLogs { return a.logsOf(srv, query) }
	}
	var lines []logLine
	var failed []error
	all := runReadOnly(a.ctx, jobs)
	for i, logs := range all {
		if logs.err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", servers[i].Name, logs.err))
		}
		if search && len(logs.cut) > 0 && !a.internal {
			fmt.Fprintf(os.Stderr, "%s can have older lines of %s: --tail shows more than %d\n", servers[i].Name, strings.Join(logs.cut, ", "), query.Tail)
		}
		lines = append(lines, logs.lines...)
	}
	slices.SortStableFunc(lines, func(a, b logLine) int { return strings.Compare(a.at, b.at) })
	if a.internal {
		return a.shareLogs(servers, all, lines, clean, onlyErrors)
	}
	for _, line := range lines {
		fmt.Fprint(a.output(), show(line))
	}
	if len(failed) == 0 {
		return nil
	}
	err := &detailedError{code: errtext.Code(failed[0]), detail: errors.Join(failed...)}
	if len(failed) < len(servers) {
		return partialError{err}
	}
	return err
}

func (a *App) logsOf(srv model.Server, query deploy.LogQuery) (logs serverLogs) {
	res, err := a.execRemote(a.newRunner("logs"), sshFromServer(srv), time.Minute, deploy.ReadLogsScript(query))
	if err != nil {
		logs.err = err
		return logs
	}
	count := map[string]int{}
	seen := map[logLine]bool{}
	for raw := range strings.Lines(res.Stdout) {
		line, ok := parseLogLine(srv.Name, raw)
		// A log that was saved twice, or is saved and still there, has the same lines.
		if !ok || seen[line] {
			continue
		}
		seen[line] = true
		if count[line.service]++; count[line.service] == query.Tail {
			logs.cut = append(logs.cut, line.service)
		}
		logs.lines = append(logs.lines, line)
	}
	return logs
}

// followLogs prints the lines of all servers as they come.
func (a *App) followLogs(servers []model.Server, query deploy.LogQuery, show func(logLine) string) error {
	var out sync.Mutex
	var wg sync.WaitGroup
	errs := make([]error, len(servers))
	for i, srv := range servers {
		wg.Go(func() {
			lines := &lineWriter{write: func(raw string) error {
				line, ok := parseLogLine(srv.Name, raw)
				if !ok {
					return nil
				}
				out.Lock()
				defer out.Unlock()
				_, err := fmt.Fprint(a.output(), show(line))
				return err
			}}
			if err := a.newRunner("logs").ExecStream(a.ctx, sshFromServer(srv), deploy.ReadLogsScript(query), lines, os.Stderr); err != nil {
				errs[i] = fmt.Errorf("%s: %w", srv.Name, err)
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

// lineWriter calls write for each complete line.
type lineWriter struct {
	rest  []byte
	write func(string) error
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.rest = append(w.rest, p...)
	for {
		i := bytes.IndexByte(w.rest, '\n')
		if i < 0 {
			return len(p), nil
		}
		line := string(w.rest[:i])
		w.rest = w.rest[i+1:]
		if err := w.write(line); err != nil {
			return 0, err
		}
	}
}

// parseLogLine reads "<service> <time> <text>". Docker writes the time, always with nine decimals and in
// UTC, so the times sort as text. A line without one is the rest of a line that was cut.
func parseLogLine(server, raw string) (logLine, bool) {
	service, rest, _ := strings.Cut(strings.TrimRight(raw, "\r\n"), " ")
	at, text, _ := strings.Cut(rest, " ")
	if _, err := time.Parse(time.RFC3339Nano, at); err != nil {
		return logLine{}, false
	}
	return logLine{server: server, service: service, at: at, text: cleanLogText(text)}, true
}

// cleanLogText drops the characters that steer a terminal: visitors choose parts of some lines.
func cleanLogText(text string) string {
	text = terminalColor.ReplaceAllString(text, "")
	return strings.Map(func(r rune) rune {
		if r < ' ' && r != '\t' || r >= 0x7f && r < 0xa0 {
			return -1
		}
		return r
	}, text)
}

var terminalColor = regexp.MustCompile("\x1b\\[[0-9;]*m")

// shortTime cuts the time to milliseconds.
func shortTime(at string) string {
	if t, err := time.Parse(time.RFC3339Nano, at); err == nil {
		return t.UTC().Format("2006-01-02T15:04:05.000Z")
	}
	return at
}

// errorLine finds the ways in which the services mark an error: Xray and nginx [Error], HAProxy [ALERT], the
// others level=error.
var errorLine = regexp.MustCompile(`(?i)\[(?:error|alert|crit|emerg)\]|\blevel=(?:error|fatal|panic)\b|"level":"(?:error|fatal|panic)"|^(?:panic|fatal error|failed to start)\b`)

func isErrorLine(text string) bool { return errorLine.MatchString(text) }

// parseSince reads a time span, with d for days, or a moment in UTC.
func parseSince(value string) (time.Duration, time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, time.Time{}, nil
	}
	if days, ok := strings.CutSuffix(value, "d"); ok {
		if n, err := strconv.ParseUint(days, 10, 8); err == nil && n > 0 {
			return time.Duration(n) * 24 * time.Hour, time.Time{}, nil // #nosec G115 -- 255 at most
		}
	}
	if span, err := time.ParseDuration(value); err == nil && span > 0 {
		return span, time.Time{}, nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02 15:04:05", "2006-01-02 15:04", time.DateOnly} {
		if at, err := time.Parse(layout, value); err == nil {
			return 0, at, nil
		}
	}
	return 0, time.Time{}, fmt.Errorf("--since is a time span such as 30m, 2h or 3d, or a time in UTC such as 2026-12-27T18:00, not %q", value)
}
