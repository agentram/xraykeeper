package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"xraykeeper/internal/errtext"
	"xraykeeper/internal/logx"
	"xraykeeper/internal/operations"
)

// Exit statuses of a command; docs/scripts.md explains them. A script may rely on them, so a status
// never gets another meaning.
const (
	exitFailed     = 1
	exitUsage      = 2 // the command line or a list cannot be read, and nothing was changed
	exitConnection = 3 // a server did not answer or refused the login
	exitConflict   = 4 // the command does not fit the workspace or the server as they are now
	exitPartial    = 5 // a part of the change is done or saved
)

// resultFormat is the version of commandResult. New fields do not change it.
const resultFormat = 1

// commandResult is what --json prints. Commands that had a JSON output before keep their own document.
type commandResult struct {
	Format  int    `json:"format"`
	Command string `json:"command"`
	OK      bool   `json:"ok"`
	Exit    int    `json:"exit"`
	DryRun  bool   `json:"dryRun,omitempty"`
	// Data is what the command lists.
	Data json.RawMessage `json:"data,omitempty"`
	// Access says who gets and who loses which server.
	Access *operations.AccessPreview `json:"access,omitempty"`
	Steps  []resultStep              `json:"steps,omitempty"`
	// Content is a link or a code that gives access.
	Content string `json:"content,omitempty"`
	// Output is the text for a person.
	Output   string       `json:"output,omitempty"`
	Warnings []string     `json:"warnings,omitempty"`
	Error    *resultError `json:"error,omitempty"`
}

// resultStep is the part of a change on one server, or on the workspace.
type resultStep struct {
	Server  string `json:"server,omitempty"`
	Name    string `json:"name,omitempty"`
	State   string `json:"state"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

type resultError struct {
	Code    string   `json:"code"`
	Message string   `json:"message"`
	Next    string   `json:"next,omitempty"`
	Details []string `json:"details,omitempty"`
}

// usageError is a wrong value on the command line.
type usageError struct{ error }

func (e usageError) Unwrap() error { return e.error }

func usagef(format string, args ...any) error { return usageError{fmt.Errorf(format, args...)} }

// partialError says that a part of a change is done or saved.
type partialError struct{ error }

func (e partialError) Unwrap() error { return e.error }

// setupError is a failure before the command itself started, which is not a wrong command line.
type setupError struct{ error }

func (e setupError) Unwrap() error { return e.error }

// reportedError is in the JSON document already.
type reportedError struct{ error }

func (e reportedError) Unwrap() error { return e.error }

func exitStatus(err error) int {
	if err == nil {
		return 0
	}
	var partial partialError
	if errors.As(err, &partial) {
		return exitPartial
	}
	switch code := errtext.Code(err); code {
	case "SUBSCRIPTION_NODE_UNAVAILABLE":
		return exitPartial
	case "INVALID_PARAMS", "PEOPLE_INVALID", "GROUP_INVALID", "TRAFFIC_CONFIRMATION_REQUIRED", "CERTIFICATE_TERMS_REQUIRED", protectConfirm, addressChoiceRequired, confirmRequired:
		return exitUsage
	case "SERVER_NOT_FOUND", "USER_NOT_FOUND", "GROUP_NOT_FOUND", "SUBSCRIPTION_USER_NOT_FOUND",
		"WORKSPACE_BUSY", "SERVER_BUSY", protectRunning, "STALE_PLAN", "STATE_OUTDATED", "WORKSPACE_NEWER", "SERVER_IN_USE",
		"SERVER_NOT_ACCEPTED", "SERVER_ADOPT_CONFLICT", "SERVER_TOO_OLD", "SERVER_NEWER", "SERVER_UPDATE_REQUIRED",
		"IDENTITY_CONFLICT", "USER_ASSIGNMENT_CONFLICT", "PERSON_WITHOUT_SERVER", "GROUP_EXISTS", "GROUP_SERVER_IS_BACKEND", "USER_NOT_IN_GROUP", "NO_ENABLED_SERVERS",
		"DELIVERY_UNAVAILABLE", "DELIVERY_HELD", "DELIVERY_HOST_ACTIVE", "HA_BACKENDS_REQUIRED", "HA_BACKENDS_INCOMPATIBLE",
		codeMonitorOldStack, codeMonitorNoDocker, codeMonitorNoSystemd, codeMonitorNotDeployed, codeMonitorOn, linkNotSaved,
		codeMonitorOff, codeMonitorTokenInvalid, codeMonitorBotInUse, codeMonitorNoTelegram, codeMonitorNoChat, codeMonitorNoBot, codeMonitorButtonsOn, codeMonitorNotPrivate:
		return exitConflict
	default:
		if strings.HasPrefix(code, "SSH_") {
			return exitConnection
		}
	}
	var usage usageError
	if errors.As(err, &usage) {
		return exitUsage
	}
	return exitFailed
}

const jsonFlag = "json"

// withoutResult are commands that run until they are stopped, ask questions, or copy a stream.
var withoutResult = map[string]bool{"machine": true, "setup": true, "server.logs": true, "logs": true, "observe.run": true, "subscription.serve": true}

// attachResults gives --json to every command that has no JSON output of its own.
func attachResults(command *cobra.Command, a *App) {
	for _, child := range command.Commands() {
		attachResults(child, a)
	}
	original := command.RunE
	if original == nil || withoutResult[actionID(command)] || command.Flags().Lookup(jsonFlag) != nil {
		return
	}
	command.Flags().Bool(jsonFlag, false, "Print the result as one JSON document")
	markFlag(command, jsonFlag, terminalFlag)
	command.RunE = func(cmd *cobra.Command, args []string) error {
		// A command for several people runs the one that does the work.
		if asJSON, _ := cmd.Flags().GetBool(jsonFlag); !asJSON || a.result != nil || a.internal {
			return original(cmd, args)
		}
		previous, stdout, out := a.writer, cmd.OutOrStdout(), &bytes.Buffer{}
		if previous != nil {
			stdout = previous
		}
		a.result = &commandResult{}
		a.writer = out
		cmd.SetOut(out)
		err := original(cmd, args)
		result := a.result
		a.result, a.writer = nil, previous
		cmd.SetOut(nil)
		result.DryRun = a.dryRun
		result.Data, result.Content = a.sharedData, a.sharedContent
		result.setOutput(out.String())
		if e := result.print(stdout, cmd, err); e != nil {
			return errors.Join(err, e)
		}
		if err != nil {
			return reportedError{err}
		}
		return nil
	}
}

// setOutput keeps the text without what the document has already.
func (r *commandResult) setOutput(text string) {
	text = strings.TrimSpace(text)
	if len(r.Data) == 0 && (strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[")) && json.Valid([]byte(text)) {
		var compact bytes.Buffer
		if json.Compact(&compact, []byte(text)) == nil {
			r.Data, text = compact.Bytes(), ""
		}
	}
	if r.Content != "" {
		text = strings.TrimSpace(strings.ReplaceAll(text, r.Content, ""))
	}
	r.Output = text
}

func (r *commandResult) print(out io.Writer, cmd *cobra.Command, err error) error {
	r.Format, r.Command = resultFormat, strings.TrimPrefix(cmd.CommandPath(), "xraykeeper ")
	r.OK, r.Exit = err == nil, exitOf(cmd, err)
	if err != nil {
		code := errtext.Code(err)
		text, _ := errtext.Lookup(code)
		if code == "" {
			code = map[int]string{exitUsage: "INVALID_PARAMS", exitPartial: "PARTIAL"}[r.Exit]
		}
		if code == "" {
			code = "FAILED"
		}
		r.Error = &resultError{Code: code, Message: errtext.Message(err), Next: text.Next}
		var list interface{ Problems() []string }
		if errors.As(err, &list) {
			r.Error.Details = list.Problems()
		}
	}
	r.sanitize()
	return printJSON(out, r)
}

// sanitize takes keys, links and addresses out of the texts, as in the results for Desk: scripts log them.
// What the command is asked for stays: the data, the content, and the names in the details of a list.
func (r *commandResult) sanitize() {
	r.Output = logx.Sanitize(r.Output)
	for i, warning := range r.Warnings {
		r.Warnings[i] = logx.Sanitize(warning)
	}
	for i := range r.Steps {
		r.Steps[i].Message = logx.Sanitize(r.Steps[i].Message)
	}
	if r.Error != nil {
		r.Error.Message = logx.Sanitize(r.Error.Message)
	}
}

// exitOf counts everything that Cobra refuses before the command starts as a wrong command line.
func exitOf(cmd *cobra.Command, err error) int {
	var setup setupError
	if err != nil && cmd.Annotations[startedAnnotation] == "" && !errors.As(err, &setup) {
		return exitUsage
	}
	return exitStatus(err)
}

// show gives the values of a list to --json. It reports whether they were taken, so that the command
// makes no text for a person.
func (a *App) show(value any) bool {
	if a.result == nil {
		return false
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return false
	}
	a.sharedData = raw
	return true
}

// note tells the operator something beside the output of the command.
func (a *App) note(format string, args ...any) {
	if a.result != nil {
		a.result.Warnings = append(a.result.Warnings, fmt.Sprintf(format, args...))
		return
	}
	fmt.Fprintf(os.Stderr, format+"\n", args...)
}

// questions is where a command asks: --json keeps the standard output for the document.
func (a *App) questions() io.Writer {
	if a.result != nil {
		return os.Stderr
	}
	return a.output()
}

// sayAccess shows who gets and who loses which server.
func (a *App) sayAccess(preview *operations.AccessPreview) {
	if a.result != nil {
		a.result.Access = preview
		return
	}
	printAccess(a.output(), preview)
}

// keepSteps adds the servers of a finished job to the document.
func (a *App) keepSteps(job operations.Job, cause func(job, target string) error) {
	if a.result == nil {
		return
	}
	for _, step := range job.Steps {
		row := resultStep{State: step.State, Code: step.Code}
		if strings.HasPrefix(step.Target.ID, "node-") {
			row.Server = step.Target.Name
		} else {
			row.Name = step.Target.Name
		}
		if err := cause(job.ID, step.Target.ID); err != nil {
			row.Message = errtext.Message(errorDetail(err))
			if code := errtext.Code(err); code != "" {
				row.Code = code
			}
		}
		a.result.Steps = append(a.result.Steps, row)
	}
}
