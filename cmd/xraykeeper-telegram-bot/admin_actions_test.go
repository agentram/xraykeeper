package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type noopServiceOperator struct{}

func (noopServiceOperator) Restart(context.Context, string) error { return nil }

func TestBeginRestartConfirmDisabled(t *testing.T) {
	t.Parallel()

	c := &telegramClient{
		token: "token",
		http: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"ok":true,"result":{}}`)), Header: make(http.Header)}, nil
		})},
	}
	b := &bot{tg: c, prompts: map[int64]promptState{}, confirms: map[int64]confirmState{}}
	if err := b.beginRestartConfirm(context.Background(), 11, "xray"); err != nil {
		t.Fatalf("beginRestartConfirm: %v", err)
	}
	if _, ok := b.getConfirm(11); ok {
		t.Fatalf("did not expect pending confirmation when admin is disabled")
	}
}

func TestBeginRestartConfirmSetsPending(t *testing.T) {
	t.Parallel()

	c := &telegramClient{
		token: "token",
		http: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"ok":true,"result":{}}`)), Header: make(http.Header)}, nil
		})},
	}
	b := &bot{
		tg:         c,
		adminToken: "enabled",
		operator:   noopServiceOperator{},
		prompts:    map[int64]promptState{},
		confirms:   map[int64]confirmState{},
	}
	if err := b.beginRestartConfirm(context.Background(), 11, "xraykeeper-agent"); err != nil {
		t.Fatalf("beginRestartConfirm: %v", err)
	}
	st, ok := b.getConfirm(11)
	if !ok {
		t.Fatalf("expected pending confirmation")
	}
	if st.Kind != "restart" || len(st.Services) != 1 || st.Services[0] != "xraykeeper-agent" {
		t.Fatalf("unexpected pending state: %+v", st)
	}
}

func TestNewDockerServiceOperatorIncludesHAProxy(t *testing.T) {
	t.Parallel()

	op := newDockerServiceOperator("/var/run/docker.sock")
	if got := op.containers["haproxy"]; got != "xraykeeper-haproxy" {
		t.Fatalf("unexpected haproxy container mapping: %q", got)
	}
}

// Without an admin token the container has no Docker socket. Everything that only reads still works.
func TestReadOnlyViewsWorkWithoutDocker(t *testing.T) {
	t.Parallel()

	b := newBotTestHarness(t, &telegramRecorder{}, false)
	b.adminToken, b.operator = "", nil
	ctx := context.Background()
	for name, view := range map[string]struct{ text, want string }{
		"status":   {b.renderStatusSummary(ctx), "Overall: OK"},
		"services": {b.renderServicesOverview(ctx), "Healthy:"},
		"service":  {b.renderSingleService(ctx, "xraykeeper-agent"), "Status: OK"},
		"doctor":   {b.renderDoctorReport(ctx), "Service Matrix"},
	} {
		if !strings.Contains(view.text, view.want) {
			t.Errorf("%s without Docker: %s", name, view.text)
		}
	}
	if reason := b.adminDisabledReason(); !strings.Contains(reason, "TELEGRAM_ADMIN_TOKEN") {
		t.Errorf("without a token: %s", reason)
	}
	b.adminToken = "enabled"
	if reason := b.adminDisabledReason(); b.adminActionsEnabled() || !strings.Contains(reason, "monitor up") {
		t.Errorf("with a token and no Docker: %s", reason)
	}
}
