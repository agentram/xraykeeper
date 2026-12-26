package subscription

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

var errUnavailable = errors.New("DELIVERY_UNAVAILABLE")

// VerifyDelivery checks TLS, routing, and the published snapshot before a setup
// code is issued. Credentials remain in the worker and redirects are rejected. Any of the
// expected answers is accepted: an older delivery service does not leave plain XHTTP out.
func VerifyDelivery(ctx context.Context, origin, link string, expected ...[]byte) error {
	if err := ValidateBaseURL(origin); err != nil {
		return errUnavailable
	}
	client := deliveryClient()
	defer client.CloseIdleConnections()
	return verifyDelivery(ctx, link, client, expected...)
}

func deliveryClient() *http.Client {
	return &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func verifyDelivery(ctx context.Context, link string, client *http.Client, expected ...[]byte) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return errUnavailable
	}
	response, err := client.Do(request)
	if err != nil {
		return errUnavailable
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if err != nil || response.StatusCode != http.StatusOK || len(body) > (1<<20) || !answers(expected, body) {
		return errUnavailable
	}
	return nil
}

func answers(expected [][]byte, body []byte) bool {
	return slices.ContainsFunc(expected, func(want []byte) bool {
		return bytes.Equal(bytes.TrimSpace(want), bytes.TrimSpace(body))
	})
}

// VerifyRoute checks before a change that the address has HTTPS and does not know a wrong link. The
// service does not tell a stranger more, so the new link or code is checked when it exists.
func VerifyRoute(ctx context.Context, origin string) error {
	if !strings.HasPrefix(strings.ToLower(origin), "https://") || ValidateBaseURL(origin) != nil {
		return errUnavailable
	}
	client := deliveryClient()
	defer client.CloseIdleConnections()
	return verifyRoute(ctx, origin, client)
}

func verifyRoute(ctx context.Context, origin string, client *http.Client) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(origin, "/")+"/sub/probe/invalid", nil)
	if err != nil {
		return errUnavailable
	}
	response, err := client.Do(request)
	if err != nil {
		return errUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		return errUnavailable
	}
	return nil
}

// VerifyInvite checks that a new code works at its address. The code stays unused.
func VerifyInvite(ctx context.Context, code string) error {
	client := deliveryClient()
	defer client.CloseIdleConnections()
	return verifyInvite(ctx, code, client)
}

func verifyInvite(ctx context.Context, code string, client *http.Client) error {
	origin, secret, _ := strings.Cut(strings.TrimPrefix(code, "OT1:"), "#")
	body, err := json.Marshal(map[string]string{"code": secret, "session": secret})
	if err != nil {
		return errUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/activate", bytes.NewReader(body))
	if err != nil {
		return errUnavailable
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return errUnavailable
	}
	defer response.Body.Close()
	// A service before 2.4.0 does not know this question, but it names itself.
	older := response.StatusCode == http.StatusNotFound && response.Header.Get("OVPN-Activation-Version") == "1"
	if response.StatusCode != http.StatusNoContent && !older {
		return errUnavailable
	}
	return nil
}
