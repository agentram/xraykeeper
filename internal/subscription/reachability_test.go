package subscription

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDeliveryVerificationRequiresTrustedTLSAndTheExactPublishedSnapshot(t *testing.T) {
	body := "published-snapshot"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	if e := VerifyDelivery(context.Background(), server.URL, server.URL+"/profile", []byte(body)); e == nil {
		t.Fatal("untrusted delivery certificate was accepted")
	}
	if e := verifyDelivery(context.Background(), server.URL+"/profile", server.Client(), []byte(body)); e != nil {
		t.Fatal(e)
	}
	if e := verifyDelivery(context.Background(), server.URL+"/profile", server.Client(), []byte("other-snapshot")); e == nil {
		t.Fatal("unrelated delivery workspace accepted")
	}
	if e := verifyDelivery(context.Background(), server.URL+"/profile", server.Client(), []byte("short"), []byte(body)); e != nil {
		t.Fatal("the full list of an older delivery service was refused", e)
	}
	body = ""
	if e := verifyDelivery(context.Background(), server.URL+"/profile", server.Client(), []byte("snapshot")); e == nil {
		t.Fatal("empty subscription accepted")
	}
}

func TestVerifyRouteNeedsAnAddressThatDoesNotKnowAWrongLink(t *testing.T) {
	_, _, handler := openFixture(t)
	for _, tc := range []struct {
		name  string
		serve http.Handler
		works bool
	}{
		{"delivery", handler, true},
		{"a site that answers every page", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), false},
		{"delivery is down", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }), false},
	} {
		server := httptest.NewTLSServer(tc.serve)
		if err := verifyRoute(t.Context(), server.URL, server.Client()); (err == nil) != tc.works {
			t.Errorf("%s: %v", tc.name, err)
		}
		if err := VerifyRoute(t.Context(), server.URL); err == nil {
			t.Errorf("%s: an untrusted certificate is accepted", tc.name)
		}
		server.Close()
	}
}

func TestVerifyInviteLeavesTheCodeUnused(t *testing.T) {
	_, store, handler := openFixture(t)
	var err error
	if handler.invites, err = OpenInvites(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	id, _, err := store.Publish("", "alice", "", []Entry{{Link: fixtureLink}}, false)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := store.Read(id)
	if err != nil {
		t.Fatal(err)
	}
	withoutPOST, older := false, false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case withoutPOST:
			w.WriteHeader(http.StatusNotFound)
		case older:
			w.Header().Set("OVPN-Activation-Version", "1")
			w.WriteHeader(http.StatusNotFound)
		default:
			handler.ServeHTTP(w, r)
		}
	}))
	defer server.Close()
	code, err := handler.invites.Issue(bundle, server.URL, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	check := func() error { return verifyInvite(t.Context(), code, server.Client()) }
	if err := check(); err != nil {
		t.Fatal(err)
	}
	withoutPOST = true
	if check() == nil {
		t.Fatal("a code is given out for a service that does not take it")
	}
	withoutPOST, older = false, true
	if err := check(); err != nil {
		t.Fatalf("a service before 2.4.0 is refused: %v", err)
	}
	older = false
	_, secret, _ := strings.Cut(code, "#")
	if got := postActivation(handler, secret, newToken()); got != http.StatusNoContent {
		t.Fatalf("the check used the code: %d", got)
	}
	if err := handler.invites.Withdraw(code); err != nil || check() == nil {
		t.Fatalf("a withdrawn code works: %v", err)
	}
	handler.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if code, err = handler.invites.Issue(bundle, server.URL, time.Now(), time.Hour); err != nil || check() == nil {
		t.Fatalf("an expired code passes the check: %v", err)
	}
}
