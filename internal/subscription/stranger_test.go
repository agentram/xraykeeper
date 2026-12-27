package subscription

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

// strangerRequests are the ways to ask without a valid link. PATH is the address.
var strangerRequests = []string{
	"GET PATH HTTP/1.1\r\n\r\n",
	"GET PATH?format=page HTTP/1.1\r\nAccept: text/html\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
	"HEAD PATH HTTP/1.1\r\n\r\n",
	"OPTIONS PATH HTTP/1.1\r\n\r\n",
	"PUT PATH HTTP/1.1\r\nContent-Length: 1\r\n\r\nx",
	"POST PATH HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
	"POST PATH HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\n{\"code\":\"\",\"session\":\"\"}",
	"POST PATH HTTP/1.1\r\nContent-Length: 8\r\n\r\nnot json",
	"POST PATH HTTP/1.1\r\nContent-Length: 3000\r\n\r\n" + strings.Repeat("x", 3000),
}

func TestAStrangerCannotTellTheAddressesOfTheServiceApart(t *testing.T) {
	_, store, handler := openFixture(t)
	var err error
	if handler.invites, err = OpenInvites(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	id, token, err := store.Publish("", "alice", "", []Entry{{Link: fixtureLink}}, false)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Forwarded-For", "unknown") // as the web server of a server does
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	date := regexp.MustCompile(`Date: [^\r]*`)
	ask := func(request, path string) string {
		t.Helper()
		conn, err := net.Dial("tcp", server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		request = strings.Replace(request, "PATH", path, 1)
		if _, err := io.WriteString(conn, strings.Replace(request, "\r\n", "\r\nHost: sub.example.test\r\nConnection: close\r\n", 1)); err != nil {
			t.Fatal(err)
		}
		answer, err := io.ReadAll(conn)
		if err != nil {
			t.Fatal(err)
		}
		return date.ReplaceAllString(string(answer), "Date: now")
	}
	for _, request := range strangerRequests {
		want := ask(request, "/some-page")
		if !strings.HasPrefix(want, "HTTP/1.1 404 ") {
			t.Fatalf("an unknown page: %q", want)
		}
		for _, path := range []string{"/health", "/activate", "/sub/", "/sub/x", "/sub/x/y", "/sub/" + id + "/" + newToken(), "/sub/" + id + "/" + token + "/x", "/device/x/y"} {
			if got := ask(request, path); got != want {
				t.Errorf("%.40q %s:\n%q\nan unknown page:\n%q", request, path, got, want)
			}
		}
	}
	if got := ask(strangerRequests[0], fmt.Sprintf("/sub/%s/%s", id, token)); !strings.HasPrefix(got, "HTTP/1.1 200 ") {
		t.Errorf("the link does not work: %q", got)
	}
}

func TestHealthAnswersOnlyInsideTheServer(t *testing.T) {
	_, _, handler := openFixture(t)
	for _, tc := range []struct {
		peer, forwarded string
		want            int
	}{{"127.0.0.1:5000", "", 200}, {"[::1]:5000", "", 200}, {"127.0.0.1:5000", "unknown", 404}, {"192.0.2.1:5000", "", 404}} {
		r := httptest.NewRequest(http.MethodGet, "/health", nil)
		r.RemoteAddr = tc.peer
		if tc.forwarded != "" {
			r.Header.Set("X-Forwarded-For", tc.forwarded)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.want || tc.want == 200 && w.Body.String() != "ok\n" || tc.want == 404 && (w.Body.Len() > 0 || len(w.Header()) > 0) {
			t.Errorf("%+v: %d %q %v", tc, w.Code, w.Body, w.Header())
		}
	}
}
