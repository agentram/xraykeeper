package cli

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/util"
)

func TestGeodataIsCheckedBeforeItIsUsed(t *testing.T) {
	body, sums, status := "", "", http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".sha256sum") {
			if sums == "" {
				http.NotFound(w, r)
				return
			}
			fmt.Fprint(w, sums)
			return
		}
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	defer server.Close()
	url := server.URL + "/geoip.dat"
	good := strings.Repeat("a", 1000)
	sum := func(text string) string { return util.SHA256Bytes([]byte(text)) + "  geoip.dat\n" }
	for name, tc := range map[string]struct {
		last, body, sums string
		status           int
		standard         string
		want, refused    string
	}{
		"first copy":                 {body: good, sums: sum(good), want: good},
		"new copy":                   {last: good, body: good + "b", sums: sum(good + "b"), want: good + "b"},
		"damaged on the way":         {last: good, body: good + "b", sums: sum(good), want: good},
		"damaged first copy":         {body: good + "b", sums: sum(good), refused: "does not match its checksum"},
		"suddenly small":             {last: good, body: good[:499], sums: sum(good[:499]), want: good},
		"half":                       {last: good, body: good[:500], sums: sum(good[:500]), want: good[:500]},
		"suddenly large":             {last: good, body: good + good + "b", sums: sum(good + good + "b"), want: good},
		"no answer":                  {last: good, body: "x", sums: sum("x"), status: http.StatusBadGateway, want: good},
		"no checksum of a publisher": {body: good, refused: "no checksum"},
		"old copy without checksum":  {last: good, body: good + "b", want: good},
		"own address, no checksum":   {body: good, standard: "https://lists.example.test/geoip.dat", want: good},
		"own address, a page of it":  {body: good, sums: "<html>", standard: "https://lists.example.test/geoip.dat", want: good},
		"own address, other size":    {last: good, body: good[:100], standard: "https://lists.example.test/geoip.dat", want: good[:100]},
		"own address, wrong one":     {body: good, sums: sum("x"), standard: "https://lists.example.test/geoip.dat", refused: "does not match"},
		"a page in place of it":      {body: good, sums: "<html>", refused: "no SHA-256 checksum"},
		"empty":                      {sums: sum(""), refused: "is empty"},
	} {
		t.Run(name, func(t *testing.T) {
			body, sums, status = tc.body, tc.sums, http.StatusOK
			if tc.status != 0 {
				status = tc.status
			}
			dir := t.TempDir()
			dst := filepath.Join(dir, "geoip.dat")
			if tc.last != "" {
				if err := os.WriteFile(dst, []byte(tc.last), 0o600); err != nil {
					t.Fatal(err)
				}
				old := time.Now().Add(-2 * proxyGeodataRefreshInterval)
				if err := os.Chtimes(dst, old, old); err != nil {
					t.Fatal(err)
				}
			}
			standard := tc.standard
			if standard == "" {
				standard = url
			}
			err := (&App{ctx: t.Context()}).ensureDownloadedAsset(t.Context(), url, standard, dst)
			if tc.refused != "" {
				if err == nil || !strings.Contains(err.Error(), tc.refused) {
					t.Fatalf("err = %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			got, _ := os.ReadFile(dst)
			if string(got) != tc.want {
				t.Errorf("%d bytes in use, want %d", len(got), len(tc.want))
			}
			if files, err := os.ReadDir(dir); err != nil || len(files) > 1 {
				t.Errorf("left %v, %v", files, err)
			}
			if st, err := os.Stat(dst); err == nil && tc.want == tc.last && time.Since(st.ModTime()) < proxyGeodataRefreshInterval {
				t.Error("an old copy looks new, so doctor would not warn")
			}
		})
	}
}
