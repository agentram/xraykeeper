package cli

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// geodataChecksumSuffix is what both publishers of the presets add to the name of a file. The file has the
// form of sha256sum: the checksum, two spaces and the name.
const geodataChecksumSuffix = ".sha256sum"

// geodataSizeFactor limits how much a list may grow or shrink against the copy that is in use. Measured on
// the 11,462 releases with a list that both publishers of the presets made until December 2026: from one
// release to the next no list doubled or halved, except for a damaged one in November 2026 (13 % of its size,
// back after a day) and one in July 2021 (nine times its size, for a week). Copies that are a year old stay
// within the limit too, except for the list that changed its size for good at that time.
const geodataSizeFactor = 2

var errNoChecksum = errors.New("there is no checksum beside it")

// ensureDownloadedAsset refreshes a list of addresses. A new file that does not match its checksum, or has a
// very different size, is not used: the last good copy stays, and without one the deploy stops. standard is
// the address of the preset; only a file from another address may come without a checksum.
func (a *App) ensureDownloadedAsset(ctx context.Context, url, standard, dst string) error {
	last, statErr := os.Stat(dst)
	if statErr == nil && time.Since(last.ModTime()) <= proxyGeodataRefreshInterval {
		return nil
	}
	var lastSize int64
	if statErr == nil {
		lastSize = last.Size()
	}
	err := a.downloadGeodata(ctx, url, standard, dst, lastSize)
	if err == nil || lastSize == 0 || ctx.Err() != nil {
		return err
	}
	a.log().Warn("a new list of addresses was not taken; the last good copy stays in use", "file", dst, "age", time.Since(last.ModTime()).Round(time.Hour), "error", err)
	return nil
}

func (a *App) downloadGeodata(ctx context.Context, url, standard, dst string, lastSize int64) error {
	want, err := geodataChecksum(ctx, url)
	if err != nil && url != standard {
		// Storage answers in many ways for a file that it does not have.
		a.log().Warn("a list of addresses comes without a checksum", "file", filepath.Base(dst), "reason", err)
		want = ""
	} else if err != nil {
		return fmt.Errorf("read the checksum of %s: %w", url, err)
	}
	body, err := openDownload(ctx, url)
	if err != nil {
		return err
	}
	defer body.Close()
	f, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	sum := sha256.New()
	size, err := io.Copy(io.MultiWriter(f, sum), body)
	if err = cmp.Or(err, f.Close()); err != nil {
		return fmt.Errorf("download %s: %w", url, err)
	}
	if got := hex.EncodeToString(sum.Sum(nil)); want != "" && got != want {
		return fmt.Errorf("%s does not match its checksum. The publisher may be changing it right now: try again in a few minutes", url)
	}
	if size == 0 {
		return fmt.Errorf("%s is empty", url)
	}
	if url == standard && lastSize > 0 && (size > lastSize*geodataSizeFactor || size*geodataSizeFactor < lastSize) {
		return fmt.Errorf("%s has %d bytes now and had %d before, which looks like a damaged list. If the publisher changed it on purpose, delete %s and deploy again", url, size, lastSize, dst)
	}
	return os.Rename(f.Name(), dst)
}

func geodataChecksum(ctx context.Context, url string) (string, error) {
	body, err := openDownload(ctx, url+geodataChecksumSuffix)
	if err != nil {
		return "", err
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, 4<<10))
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return "", errors.New("the file with it is empty")
	}
	sum := strings.ToLower(fields[0])
	if decoded, err := hex.DecodeString(sum); err != nil || len(decoded) != sha256.Size {
		return "", errors.New("the file beside it holds no SHA-256 checksum")
	}
	return sum, nil
}

// openDownload gives errNoChecksum for a file that does not exist.
func openDownload(ctx context.Context, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusOK {
		return resp.Body, nil
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound && strings.HasSuffix(url, geodataChecksumSuffix) {
		return nil, errNoChecksum
	}
	return nil, fmt.Errorf("download %s: unexpected status %s", url, resp.Status)
}
