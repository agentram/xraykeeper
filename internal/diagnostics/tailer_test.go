package diagnostics

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/store/remote"
)

type rawLog struct {
	t     *testing.T
	path  string
	store *remote.Store
}

func newRawLog(t *testing.T) *rawLog {
	t.Helper()
	store, err := remote.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return &rawLog{t: t, path: filepath.Join(t.TempDir(), "xray-access.log"), store: store}
}

// tailer is a new process of the agent.
func (l *rawLog) tailer() *Tailer { return &Tailer{Store: l.store, Path: l.path} }

func accessLine(at time.Time) string {
	return at.UTC().Format("2006/01/02 15:04:05.000000") + " from 192.0.2.7:4242 accepted tcp:example.net:443 [vless-reality >> direct] email: alice@global\n"
}

func (l *rawLog) write(text string) {
	l.t.Helper()
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		l.t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(text); err != nil {
		l.t.Fatal(err)
	}
}

func (l *rawLog) counted() int {
	l.t.Helper()
	now := time.Now().UTC()
	got, err := l.store.ConnectionDiagnostics(context.Background(), "alice@global", now.Add(-48*time.Hour), now.Add(time.Hour), 5)
	if err != nil {
		l.t.Fatal(err)
	}
	return int(got.AcceptedCount)
}

func (l *rawLog) collect(tailer *Tailer, now time.Time, want int) {
	l.t.Helper()
	if err := tailer.collect(context.Background(), now); err != nil {
		l.t.Fatal(err)
	}
	if got := l.counted(); got != want {
		l.t.Fatalf("%d connections are counted, want %d", got, want)
	}
}

func (l *rawLog) left() string {
	l.t.Helper()
	raw, err := os.ReadFile(l.path)
	if err != nil {
		l.t.Fatal(err)
	}
	return string(bytes.Trim(raw, "\x00"))
}

func TestCountedLinesAreErased(t *testing.T) {
	l, now := newRawLog(t), time.Now()
	line := accessLine(now)
	l.write(line + line + "not a line of Xray\n" + line[:40])
	tailer := l.tailer()
	l.collect(tailer, now, 2)
	if left := l.left(); left != line[:40] {
		t.Fatalf("the file still has %q", left)
	}
	l.write(line[40:])
	l.collect(tailer, now, 3)
	if left := l.left(); left != "" {
		t.Fatalf("the file still has %q", left)
	}
	l.collect(tailer, now.Add(2*quietTime), 3)
	if st, err := os.Stat(l.path); err != nil || st.Size() != 0 {
		t.Fatalf("a quiet file keeps its length: %v, %v", st.Size(), err)
	}
	l.write(line)
	l.collect(tailer, now, 4)
	l.collect(l.tailer(), now, 4)
}

func TestARestartNeitherLosesNorRepeatsConnections(t *testing.T) {
	l, now := newRawLog(t), time.Now()
	line := accessLine(now)
	l.write(line + line)
	l.collect(l.tailer(), now, 2) // also what Xray wrote before the first agent
	l.write(line)
	l.collect(l.tailer(), now, 3)

	// The record fails, so the lines stay for the next time.
	l.write(line)
	broken := l.tailer()
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	if err := broken.collect(stopped, now); err == nil || l.left() == "" {
		t.Fatalf("lines that were not counted are erased: %v", err)
	}
	l.collect(l.tailer(), now, 4)

	// A restart of the server gives a new file that can already be longer than the old place.
	if err := os.Remove(l.path); err != nil {
		t.Fatal(err)
	}
	l.write(line)
	l.collect(l.tailer(), now, 5)
	if erasesInPlace {
		l.write(line)
		l.collect(l.tailer(), now, 6)
		if err := os.Remove(l.path); err != nil {
			t.Fatal(err)
		}
		l.write(line + line + line + line)
		l.collect(l.tailer(), now, 10)
	}
}

func TestLinesWrittenWhileTheFileIsErasedAreCounted(t *testing.T) {
	if !erasesInPlace {
		t.Skip("only Linux erases a file in place")
	}
	l, now := newRawLog(t), time.Now()
	l.write("")
	stop, written := make(chan struct{}), make(chan int)
	go func() {
		n := 0
		defer func() { written <- n }()
		f, err := os.OpenFile(l.path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Error(err)
			return
		}
		defer f.Close()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := f.WriteString(accessLine(now)); err != nil {
				t.Error(err)
				return
			}
			if n++; n%2 == 0 {
				time.Sleep(time.Millisecond)
			}
		}
	}()
	tailer := l.tailer()
	for round, started := 0, time.Now(); time.Since(started) < 2*time.Second; round++ {
		if round%5 == 0 {
			tailer = l.tailer()
		}
		if err := tailer.collect(context.Background(), now); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	total := <-written
	l.collect(tailer, now, total)
	if l.left() != "" || total < 200 {
		t.Fatalf("the file still has %d bytes after %d lines", len(l.left()), total)
	}
}

func TestAFileSystemThatCannotEraseInPlace(t *testing.T) {
	l, now := newRawLog(t), time.Now()
	tailer := l.tailer()
	tailer.erase = func(*os.File, int64) error { return errors.ErrUnsupported }
	l.write(accessLine(now))
	l.collect(tailer, now, 1)
	if st, err := os.Stat(l.path); err != nil || st.Size() != 0 {
		t.Fatalf("the file keeps its lines: %v, %v", st.Size(), err)
	}
}

func TestABusyLogThatCannotBeErased(t *testing.T) {
	l, now := newRawLog(t), time.Now()
	line := accessLine(now)
	tailer := l.tailer()
	tailer.erase = func(*os.File, int64) error {
		l.write(line) // Xray writes after each reading
		return errors.ErrUnsupported
	}
	l.write(line)
	l.collect(tailer, now, 1)
	if left := l.left(); left != line {
		t.Fatalf("counted lines stay, or a new one is gone: %q", left)
	}
	l.collect(tailer, now, 2)

	// The volume must not fill up, also when Xray never pauses.
	l.write(strings.Repeat("-", cutBusyBytes) + "\n")
	if err := tailer.collect(context.Background(), now); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("nobody hears about the cut: %v", err)
	}
	if st, err := os.Stat(l.path); err != nil || st.Size() != 0 {
		t.Fatalf("the log grows: %v, %v", st.Size(), err)
	}
	tailer.erase = nil
	l.write(line)
	l.collect(tailer, now, 4)
}

func TestOldLinesAfterALongStopAreErased(t *testing.T) {
	l, now := newRawLog(t), time.Now()
	line := accessLine(now)
	for range 100 {
		l.write(line)
	}
	tailer := l.tailer()
	tailer.MaxBytes = int64(10 * len(line))
	l.collect(tailer, now, 10)
	if l.left() != "" {
		t.Fatal("lines that are not counted stay")
	}
}

func TestTheAgentCountsWhatIsLeftWhenItStops(t *testing.T) {
	l, now := newRawLog(t), time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- l.tailer().Run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	l.write(accessLine(now))
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if got := l.counted(); got != 1 || l.left() != "" {
		t.Fatalf("%d counted, %q left", got, l.left())
	}
}

func TestDiagnosticsOffRemovesTheFile(t *testing.T) {
	l := newRawLog(t)
	l.write(accessLine(time.Now()))
	for range 2 {
		tailer := l.tailer()
		tailer.Mode = "off"
		if err := tailer.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(l.path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal(fmt.Errorf("the file is still there: %w", err))
		}
	}
}
