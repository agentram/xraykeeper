package diagnostics

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"xraykeeper/internal/model"
	"xraykeeper/internal/store/remote"
)

const (
	// defaultInterval is how long a line of the raw log lives: it is counted and then erased.
	defaultInterval          = 30 * time.Second
	defaultCleanupInterval   = time.Hour
	defaultMaxAccessLogBytes = 30 * 1024 * 1024
	// quietTime is how long nothing was written before the empty shell of the file is cut.
	quietTime = time.Minute
	// cutBusyBytes is how much of the log stays when it can be erased only by cutting it and Xray never pauses.
	cutBusyBytes         = 4 << 20
	readChunk            = 1 << 20
	finalReadTimeout     = 3 * time.Second
	DefaultAccessLogPath = "/var/log/xraykeeper/xray-access.log"
	DiagnosticsModeOff   = "off"
	DiagnosticsModeBasic = "basic"
	DiagnosticsModeDebug = "debug"
)

type Observer interface {
	OnConnectionEvents(count int)
	OnConnectionParseError()
	OnConnectionTailerError(operation string)
}

// Tailer counts the connections of the raw access log of Xray and erases the lines that it counted.
type Tailer struct {
	Store *remote.Store
	Path  string
	Mode  string
	// MaxBytes bounds what is read after a long stop: older lines are erased without being counted.
	MaxBytes        int64
	Interval        time.Duration
	CleanupInterval time.Duration
	SourceBucketCap int
	DebugEventCap   int
	Retention       time.Duration
	Logger          *slog.Logger
	Observer        Observer

	offset      int64
	started     bool
	lastWritten time.Time
	erase       func(f *os.File, size int64) error // tests replace it
}

// Run works until ctx ends, and then counts what is left.
func (t *Tailer) Run(ctx context.Context) error {
	if strings.TrimSpace(t.Path) == "" {
		t.Path = DefaultAccessLogPath
	}
	if !DiagnosticsEnabled(t.Mode) {
		// Xray does not write the file any more.
		if err := os.Remove(t.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove the raw connection log: %w", err)
		}
		return nil
	}
	if t.Store == nil {
		return fmt.Errorf("diagnostics tailer store is nil")
	}
	if t.Interval <= 0 {
		t.Interval = defaultInterval
	}
	if t.CleanupInterval <= 0 {
		t.CleanupInterval = defaultCleanupInterval
	}
	if t.Retention <= 0 {
		t.Retention = remote.DefaultConnectionRetention
	}
	log := t.logger().With("component", "connection-diagnostics", "path", t.Path, "mode", NormalizeMode(t.Mode))
	log.Info("connection diagnostics tailer started")
	collect := func(ctx context.Context) {
		if err := t.collect(ctx, time.Now()); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.observeTailerError("collect")
			log.Warn("counting the raw connection log failed; it is tried again", "error", err)
		}
	}
	collect(ctx)
	readTicker := time.NewTicker(t.Interval)
	cleanupTicker := time.NewTicker(t.CleanupInterval)
	defer readTicker.Stop()
	defer cleanupTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			final, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalReadTimeout)
			collect(final)
			cancel()
			log.Info("connection diagnostics tailer stopped", "reason", ctx.Err())
			return ctx.Err()
		case <-readTicker.C:
			collect(ctx)
		case <-cleanupTicker.C:
			if err := t.Store.CleanupConnectionDiagnostics(ctx, time.Now().UTC(), t.Retention); err != nil {
				t.observeTailerError("cleanup")
				log.Warn("connection diagnostics cleanup failed", "error", err)
			}
		}
	}
}

func NormalizeMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", DiagnosticsModeBasic:
		return DiagnosticsModeBasic
	case DiagnosticsModeOff:
		return DiagnosticsModeOff
	case DiagnosticsModeDebug:
		return DiagnosticsModeDebug
	default:
		return DiagnosticsModeBasic
	}
}

func DiagnosticsEnabled(mode string) bool {
	return NormalizeMode(mode) != DiagnosticsModeOff
}

// collect counts the new whole lines of the log and erases them.
//
// Xray keeps the file open and appends to it all the time. Cutting the file would lose the lines that
// Xray writes after the last read, so the counted part is erased in place: the file keeps its length and
// loses its content and its disk space. It is cut only when Xray has been quiet for a while.
func (t *Tailer) collect(ctx context.Context, now time.Time) error {
	f, err := os.OpenFile(t.Path, os.O_RDWR, 0) // #nosec G304 -- operator-controlled local path from deployment config.
	if err != nil {
		return err
	}
	defer f.Close()
	size, err := fileSize(f)
	if err != nil {
		return err
	}
	if !t.started {
		if t.offset, err = t.savedOffset(ctx, f, size); err != nil {
			return err
		}
		t.started, t.lastWritten = true, now
	}
	if size < t.offset {
		t.offset = 0 // another file, or it was cut
	}
	if t.MaxBytes > 0 && size-t.offset > t.MaxBytes {
		t.offset = size - t.MaxBytes
	}
	buf := make([]byte, readChunk)
	for {
		n, err := f.ReadAt(buf, t.offset)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		part := buf[:n]
		used := bytes.LastIndexByte(part, '\n') + 1
		if used == 0 && n == len(buf) {
			used = n // no line is that long
		}
		if used == 0 {
			break // Xray is still writing the line
		}
		events := t.parse(part[:used])
		if err := t.Store.RecordConnectionLog(ctx, events, t.offset+int64(used), t.SourceBucketCap, t.DebugEventCap, now.UTC()); err != nil {
			return err
		}
		t.offset += int64(used)
		t.lastWritten = now
		t.observeEvents(len(events))
	}
	if t.offset == 0 {
		return nil
	}
	erase := t.erase
	if erase == nil {
		erase = eraseRange
	}
	erased := erase(f, t.offset)
	if erased == nil && now.Sub(t.lastWritten) < quietTime {
		return nil
	}
	if size, err = fileSize(f); err != nil || erased == nil && size != t.offset {
		return err
	}
	if size != t.offset && t.offset < cutBusyBytes {
		// The counted lines cannot be erased while Xray writes. Their text goes at once, and their space
		// when Xray pauses.
		return overwrite(f, t.offset)
	}
	// Xray can write a line between the last look at the size and the cut. It is lost: after a quiet time
	// that is very rare, and a busy log that cannot be erased must not fill its volume.
	if err := f.Truncate(0); err != nil {
		return errors.Join(erased, err)
	}
	uncounted := size - t.offset
	t.offset = 0
	if err := t.Store.SetMeta(ctx, remote.ConnectionLogOffsetKey, "0"); err != nil {
		return err
	}
	if uncounted > 0 {
		return fmt.Errorf("the counted lines cannot be erased in place, so the log was cut with %d bytes that were not counted: %w", uncounted, erased)
	}
	return nil
}

// overwrite writes zeros over the first bytes of the file.
func overwrite(f *os.File, length int64) error {
	zeros := make([]byte, readChunk)
	for at := int64(0); at < length; at += readChunk {
		if _, err := f.WriteAt(zeros[:min(readChunk, length-at)], at); err != nil {
			return fmt.Errorf("overwrite the counted lines: %w", err)
		}
	}
	return nil
}

func fileSize(f *os.File) (int64, error) {
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}

// savedOffset is where the last agent stopped. The file can be a new one, for example after a restart of
// the server: then it is shorter, or its beginning is not erased.
func (t *Tailer) savedOffset(ctx context.Context, f *os.File, size int64) (int64, error) {
	raw, _, err := t.Store.GetMeta(ctx, remote.ConnectionLogOffsetKey)
	if err != nil {
		return 0, err
	}
	offset, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || offset <= 0 || offset > size {
		return 0, nil
	}
	first := make([]byte, 1)
	if _, err := f.ReadAt(first, 0); err != nil {
		return 0, err
	}
	if erasesInPlace && first[0] != 0 {
		return 0, nil
	}
	return offset, nil
}

func (t *Tailer) parse(text []byte) []model.ConnectionEvent {
	var events []model.ConnectionEvent
	for line := range strings.Lines(string(text)) {
		line = strings.Trim(line, "\x00\r\n ") // an erased part reads as zeros
		if line == "" {
			continue
		}
		if ev, ok := ParseAccessLine(line); ok {
			events = append(events, ev)
		} else {
			t.observeParseError()
		}
	}
	return events
}

func (t *Tailer) observeEvents(count int) {
	if t.Observer != nil && count > 0 {
		t.Observer.OnConnectionEvents(count)
	}
}

func (t *Tailer) observeParseError() {
	if t.Observer != nil {
		t.Observer.OnConnectionParseError()
	}
}

func (t *Tailer) observeTailerError(operation string) {
	if t.Observer != nil {
		t.Observer.OnConnectionTailerError(operation)
	}
}

func (t *Tailer) logger() *slog.Logger {
	if t != nil && t.Logger != nil {
		return t.Logger
	}
	return slog.Default()
}
