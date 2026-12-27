package stats

import (
	"context"
	"fmt"
	"time"

	"xraykeeper/internal/model"
	"xraykeeper/internal/store/remote"
)

// AllowanceWatcher warns when all people together come near the monthly allowance of the server. It
// blocks nobody.
type AllowanceWatcher struct {
	Store *remote.Store
	// OnStatus gets nil when the server has no allowance.
	OnStatus func(*model.AllowanceStatus)
	// OnNotify returns an error when the message was not taken. It is then sent with the next check.
	OnNotify func(event, message string) error
}

// Check sends a message at 80% and at 100%, each once a month.
func (w *AllowanceWatcher) Check(ctx context.Context, now time.Time) error {
	if w == nil || w.Store == nil {
		return nil
	}
	status, err := w.Store.AllowanceStatus(ctx, now)
	if err != nil {
		return err
	}
	if w.OnStatus != nil {
		w.OnStatus(status)
	}
	if status == nil || status.Percent() < model.AllowanceWarnPercent || w.OnNotify == nil {
		return nil
	}
	level, text := model.AllowanceWarnPercent, "the traffic of all users is near the monthly allowance of the server"
	if status.Percent() >= 100 {
		level, text = 100, "the monthly traffic allowance of the server is used up"
	}
	// A larger allowance in the same month starts anew.
	notice := fmt.Sprintf("%s/%d/%03d", status.Start, status.GB, level)
	sent, err := w.Store.AllowanceNotice(ctx)
	if err != nil || sent == notice {
		return err
	}
	if err := w.OnNotify("traffic_allowance", text+": "+status.String()); err != nil {
		return nil // no bot, or it is starting
	}
	return w.Store.SetAllowanceNotice(ctx, notice)
}
