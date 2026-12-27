package subscription

import (
	"strings"
	"testing"
	"time"
)

func TestPageTellsFromWhichDayTheTrafficCounts(t *testing.T) {
	t.Parallel()
	at := time.Date(2030, 3, 5, 10, 0, 0, 0, time.UTC)
	for _, text := range pageTexts {
		d := pageData{Text: text}
		d.addStatus(&Status{QuotaBytes: int64p(100), UsedBytes: int64p(40), UsageAt: &at, QuotaDay: 10})
		start := text.date(time.Date(2030, 2, 10, 0, 0, 0, 0, time.UTC))
		if !strings.Contains(d.LeftNote, start) || strings.Contains(d.LeftNote, text.LeftNote) {
			t.Errorf("%s: %q", text.Lang, d.LeftNote)
		}
		d = pageData{Text: text}
		d.addStatus(&Status{QuotaBytes: int64p(100), UsedBytes: int64p(40), UsageAt: &at})
		if !strings.Contains(d.LeftNote, text.LeftNote) {
			t.Errorf("%s without a day: %q", text.Lang, d.LeftNote)
		}
	}
}
