package model

import (
	"testing"
	"time"
)

func TestTrafficMonthStartsAtMidnightUTC(t *testing.T) {
	t.Parallel()
	east := time.FixedZone("east", 5*3600)
	for _, tc := range []struct {
		name  string
		day   int
		now   time.Time
		start string
		next  string
	}{
		{"on the day itself", 15, time.Date(2030, 3, 15, 0, 0, 0, 0, time.UTC), "2030-03-15", "2030-04-15"},
		{"a second before", 15, time.Date(2030, 3, 14, 23, 59, 59, 0, time.UTC), "2030-02-15", "2030-03-15"},
		{"over the new year", 28, time.Date(2030, 1, 3, 9, 0, 0, 0, time.UTC), "2029-12-28", "2030-01-28"},
		{"February has the last day", 28, time.Date(2030, 3, 1, 9, 0, 0, 0, time.UTC), "2030-02-28", "2030-03-28"},
		{"another time zone is already in the new month", 1, time.Date(2030, 3, 1, 3, 0, 0, 0, east), "2030-02-01", "2030-03-01"},
	} {
		start, next := MonthStart(tc.day, tc.now), NextMonthStart(tc.day, tc.now)
		if start.Format(time.DateOnly) != tc.start || next.Format(time.DateOnly) != tc.next || start.Location() != time.UTC || start.Hour() != 0 {
			t.Errorf("%s: %s to %s, want %s to %s", tc.name, start, next, tc.start, tc.next)
		}
	}
	for day, good := range map[int]bool{-1: false, 0: true, 1: true, 28: true, 29: false, 31: false} {
		if (CheckMonthDay(day) == nil) != good {
			t.Errorf("day %d: good is %v", day, !good)
		}
	}
}
