package model

import (
	"fmt"
	"time"
)

// LimitsRelease is the first release that knows a traffic month and access that renews itself.
const LimitsRelease = "2.4.0"

// MaxMonthDay is the last day that every month has.
const MaxMonthDay = 28

// CheckMonthDay refuses a day that some month does not have. 0 means no day.
func CheckMonthDay(day int) error {
	if day < 0 || day > MaxMonthDay {
		return fmt.Errorf("the day of the month must be 1 to %d, because every month has these days", MaxMonthDay)
	}
	return nil
}

// MonthStart is the last midnight UTC at which a month that starts on this day began.
func MonthStart(day int, now time.Time) time.Time {
	now = now.UTC()
	start := time.Date(now.Year(), now.Month(), day, 0, 0, 0, 0, time.UTC)
	if start.After(now) {
		start = time.Date(now.Year(), now.Month()-1, day, 0, 0, 0, 0, time.UTC)
	}
	return start
}

// NextMonthStart is when the month after the present one begins.
func NextMonthStart(day int, now time.Time) time.Time {
	start := MonthStart(day, now)
	return time.Date(start.Year(), start.Month()+1, day, 0, 0, 0, 0, time.UTC)
}

// TrafficStart is the moment from which traffic counts for a limit: the start of the traffic month, or
// of the last days when there is no day of the month.
func TrafficStart(day int, window time.Duration, now time.Time) time.Time {
	if day > 0 {
		return MonthStart(day, now)
	}
	return now.UTC().Add(-window)
}
