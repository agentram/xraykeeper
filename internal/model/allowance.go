package model

import (
	"fmt"
	"time"
)

// AllowanceWarnPercent is when the traffic of a server is near its monthly allowance.
const AllowanceWarnPercent = 80

// TrafficAllowance is how much traffic the provider gives a server for a month.
type TrafficAllowance struct {
	// GB counts 10^9 bytes, as providers do. 0 means that there is no allowance.
	GB  int64 `json:"gb"`
	Day int   `json:"day"`
}

// Check refuses values that no provider has.
func (a TrafficAllowance) Check() error {
	if a.GB < 0 || a.GB > 1_000_000_000 {
		return fmt.Errorf("the traffic allowance must be 0 to 1000000000 GB")
	}
	if a.GB > 0 && a.Day == 0 {
		return fmt.Errorf("the traffic allowance needs the day on which its month starts")
	}
	return CheckMonthDay(a.Day)
}

// AllowanceStatus is what all people together used of the allowance since the start of its month.
type AllowanceStatus struct {
	TrafficAllowance
	Start     string `json:"start"`
	UsedBytes int64  `json:"used_bytes"`
}

// NewAllowanceStatus is the status for the month that is running.
func NewAllowanceStatus(a TrafficAllowance, used int64, now time.Time) AllowanceStatus {
	return AllowanceStatus{TrafficAllowance: a, Start: MonthStart(a.Day, now).Format(time.DateOnly), UsedBytes: used}
}

// Percent is the used part of the allowance.
func (s AllowanceStatus) Percent() int64 {
	if s.GB <= 0 {
		return 0
	}
	return s.UsedBytes / (s.GB * 10_000_000)
}

func (s AllowanceStatus) String() string {
	return fmt.Sprintf("%.1f GB of %d GB since %s UTC (%d%%)", float64(s.UsedBytes)/1e9, s.GB, s.Start, s.Percent())
}
