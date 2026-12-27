package model

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Period is a number of days, months or years.
type Period struct {
	n    int
	unit byte
}

// ParsePeriod reads a period like 30d, 1m or 1y.
func ParsePeriod(raw string) (Period, error) {
	raw = strings.ToLower(strings.TrimSpace(raw))
	bad := fmt.Errorf("%q is not a period like 30d, 1m or 1y", raw)
	if len(raw) < 2 {
		return Period{}, bad
	}
	p := Period{unit: raw[len(raw)-1]}
	most, ok := map[byte]int{'d': 3660, 'm': 120, 'y': 10}[p.unit]
	n, err := strconv.ParseUint(raw[:len(raw)-1], 10, 16)
	if !ok || err != nil || n == 0 {
		return Period{}, bad
	}
	if p.n = int(n); p.n > most {
		return Period{}, fmt.Errorf("the period %s is longer than ten years", raw)
	}
	return p, nil
}

func (p Period) String() string { return strconv.Itoa(p.n) + string(p.unit) }

// After returns the moment this many periods after a cutoff at midnight UTC. A month without the day
// ends at the first of the next one, so nobody loses a day.
func (p Period) After(cutoff time.Time, times int) time.Time {
	cutoff = cutoff.UTC()
	months := p.n * times
	switch p.unit {
	case 'd':
		return cutoff.AddDate(0, 0, p.n*times)
	case 'y':
		months *= 12
	}
	month := time.Date(cutoff.Year(), cutoff.Month()+time.Month(months), 1, 0, 0, 0, 0, time.UTC)
	end := time.Date(month.Year(), month.Month(), cutoff.Day(), 0, 0, 0, 0, time.UTC)
	if next := month.AddDate(0, 1, 0); end.After(next) {
		return next
	}
	return end
}

// Renewal is how access renews itself, for example "1m from 2030-01-31". It keeps the first end date,
// because a chain of months would lose the 31st at the first short month. Empty means no renewal.
type Renewal string

// NewRenewal renews access by a period at this end and at every later one.
func NewRenewal(p Period, end time.Time) Renewal {
	return Renewal(p.String() + " from " + ExpiryDateString(&end))
}

func (r Renewal) parts() (Period, time.Time, error) {
	period, date, _ := strings.Cut(string(r), " from ")
	p, err := ParsePeriod(period)
	if err != nil {
		return p, time.Time{}, err
	}
	first, err := ParseExpiryDate(date)
	if err != nil || first == nil {
		return p, time.Time{}, fmt.Errorf("the renewal %q has no first end date", string(r))
	}
	return p, *first, nil
}

// Period is the period alone, for a person to read.
func (r Renewal) Period() string {
	period, _, _ := strings.Cut(string(r), " from ")
	return period
}

// First returns the first end date.
func (r Renewal) First() (time.Time, error) {
	_, first, err := r.parts()
	return first, err
}

// End returns the end of the period that is running now.
func (r Renewal) End(now time.Time) (time.Time, error) {
	p, first, err := r.parts()
	if err != nil {
		return first, err
	}
	// A year and a month have at most 366 and 31 days, so this many periods are over.
	length := map[byte]int{'d': 1, 'm': 31, 'y': 366}[p.unit] * p.n
	times := max(0, int(now.Sub(first)/(24*time.Hour))/length)
	for {
		if end := p.After(first, times); end.After(now) {
			return end, nil
		}
		times++
	}
}

// ServerExpiry is the end date that a server and a subscription get. Access that renews itself does not
// end there, so nobody is cut off while the computer of the operator is switched off.
func (u User) ServerExpiry() *time.Time {
	if u.Renewal != "" {
		return nil
	}
	return u.ExpiryDate
}
