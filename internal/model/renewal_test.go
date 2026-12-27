package model

import (
	"testing"
	"time"
)

func cutoff(t *testing.T, date string) time.Time {
	t.Helper()
	at, err := ParseExpiryDate(date)
	if err != nil {
		t.Fatal(err)
	}
	return *at
}

func TestPeriod(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"", "m", "0m", "-1m", "1w", "1.5m", "30", "11y", "121m", "99999999999d"} {
		if _, err := ParsePeriod(bad); err == nil {
			t.Errorf("%q is taken as a period", bad)
		}
	}
	for _, tc := range []struct{ from, period, want string }{
		{"2030-01-15", "30d", "2030-02-14"},
		{"2030-01-15", "1m", "2030-02-15"},
		{"2030-01-31", "1m", "2030-02-28"},
		{"2030-01-30", "1m", "2030-02-28"},
		{"2030-01-29", "1m", "2030-02-28"},
		{"2030-12-31", "2m", "2031-02-28"},
		{"2032-02-29", "1y", "2033-02-28"},
		{"2030-04-30", "1m", "2030-05-31"},
	} {
		p, err := ParsePeriod(tc.period)
		if err != nil {
			t.Fatal(err)
		}
		end := p.After(cutoff(t, tc.from), 1)
		if got := ExpiryDateString(&end); got != tc.want {
			t.Errorf("%s + %s = %s, want %s", tc.from, tc.period, got, tc.want)
		}
	}
}

func TestRenewalKeepsItsDay(t *testing.T) {
	t.Parallel()
	month, _ := ParsePeriod("1m")
	thirty, _ := ParsePeriod("30d")
	for _, tc := range []struct {
		period    Period
		first     string
		now, want string
	}{
		{month, "2030-01-30", "2030-01-10", "2030-01-30"},
		{month, "2030-01-30", "2030-01-30", "2030-01-30"}, // the last day still counts
		{month, "2030-01-30", "2030-01-31", "2030-02-28"},
		{month, "2030-01-30", "2030-03-01", "2030-03-30"}, // February did not move it
		{month, "2030-01-30", "2037-08-31", "2037-09-30"},
		{thirty, "2030-01-10", "2030-01-11", "2030-02-09"},
		{thirty, "2020-01-10", "2030-01-10", "2030-01-17"},
	} {
		r := NewRenewal(tc.period, cutoff(t, tc.first))
		now, _ := time.Parse(time.DateOnly, tc.now)
		end, err := r.End(now)
		if err != nil {
			t.Fatal(err)
		}
		if got := ExpiryDateString(&end); got != tc.want || !end.After(now) {
			t.Errorf("%s on %s ends %s, want %s", r, tc.now, got, tc.want)
		}
	}
	for _, bad := range []Renewal{"1m", "1m from soon", "x from 2030-01-01"} {
		if _, err := bad.End(time.Now()); err == nil {
			t.Errorf("%q is taken as a renewal", bad)
		}
	}
}

// The end must be the first one after now for every day, also where the estimate of the number of periods
// is far off.
func TestRenewalEndIsTheNextOne(t *testing.T) {
	t.Parallel()
	for _, period := range []string{"1d", "30d", "1m", "7m", "1y"} {
		p, _ := ParsePeriod(period)
		first := cutoff(t, "2028-02-29")
		r := NewRenewal(p, first)
		for day, k := first.AddDate(0, 0, -3), 0; day.Year() < 2042; day = day.AddDate(0, 0, 1) {
			for !p.After(first, k).After(day) {
				k++
			}
			if end, err := r.End(day); err != nil || !end.Equal(p.After(first, k)) {
				t.Fatalf("%s on %s: %s, want %s (%v)", r, day, end, p.After(first, k), err)
			}
		}
	}
}
