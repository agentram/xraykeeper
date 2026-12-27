package monitor

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"xraykeeper/internal/model"
)

// Unit says how the value of a limit is written.
type Unit string

const (
	Percent  Unit = "percent"
	Megabyte Unit = "MB"
	Days     Unit = "days"
	Duration Unit = "time"
	Times    Unit = "times"
)

// Limit is one threshold or time of the monitor. docs/monitoring.md has the source of each default.
type Limit struct {
	Name    string
	Unit    Unit
	Default string
	Text    string
}

// AllLimits lists every limit that `monitor on --set` changes. A name that ends with -for is how long a
// problem has to last before it counts.
var AllLimits = []Limit{
	{"xray-for", Duration, "3m", "Xray does not answer"},
	{"agent-for", Duration, "3m", "xraykeeper-agent does not answer"},
	{"answer", Duration, "5s", "how long Docker and xraykeeper-agent have for an answer (3s to 6s)"},
	{"docker-for", Duration, "3m", "Docker does not answer"},
	{"container-for", Duration, "3m", "a container is down or keeps restarting"},
	{"memory", Megabyte, "64", "available memory below this"},
	{"memory-for", Duration, "2m", ""},
	{"killed", Duration, "10m", "how long a program that the system stopped for lack of memory stays a problem"},
	{"disk", Percent, "15", "free space below this is a warning"},
	{"disk-for", Duration, "15m", ""},
	{"disk-critical", Percent, "5", "free space below this is critical"},
	{"disk-critical-for", Duration, "5m", ""},
	{"inodes", Percent, "15", "free inodes below this are a warning"},
	{"inodes-for", Duration, "15m", ""},
	{"inodes-critical", Percent, "5", "free inodes below this are critical"},
	{"inodes-critical-for", Duration, "5m", ""},
	{"connections", Percent, "70", "a connection table that is fuller is a warning"},
	{"connections-critical", Percent, "90", "a connection table that is fuller is critical"},
	{"connections-for", Duration, "5m", ""},
	{"connections-critical-for", Duration, "2m", ""},
	{"certificate", Days, "", "days before the end; the default is a quarter of the lifetime, 21 days at most"},
	{"certificate-for", Duration, "30m", ""},
	{"traffic", Percent, strconv.Itoa(model.AllowanceWarnPercent), "of the monthly allowance is a warning"},
	{"traffic-critical", Percent, "100", "of the monthly allowance is critical"},
	{"cpu", Percent, "90", "a processor that is busier is a warning"},
	{"cpu-for", Duration, "15m", ""},
	{"haproxy-for", Duration, "3m", "HAProxy does not answer"},
	{"web-for", Duration, "3m", "the web page does not answer"},
	{"delivery-for", Duration, "3m", "the delivery of subscriptions does not answer"},
	{"change-errors", Times, "2", "the agent fails to change users in Xray, within 15 minutes"},
	{"names-for", Duration, "10m", "names cannot be resolved; asked together with the target"},
	{"restart-due", Days, "7", "an update waits for a restart of the server"},
	{"updates", Days, "3", "security updates do not work"},
	{"updates-for", Duration, "12h", ""},
	{"target-every", Duration, "5m", "time between two tries of the REALITY target"},
	{"target-for", Duration, "10m", "the REALITY target does not answer"},
	{"backends-for", Duration, "5m", "an entry server cannot use one of its servers"},
	{"backends-critical-for", Duration, "2m", "it can use none of them"},
	{"clock", Duration, "5m", "how far the clock may be off"},
	{"clock-for", Duration, "15m", ""},
	{"facts", Duration, "5m", "age of the facts that the timer writes"},
	{"removed-for", Duration, "10m", "XrayKeeper is not on the server any more"},
}

// Limits are the values in use, by name.
type Limits map[string]string

// NewLimits checks changed values and adds the defaults.
func NewLimits(changed map[string]string) (Limits, error) {
	limits := Limits{}
	for _, limit := range AllLimits {
		limits[limit.Name] = limit.Default
	}
	for name, value := range changed {
		if err := CheckLimit(name, value); err != nil {
			return nil, err
		}
		limits[name] = value
	}
	for _, name := range []string{"disk", "inodes"} {
		if limits.number(name) < limits.number(name+"-critical") {
			return nil, fmt.Errorf("%s-critical is above %s", name, name)
		}
	}
	for _, name := range []string{"connections", "traffic"} {
		if limits.number(name) > limits.number(name+"-critical") {
			return nil, fmt.Errorf("%s-critical is below %s", name, name)
		}
	}
	return limits, nil
}

// CheckLimit refuses an unknown name and a value that does not fit.
func CheckLimit(name, value string) error {
	for _, limit := range AllLimits {
		if limit.Name != name {
			continue
		}
		if limit.Unit == Duration {
			d, err := time.ParseDuration(value)
			switch {
			case err != nil || d < 0 || d > 24*time.Hour:
				return fmt.Errorf("%s is a time up to 24h, for example %s", name, limit.Default)
			case name == "answer" && (d < 3*time.Second || d > 6*time.Second):
				// The timer asks a few times and has collectTime. The agent itself waits 2 seconds for Xray.
				return fmt.Errorf("%s is a time from 3s to 6s", name)
			}
			return nil
		}
		n, err := strconv.Atoi(value)
		most := map[Unit]int{Percent: 100, Megabyte: 1 << 20, Days: 365, Times: 1000}[limit.Unit]
		if err != nil || n < 1 || n > most {
			return fmt.Errorf("%s is a number from 1 to %d (%s)", name, most, limit.Unit)
		}
		return nil
	}
	names := make([]string, len(AllLimits))
	for i, limit := range AllLimits {
		names[i] = limit.Name
	}
	return fmt.Errorf("there is no limit %q; the limits are %s", name, strings.Join(names, ", "))
}

// Every value was checked before, so the errors cannot happen.
func (l Limits) number(name string) float64 {
	n, _ := strconv.Atoi(l[name])
	return float64(n)
}

func (l Limits) days(name string) time.Duration {
	return time.Duration(l.number(name)) * 24 * time.Hour
}

// Time returns the value of a limit that is a time.
func (l Limits) Time(name string) time.Duration {
	d, _ := time.ParseDuration(l[name])
	return d
}

// lasts is how long a problem of this level has to last before it counts.
func (l Limits) lasts(id string, level Level) time.Duration {
	id, _, _ = strings.Cut(id, ":")
	if _, own := l[id+"-critical-for"]; own && level == Critical {
		return l.Time(id + "-critical-for")
	}
	return l.Time(id + "-for") // without such a limit the problem counts at once
}
