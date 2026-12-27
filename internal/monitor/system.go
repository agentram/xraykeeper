package monitor

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// changeErrorsWindow is the window of the old alert of Prometheus.
const changeErrorsWindow = 15 * time.Minute

// cpuTimes are the counters of /proc/stat since the start of the system.
type cpuTimes struct{ all, idle, stolen float64 }

func readCPU(proc string) (cpuTimes, bool) {
	file, err := os.Open(filepath.Join(proc, "stat")) // #nosec G304 -- a fixed name in /proc.
	if err != nil {
		return cpuTimes{}, false
	}
	defer file.Close()
	line, err := bufio.NewReader(file).ReadString('\n')
	fields := strings.Fields(line)
	// cpu user nice system idle iowait irq softirq steal; the two for guests are a part of user and nice.
	if err != nil || len(fields) < 9 || fields[0] != "cpu" {
		return cpuTimes{}, false
	}
	var out cpuTimes
	for i, field := range fields[1:9] {
		n, err := strconv.ParseFloat(field, 64)
		if err != nil {
			return cpuTimes{}, false
		}
		out.all += n
		switch i {
		case 3, 4: // waiting for the disk is not work
			out.idle += n
		case 7:
			out.stolen = n
		}
	}
	return out, true
}

// since returns the work between two readings, or nil when nothing can be said.
func (c cpuTimes) since(before cpuTimes) *CPU {
	all := c.all - before.all
	if before.all == 0 || all <= 0 {
		return nil
	}
	share := func(part float64) float64 { return 100 * max(0, part) / all }
	return &CPU{Busy: 100 - share(c.idle-before.idle), Stolen: share(c.stolen - before.stolen)}
}

var periodicSetting = regexp.MustCompile(`^\s*APT::Periodic::(Unattended-Upgrade|Update-Package-Lists)\s+"?(\d+)"?\s*;`)

// updatesAge returns how long the security updates have not worked, beyond the days that they wait by
// themselves. apt touches a stamp after each run that worked. nil: they are off, never ran, or it is no
// system with apt.
func updatesAge(root string, now time.Time) *time.Duration {
	names, err := filepath.Glob(filepath.Join(root, "etc/apt/apt.conf.d/*")) // sorted, and the last one wins, as in apt
	if err != nil {
		return nil
	}
	every := map[string]int{}
	for _, name := range names {
		raw, err := os.ReadFile(name) // #nosec G304 -- the settings of apt.
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(raw)) {
			if match := periodicSetting.FindStringSubmatch(line); match != nil {
				every[match[1]], _ = strconv.Atoi(match[2])
			}
		}
	}
	var worst *time.Duration
	for setting, stamp := range map[string]string{"Update-Package-Lists": "update-stamp", "Unattended-Upgrade": "upgrade-stamp"} {
		if every["Unattended-Upgrade"] == 0 || every[setting] == 0 {
			continue
		}
		info, err := os.Stat(filepath.Join(root, "var/lib/apt/periodic", stamp))
		if err != nil {
			continue
		}
		age := max(0, now.Sub(info.ModTime())-time.Duration(every[setting]-1)*24*time.Hour)
		if worst == nil || age > *worst {
			worst = &age
		}
	}
	return worst
}

// restartDue keeps since when the system has waited for a restart, and forgets it after the restart.
func restartDue(root string, since, now time.Time) time.Time {
	info, err := os.Stat(filepath.Join(root, "run/reboot-required"))
	switch {
	case os.IsNotExist(err):
		return time.Time{}
	case err != nil || !since.IsZero():
		return since
	}
	return earlier(info.ModTime().UTC(), now.UTC())
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// counted is a counter of the agent at one moment.
type counted struct {
	at time.Time
	n  float64
}

// grown adds a reading and returns by how much the counter grew within the window. A counter that is lower
// than before started again with the agent.
func grown(readings []counted, now time.Time, n float64) ([]counted, float64) {
	readings = append(readings, counted{now, n})
	for len(readings) > 1 && now.Sub(readings[1].at) >= changeErrorsWindow {
		readings = readings[1:]
	}
	total := 0.0
	for i := 1; i < len(readings); i++ {
		if step := readings[i].n - readings[i-1].n; step >= 0 {
			total += step
		} else {
			total += readings[i].n
		}
	}
	return readings, total
}
