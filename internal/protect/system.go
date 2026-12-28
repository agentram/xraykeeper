package protect

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// The settings of the part "system", in the order in which a plan shows them.
const (
	SettingConntrack   = "conntrack"
	SettingJournal     = "journal"
	SettingPanic       = "panic"
	SettingLiveRestore = "live-restore"
	SettingTime        = "time"
	SettingFail2ban    = "fail2ban"
	SettingZone        = "zone"
	SettingCongestion  = "bbr"
	SettingSwappiness  = "swappiness"
	SettingGreeting    = "greeting"
)

var settingTitles = map[string]string{
	SettingConntrack: "Table of connections", SettingJournal: "Journal", SettingPanic: "Restart after a crash",
	SettingLiveRestore: "Restart of Docker", SettingTime: "Clock", SettingFail2ban: "Guessing of passwords",
	SettingZone: "Time zone", SettingCongestion: "Speed with loss", SettingSwappiness: "Use of swap", SettingGreeting: "Greeting",
}

const (
	// connections is the size of the table that the playbooks of 2.5 set. Without it Linux 5.15 and later takes
	// the size of the hash table, 7,680 on a server with 1 GB.
	connections = 65536
	// silentDefault is how long Linux remembers a silent connection, in seconds: five days. The playbooks set a day.
	silentDefault = 432000
	silentTime    = 86400
	// smallDisk in KiB: by default the journal takes a tenth of the disk and at most 4 GB (journald.conf(5)), so up
	// to 40 GB it takes the whole tenth. That the limit starts there is a choice.
	smallDisk = 40 * 1024 * 1024
	// restartAfter are the seconds between a crash of the kernel and the restart, a choice.
	restartAfter = 10

	sizeKey  = "net.netfilter.nf_conntrack_max"
	timeKey  = "net.netfilter.nf_conntrack_tcp_timeout_established"
	panicKey = "kernel.panic"
	swapKey  = "vm.swappiness"
	paceKey  = "net.ipv4.tcp_congestion_control"

	// swapDefault is the value of Linux, and swapLate the one of the playbooks of 2.5: programs stay in memory longer, and
	// the cache of files goes first. Nobody measured it for this service.
	swapDefault = 60
	swapLate    = 10

	// paceDefault is the value of Debian and Ubuntu. Measured on 28 December 2026 with Linux 6.8 (100 Mbit/s, 60 ms, one
	// connection): BBR kept 82 Mbit/s with 0.5 % loss and 71 with 2 %, cubic 9 and 2.5. Without loss BBR had 81, cubic 93.
	paceDefault = "cubic"
	pace        = "bbr"

	// greetingVersion grows when the greeting changes.
	greetingVersion = "1"

	// Files that somebody adds later with a higher number win over ours.
	conntrackFile = "/etc/sysctl.d/10-xraykeeper-conntrack.conf"
	panicFile     = "/etc/sysctl.d/10-xraykeeper-panic.conf"
	swapFileKey   = "/etc/sysctl.d/10-xraykeeper-swap.conf"
	paceFile      = "/etc/sysctl.d/10-xraykeeper-bbr.conf"
	// greetingFile has the name of the one of the playbooks, and takes its place.
	greetingFile = "/etc/update-motd.d/99-xraykeeper"
	newsFile     = "/etc/default/motd-news"
	modulesFile  = "/etc/modules-load.d/xraykeeper.conf"
	journalFile  = "/etc/systemd/journald.conf.d/10-xraykeeper.conf"
	dockerFile   = "/etc/docker/daemon.json"
	// jailFile has another name than the file of the playbooks, jail.d/xraykeeper.local, which stays theirs.
	jailFile = "/etc/fail2ban/jail.d/xraykeeper-sshd.local"
)

// Setting is one setting of the part "system".
type Setting struct {
	Name  string `json:"name"`
	State State  `json:"state"`
	Text  string `json:"text"`
	Next  string `json:"next,omitempty"`

	unknown  bool // kept, because the server did not tell
	script   string
	installs bool
}

// Title is the name for people.
func (s Setting) Title() string { return settingTitles[s.Name] }

// Script returns what makes the planned change, as root. It takes its own steps back when one of them fails.
func (s Setting) Script() string { return s.script }

// Comfort reports whether a server without the setting is as safe and works as well.
func (s Setting) Comfort() bool {
	return slices.Contains([]string{SettingZone, SettingCongestion, SettingSwappiness, SettingGreeting}, s.Name)
}

// Installs reports whether the change needs a package first.
func (s Setting) Installs() bool { return s.installs }

// assignment is a value in a file of settings.
type assignment struct{ file, value string }

// System is what the server says about the settings of its system.
type System struct {
	Container bool // of a provider: the kernel and the clock are not ours

	sysctlKnown bool
	sysctl      map[string][]assignment // in the order in which they count: the last one wins
	writable    []string                // SettingConntrack, SettingPanic, SettingCongestion, SettingSwappiness
	swappiness  int64
	swapKnown   bool
	congestion  string // how TCP finds its speed, or empty
	bbr         bool   // the kernel has it
	greeting    string // the version of ours, none, or empty when the server has no greetings of this kind
	news        bool   // the greeting shows news of Ubuntu
	silent      int64  // seconds, or 0
	panicAfter  int64
	panicKnown  bool
	// atStart is set when the table of connections is there before the server reads its files of settings.
	atStart bool
	// loads is set when the table is not there yet and its module can be loaded.
	loads bool

	journalKnown bool
	journal      map[string][]assignment
	journalDisk  int64 // size of the file system with the journal in KiB, or 0 when the journal is not on a disk

	docker        bool
	dockerService bool
	dockerInfo    []string // live-restore, and the state of a swarm
	dockerArgs    []string // of the arguments of the daemon only the names that matter here
	argsKnown     bool
	dockerJSON    string // none, empty, unset, true, false or broken
	dockerNewer   bool   // daemon.json changed after Docker read it

	time       map[string]string
	timeKeeper string // the active service
	timeMasked bool

	fail2ban bool // installed
	jail     bool // it watches SSH
	ignored  []string
	guard    string // another program that does the same
}

func parseSystem(one map[string]string, many map[string][]string) System {
	s := System{
		Container:     one["CONTAINER"] == "1",
		sysctlKnown:   one["SYSCTL_READ"] == "1",
		sysctl:        assignments(many["SYSCTL"]),
		writable:      many["WRITABLE"],
		atStart:       one["CONNTRACK_BOOT"] == "1",
		loads:         one["CONNTRACK_LOADS"] == "1",
		journalKnown:  one["JOURNAL_READ"] == "1",
		journal:       assignments(many["JOURNAL"]),
		docker:        one["DOCKER"] == "1",
		dockerService: one["DOCKER_SERVICE"] == "1",
		dockerInfo:    strings.Fields(one["DOCKER_INFO"]),
		dockerArgs:    many["DOCKER_ARG"],
		argsKnown:     one["DOCKER_ARGS_READ"] == "1",
		dockerJSON:    one["DOCKER_JSON"],
		dockerNewer:   one["DOCKER_JSON_NEWER"] == "1",
		time:          map[string]string{},
		timeKeeper:    one["TIME_KEEPER"],
		timeMasked:    one["TIME_MASKED"] == "1",
		fail2ban:      one["FAIL2BAN"] == "1",
		jail:          one["FAIL2BAN_SSHD"] == "1",
		ignored:       strings.Fields(one["FAIL2BAN_IGNORE"]),
		guard:         one["GUARD"],
	}
	s.silent, _ = number(one["CONNTRACK_silent"])
	s.panicAfter, s.panicKnown = number(one["KERNEL_PANIC"])
	s.swappiness, s.swapKnown = number(one["SWAPPINESS"])
	s.congestion, s.bbr = one["CONGESTION"], one["BBR"] == "1"
	s.greeting, s.news = one["GREETING"], one["MOTD_NEWS"] == "1"
	s.journalDisk, _ = number(one["JOURNAL_DISK"])
	for _, line := range many["TIME"] {
		key, value, _ := strings.Cut(line, "=")
		s.time[key] = value
	}
	return s
}

// assignments reads lines like "/etc/sysctl.d/10-x.conf kernel.panic 10". A value can be missing.
func assignments(lines []string) map[string][]assignment {
	all := map[string][]assignment{}
	for _, line := range lines {
		file, rest, _ := strings.Cut(line, " ")
		key, value, _ := strings.Cut(rest, " ")
		all[key] = append(all[key], assignment{file, value})
	}
	return all
}

// chosen returns the value that somebody else set, from the last file that has one. An empty value takes
// an earlier one back.
func chosen(all []assignment, ours string) assignment {
	last := assignment{}
	for _, a := range all {
		if a.file != ours {
			last = a
		}
	}
	if last.value == "" {
		return assignment{}
	}
	return last
}

func setBy(all []assignment, file string) bool {
	return slices.ContainsFunc(all, func(a assignment) bool { return a.file == file })
}

func settingReady(text string) Setting { return Setting{State: Ready, Text: text} }

// settingChosen leaves a value that somebody set, also one that the server did not load yet.
func settingChosen(key, now string, theirs assignment) Setting {
	text := fmt.Sprintf("%s is %s, and somebody set it in %s", key, now, theirs.file)
	if theirs.value != now {
		text = fmt.Sprintf("%s is %s, but somebody set %s in %s: it holds after a restart or `sudo sysctl --system`", key, now, theirs.value, theirs.file)
	}
	return settingReady(text)
}

func settingKept(text, next string) Setting { return Setting{State: Kept, Text: text, Next: next} }
func settingUnknown(text string) Setting {
	return Setting{State: Kept, Text: text, unknown: true}
}
func settingPlanned(text, script string) Setting {
	return Setting{State: Planned, Text: text, script: script}
}

// system judges every setting. passwords tells whether some logins with a password stay on.
func (p *Plan) system(passwords bool) Step {
	if !p.facts.Systemd {
		return kept("the server has no systemd, and only its settings are managed here", "")
	}
	step := Step{}
	for _, judged := range []struct {
		name  string
		judge func() Setting
	}{
		{SettingConntrack, p.facts.conntrackSetting},
		{SettingJournal, p.facts.journalSetting},
		{SettingPanic, p.facts.panicSetting},
		{SettingLiveRestore, p.facts.liveRestoreSetting},
		{SettingTime, p.facts.timeSetting},
		{SettingFail2ban, func() Setting { return p.facts.fail2banSetting(passwords) }},
		{SettingZone, p.facts.zoneSetting},
		{SettingCongestion, p.facts.congestionSetting},
		{SettingSwappiness, p.facts.swappinessSetting},
		{SettingGreeting, p.facts.greetingSetting},
	} {
		setting := Setting{State: Skipped, Text: "left out"}
		if !slices.Contains(p.options.Skip, judged.name) {
			setting = judged.judge()
		}
		setting.Name = judged.name
		step.Settings = append(step.Settings, setting)
	}
	return step.Summed()
}

// Summed returns a step whose state and text follow from its settings.
func (s Step) Summed() Step {
	count := map[State]int{}
	for _, setting := range s.Settings {
		count[setting.State]++
	}
	all := len(s.Settings)
	switch {
	case count[Failed] > 0:
		s.State, s.Text = Failed, fmt.Sprintf("%d of %d settings failed", count[Failed], all)
	case count[Planned] > 0:
		s.State, s.Text = Planned, fmt.Sprintf("%d of %d settings change", count[Planned], all)
	case count[Kept] > 0:
		s.State, s.Text = Kept, fmt.Sprintf("%d of %d settings stay as they are", count[Kept], all)
		if count[Done] > 0 {
			s.Text += fmt.Sprintf(", %d changed", count[Done])
		}
	case count[Done] > 0:
		s.State, s.Text = Done, fmt.Sprintf("%d of %d settings changed", count[Done], all)
	default:
		s.State, s.Text = Ready, "nothing is missing"
	}
	return s
}

// Setting returns the setting with a name.
func (s Step) Setting(name string) Setting {
	i := slices.IndexFunc(s.Settings, func(s Setting) bool { return s.Name == name })
	if i < 0 {
		return Setting{Name: name}
	}
	return s.Settings[i]
}

const foreignKernel = "the server is a container, and its kernel belongs to the provider"

func (f Facts) conntrackSetting() Setting {
	s, table := f.System, f.Conntrack
	theirSize, theirTime := chosen(s.sysctl[sizeKey], conntrackFile), chosen(s.sysctl[timeKey], conntrackFile)
	size, _ := number(theirSize.value)
	silent, _ := number(theirTime.value)
	switch {
	case !s.sysctlKnown:
		return settingUnknown("the files of its settings could not be read")
	case !table.Known && s.Container:
		return settingKept(foreignKernel, "")
	case !table.Known && !s.loads:
		return settingUnknown("the table could not be read")
	}
	change := conntrackChange{module: !s.atStart}
	var texts []string
	switch now := "the size of the kernel"; {
	case theirSize.value == "" && (!table.Known || table.Limit < connections):
		if table.Known {
			now = strconv.FormatInt(table.Limit, 10)
		}
		change.size = connections
		texts = append(texts, fmt.Sprintf("%d places instead of %s", connections, now))
	case theirSize.value != "" && (!table.Known || table.Limit < size):
		change.theirSize = size
		texts = append(texts, fmt.Sprintf("%d places, as %s says", size, theirSize.file))
	}
	switch {
	case theirTime.value == "" && (!table.Known || s.silent == silentDefault):
		change.time = silentTime
		texts = append(texts, "a silent connection keeps its place for a day instead of five")
	case theirTime.value != "" && silent != silentDefault && (!table.Known || s.silent == silentDefault):
		change.theirTime = silent
		texts = append(texts, fmt.Sprintf("a silent connection keeps its place for %d seconds, as %s says", silent, theirTime.file))
	}
	// Our own lines stay in our file when only one of them is written again.
	change.keepSize, change.keepTime = setBy(s.sysctl[sizeKey], conntrackFile), setBy(s.sysctl[timeKey], conntrackFile)
	set := len(texts) > 0 || len(s.sysctl[sizeKey])+len(s.sysctl[timeKey]) > 0
	if set && !s.atStart {
		texts = append(texts, "the table is there before the server reads its settings, so they also hold after a restart")
	}
	switch {
	case len(texts) > 0 && (s.Container || table.Known && !slices.Contains(s.writable, SettingConntrack)):
		return settingKept(foreignKernel+fmt.Sprintf("; the table has %d places", table.Limit), "")
	case len(texts) > 0:
		return settingPlanned(strings.Join(texts, "; "), change.script())
	case theirSize.value != "" && size < connections:
		return settingReady(fmt.Sprintf("%d places, because somebody set that in %s; %d would be better, but it stays", size, theirSize.file, connections))
	}
	if theirSize.value != "" {
		return settingReady(fmt.Sprintf("%d places, set in %s", table.Limit, theirSize.file))
	}
	return settingReady(fmt.Sprintf("%d places", table.Limit))
}

func (f Facts) panicSetting() Setting {
	s := f.System
	theirs := chosen(s.sysctl[panicKey], panicFile)
	seconds, _ := number(theirs.value)
	switch {
	case !s.panicKnown || !s.sysctlKnown:
		return settingUnknown("the setting could not be read")
	case s.panicAfter != 0 || seconds != 0:
		return settingReady("the server restarts by itself")
	case theirs.value != "":
		return settingKept("it waits for somebody, because "+theirs.file+" says so", "To change that, remove the line "+panicKey+" there and run the command again.")
	case s.Container || !slices.Contains(s.writable, SettingPanic):
		return settingKept(foreignKernel, "")
	}
	return settingPlanned(fmt.Sprintf("restart after %d seconds instead of never", restartAfter), panicScript)
}

func (f Facts) journalSetting() Setting {
	s := f.System
	storage := chosen(s.journal["Storage"], journalFile).value
	switch {
	case !s.journalKnown:
		return settingUnknown("its settings could not be read")
	case s.journalDisk == 0 || storage == "volatile" || storage == "none":
		return settingReady("it is not kept on the disk")
	}
	// The last file wins, and an empty value takes the limit back.
	if limits := s.journal["SystemMaxUse"]; len(limits) > 0 && limits[len(limits)-1].file == journalFile {
		return settingReady("it takes at most 200 MB")
	}
	for _, key := range []string{"SystemMaxUse", "SystemKeepFree", "MaxRetentionSec"} {
		if theirs := chosen(s.journal[key], journalFile); theirs.value != "" {
			return settingReady(fmt.Sprintf("%s has a limit already, %s=%s", theirs.file, key, theirs.value))
		}
	}
	if s.journalDisk > smallDisk {
		return settingReady("the disk is large enough for it")
	}
	return settingPlanned("at most 200 MB on the disk instead of a tenth of it; older entries are deleted and do not come back", journalScript)
}

func (f Facts) liveRestoreSetting() Setting {
	s := f.System
	on := len(s.dockerInfo) > 0 && s.dockerInfo[0] == "true"
	reload := "Look at the file, load it with `sudo systemctl reload docker`, then run the command again."
	switch {
	case !s.docker:
		return settingReady("Docker is not installed")
	// Docker keeps the setting when its line goes away, and forgets it at its next start.
	case on && (s.dockerJSON == "true" || len(s.dockerArgs) > 0 || !s.dockerService):
		return settingReady("containers go on")
	case !s.dockerService:
		return settingKept("docker.service does not run, so Docker could not be asked", "")
	case len(s.dockerInfo) != 2 || !s.argsKnown || s.dockerJSON == "":
		return settingUnknown("Docker did not tell its settings")
	case s.dockerInfo[1] != "inactive":
		return settingKept("Docker is part of a swarm, which does not go together with live-restore", "")
	case len(s.dockerArgs) > 0:
		return settingKept("Docker gets --"+strings.Join(s.dockerArgs, " and --")+" as an argument, so somebody decided its settings there", "")
	case s.dockerJSON == "false":
		return settingKept("containers stop, because "+dockerFile+" turns live-restore off", "To change that, remove the line there and run the command again.")
	case s.dockerJSON == "broken":
		return settingKept(dockerFile+" cannot be read as settings, so it stays as it is", "Correct the file. Docker does not start again with a broken one.")
	case s.dockerJSON == "true":
		return settingKept(dockerFile+" turns live-restore on, but Docker did not read that yet", reload)
	case s.dockerNewer:
		return settingKept(dockerFile+" changed after Docker last read it, and this command would make that change active, too", reload)
	}
	return settingPlanned("containers go on (live-restore); nothing restarts for that", liveRestoreScript)
}

func (f Facts) timeSetting() Setting {
	s := f.System
	switch {
	case s.timeKeeper != "":
		text := s.timeKeeper + " keeps the clock right"
		if s.time["NTPSynchronized"] == "no" {
			text = s.timeKeeper + " is on, but has not set the clock yet"
		}
		return settingReady(text)
	case s.time["NTPSynchronized"] == "yes":
		return settingReady("the clock is right")
	case s.Container:
		return settingKept("the server is a container, and its clock belongs to the provider", "")
	case s.time["NTP"] == "" || s.time["CanNTP"] == "":
		return settingUnknown("the server did not tell")
	case s.timeMasked:
		return settingKept("systemd-timesyncd is masked, so somebody turned it off on purpose", "To turn it on, run `sudo systemctl unmask systemd-timesyncd` on the server, then run the command again.")
	case s.time["NTP"] == "yes":
		return settingKept("the time synchronization is on, but its service does not run", "Look at `systemctl status systemd-timesyncd` on the server.")
	case s.time["CanNTP"] == "yes":
		return settingPlanned("turn on the time synchronization of the system", timeScript(false))
	case !f.Updates.Known:
		return settingKept("no program for it is installed, and the server has no apt", "")
	}
	setting := settingPlanned("install systemd-timesyncd and turn it on", timeScript(true))
	setting.installs = true
	return setting
}

func (f Facts) zoneSetting() Setting {
	zone := f.System.time["Timezone"]
	switch strings.TrimPrefix(zone, "Etc/") {
	case "":
		return settingUnknown("the server did not tell")
	case "UTC", "UCT", "Universal", "Zulu":
		return settingReady("UTC")
	}
	return settingPlanned("UTC instead of "+zone+", so the logs of all servers show the same time; what cron starts at a fixed hour then follows UTC, too", zoneScript)
}

func (f Facts) swappinessSetting() Setting {
	s := f.System
	theirs := chosen(s.sysctl[swapKey], swapFileKey)
	switch {
	case f.Memory.Known && f.Memory.Swap == 0 && !f.Memory.NeedsSwap():
		return settingReady("the server has no swap")
	case !s.swapKnown || !s.sysctlKnown || !f.Memory.Known:
		return settingUnknown("the setting could not be read")
	case s.swappiness != swapDefault:
		return settingReady(fmt.Sprintf("%s is %d", swapKey, s.swappiness))
	case theirs.value != "":
		return settingChosen(swapKey, strconv.FormatInt(s.swappiness, 10), theirs)
	case s.Container || !slices.Contains(s.writable, SettingSwappiness):
		return settingKept(foreignKernel, "")
	}
	return settingPlanned(fmt.Sprintf("%s = %d instead of %d: programs stay in memory longer before they go to the swap file", swapKey, swapLate, swapDefault), swappinessScript)
}

func (f Facts) congestionSetting() Setting {
	s := f.System
	theirs := chosen(s.sysctl[paceKey], paceFile)
	switch {
	case s.congestion == "" || !s.sysctlKnown:
		return settingUnknown("the setting could not be read")
	case s.congestion != paceDefault:
		return settingReady(paceKey + " is " + s.congestion)
	case theirs.value != "":
		return settingChosen(paceKey, s.congestion, theirs)
	case s.Container || !slices.Contains(s.writable, SettingCongestion):
		return settingKept(foreignKernel, "")
	case !s.bbr:
		return settingKept("the kernel has no BBR", "")
	}
	return settingPlanned(fmt.Sprintf("%s = %s instead of %s: downloads stay fast on a line that loses packets; Xray takes it at its next start", paceKey, pace, paceDefault), congestionScript)
}

func (f Facts) greetingSetting() Setting {
	s := f.System
	switch {
	case s.greeting == "":
		return settingReady("the server shows no greetings after a login")
	case s.greeting == greetingVersion && !s.news:
		return settingReady("a login shows the state of the server")
	}
	text := "a login shows the version, the open problems and the next commands"
	if s.news {
		text += ", and no news of Ubuntu"
	}
	return settingPlanned(text, greetingScript)
}

func (f Facts) fail2banSetting(passwords bool) Setting {
	s := f.System
	ours := len(s.ignored) > 0
	switch {
	case !f.SSH.Known:
		return settingUnknown("the settings of sshd could not be read")
	case !passwords && f.SSH.PasswordLogin:
		return settingReady("not needed once logins with a password are off")
	case !passwords:
		return settingReady("not needed: nobody can log in with a password")
	case f.SSH.SlowsGuessing:
		return settingReady("not needed: sshd itself slows down who guesses")
	case s.guard != "":
		return settingReady(s.guard + " does it")
	case s.fail2ban && !ours && s.jail:
		return settingReady("fail2ban watches SSH")
	case s.fail2ban && !ours:
		return settingKept("fail2ban is installed, but does not watch SSH", "Turn its jail sshd on.")
	case s.fail2ban && !s.jail:
		return settingKept("fail2ban does not watch SSH, though "+jailFile+" says so", "Look at `sudo fail2ban-client status` on the server.")
	case s.fail2ban && (!f.Operator.IsValid() || slices.Contains(s.ignored, f.Operator.String())):
		return settingReady("fail2ban watches SSH")
	case !f.Operator.IsValid():
		return settingKept("your address is not known, so fail2ban could block you", "")
	case s.fail2ban:
		return settingPlanned("fail2ban never blocks your present address, "+f.Operator.String(), jailScript(f, false))
	case !f.Updates.Known:
		return settingKept("fail2ban is not installed, and the server has no apt", "")
	}
	setting := settingPlanned("install fail2ban: 5 wrong passwords block an address for 10 minutes, but never yours, "+f.Operator.String(), jailScript(f, true))
	setting.installs = true
	return setting
}

// parseOperator finds the address of this computer as the server sees it.
func parseOperator(connection string) netip.Addr {
	fields := strings.Fields(connection)
	if len(fields) != 4 {
		return netip.Addr{}
	}
	address, err := netip.ParseAddr(fields[0])
	if err != nil {
		return netip.Addr{}
	}
	return address.Unmap().WithZone("")
}
