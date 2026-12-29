package protect

import (
	"slices"
	"strings"
	"testing"
)

func TestSettings(t *testing.T) {
	skipSSH := Options{Skip: []string{PartSSH}}
	const size, silent = "SYSCTL_READ=1\nSYSCTL=/etc/sysctl.d/99-own.conf net.netfilter.nf_conntrack_max ", "SYSCTL_READ=1\nSYSCTL=/etc/sysctl.d/99-own.conf net.netfilter.nf_conntrack_tcp_timeout_established "
	for name, test := range map[string]struct {
		facts   Facts
		options Options
		setting string
		state   State
		text    string // of the setting or its next step
	}{
		"zone of somebody":              {parse(t, bare, "TIME=Timezone=Etc/UTC", "TIME=Timezone=Antarctica/Troll"), Options{}, SettingZone, Planned, "UTC instead of Antarctica/Troll"},
		"zone, already right":           {parse(t, bare), Options{}, SettingZone, Ready, "UTC"},
		"zone, left out":                {parse(t, bare, "TIME=Timezone=Etc/UTC", "TIME=Timezone=Antarctica/Troll"), Options{Skip: []string{SettingZone}}, SettingZone, Skipped, "left out"},
		"zone not told":                 {parse(t, bare, "TIME=Timezone=Etc/UTC\n", ""), Options{}, SettingZone, Kept, "did not tell"},
		"new server, swap":              {parse(t, bare), Options{}, SettingSwappiness, Planned, "vm.swappiness = 10 instead of 60"},
		"swap, no swap":                 {parse(t, bare, "MemTotal=980000", "MemTotal=8000000"), Options{}, SettingSwappiness, Ready, "no swap"},
		"swap, already set":             {parse(t, bare, "SWAPPINESS=60", "SWAPPINESS=100"), Options{}, SettingSwappiness, Ready, "is 100"},
		"swap, 60 by somebody":          {parse(t, bare, "SYSCTL_READ=1", "SYSCTL_READ=1\nSYSCTL=/etc/sysctl.conf vm.swappiness 60"), Options{}, SettingSwappiness, Ready, "/etc/sysctl.conf"},
		"swap of a container":           {parse(t, bare, "ROOT=1", "ROOT=1\nCONTAINER=1"), Options{}, SettingSwappiness, Kept, "belongs to the provider"},
		"new server, speed":             {parse(t, bare), Options{}, SettingCongestion, Planned, "bbr instead of cubic"},
		"speed, already set":            {parse(t, bare, "CONGESTION=cubic", "CONGESTION=bbr"), Options{}, SettingCongestion, Ready, "is bbr"},
		"speed, cubic by somebody":      {parse(t, bare, "SYSCTL_READ=1", "SYSCTL_READ=1\nSYSCTL=/etc/sysctl.conf net.ipv4.tcp_congestion_control cubic"), Options{}, SettingCongestion, Ready, "/etc/sysctl.conf"},
		"speed, not loaded yet":         {parse(t, bare, "SYSCTL_READ=1", "SYSCTL_READ=1\nSYSCTL=/etc/sysctl.conf net.ipv4.tcp_congestion_control bbr"), Options{}, SettingCongestion, Ready, "is cubic, but somebody set bbr in /etc/sysctl.conf"},
		"speed, a kernel without BBR":   {parse(t, bare, "BBR=1\n", ""), Options{}, SettingCongestion, Kept, "no BBR"},
		"new server, greeting":          {parse(t, bare), Options{}, SettingGreeting, Planned, "open problems"},
		"greeting, news of Ubuntu":      {parse(t, bare, "GREETING=none", "GREETING=1\nMOTD_NEWS=1"), Options{}, SettingGreeting, Planned, "no news of Ubuntu"},
		"greeting is there":             {parse(t, bare, "GREETING=none", "GREETING=1"), Options{}, SettingGreeting, Ready, "shows the state"},
		"no greetings":                  {parse(t, bare, "GREETING=none\n", ""), Options{}, SettingGreeting, Ready, "no greetings"},
		"new server, table":             {parse(t, bare), Options{}, SettingConntrack, Planned, "65536 places instead of 7680"},
		"new server, journal":           {parse(t, bare), Options{}, SettingJournal, Planned, "older entries are deleted"},
		"new server, crash":             {parse(t, bare), Options{}, SettingPanic, Planned, "after 10 seconds"},
		"new server, Docker":            {parse(t, bare), Options{}, SettingLiveRestore, Planned, "nothing restarts"},
		"new server, clock":             {parse(t, bare), Options{}, SettingTime, Planned, "turn on"},
		"new server, fail2ban":          {parse(t, bare), Options{}, SettingFail2ban, Ready, "not needed"}, // the logins with a password go off
		"playbooks, table":              {parse(t, prepared), Options{}, SettingConntrack, Ready, "65536"},
		"playbooks, journal":            {parse(t, prepared), Options{}, SettingJournal, Ready, "60-xraykeeper.conf"},
		"playbooks, crash":              {parse(t, prepared), Options{}, SettingPanic, Planned, ""},
		"playbooks, Docker":             {parse(t, prepared), Options{}, SettingLiveRestore, Ready, ""},
		"playbooks, clock":              {parse(t, prepared), Options{}, SettingTime, Ready, "systemd-timesyncd"},
		"limit of somebody after ours":  {parse(t, bare, "JOURNAL_READ=1", "JOURNAL_READ=1\nJOURNAL=/etc/systemd/journald.conf.d/10-xraykeeper.conf SystemMaxUse 200M\nJOURNAL=/etc/systemd/journald.conf.d/99-own.conf SystemMaxUse 1G"), Options{}, SettingJournal, Ready, "99-own.conf has a limit already, SystemMaxUse=1G"},
		"journal in memory, after ours": {parse(t, bare, "JOURNAL_READ=1", "JOURNAL_READ=1\nJOURNAL=/etc/systemd/journald.conf.d/10-xraykeeper.conf SystemMaxUse 200M\nJOURNAL=/etc/systemd/journald.conf.d/99-own.conf Storage volatile"), Options{}, SettingJournal, Ready, "not kept on the disk"},
		"playbooks, fail2ban":           {parse(t, prepared), Options{}, SettingFail2ban, Ready, ""},
		"nothing about the files":       {parse(t, bare, "SYSCTL_READ=1\n", ""), Options{}, SettingConntrack, Kept, "could not be read"},

		"table larger by itself":    {parse(t, bare, "CONNTRACK_max=7680", "CONNTRACK_max=262144"), Options{}, SettingConntrack, Planned, "for a day"},
		"table larger by somebody":  {parse(t, prepared, "CONNTRACK_max=65536", "CONNTRACK_max=200000", "nf_conntrack_max 65536", "nf_conntrack_max 200000"), Options{}, SettingConntrack, Ready, "200000 places, set in /etc/sysctl.d/98"},
		"table smaller by somebody": {parse(t, prepared, "CONNTRACK_max=65536", "CONNTRACK_max=9000", "nf_conntrack_max 65536", "nf_conntrack_max 9000"), Options{}, SettingConntrack, Ready, "9000 places, because somebody set that in /etc/sysctl.d/98-xraykeeper-conntrack.conf"},
		"their value too late":      {parse(t, bare, "SYSCTL_READ=1", size+"40000"), Options{}, SettingConntrack, Planned, "40000 places, as /etc/sysctl.d/99-own.conf says"},
		"their time stays":          {parse(t, bare, "SYSCTL_READ=1", silent+"432000"), Options{}, SettingConntrack, Planned, "65536 places instead of 7680; the table is there before"},
		"module after a restart":    {parse(t, prepared, "CONNTRACK_BOOT=1\n", ""), Options{}, SettingConntrack, Planned, "also hold after a restart"},
		"our values":                {parse(t, prepared, "98-xraykeeper-conntrack", "10-xraykeeper-conntrack"), Options{}, SettingConntrack, Ready, ""},
		"no table yet":              {parse(t, bare, "CONNTRACK_max=7680", "CONNTRACK_max=\nCONNTRACK_LOADS=1"), Options{}, SettingConntrack, Planned, "instead of the size of the kernel"},
		"a kernel without a table":  {parse(t, bare, "CONNTRACK_max=7680", "CONNTRACK_max="), Options{}, SettingConntrack, Kept, "could not be read"},
		"kernel of the provider":    {parse(t, bare, "WRITABLE=conntrack\n", ""), Options{}, SettingConntrack, Kept, "belongs to the provider"},

		"journal without a limit left": {parse(t, bare, "JOURNAL_READ=1", "JOURNAL_READ=1\nJOURNAL=/etc/systemd/journald.conf SystemMaxUse 1G\nJOURNAL=/etc/systemd/journald.conf.d/90.conf SystemMaxUse"), Options{}, SettingJournal, Planned, ""},
		"journal with days":            {parse(t, bare, "JOURNAL_READ=1", "JOURNAL_READ=1\nJOURNAL=/etc/systemd/journald.conf MaxRetentionSec 1month"), Options{}, SettingJournal, Ready, "MaxRetentionSec=1month"},
		"journal in memory":            {parse(t, bare, "JOURNAL_DISK=20000000", "JOURNAL_DISK="), Options{}, SettingJournal, Ready, "not kept on the disk"},
		"journal on a large disk":      {parse(t, bare, "JOURNAL_DISK=20000000", "JOURNAL_DISK=80000000"), Options{}, SettingJournal, Ready, "large enough"},

		"crash by somebody":    {parse(t, bare, "SYSCTL_READ=1", "SYSCTL_READ=1\nSYSCTL=/etc/sysctl.conf kernel.panic 0"), Options{}, SettingPanic, Kept, "/etc/sysctl.conf says so"},
		"crash, already set":   {parse(t, bare, "KERNEL_PANIC=0", "KERNEL_PANIC=-1"), Options{}, SettingPanic, Ready, ""},
		"crash of a container": {parse(t, bare, "ROOT=1", "ROOT=1\nCONTAINER=1"), Options{}, SettingPanic, Kept, "belongs to the provider"},

		"no Docker":               {parse(t, bare, "DOCKER=1\n", ""), Options{}, SettingLiveRestore, Ready, "not installed"},
		"Docker, until its start": {parse(t, bare, "DOCKER_INFO=false", "DOCKER_INFO=true"), Options{}, SettingLiveRestore, Planned, ""},
		"Docker in a swarm":       {parse(t, bare, "false inactive", "false active"), Options{}, SettingLiveRestore, Kept, "swarm"},
		"Docker by an argument":   {parse(t, bare, "DOCKER_ARGS_READ=1", "DOCKER_ARGS_READ=1\nDOCKER_ARG=config-file"), Options{}, SettingLiveRestore, Kept, "--config-file"},
		"Docker, off on purpose":  {parse(t, bare, "DOCKER_JSON=none", "DOCKER_JSON=false"), Options{}, SettingLiveRestore, Kept, "turns live-restore off"},
		"Docker, broken file":     {parse(t, bare, "DOCKER_JSON=none", "DOCKER_JSON=broken"), Options{}, SettingLiveRestore, Kept, "cannot be read"},
		"Docker, not loaded":      {parse(t, bare, "DOCKER_JSON=none", "DOCKER_JSON=true"), Options{}, SettingLiveRestore, Kept, "did not read that yet"},
		"Docker, other change":    {parse(t, bare, "DOCKER_JSON=none", "DOCKER_JSON=unset\nDOCKER_JSON_NEWER=1"), Options{}, SettingLiveRestore, Kept, "make that change active, too"},
		"Docker does not answer":  {parse(t, bare, "DOCKER_INFO=false inactive\n", ""), Options{}, SettingLiveRestore, Kept, "did not tell"},

		"clock by the host":     {parse(t, bare, "NTPSynchronized=no", "NTPSynchronized=yes"), Options{}, SettingTime, Ready, ""},
		"clock, not set yet":    {parse(t, bare, "TIME=NTP=no", "TIME=NTP=yes\nTIME_KEEPER=chrony"), Options{}, SettingTime, Ready, "not set the clock yet"},
		"clock off on purpose":  {parse(t, bare, "TIME=NTP=no", "TIME=NTP=no\nTIME_MASKED=1"), Options{}, SettingTime, Kept, "unmask"},
		"clock of a container":  {parse(t, bare, "ROOT=1", "ROOT=1\nCONTAINER=1"), Options{}, SettingTime, Kept, "belongs to the provider"},
		"clock without program": {parse(t, bare, "CanNTP=yes", "CanNTP=no"), Options{}, SettingTime, Planned, "install systemd-timesyncd"},

		"passwords stay":          {parse(t, bare), skipSSH, SettingFail2ban, Planned, "never yours, 192.0.2.7"},
		"passwords stay for some": {parse(t, bare, "SSH_MATCH=", "SSH_MATCH=Match User backup"), Options{}, SettingFail2ban, Planned, ""},
		"the key does not work":   {parse(t, bare), Options{NoKeyLogin: true}, SettingFail2ban, Planned, ""},
		"sshd slows down":         {parse(t, bare, "SSHD=usepam yes", "SSHD=persourcepenalties crash:90 authfail:5"), skipSSH, SettingFail2ban, Ready, "slows down"},
		"sshd does not":           {parse(t, bare, "SSHD=usepam yes", "SSHD=persourcepenalties no"), skipSSH, SettingFail2ban, Planned, ""},
		"address not known":       {parse(t, bare, "SSH_CONNECTION=192.0.2.7", "SSH_CONNECTION=$(reboot)"), skipSSH, SettingFail2ban, Kept, "your address is not known"},
		"fail2ban of somebody":    {parse(t, bare, "ROOT=1", "ROOT=1\nFAIL2BAN=1\nFAIL2BAN_SSHD=1"), skipSSH, SettingFail2ban, Ready, ""},
		"fail2ban without SSH":    {parse(t, bare, "ROOT=1", "ROOT=1\nFAIL2BAN=1"), skipSSH, SettingFail2ban, Kept, "does not watch SSH"},
		"our fail2ban":            {parse(t, bare, "ROOT=1", "ROOT=1\nFAIL2BAN=1\nFAIL2BAN_SSHD=1\nFAIL2BAN_IGNORE=::1 192.0.2.7"), skipSSH, SettingFail2ban, Ready, ""},
		"our fail2ban, moved":     {parse(t, bare, "ROOT=1", "ROOT=1\nFAIL2BAN=1\nFAIL2BAN_SSHD=1\nFAIL2BAN_IGNORE=::1 192.0.2.70"), skipSSH, SettingFail2ban, Planned, "your present address, 192.0.2.7"},
		"another guard":           {parse(t, bare, "ROOT=1", "ROOT=1\nGUARD=crowdsec"), skipSSH, SettingFail2ban, Ready, "crowdsec"},
	} {
		got := NewPlan(test.facts, test.options).Step(PartSystem).Setting(test.setting)
		if got.State != test.state || !strings.Contains(got.Text+" "+got.Next, test.text) || got.Text == "" || got.Title() == "" {
			t.Errorf("%s: %+v", name, got)
		}
		if (got.State == Planned) != (got.Script() != "") {
			t.Errorf("%s: %s with the script %q", name, got.State, got.Script())
		}
	}
}

// A server of the playbooks misses only what they never set.
func TestPreparedServerMissesOneSetting(t *testing.T) {
	checks := parse(t, prepared).Checks()
	check := checks[len(checks)-1]
	if check.Name != "System settings" || check.Message != "missing: Restart after a crash" || check.Hint != hint {
		t.Errorf("%+v", check)
	}
	done := parse(t, prepared, "KERNEL_PANIC=0", "KERNEL_PANIC=10")
	if check := done.Checks()[5]; check.Status != "pass" || NewPlan(done, Options{Skip: []string{SettingGreeting, SettingCongestion}}).Step(PartSystem).State != Ready {
		t.Errorf("after the change: %+v", check)
	}
	// What cannot change here is no warning.
	kept := parse(t, prepared, "KERNEL_PANIC=0", "KERNEL_PANIC=10", "DOCKER_INFO=true", "DOCKER_INFO=false", "DOCKER_JSON=true", "DOCKER_JSON=false")
	if check := kept.Checks()[5]; check.Status != "pass" || !slices.ContainsFunc(check.Details, func(d string) bool { return strings.HasPrefix(d, SettingLiveRestore) }) {
		t.Errorf("%+v", check)
	}
	if check := parse(t, prepared, "KERNEL_PANIC=0", "KERNEL_PANIC=10", "DOCKER_INFO=true inactive\n", "").Checks()[5]; check.Status != "skip" {
		t.Errorf("Docker did not answer: %+v", check)
	}
}

func TestTableTooSmallNamesTheCommand(t *testing.T) {
	if check := parse(t, bare, "CONNTRACK_count=60", "CONNTRACK_count=7000").Checks()[4]; check.Hint != hint {
		t.Errorf("%+v", check)
	}
	if check := parse(t, prepared, "CONNTRACK_count=60", "CONNTRACK_count=60000").Checks()[4]; !strings.Contains(check.Hint, "nf_conntrack_max=131072") {
		t.Errorf("%+v", check)
	}
}
