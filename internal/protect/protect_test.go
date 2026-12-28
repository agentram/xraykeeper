package protect

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"xraykeeper/internal/doctor"
)

// A server right after `setup`: nothing is protected, and it has little memory.
const bare = `Welcome to this server
ROOT=1
SYSTEMD=1
SSH_CONNECTION=192.0.2.7 50000 192.0.2.1 22
SSHD_READ=1
SSH_UNIT=ssh.service
SSH_LOADED_READ=1
SSH_MATCH_READ=1
SSH_MATCH=
SSHD=port 22
SSHD=listenaddress [::]:22
SSHD=listenaddress 0.0.0.0:22
SSHD=usepam yes
SSHD=permitrootlogin without-password
SSHD=passwordauthentication yes
SSHD=kbdinteractiveauthentication no
SSHD=authenticationmethods any
UFW=0
IPTABLES_READ=1
IPTABLES=-P INPUT ACCEPT
IPTABLES=-A INPUT -p tcp -m tcp --dport 443 -m set --match-set xraykeeper_tor_exit src -j DROP
NFT_READ=1
APT=1
MemTotal=980000
SwapTotal=0
CONNTRACK_count=60
CONNTRACK_max=7680
CONNTRACK_silent=432000
SYSCTL_READ=1
KERNEL_PANIC=0
SWAPPINESS=60
WRITABLE=swappiness
CONGESTION=cubic
WRITABLE=bbr
BBR=1
GREETING=none
WRITABLE=conntrack
WRITABLE=panic
JOURNAL_READ=1
JOURNAL_DISK=20000000
DOCKER=1
DOCKER_SERVICE=1
DOCKER_ARGS_READ=1
DOCKER_INFO=false inactive
DOCKER_JSON=none
TIME=NTP=no
TIME=CanNTP=yes
TIME=NTPSynchronized=no
TIME=Timezone=Etc/UTC
LISTEN_READ=1
LISTEN=udp   UNCONN 0      0      127.0.0.53%lo:53         0.0.0.0:*    users:(("systemd-resolve",pid=1,fd=13))
LISTEN=tcp   LISTEN 0      4096         0.0.0.0:443        0.0.0.0:*    users:(("docker-proxy",pid=2,fd=7))
LISTEN=tcp   LISTEN 0      4096            [::]:443           [::]:*    users:(("docker-proxy",pid=3,fd=7))
LISTEN=tcp   LISTEN 0      128                *:22               *:*    users:(("sshd",pid=4,fd=3),("systemd",pid=1,fd=9))
END=1
`

// A server prepared with the playbooks of ansible/, with their default settings.
const prepared = `ROOT=1
SYSTEMD=1
SSH_CONNECTION=192.0.2.7 50000 192.0.2.1 22
SSHD_READ=1
SSHD=listenaddress 0.0.0.0:22
SSHD=permitrootlogin without-password
SSHD=passwordauthentication yes
SSHD=kbdinteractiveauthentication no
SSHD=authenticationmethods publickey
UFW=1
UFW_STATUS_READ=1
UFW_STATUS=Status: active
UFW_STATUS=Logging: on (low)
UFW_STATUS=Default: deny (incoming), allow (outgoing), allow (routed)
UFW_RULE_READ=1
UFW_RULE=Added user rules (see 'ufw status' for running firewall):
UFW_RULE=ufw allow 22/tcp
UFW_RULE=ufw allow 80/tcp
UFW_RULE=ufw allow 443/tcp
IPTABLES_READ=1
IPTABLES=-P INPUT DROP
APT=1
PERIODIC=Update-Package-Lists 1
PERIODIC=Unattended-Upgrade 1
UNATTENDED=1
TIMER=apt-daily.timer enabled
TIMER=apt-daily-upgrade.timer enabled
MemTotal=980000
SwapTotal=2097148
CONNTRACK_count=60
CONNTRACK_max=65536
CONNTRACK_silent=86400
SYSCTL_READ=1
SYSCTL=/etc/sysctl.d/98-xraykeeper-conntrack.conf net.netfilter.nf_conntrack_max 65536
SYSCTL=/etc/sysctl.d/98-xraykeeper-conntrack.conf net.netfilter.nf_conntrack_tcp_timeout_established 86400
CONNTRACK_BOOT=1
KERNEL_PANIC=0
SWAPPINESS=10
WRITABLE=swappiness
CONGESTION=cubic
WRITABLE=bbr
BBR=1
GREETING=none
WRITABLE=conntrack
WRITABLE=panic
JOURNAL_READ=1
JOURNAL_DISK=20000000
JOURNAL=/etc/systemd/journald.conf.d/60-xraykeeper.conf SystemMaxUse 200M
DOCKER=1
DOCKER_SERVICE=1
DOCKER_ARGS_READ=1
DOCKER_INFO=true inactive
DOCKER_JSON=true
TIME=NTP=yes
TIME=CanNTP=yes
TIME=NTPSynchronized=yes
TIME=Timezone=Etc/UTC
TIME_KEEPER=systemd-timesyncd
FAIL2BAN=1
FAIL2BAN_SSHD=1
END=1
`

func parse(t *testing.T, output string, changes ...string) Facts {
	t.Helper()
	for i := 0; i < len(changes); i += 2 {
		if !strings.Contains(output, changes[i]) {
			t.Fatalf("no %q in the facts", changes[i])
		}
		output = strings.Replace(output, changes[i], changes[i+1], 1)
	}
	facts, ok := Parse(output)
	if !ok {
		t.Fatal("the facts are not complete")
	}
	return facts
}

func statuses(f Facts) string {
	var out []string
	for _, check := range f.Checks() {
		out = append(out, string(check.Status))
	}
	return strings.Join(out, " ")
}

func TestChecks(t *testing.T) {
	for name, test := range map[string]struct {
		facts Facts
		want  string // SSH, firewall, updates, swap, tracked connections, system settings
	}{
		"bare server":           {parse(t, bare), "warn warn warn warn pass warn"},
		"keys only, not loaded": {parse(t, prepared, "ROOT=1", "ROOT=1\nSSH_NEWER=/etc/ssh/sshd_config"), "warn pass pass pass pass warn"},
		"prepared with Ansible": {parse(t, prepared), "pass pass pass pass pass warn"},

		"passwords off":              {parse(t, bare, "passwordauthentication yes", "passwordauthentication no"), "pass warn warn warn pass warn"},
		"password through PAM":       {parse(t, bare, "passwordauthentication yes", "passwordauthentication no", "kbdinteractiveauthentication no", "kbdinteractiveauthentication yes"), "warn warn warn warn pass warn"},
		"key and password":           {parse(t, bare, "authenticationmethods any", "authenticationmethods publickey,password"), "pass warn warn warn pass warn"},
		"key, or password":           {parse(t, bare, "authenticationmethods any", "authenticationmethods publickey password"), "warn warn warn warn pass warn"},
		"ufw is off":                 {parse(t, prepared, "Status: active", "Status: inactive", "-P INPUT DROP", "-P INPUT ACCEPT"), "pass warn pass pass pass warn"},
		"ufw lets everything in":     {parse(t, prepared, "deny (incoming)", "allow (incoming)", "-P INPUT DROP", "-P INPUT ACCEPT"), "pass warn pass pass pass warn"},
		"firewalld":                  {parse(t, bare, "UFW=0", "UFW=0\nFIREWALLD=1"), "warn pass warn warn pass warn"},
		"own rules, last one closes": {parse(t, bare, "-P INPUT ACCEPT", "-A INPUT -j REJECT --reject-with icmp-host-prohibited"), "warn pass warn warn pass warn"},
		"own nftables":               {parse(t, bare, "NFT_READ=1", "NFT_READ=1\nNFT_CLOSED=1"), "warn pass warn warn pass warn"},
		"updates turned off":         {parse(t, prepared, "Unattended-Upgrade 1", "Unattended-Upgrade 0"), "pass pass warn pass pass warn"},
		"all periodic work off":      {parse(t, prepared, "PERIODIC=", "PERIODIC=Enable 0\nPERIODIC="), "pass pass warn pass pass warn"},
		"timer masked":               {parse(t, prepared, "apt-daily-upgrade.timer enabled", "apt-daily-upgrade.timer masked"), "pass pass warn pass pass warn"},
		"timer not known":            {parse(t, prepared, "apt-daily-upgrade.timer enabled", "apt-daily-upgrade.timer"), "pass pass pass pass pass warn"},
		"2 GB without swap":          {parse(t, bare, "MemTotal=980000", "MemTotal=1990000"), "warn warn warn pass pass warn"},
		"table is filling up":        {parse(t, prepared, "CONNTRACK_count=60", "CONNTRACK_count=45876"), "pass pass pass pass warn warn"},

		"passwords for some": {parse(t, bare, "passwordauthentication yes", "passwordauthentication no", "SSH_MATCH=", "SSH_MATCH=Match User backup"), "pass warn warn warn pass warn"},

		"nothing could be read": {parse(t, "END=1\n"), "skip skip skip skip skip skip"},
		"sshd did not answer":   {parse(t, prepared, "SSHD_READ=1\n", ""), "skip pass pass pass pass warn"},
		"ufw did not answer":    {parse(t, prepared, "UFW_STATUS_READ=1\n", "", "IPTABLES_READ=1\n", "", "-P INPUT DROP", "-P INPUT ACCEPT"), "pass skip pass pass pass warn"},
		"no look at the kernel": {parse(t, bare, "IPTABLES_READ=1\n", "", "NFT_READ=1\n", ""), "warn skip warn warn pass warn"},
	} {
		if got := statuses(test.facts); got != test.want {
			t.Errorf("%s: %s, want %s", name, got, test.want)
		}
	}
	for _, check := range parse(t, bare, "CONNTRACK_count=60", "CONNTRACK_count=65000").Checks() {
		if check.Status != doctor.StatusWarn || check.Hint == "" || check.Message == "" {
			t.Errorf("a warning needs a next step: %+v", check)
		}
	}
	some := parse(t, bare, "passwordauthentication yes", "passwordauthentication no", "SSH_MATCH=", "SSH_MATCH=Match User backup").Checks()[0]
	if !strings.Contains(some.Message, "`Match User backup`") {
		t.Errorf("a Match block with a password is not named: %+v", some)
	}
	if _, ok := Parse("ROOT=1\nUFW=0\n"); ok {
		t.Error("half of the facts was accepted")
	}
}

func TestFacts(t *testing.T) {
	facts := parse(t, bare, "SSHD=listenaddress 0.0.0.0:22", "SSHD=listenaddress 0.0.0.0:2222\nSSH_SOCKET=Listen=0.0.0.0:2200 (Stream)", "192.0.2.1 22", "192.0.2.1 2022")
	if !slices.Equal(facts.SSH.Ports, []int{22, 2200, 2222}) || facts.SSH.SessionPort != 2022 || facts.SSH.RootLogin != "without-password" {
		t.Errorf("SSH: %+v", facts.SSH)
	}
	if len(facts.SSH.ConfigPorts) != 0 {
		t.Errorf("with a socket unit the ports in the settings of sshd are not in use: %v", facts.SSH.ConfigPorts)
	}
	want := []Listener{{"tcp", "*", 22, "sshd"}, {"udp", "127.0.0.53", 53, "systemd-resolve"}, {"tcp", "0.0.0.0", 443, "docker-proxy"}, {"tcp", "::", 443, "docker-proxy"}}
	if !facts.ListenersKnown || !slices.Equal(facts.Listeners, want) {
		t.Errorf("listeners: %+v", facts.Listeners)
	}
	if !want[0].Public() || want[1].Public() || !want[3].Public() {
		t.Error("only a loopback address is private")
	}
}

func TestUFWRules(t *testing.T) {
	for line, test := range map[string]struct {
		port    int
		network string
		opens   bool
	}{
		"ufw allow 22/tcp":                               {22, "tcp", true},
		"ufw limit 22/tcp comment 'to my server'":        {22, "tcp", true},
		"ufw allow 443":                                  {443, "udp", true},
		"ufw allow 443/tcp":                              {443, "udp", false},
		"ufw allow 80,443/tcp":                           {443, "tcp", true},
		"ufw allow 60000:61000/udp":                      {60500, "udp", true},
		"ufw allow OpenSSH":                              {22, "tcp", true},
		"ufw allow 'WWW Full'":                           {443, "tcp", true},
		"ufw allow Samba":                                {445, "tcp", false},
		"ufw allow from any to any port 443 proto tcp":   {443, "tcp", true},
		"ufw allow from 192.0.2.7":                       {22, "tcp", false},
		"ufw allow from 192.0.2.7 to any port 22":        {22, "tcp", false},
		"ufw allow in on eth0 to any port 22":            {22, "tcp", false},
		"ufw allow from any port 22 to any":              {22, "tcp", false},
		"ufw allow out 53":                               {53, "udp", false},
		"ufw route allow 443/tcp":                        {443, "tcp", false},
		"ufw deny 22/tcp":                                {22, "tcp", false},
		"ufw allow log 22/tcp":                           {22, "tcp", true},
		"ufw allow from any":                             {22, "tcp", true},
		"Added user rules (see 'ufw status' for firewa)": {22, "tcp", false},
	} {
		facts := parse(t, prepared, "UFW_RULE=ufw allow 22/tcp\nUFW_RULE=ufw allow 80/tcp\nUFW_RULE=ufw allow 443/tcp", "UFW_RULE="+line)
		if got := facts.Firewall.Opens(test.port, test.network); got != test.opens {
			t.Errorf("%s: opens %d/%s: %v; %+v", line, test.port, test.network, got, facts.Firewall.Rules)
		}
	}
	ordered := parse(t, prepared, "UFW_RULE=ufw allow 22/tcp", "UFW_RULE=ufw deny 22/tcp\nUFW_RULE=ufw allow 22/tcp")
	if ordered.Firewall.Opens(22, "tcp") {
		t.Error("the first rule that fits decides")
	}
}

func TestScriptRunsInAPlainShell(t *testing.T) {
	cmd := exec.Command("sh", "-c", Script)
	cmd.Env = append(os.Environ(), "PATH=/usr/bin:/bin")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := Parse(string(out)); !ok {
		t.Fatalf("the script did not finish:\n%s", out)
	}
}
