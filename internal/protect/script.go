// Package protect reads how a server is protected: logins over SSH, the firewall, security updates,
// swap, the table of tracked connections and the ports in use. The facts come from one shell script
// that changes nothing. What could not be read stays "not known" and is never reported as missing.
package protect

// Script is the POSIX sh script that prints the facts Parse reads. sshd, ufw and the owners of ports
// need administrator rights; the rest is readable for every user.
const Script = `LC_ALL=C; export LC_ALL
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; export PATH
has() { command -v "$1" >/dev/null 2>&1; }
limit=""
if has timeout; then limit="timeout 10"; fi
if [ "$(id -u)" = 0 ]; then
  echo ROOT=1
  as_root() { $limit "$@" </dev/null 2>/dev/null; }
elif has sudo && sudo -n true </dev/null >/dev/null 2>&1; then
  echo ROOT=1
  as_root() { sudo -n $limit "$@" </dev/null 2>/dev/null; }
else
  as_root() { return 1; }
fi
# prefixed KEY COMMAND... prints every line of the output as KEY=line, and KEY_READ=1 on success.
prefixed() {
  key=$1; shift
  if out=$(as_root "$@"); then
    echo "${key}_READ=1"
    printf '%s\n' "$out" | sed "s/^/$key=/"
  fi
}
active() { has systemctl && systemctl is-active --quiet "$1" 2>/dev/null; }

if [ -d /run/systemd/system ] && has systemd-run; then echo SYSTEMD=1; fi
if active ` + undoUnit + `.timer || active ` + undoUnit + `.service || active ` + bootUnit + `.service || active ` + changeUnit + `.service; then
  echo UNFINISHED=running
elif [ -e ` + stateDir + ` ]; then
  echo UNFINISHED=left
fi
if [ -e ` + swapFile + ` ]; then echo SWAPFILE=1; fi
echo "DISK_FREE=$(df -Pk / 2>/dev/null | awk 'NR==2 { print $4 }')"
echo "SSH_CONNECTION=${SSH_CONNECTION-}"
if has sshd; then prefixed SSHD sshd -T; fi
for unit in ssh.socket sshd.socket; do
  if active "$unit"; then systemctl show "$unit" -p Listen 2>/dev/null | sed 's/^/SSH_SOCKET=/'; fi
done

if has ufw; then
  echo UFW=1
  prefixed UFW_STATUS ufw status verbose
  prefixed UFW_RULE ufw show added
else
  echo UFW=0
fi
if active firewalld; then echo FIREWALLD=1; fi
if has iptables; then prefixed IPTABLES iptables -S INPUT; fi
if has nft && out=$(as_root nft list ruleset); then
  echo NFT_READ=1
  printf '%s\n' "$out" | awk '
    /^[ \t]*chain / { input = 0 }
    /hook input/ { input = 1; if (/policy drop/) closed = 1 }
    input {
      line = $0
      sub(/^[ \t]+/, "", line)
      sub(/^counter packets [0-9]+ bytes [0-9]+ /, "", line)
      if (line ~ /^(drop|reject)( |$)/) closed = 1
    }
    END { if (closed) print "NFT_CLOSED=1" }'
fi

if has apt-config; then
  echo APT=1
  apt-config dump 2>/dev/null | sed -n 's/^APT::Periodic::\([A-Za-z-]*\) "\(.*\)";$/PERIODIC=\1 \2/p'
  if has unattended-upgrade || has unattended-upgrades; then echo UNATTENDED=1; fi
  if has systemctl; then
    for timer in apt-daily.timer apt-daily-upgrade.timer; do
      echo "TIMER=$timer $(systemctl is-enabled "$timer" 2>/dev/null)"
    done
  fi
fi

while read -r key value _; do
  case "$key" in
  MemTotal:|SwapTotal:) echo "${key%:}=$value" ;;
  esac
done 2>/dev/null </proc/meminfo
for name in count max; do
  # The shell reads byte by byte, which these files do not allow; cat reads them at once.
  echo "CONNTRACK_$name=$(cat "/proc/sys/net/netfilter/nf_conntrack_$name" 2>/dev/null)"
done

if has ss; then
  if out=$(as_root ss -Hlntup) || out=$(ss -Hlntu 2>/dev/null); then
    echo LISTEN_READ=1
    printf '%s\n' "$out" | sed 's/^/LISTEN=/'
  fi
fi
echo END=1`
