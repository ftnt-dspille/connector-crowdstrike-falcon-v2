# What a responder looks at first on a Linux host. Reads only. $1: days back for changed files.
days=${1:-3}
row() { local out=FSR v; for v in "$@"; do v=${v//$'\t'/ }; v=${v//$'\n'/ }; out+=$'\t'${v:0:600}; done; printf '%s\n' "$out"; }
row host "$(. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME")" "$(uname -r)" "$(uptime -s 2>/dev/null)" "$(date -u +%FT%TZ)"
ps -eo pid=,ppid=,user:32=,lstart=,comm=,args= 2>/dev/null | while read -r pid ppid user d1 d2 d3 d4 d5 name cmd; do
  [ "$ppid" = 2 ] || [ "$pid" = 2 ] && continue
  row process "$pid" "$ppid" "$user" "$d1 $d2 $d3 $d4 $d5" "$name" "$cmd" "$(readlink "/proc/$pid/exe" 2>/dev/null)"
done
ss -Htunap 2>/dev/null | while read -r proto state _ _ here there who; do
  pid=$(sed -n 's/.*pid=\([0-9]*\).*/\1/p' <<<"$who"); name=$(sed -n 's/.*(("\([^"]*\)".*/\1/p' <<<"$who")
  row connection "$proto" "$state" "$here" "$there" "$pid" "$name"
done
who 2>/dev/null | while read -r user tty d t from; do row session "$user" "$tty" "$d $t" "$(tr -d '()' <<<"$from")"; done
last -n 15 -w 2>/dev/null | grep -vE '^(reboot|wtmp|$)' | while read -r user tty from rest; do row login "$user" "$tty" "$rest" "$from"; done
stamp() { date -u -d "@$(stat -c %Y "$1" 2>/dev/null || echo 0)" +%FT%TZ; }
for f in /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/*; do
  [ -f "$f" ] && grep -vE '^\s*(#|$|[A-Z_]+=)' "$f" | while IFS= read -r l; do row persistence cron "$(basename "$f")" "$l" "$f" "$(stamp "$f")"; done
done
for f in /etc/cron.hourly/* /etc/cron.daily/*; do [ -f "$f" ] && row persistence cron "$(basename "$f")" "$f" "$f" "$(stamp "$f")"; done
for f in /etc/systemd/system/*.service /etc/systemd/system/*.timer /home/*/.config/systemd/user/*.service /root/.config/systemd/user/*.service; do
  [ -f "$f" ] && [ ! -L "$f" ] && row persistence service "$(basename "$f")" "$(sed -n 's/^\(ExecStart\|OnCalendar\)=//p' "$f" | head -1)" "$f" "$(stamp "$f")"
done
for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
  [ -f "$f" ] && while read -r kind key note; do case $kind in ssh-*|ecdsa-*|sk-*) row persistence ssh_key "${note:-no name}" "$kind ...${key: -12}" "$f" "$(stamp "$f")";; esac; done < "$f"
done
[ -s /etc/ld.so.preload ] && row persistence preload ld.so.preload "$(tr '\n' ' ' < /etc/ld.so.preload)" /etc/ld.so.preload "$(stamp /etc/ld.so.preload)"
timeout 40 find /tmp /var/tmp /dev/shm /home /root /usr/local/bin /opt -xdev -path /opt/CrowdStrike -prune -o -type f -mtime "-$days" \( -perm /111 -o -name '*.sh' -o -name '*.py' -o -name '*.so' \) -size -50M -print 2>/dev/null | head -40 | while IFS= read -r f; do
  row file "$f" "$(stat -c %s "$f")" "$(stamp "$f")" "$(stat -c %U "$f")" "$(sha256sum "$f" | cut -d' ' -f1)"
done
row end
