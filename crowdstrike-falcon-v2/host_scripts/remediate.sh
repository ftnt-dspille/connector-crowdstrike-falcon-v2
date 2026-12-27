# Changes a Linux host. $1: action, $2: target, $3: check. Each step prints what it did, and what it left alone.
row() { local out=FSR v; for v in "$@"; do v=${v//$'\t'/ }; v=${v//$'\n'/ }; out+=$'\t'${v:0:600}; done; printf '%s\n' "$out"; }
action=$1 target=$2 check=${3,,}
stop() { # every process whose program is the file $1
  local p exe n=0
  for p in /proc/[0-9]*; do
    exe=$(readlink "$p/exe" 2>/dev/null) || continue
    [ "${exe% (deleted)}" = "$1" ] || continue
    kill -9 "${p#/proc/}" 2>/dev/null && row step stopped "process ${p#/proc/}" "$1" && n=$((n+1))
  done
}
case $action in
  kill)
    exe=$(readlink "/proc/$target/exe" 2>/dev/null) || { row step gone "process $target" 'does not run'; row end; exit; }
    [ -n "$check" ] && [ "${exe##*/}" != "$3" ] && [ "$exe" != "$3" ] && { row step refused "process $target" "is $exe, not $3"; row end; exit; }
    [ "$target" -gt 2 ] 2>/dev/null && [[ $exe != /opt/CrowdStrike/* ]] || { row step refused "process $target" 'is protected'; row end; exit; }
    kill -9 "$target"; sleep 1; [ -d "/proc/$target" ] && row step failed "process $target" 'still runs' || row step stopped "process $target" "$exe";;
  file)
    [ -f "$target" ] || { row step gone "$target" 'does not exist'; row end; exit; }
    sum=$(sha256sum "$target" | cut -d' ' -f1)
    [ "$sum" = "$check" ] || { row step refused "$target" "has another SHA256: $sum"; row end; exit; }
    real=$(readlink -f "$target"); stop "$real"; chattr -i "$real" 2>/dev/null; rm -f -- "$real" "$target"
    [ -e "$target" ] && row step failed "$target" 'is still there' || row step removed "$target" "$sum";;
  service)
    [[ $target =~ ^[A-Za-z0-9@_.-]+\.(service|timer)$ ]] && f=/etc/systemd/system/$target && [ -f "$f" ] || { row step refused "$target" 'is no unit in /etc/systemd/system'; row end; exit; }
    printf 'FSR\tbackup\t%s\t%s\n' "$f" "$(base64 -w0 < "$f")"; systemctl disable --now "$target" >/dev/null 2>&1; rm -f -- "$f"; systemctl daemon-reload
    [ -e "$f" ] && row step failed "$target" 'is still there' || row step removed "$target" "$f";;
  cron)
    [ -f "$target" ] && [[ $target =~ ^(/etc/crontab|/etc/cron\.|/var/spool/cron/) ]] || { row step refused "$target" 'is no cron file'; row end; exit; }
    grep -qxF -- "$3" "$target" || { row step refused "$target" 'has no such line'; row end; exit; }
    printf 'FSR\tbackup\t%s\t%s\n' "$target" "$(base64 -w0 < "$target")"; left=$(grep -vxF -- "$3" "$target"); printf '%s\n' "$left" > "$target"
    grep -qxF -- "$3" "$target" && row step failed "$target" 'still has the line' || row step removed "$3" "$target";;
  disable_user|enable_user)
    id "$target" >/dev/null 2>&1 && [ "$(id -u "$target")" -ge 1000 ] || { row step refused "$target" 'is no ordinary local user'; row end; exit; }
    if [ $action = disable_user ]; then usermod -L -e 1 "$target" && row step locked "$target" 'password and SSH sign-in'; pkill -KILL -u "$target" && row step stopped "$target" 'all sessions and processes'
    else usermod -U -e '' "$target" 2>/dev/null || usermod -e '' "$target"; row step unlocked "$target" ''; fi;;
esac
row end
