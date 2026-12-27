# Looks for one file or process on a Linux host. Reads only. $1: what (name, path or sha256), $2: value, $3: folders.
row() { local out=FSR v; for v in "$@"; do v=${v//$'\t'/ }; v=${v//$'\n'/ }; out+=$'\t'${v:0:600}; done; printf '%s\n' "$out"; }
what=$1 value=$2; IFS=: read -ra dirs <<<"${3:-/tmp:/var/tmp:/dev/shm:/home:/root:/opt:/usr/local:/etc}"
show() { row file "$1" "$(stat -c %s "$1" 2>/dev/null)" "$(date -u -d "@$(stat -c %Y "$1" 2>/dev/null || echo 0)" +%FT%TZ)" "$(stat -c %U "$1" 2>/dev/null)" "${2:-$(sha256sum "$1" 2>/dev/null | cut -d' ' -f1)}"; }
case $what in
  path) [ -f "$value" ] && show "$value";;
  name) timeout 90 find "${dirs[@]}" -xdev -type f -iname "$value" -print 2>/dev/null | head -50 | while IFS= read -r f; do show "$f"; done;;
  sha256) timeout 240 find "${dirs[@]}" -xdev -type f -size -50M -print0 2>/dev/null | xargs -0 -r sha256sum 2>/dev/null | grep -i "^$value" | head -50 | while read -r sum f; do show "$f" "$sum"; done;;
esac
for p in /proc/[0-9]*; do
  exe=$(readlink "$p/exe" 2>/dev/null) || continue
  exe=${exe% (deleted)}; hit=
  case $what in
    path) [ "$exe" = "$value" ] && hit=1;;
    name) [[ ${exe##*/} == $value ]] && hit=1;;
    sha256) [ "$(sha256sum "$p/exe" 2>/dev/null | cut -d' ' -f1)" = "${value,,}" ] && hit=1;;
  esac
  [ $hit ] && row process "${p#/proc/}" "$(stat -c %U "$p")" "$exe" "$(tr '\0' ' ' < "$p/cmdline")"
done
row end
