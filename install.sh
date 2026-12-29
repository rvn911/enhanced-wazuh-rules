#!/bin/bash
# Puts the rules into a Wazuh 4.14 manager. Use a TEST manager first.
# usage: sudo ./install.sh [--untested] [--no-quiet] [--yes]
#   --untested  also the rules for cloud, ESXi, Cisco and macOS, which were never tested on quiet days
#   --no-quiet  without the file that calms loud standard rules
#   --yes       restart without a question
# Your own rules (local_rules.xml) are never touched. If the test fails, everything goes back by itself.
set -u
W=${WAZUH_DIR:-/var/ossec}; D=$(cd "$(dirname "$0")" && pwd); UNT=0; QUIET=1; YES=0
for a in "$@"; do case $a in --untested) UNT=1;; --no-quiet) QUIET=0;; --yes) YES=1;; *) sed -n 2,7p "$0"; exit 2;; esac; done
die() { echo "STOP: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "please run as root"
[ -x "$W/bin/wazuh-analysisd" ] || die "no Wazuh manager in $W"
V=$("$W/bin/wazuh-control" info -v 2>/dev/null | tr -d 'v"'); case $V in 4.*) ;; "") echo "Note: version of Wazuh not found, these rules are made for 4.14";; *) die "Wazuh $V does not load these rules, they are made for 4.14";; esac
check() { "$W/bin/wazuh-analysisd" -t 2>&1; }
check > /dev/null || die "the test of your present set up already fails, nothing was changed. Look at: $W/bin/wazuh-analysisd -t"
BEFORE=$(check | grep -cE 'WARNING|ERROR|CRITICAL')

FILES=("$D"/rules/*.xml); [ $UNT = 1 ] && FILES+=("$D"/rules-untested/*.xml)
if [ $QUIET = 0 ]; then K=(); for f in "${FILES[@]}"; do case $f in *enhanced_quiet_*) ;; *) K+=("$f");; esac; done; FILES=("${K[@]}"); fi
# numbers of all rules, in any order of the attributes, with single or double quotes, also over several lines; comments do not count
ids() { cat "$@" 2>/dev/null | tr '\n\r\t' '   ' | sed -e 's/<!--/\x01/g; s/-->/\x02/g; s/\x01[^\x02]*\x02//g' | grep -oE '<rule [^>]*>' | grep -oE " id *= *[\"'] *[0-9]+" | grep -oE '[0-9]+' | sed 's/^0*//' | sort -u; }
OTHER=(); while IFS= read -r f; do OTHER+=("$f"); done < <(find "$W/etc/rules" -name '*.xml' ! -name 'enhanced_*')
if [ ${#OTHER[@]} -gt 0 ]; then
  C=$(comm -12 <(ids "${FILES[@]}") <(ids "${OTHER[@]}") | tr '\n' ' ')
  [ -z "$C" ] || die "these rule numbers are already used in your own rules: $C. Nothing was changed."
fi

B="$W/backup/enhanced-rules-$(date +%Y%m%d-%H%M%S)-$$.tar.gz"; mkdir -p "$W/backup" || die "no backup folder"
tar -C "$W/etc" -czf "$B" rules decoders || die "backup failed, nothing was changed"
echo "Backup: $B"
back() {
  rm -f "$W"/etc/rules/enhanced_*.xml "$W"/etc/decoders/enhanced_*.xml
  tar -C "$W/etc" -xzpf "$B" && echo "Everything is back as it was." || echo "PLEASE unpack $B into $W/etc by hand"
}
trap 'back; exit 1' INT TERM HUP
rm -f "$W"/etc/rules/enhanced_*.xml "$W"/etc/decoders/enhanced_*.xml
G=$(stat -c %g "$W/etc/rules"); O=$(stat -c %u "$W/etc/rules")
install -m 660 -o "$O" -g "$G" "${FILES[@]}" "$W/etc/rules/" && install -m 660 -o "$O" -g "$G" "$D"/rules/decoders/*.xml "$W/etc/decoders/" || { back; die "copy failed"; }
R=$(check); RC=$?; N=$(echo "$R" | grep -cE 'WARNING|ERROR|CRITICAL')
if [ $RC != 0 ] || [ "$N" -gt "$BEFORE" ]; then echo "$R" | grep -E 'WARNING|ERROR|CRITICAL' | tail -10; back; trap - INT TERM HUP; die "the test failed, see the lines above"; fi
trap - INT TERM HUP
echo "Test passed, ${#FILES[@]} rule files are in place. They work after a restart."
if [ $YES = 0 ]; then read -r -p "Restart the Wazuh manager now? [y/N] " A || A=n; else A=y; fi
case ${A:-n} in y|Y) ;; *) echo "Not restarted. Later: $W/bin/wazuh-control restart    To go back: ./uninstall.sh"; exit 0;; esac
"$W/bin/wazuh-control" restart; sleep 5
if ! "$W/bin/wazuh-control" status | grep -q 'wazuh-analysisd is running'; then back; "$W/bin/wazuh-control" restart; die "the manager did not start with the new rules"; fi
echo "Done. Watch the number of alarms for some days."
