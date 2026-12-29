#!/bin/bash
# Takes the rules out again. usage: sudo ./uninstall.sh [--yes]
set -u
W=${WAZUH_DIR:-/var/ossec}; YES=0; [ "${1:-}" = --yes ] && YES=1
die() { echo "STOP: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "please run as root"
[ -x "$W/bin/wazuh-analysisd" ] || die "no Wazuh manager in $W"
ls "$W"/etc/rules/enhanced_*.xml "$W"/etc/decoders/enhanced_*.xml >/dev/null 2>&1 || die "the rules are not installed, nothing to do"
B="$W/backup/enhanced-rules-removed-$(date +%Y%m%d-%H%M%S)-$$.tar.gz"; mkdir -p "$W/backup"
tar -C "$W/etc" -czf "$B" rules decoders || die "backup failed, nothing was changed"
echo "Backup: $B"
rm -f "$W"/etc/rules/enhanced_*.xml "$W"/etc/decoders/enhanced_*.xml
if ! R=$("$W/bin/wazuh-analysisd" -t 2>&1); then
  echo "$R" | grep -E 'ERROR|CRITICAL' | tail -10; tar -C "$W/etc" -xzpf "$B"
  die "without these rules the test fails, perhaps a rule of your own builds on them. Everything is back as it was."
fi
echo "$R" | grep WARNING | tail -5      # for example a rule of your own that was a child of one of these
echo "The rules are out. This works after a restart."
if [ $YES = 0 ]; then read -r -p "Restart the Wazuh manager now? [y/N] " A || A=n; else A=y; fi
case ${A:-n} in y|Y) "$W/bin/wazuh-control" restart;; *) echo "Not restarted. Later: $W/bin/wazuh-control restart";; esac
