#!/bin/sh
# Healthy only while the supervisor has a PROTECTED watch result and the
# complete shared-namespace path still exists. `watch` alone is insufficient:
# it can report the attached program while policy routing has moved elsewhere.
set -u
[ -f /run/rose/protected ] || exit 1
watch=$(
  /opt/404/rose/manager/rose_manager watch \
  --state-dir "${ROSE_STATE_DIR:-/var/lib/rose}" \
  --pin-dir /run/rose/bpf/404 --iterations 1 2>/dev/null
) || exit 1
printf '%s\n' "$watch" | grep -q '^ROSE_PROTECTION=PROTECTED ' || exit 1

TUN=${ROSE_TUN_IFACE:-tun0}
TUNTAB=$(
  ip rule 2>/dev/null |
    awk '/fwmark/{for (i=1;i<=NF;i++) if ($i=="lookup") {print $(i+1); exit}}'
)
[ -n "$TUNTAB" ] || TUNTAB=51820
ip route show table "$TUNTAB" 2>/dev/null |
  awk -v bump=rose0 '
    $1 == "default" {
      for (i = 2; i < NF; i++) if ($i == "dev" && $(i+1) == bump) found=1
    }
    END { exit !found }
  ' || exit 1
ip route show table 51900 2>/dev/null |
  awk -v tun="$TUN" '
    $1 == "default" {
      for (i = 2; i < NF; i++) if ($i == "dev" && $(i+1) == tun) found=1
    }
    END { exit !found }
  ' || exit 1
ip rule 2>/dev/null | grep -q 'iif rose1 lookup 51900' || exit 1
nft list chain ip filter OUTPUT 2>/dev/null |
  grep -q 'ROSE-BUMP-OUT' || exit 1
nft list chain ip filter FORWARD 2>/dev/null |
  grep -q 'ROSE-BUMP-FWD' || exit 1

nft list chain inet rose_admission forward 2>/dev/null | grep -q 'ROSE-ADMISSION-V1' || exit 1
nft get element inet rose_admission live "{ \"$TUN\" }" >/dev/null 2>&1 || exit 1

# A live Rose path and the unprotected guard are mutually exclusive states.
nft list table inet rose_guard >/dev/null 2>&1 && exit 1
exit 0