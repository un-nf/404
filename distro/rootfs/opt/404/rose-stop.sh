#!/bin/sh
# Detach Rose and clean up its pins while keeping identity and epoch state.


set -u
umask 077

# ROSE-POSTURE-BEGIN (bounded capabilities; Phase 4 capability
# batch; see 404-init.sh for the measured per-phase table.
# CAP_SETPCAP is in the union for the wrapper only, as
# there. The shipped script has no disable switch.)
CAP_UNION="-all,+sys_admin,+net_admin,+bpf,+setpcap"
CAP_PRIV="-all,+sys_admin,+net_admin,+bpf"
CAP_NONE="-all"
SETPRIV=/usr/bin/setpriv
if [ -z "${ROSE_CAP_POSTURE:-}" ]; then
  if [ ! -x "$SETPRIV" ]; then
    printf 'rose-stop: FATAL: %s missing; refusing to stop without the capability posture\n' "$SETPRIV" >&2
    exit 1
  fi
  ROSE_CAP_POSTURE=1
  export ROSE_CAP_POSTURE
  exec "$SETPRIV" --bounding-set="$CAP_UNION" --no-new-privs \
    /bin/sh "$0" "$@"
fi
# caprun SET CMD...: run one stop phase with exactly SET as
# its capability bounding set (see 404-init.sh).
caprun() {
  _caprun_set=$1
  shift
  "$SETPRIV" --bounding-set="$_caprun_set" --no-new-privs "$@"
}
# ROSE-POSTURE-END

ROSE_HOME=/opt/404/rose
ROSE_LIB=/var/lib/rose
LOG_FILE=${ROSE_INIT_LOG:-/var/log/rose-init.log}
MGR="$ROSE_HOME/manager/rose_manager"
PIN_DIR=/sys/fs/bpf/404
STATE_FILE="$ROSE_LIB/rose-state.txt"

log() {
  printf '%s rose-stop: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" >>"$LOG_FILE"
  printf 'rose-stop: %s\n' "$*" >&2
}
fail() {
  log "FATAL: $*"
  exit 1
}

: >>"$LOG_FILE" || fail "cannot write $LOG_FILE"

RECORDED_IFACE=""
if [ -f "$STATE_FILE" ]; then
  RECORDED_IFACE=$(grep -m1 '^iface=' "$STATE_FILE" 2>/dev/null | cut -d= -f2)
fi
IFACE=""
if [ -n "$RECORDED_IFACE" ] && ip link show "$RECORDED_IFACE" >/dev/null 2>&1; then
  IFACE=$RECORDED_IFACE
else
  IFACE=$(ip -o route show default 2>/dev/null | awk 'NR == 1 { for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit } }')
  if [ -z "${IFACE:-}" ]; then
    if ip link show eth0 >/dev/null 2>&1; then
      IFACE=eth0
    else
      fail "no recorded interface, no default-route interface, and no eth0; cannot choose a detach interface"
    fi
  fi
fi

if ! caprun "$CAP_PRIV" "$MGR" detach --state-dir "$ROSE_LIB" --iface "$IFACE" \
      --pin-dir "$PIN_DIR" >>"$LOG_FILE" 2>&1; then
  fail "detach failed on $IFACE; residue left in place for diagnosis"
fi
log "detached from $IFACE"

if ! caprun "$CAP_NONE" "$MGR" cleanup --state-dir "$ROSE_LIB" --pin-dir "$PIN_DIR" \
      --iface "$IFACE" >>"$LOG_FILE" 2>&1; then
  fail "cleanup failed after detach; residue archived or left per the journal receipt"
fi
log "residue archived and removed; Rose is fully stopped"
exit 0