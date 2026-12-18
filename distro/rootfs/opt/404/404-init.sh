#!/bin/sh
# Start Rose from the packaged WSL boot hook. Verify the attachment
# before recording the new epoch or applying host settings.


set -u
umask 077

# ROSE-POSTURE-BEGIN (bounded capabilities; Phase 4 capability
# batch. The boot test's control copy replaces this whole
# block, mechanically, with a passthrough caprun and asserts
# the replacement; the shipped script has no disable switch.)
#
# Per-phase capability sets, each measured on this kernel
# (6.18) by the batch's probes (BUILDLOG, capability table):
#   CAP_PRIV   bpffs mount, load-attach, detach. The load is
#              refused without CAP_SYS_ADMIN (verifier:
#              pointer arithmetic prohibited for !root);
#              the attach-state query behind watch and the
#              detach only take effect with CAP_SYS_ADMIN
#              present (detach under smaller sets returns
#              success and leaves the program attached).
#   CAP_WATCH  CAP_SYS_ADMIN alone: measured PROTECTED under
#              it, and NOT_PROTECTED
#              reason=no-attached-program under every set
#              without it (none, CAP_BPF, CAP_NET_ADMIN, both).
#   CAP_COHERE CAP_NET_ADMIN alone: the net sysctl writes and
#              the route rebuilds are CAP_NET_ADMIN operations
#              in this namespace; CAP_SYS_ADMIN alone fails
#              at the route step.
#   CAP_NONE   identity secret handling, epoch-of, cleanup,
#              rose_gen: measured working at an empty
#              bounding set. Cleanup at an empty set still
#              refuses, fail-closed, while an attach is live.
# The union also carries CAP_SETPCAP, which no phase set
# contains: the wrapper needs it in the lifecycle shell to
# drop each phase's bounding set (a bounding set can be
# dropped only by a process holding CAP_SETPCAP; the first
# version of this block shipped without it and every
# narrowed phase failed with exactly that EPERM). It exists
# only in the shell and the wrapper processes, never in a
# phase process, and it cannot raise any set: bounding
# sets only ever move down.
# NoNewPrivileges covers the whole lifecycle: every
# operation above was probe-verified under it, and the
# manager sets it for itself as well. The init shell itself
# carries the union as its effective set (the root exec
# rule) and does only file and process glue with it; every
# substantive phase process runs at exactly its phase set,
# sampled in-process by the boot test.
CAP_UNION="-all,+sys_admin,+net_admin,+bpf,+setpcap"
CAP_PRIV="-all,+sys_admin,+net_admin,+bpf"
CAP_WATCH="-all,+sys_admin"
CAP_COHERE="-all,+net_admin"
CAP_NONE="-all"
SETPRIV=/usr/bin/setpriv
if [ -z "${ROSE_CAP_POSTURE:-}" ]; then
  if [ ! -x "$SETPRIV" ]; then
    printf 'rose-init: FATAL: %s missing; refusing to boot without the capability posture\n' "$SETPRIV" >&2
    exit 1
  fi
  ROSE_CAP_POSTURE=1
  export ROSE_CAP_POSTURE
  exec "$SETPRIV" --bounding-set="$CAP_UNION" --no-new-privs \
    /bin/sh "$0" "$@"
fi
# caprun SET CMD...: run one boot phase with exactly SET as
# its capability bounding set. A root phase process's
# effective set is its bounding set, so the phase runs with
# exactly SET and can never exceed it.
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
GEN="$ROSE_HOME/tools/rose_gen"
COHERE="$ROSE_HOME/tools/rose_cohere.sh"
OBJ="$ROSE_HOME/rose_tc.bpf.o"
PIN_DIR=/sys/fs/bpf/404
PROFILE="$ROSE_HOME/profiles/sampled-linux.profile.json"
POPULATIONS="$ROSE_HOME/profiles/populations.json"
SECRET_NAME=identity-secret
SECRET="$ROSE_LIB/$SECRET_NAME"
EPOCH_FILE="$ROSE_LIB/epoch"
STATE_FILE="$ROSE_LIB/rose-state.txt"
PROFILE_ID=102
PROFILE_REV=1
GEN_PREFIX="$ROSE_LIB/default"
WATCH_ARTIFACT="$ROSE_LIB/watch-artifact.txt"
JOURNAL="$ROSE_LIB/rose-journal.log"
export ROSE_STATE_DIR="$ROSE_LIB"

log() {
  printf '%s rose-init: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" >>"$LOG_FILE"
  printf 'rose-init: %s\n' "$*" >&2
}
fail() {
  log "FATAL: $*"
  exit 1
}

[ ! -L "$ROSE_LIB" ] || fail "linked state directory refused"
mkdir -p "$ROSE_LIB" || fail "cannot create $ROSE_LIB"
[ "$(stat -c '%u:%a' "$ROSE_LIB")" = 0:700 ] || fail "expected root-owned mode 700 state directory"
: >>"$LOG_FILE" || fail "cannot write $LOG_FILE"
log "boot init starting"

# --- interface (A94, narrowed 2026-12-10): the recorded ---
# --- interface wins ONLY while it is up and consistent    ---
# --- with the default route. Existence alone is the       ---
# --- stale-interface trap (proven live): WiFi recorded,   ---
# --- cable plugged in, wlan0 still present but down,      ---
# --- attach lands on the dead interface, watch reads      ---
# --- PROTECTED, traffic leaves unshaped on Ethernet. A    ---
# --- recorded interface that is down, or up but no        ---
# --- longer carrying the default route, is passed over    ---
# --- for the default-route interface and the switch is    ---
# --- logged loudly. Read BEFORE cleanup disposes of the   ---
# --- state file.                                          ---
iface_is_up() {
  _flags=$(ip -o link show dev "$1" 2>/dev/null \
    | sed -n 's/.*<\([^>]*\)>.*/\1/p' | head -1)
  case ",$_flags," in
    *,UP,*) return 0 ;;
    *) return 1 ;;
  esac
}
default_route_iface() {
  # Lowest-metric main-table default, either family (v4
  # first). Parses the dev field by name, so a gateway-less
  # default (default dev eth0) works as well as a via form.
  _dev=$(ip -o route show default 2>/dev/null | awk '
    { dev = ""; metric = 0
      for (i = 1; i <= NF; i++) {
        if ($i == "dev") dev = $(i + 1)
        if ($i == "metric") metric = $(i + 1)
      }
      if (dev != "" && (best == "" || metric < bestm)) {
        best = dev; bestm = metric
      }
    }
    END { print best }')
  if [ -z "$_dev" ]; then
    _dev=$(ip -6 -o route show default 2>/dev/null | awk '
      { dev = ""; metric = 0
        for (i = 1; i <= NF; i++) {
          if ($i == "dev") dev = $(i + 1)
          if ($i == "metric") metric = $(i + 1)
        }
        if (dev != "" && (best == "" || metric < bestm)) {
          best = dev; bestm = metric
        }
      }
      END { print best }')
  fi
  printf '%s' "$_dev"
}
RECORDED_IFACE=""
if [ -f "$STATE_FILE" ]; then
  RECORDED_IFACE=$(grep -m1 '^iface=' "$STATE_FILE" 2>/dev/null | cut -d= -f2)
fi
DEFAULT_IFACE=$(default_route_iface)
IFACE=""
if [ -n "$RECORDED_IFACE" ] && ip link show "$RECORDED_IFACE" >/dev/null 2>&1; then
  if ! iface_is_up "$RECORDED_IFACE"; then
    log "WARNING: recorded attach interface $RECORDED_IFACE still exists but is DOWN; not attaching there (it would shape nothing while watch read green)"
  elif [ -n "$DEFAULT_IFACE" ] && [ "$DEFAULT_IFACE" != "$RECORDED_IFACE" ]; then
    log "WARNING: recorded attach interface $RECORDED_IFACE is up but the default route now leaves via $DEFAULT_IFACE; attaching to the carrying interface instead"
  else
    IFACE=$RECORDED_IFACE
    log "attach interface: $IFACE (recorded in the previous state file, up and carrying)"
  fi
elif [ -n "$RECORDED_IFACE" ]; then
  log "recorded attach interface $RECORDED_IFACE no longer exists; falling back to the default route"
fi
if [ -z "$IFACE" ]; then
  if [ -n "$DEFAULT_IFACE" ]; then
    IFACE=$DEFAULT_IFACE
    log "attach interface: $IFACE (default route)"
  elif [ -n "$RECORDED_IFACE" ] && iface_is_up "$RECORDED_IFACE"; then
    IFACE=$RECORDED_IFACE
    log "attach interface: $IFACE (recorded; no default route exists to contradict it)"
  elif ip link show eth0 >/dev/null 2>&1; then
    IFACE=eth0
    if iface_is_up eth0; then
      log "attach interface: $IFACE (eth0 fallback; no default route yet)"
    else
      log "WARNING: no carrying interface found; falling back to eth0, which is DOWN. Watch will read NOT_PROTECTED until a carrying interface is up; this boot will fail its verification rather than claim protection it is not providing"
    fi
  else
    fail "no recorded interface, no default-route interface, and no eth0; cannot choose an attach interface"
  fi
fi

# --- bpffs ---
mkdir -p /sys/fs/bpf
if ! grep -qs ' /sys/fs/bpf bpf ' /proc/mounts; then
  caprun "$CAP_PRIV" mount -t bpf bpf /sys/fs/bpf 2>/dev/null \
    || fail "cannot mount bpffs at /sys/fs/bpf (kernel or privilege refusal); Rose cannot pin its maps"
fi

# Publish a complete binary key exactly once. Never replace an existing
# identity, including one whose permissions or contents need recovery.
[ ! -L "$SECRET" ] || fail "linked identity secret refused"
if [ ! -e "$SECRET" ]; then
  if [ -e "$EPOCH_FILE" ] || [ -e "$STATE_FILE" ] || [ -e "$JOURNAL" ]; then
    fail "missing identity secret in existing state; restore the original before retrying"
  fi
  tmp=$(mktemp "$ROSE_LIB/.new-identity.XXXXXXXX") || fail "cannot stage identity secret"
  trap 'rm -f -- "$tmp"' EXIT
  head -c 32 /dev/urandom >"$tmp" && [ "$(stat -c %s "$tmp")" = 32 ] &&
    sync "$tmp" && ln -T "$tmp" "$SECRET" && rm "$tmp" && sync "$ROSE_LIB" ||
    fail "cannot publish identity secret"
  trap - EXIT
  log "created per-install identity secret at $SECRET"
fi
[ -f "$SECRET" ] && [ "$(stat -c '%u:%h' "$SECRET")" = 0:1 ] ||
  fail "expected a root-owned regular identity secret with one link"
case "$(stat -c %a "$SECRET")" in
  400|600) ;;
  *) fail "identity secret needs mode 400 or 600; left unchanged" ;;
esac
# Check the size envelope before cleanup. Exactly 32 bytes are binary.
# Only a 33-byte input ending in CRLF can fall below 32 after stripping.
SIZE=$(stat -c %s "$SECRET") || fail "cannot stat identity secret"
[ "$SIZE" -ge 32 ] && [ "$SIZE" -le 1048576 ] ||
  fail "identity secret outside 32 bytes to 1 MiB; restore the original"
if [ "$SIZE" = 33 ] && [ "$(tail -c 2 "$SECRET" | od -An -tx1 | tr -d ' \n')" = 0d0a ]; then
  fail "short identity secret after CRLF; restore the original"
fi

# --- epoch reconciliation, BEFORE cleanup ---
# S: the epoch the previous boot's surviving state record
# presented ("none" on first boot, or after a planned detach
# whose cleanup disposed of the state; the counter alone
# carries continuity then). C: the counter file's value, the
# next epoch this boot may present. Corrupt counter content is
# loud, not fatal: monotonicity still holds via S and the
# profile revision floor.
STATE_EPOCH=$(caprun "$CAP_NONE" "$MGR" epoch-of --state-dir "$ROSE_LIB" \
  --profile-id "$PROFILE_ID") || fail "cannot verify the recorded epoch; inspect Rose state and journal"
COUNTER=""
if [ -f "$EPOCH_FILE" ]; then
  COUNTER=$(cat "$EPOCH_FILE" 2>/dev/null || echo "")
  case "$COUNTER" in
    ''|*[!0-9]*)
      log "epoch counter at $EPOCH_FILE is unreadable or not a number ('$COUNTER'); ignoring it (monotonicity still holds via the state record)"
      COUNTER=""
      ;;
  esac
fi
EPOCH=$PROFILE_REV
if [ -n "$COUNTER" ] && [ "$COUNTER" -gt "$EPOCH" ]; then
  EPOCH=$COUNTER
fi
case "$STATE_EPOCH" in
  ''|none) ;;
  *[!0-9]*) log "state-record epoch '$STATE_EPOCH' is not a number; ignoring it" ;;
  *)
    if [ $((STATE_EPOCH + 1)) -gt "$EPOCH" ]; then
      EPOCH=$((STATE_EPOCH + 1))
    fi
    ;;
esac
log "packaged epoch for this boot: $EPOCH (counter: ${COUNTER:-unset}, state record: ${STATE_EPOCH:-none}, revision floor: $PROFILE_REV)"

# --- previous boot's residue: cleanup. Also the packaged ---
# --- path's archive housekeeping: cleanup prunes the      ---
# --- archives to the most recent 5.                 ---
# Manager-owned VPN recovery is intentionally absent from the
# host-only artifact. A legacy VPN state residue is reported
# as held/unsupported by migration rather than dispatching a
# command disabled in this manager build.
if ! caprun "$CAP_NONE" "$MGR" cleanup --state-dir "$ROSE_LIB" --pin-dir "$PIN_DIR" \
      --iface "$IFACE" >>"$LOG_FILE" 2>&1; then
  fail "cleanup of previous residue refused or failed (UNCERTAIN latch set?); refusing to boot over uncertain state"
fi

# --- generate the default bundle from the shipped profile ---
if ! caprun "$CAP_NONE" "$GEN" --profile "$PROFILE" --populations "$POPULATIONS" \
      --identity-secret "$SECRET" --epoch "$EPOCH" \
      --out-prefix "$GEN_PREFIX" >>"$LOG_FILE" 2>&1; then
  fail "rose_gen failed; see $LOG_FILE for the generator diagnostic"
fi

# --- attach ---
if ! caprun "$CAP_PRIV" "$MGR" load-attach --state-dir "$ROSE_LIB" --iface "$IFACE" \
      --obj "$OBJ" --bundle "$GEN_PREFIX.bundle.bin" \
      --pin-dir "$PIN_DIR" >>"$LOG_FILE" 2>&1; then
  fail "load-attach refused by the kernel or the manager; see $JOURNAL and $LOG_FILE"
fi
log "load-attach complete on $IFACE"

# --- verified attach? watch must read PROTECTED ---
if ! caprun "$CAP_WATCH" "$MGR" watch --state-dir "$ROSE_LIB" --pin-dir "$PIN_DIR" \
      --out "$WATCH_ARTIFACT" --iterations 1 >>"$LOG_FILE" 2>&1; then
  fail "watch does not read PROTECTED after attach; not applying coherence and not advancing the epoch counter"
fi

# --- the attach is verified: advance the epoch counter ---
# Atomic: write a temp file in the same directory, then rename
# over the counter. If this fails the boot fails here, with the
# attach in place: silently re-presenting the same epoch next
# boot would be worse than a loud failure now.
EPOCH_TMP="$EPOCH_FILE.tmp.$$"
ADV_OK=0
if printf '%s\n' "$((EPOCH + 1))" >"$EPOCH_TMP" && chmod 0600 "$EPOCH_TMP"; then
  sync "$EPOCH_TMP" 2>/dev/null || true
  if mv "$EPOCH_TMP" "$EPOCH_FILE"; then
    ADV_OK=1
  fi
fi
if [ "$ADV_OK" -eq 1 ]; then
  log "epoch counter advanced: next boot presents $((EPOCH + 1))"
else
  rm -f "$EPOCH_TMP"
  fail "attach verified but the epoch counter could not be advanced; failing the boot loudly rather than re-presenting epoch $EPOCH next boot"
fi

# --- coherence: cohere against the artifact, verify ---
if ! caprun "$CAP_COHERE" env ROSE_WATCH_ARTIFACT="$WATCH_ARTIFACT" "$COHERE" "$GEN_PREFIX.settings" \
      >>"$LOG_FILE" 2>&1; then
  fail "rose_cohere failed after attach; the attach is left in place and watch --settings names the divergence"
fi
if ! caprun "$CAP_WATCH" "$MGR" watch --state-dir "$ROSE_LIB" --settings "$GEN_PREFIX.settings" \
      --pin-dir "$PIN_DIR" --iterations 1 >>"$LOG_FILE" 2>&1; then
  fail "final watch --settings does not read PROTECTED"
fi

log "Rose stack is up on $IFACE (attach + coherence verified)"
if [ "${1:-}" = "--enable-on-boot" ]; then
  touch "$ROSE_LIB/boot-enabled" || fail "cannot enable Rose on later boots"
  log "automatic activation enabled for later boots"
fi
exit 0
