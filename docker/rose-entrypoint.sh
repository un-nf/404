#!/bin/sh
# rose-entrypoint.sh: the Rose Docker chassis supervisor.
#
# This container shares a network namespace with a Gluetun
# container (network_mode: service:gluetun). The ownership
# split in this chassis, decided before the batch built
# (decision log, 2026-12-09):
#
#   Gluetun owns the tunnel (it provisions WireGuard/OpenVPN
#   from its environment credentials) and owns DNS (its
#   internal resolver listens on 127.0.0.1:53 in the shared
#   namespace; containers joining the namespace inherit it as
#   their resolver, and it forwards upstream through the
#   tunnel). The Rose manager does NOT install its host-form
#   resolver discipline here: no resolv.conf rewriting, no
#   transition guard. One DNS owner per chassis.
#
#   Rose owns the identity (the secret, epoch, and bundle in
#   /var/lib/rose, a volume) and the shaping: the manager
#   attaches rose_tc inside this namespace and verifies with
#   watch, under the same journal discipline as every other
#   chassis. The manager's vpn-* verbs are not used here (see
#   the Dockerfile: no wg binary ships in this image).
#
# THE SHAPING POINT, and why this script wires a veth pair.
# rose_tc is an L2 program: its parser reads an Ethernet
# header. In this namespace the only physical egress (eth0)
# carries the tunnel's ciphertext, and the tunnel device
# itself is L3 (no Ethernet header), so neither attach point
# can shape the inner flows (the V1 batch established this
# limit for the host form; it is the same physics here). The
# chassis answer is the gateway product's data path folded
# into one namespace: the glue gives locally generated
# traffic an L2 hop of its own BEFORE the tunnel. A veth
# pair, rose0/rose1, is created in the namespace; Gluetun's
# policy-table default is re-pointed through the pair (with
# the route's src pinned to the tunnel address, so the wire
# identity of every flow is unchanged), and packets arriving
# on rose1 are policy-routed into the tunnel device. rose_tc
# attaches on rose0's egress, where every client flow
# crosses it wearing an Ethernet header, and shapes it
# there. The far side sees the bundle's shape, tunnelled,
# from the tunnel address: the V1 compose cell's claim, in
# this chassis' topology. The hop costs one TTL decrement,
# exactly as any routed hop does (the gateway form's
# forwarded traffic pays the same).
#
# The bump's moving parts, all created and owned by this
# script, all in the shared namespace:
#   - the veth pair rose0 (100.64.99.1/30) / rose1
#     (100.64.99.2/30), a link-local assignment out of the
#     CGNAT range that exists only inside this namespace;
#   - a PERMANENT neighbour entry for the pair. Measured on
#     this kernel: ARP requests cross the pair but are never
#     answered under the namespace's default sysctls (both
#     ends are local addresses of one stack), so the glue
#     does not depend on ARP on a link whose ends it created;
#   - net.ipv4.conf.rose1.accept_local=1, the documented
#     knob for directing packets between two local
#     interfaces over the wire (the forwarded packet's
#     source is the tunnel address, a local address arriving
#     on rose1; with the default 0 the kernel drops it as a
#     martian before FORWARD). Measured: accept_local is the
#     gate; route_localnet is NOT required and is not
#     touched. The sysctl is written through a private proc
#     mount (the container's /proc/sys is read-only) that
#     this script mounts at /run/rose/proc and keeps as its
#     sysctl handle;
#   - policy table 51900 (default via the tunnel device,
#     carrying the advmss mirrored from Gluetun's own route)
#     selected by rule priority 90 for packets ingressing
#     rose1;
#   - two accept rules inserted into Gluetun's nftables
#     filter table (OUTPUT for oif rose0, FORWARD for
#     rose1->tun), commented ROSE-BUMP-OUT / ROSE-BUMP-FWD
#     so they are identifiable as Rose's in a shared ruleset.
#
# WHY A SUPERVISOR LOOP, not a one-shot setup. Gluetun's
# internal VPN restarts (its auto-healing) rebuild its
# firewall table and rewrite its policy table IN THIS
# NAMESPACE: measured, a foreign nft rule does not survive
# one restart, and the policy default returns to the tunnel
# device. A one-shot setup would silently unshape (or, in
# the window where the bump route outlives the FORWARD
# accept, blackhole) the namespace's traffic on the first
# tunnel flap. So this script reconciles every 5 seconds:
# every component above is checked and re-asserted if
# missing, and watch verifies the attach. During a Gluetun
# restart the namespace fails closed or briefly unshaped
# (traffic still tunnelled; Gluetun's own killswitch is
# never weakened by anything here), and the loop restores
# the shaped path when the tunnel returns. On SIGTERM the
# script detaches, restores Gluetun's policy default,
# removes its rules, rule, table, and pair, and exits.
#
# COHERE is not run in this chassis. rose_cohere.sh's route
# half rebuilds routes over the main table of a namespace
# the distro owns; here the routing tables are Gluetun's,
# and the one coherence value on the shaped path (the
# tunnel route's advmss) is mirrored by the glue from
# Gluetun's own route at install time. The sysctl half is
# namespace-global state that belongs to the tunnel owner
# in this chassis. This is a scoping decision of the
# chassis, recorded here and in docker/README.md, not a
# silent omission; the manager's behaviour (journal, attach,
# watch) is unforked.
#
# Capability posture: this script refuses to start without
# CAP_SYS_ADMIN and CAP_NET_ADMIN, by name (preflight
# below). Those are the measured floors for what it does
# (bpffs mount and the BPF load need CAP_SYS_ADMIN on this
# kernel; the bump wiring and attach are CAP_NET_ADMIN
# work). --privileged is never required and must not be
# used; the compose examples carry exactly cap_add:
# [SYS_ADMIN, NET_ADMIN] and no devices and no host mounts
# besides the state volume.

set -u
umask 077

ROSE_HOME=/opt/404/rose
MGR="$ROSE_HOME/manager/rose_manager"
GEN="$ROSE_HOME/tools/rose_gen"
OBJ="$ROSE_HOME/rose_tc.bpf.o"
PROFILE="$ROSE_HOME/profiles/sampled-linux.profile.json"
POPULATIONS="$ROSE_HOME/profiles/populations.json"
SD=${ROSE_STATE_DIR:-/var/lib/rose}
BPFFS=/run/rose/bpf
PIN_DIR="$BPFFS/404"
PROC_DIR=/run/rose/proc
JOURNAL="$SD/rose-journal.log"
READY_FILE=/run/rose/protected
SECRET="$SD/identity-secret"
EPOCH_FILE="$SD/epoch"
GEN_PREFIX="$SD/default"
ATTACH_LOG="$SD/attach.log"

TUN=${ROSE_TUN_IFACE:-tun0}
BUMP_OUT=rose0
BUMP_IN=rose1
BUMP_ADDR_OUT=100.64.99.1
BUMP_ADDR_IN=100.64.99.2
BUMP_PREFIX=30
BUMP_TABLE=51900
BUMP_RULE_PRIO=90
NFT_OUT_COMMENT=ROSE-BUMP-OUT
NFT_FWD_COMMENT=ROSE-BUMP-FWD
LOOP_SECONDS=5

ADVMSS=""
TUNTAB=""
TUNIP=""
EPOCH_ADVANCED=0
STATE="init"

log() { printf '%s rose-docker: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*"; }
fatal() { log "FATAL: $*"; exit 1; }
transition() { # log on state change only; the loop is quiet otherwise
  if [ "$1" != "$STATE" ]; then
    STATE=$1
    log "state: $1"
  fi
}

# --- preflight: capabilities, by name, before any effect ----
capeff=$(awk '/^CapEff:/{print $2}' /proc/self/status 2>/dev/null || echo "")
[ -n "$capeff" ] || fatal "cannot read the process capability set from /proc/self/status"
capeff_dec=$(printf '%d' "0x$capeff" 2>/dev/null || echo 0)
missing=""
[ $((capeff_dec & 4096)) -ne 0 ] || missing="$missing CAP_NET_ADMIN"
[ $((capeff_dec & 2097152)) -ne 0 ] || missing="$missing CAP_SYS_ADMIN"
[ -z "$missing" ] || fatal "missing required capabilities:$missing (run the rose service with cap_add: [SYS_ADMIN, NET_ADMIN]; --privileged is never required and must not be used)"
for f in "$MGR" "$GEN" "$OBJ" "$PROFILE" "$POPULATIONS"; do
  [ -f "$f" ] || fatal "payload file missing from the image: $f"
done
command -v ip >/dev/null 2>&1 || fatal "iproute2 (ip) missing from the image"
case "$TUN" in ''|*[!a-zA-Z0-9_.-]*|rose0|rose1) fatal "invalid tunnel interface" ;; esac
[ "${#TUN}" -le 15 ] || fatal "tunnel interface too long"
command -v nft >/dev/null 2>&1 || fatal "nftables (nft) missing from the image"

mkdir -p "$SD" "$BPFFS" "$PROC_DIR" || fatal "cannot create runtime directories"
grep -qs " $BPFFS bpf " /proc/mounts \
  || mount -t bpf bpf "$BPFFS" 2>/dev/null \
  || fatal "cannot mount bpffs at $BPFFS (CAP_SYS_ADMIN work); the manager cannot pin its maps"
grep -qs " $PROC_DIR proc " /proc/mounts \
  || mount -t proc proc "$PROC_DIR" 2>/dev/null \
  || fatal "cannot mount a private proc at $PROC_DIR (CAP_SYS_ADMIN work); the chassis needs it for one sysctl on its own interface"

mgr() { _c=$1; shift; "$MGR" "$_c" --state-dir "$SD" --pin-dir "$PIN_DIR" --journal "$JOURNAL" "$@"; }

. /opt/404/rose-guard.sh
clear_egress_block() {
  if nft list table inet rose_guard >/dev/null 2>&1; then
    nft delete table inet rose_guard || return 1
    log "egress guard lifted: watch reads PROTECTED with the bump wired"
  fi
}
mark_unprotected() {
  rm -f "$READY_FILE"
  ensure_egress_block
}
mark_protected() {
  renew_rose_lease || return 1
  clear_egress_block || return 1
  mkdir -p /run/rose
  printf 'PROTECTED\n' > "$READY_FILE.tmp" && mv "$READY_FILE.tmp" "$READY_FILE"
}
mkdir -p /run/rose
rm -f "$READY_FILE"
ensure_egress_block || fatal "cannot install the complete egress guard; refusing to run unguarded"

# --- identity secret: create once, never overwrite ---------
# Existing identity belongs to the operator. Never quarantine or replace it here.
if [ -L "$SECRET" ]; then fatal "linked identity source refused"; fi
if [ -e "$SECRET" ]; then
  [ -f "$SECRET" ] && [ "$(stat -c '%u:%h:%a' "$SECRET")" = '0:1:600' ] ||
    fatal "expected an owner-only regular identity file (root, mode 0600, one link)"
else
  tmp=$(mktemp "$SD/.identity.XXXXXXXX") || fatal "cannot allocate identity file"
  head -c 48 /dev/urandom > "$tmp" && [ "$(stat -c %s "$tmp")" = 48 ] &&
    sync "$tmp" && ln "$tmp" "$SECRET" && rm "$tmp" && sync "$SD" ||
    fatal "cannot commit identity. Inspect the state volume before retrying"
fi

read_epoch() {
  EPOCH=0
  [ ! -L "$EPOCH_FILE" ] || fatal "linked epoch refused"
  if [ -e "$EPOCH_FILE" ]; then
    [ -f "$EPOCH_FILE" ] && [ "$(stat -c %s "$EPOCH_FILE")" -le 19 ] || fatal "invalid epoch file"
    EPOCH=$(cat "$EPOCH_FILE") || fatal "cannot read epoch"
    case "$EPOCH" in ''|*[!0-9]*|0?*) fatal "invalid epoch. Refusing to reset" ;; esac
    [ "${#EPOCH}" -le 18 ] || fatal "epoch counter exhausted"
  fi
}

# --- previous incarnation: adopt a live attach, else ------
# --- dispose of the stale record with cleanup (the same ---
# --- reconcile the packaged init performs at boot) --------
gen_bundle() {
  read_epoch
  if ! "$GEN" --profile "$PROFILE" --populations "$POPULATIONS" \
       --identity-secret "$SECRET" --epoch "$EPOCH" \
       --out-prefix "$GEN_PREFIX" >>"$ATTACH_LOG" 2>&1; then
    cat "$ATTACH_LOG" >&2
    fatal "rose_gen refused to generate a bundle (its output is above); not attaching anything"
  fi
  log "generated the boot bundle at epoch $EPOCH"
}
if mgr watch --iterations 1 >/dev/null 2>&1; then
  log "a verified attach from a previous incarnation is live in this namespace; adopting it"
  EPOCH_ADVANCED=1
  # The bundle file the state records should be in the volume;
  # if it is somehow gone, regenerate it (same counter epoch)
  # so a later re-attach has the recorded bundle to present.
  [ -f "$GEN_PREFIX.bundle.bin" ] || gen_bundle
else
  # The packaged init's order: dispose of the stale record
  # first (cleanup archives it; the journal keeps the
  # history), then generate this start's bundle at the
  # counter's epoch, then let the loop attach it.
  mgr cleanup >>"$ATTACH_LOG" 2>&1 || fatal "manager cleanup refused. Inspect the journal before retrying"
  gen_bundle
fi

# --- tunnel discovery ---------------------------------------
tun_ip() { ip -4 -o addr show dev "$TUN" 2>/dev/null | awk 'NR==1{split($4,a,"/"); print a[1]}'; }
tun_table() {
  # Gluetun selects its tunnel table with a fwmark rule (the
  # WireGuard convention, table 51820 today). Discover it from
  # the rule rather than assuming the number; fall back to
  # the convention if the rule is not there yet.
  t=$(ip rule 2>/dev/null | awk '/fwmark/{for (i=1;i<=NF;i++) if ($i=="lookup") {print $(i+1); exit}}')
  [ -n "$t" ] && { printf '%s' "$t"; return; }
  printf '51820'
}
tunnel_ready() {
  TUNIP=$(tun_ip)
  [ -n "$TUNIP" ] || return 1
  TUNTAB=$(tun_table)
  ip route show table "$TUNTAB" 2>/dev/null |
    awk -v tun="$TUN" -v bump="$BUMP_OUT" '
      $1 == "default" {
        for (i = 2; i < NF; i++)
          if ($i == "dev" && ($(i+1) == tun || $(i+1) == bump))
            found = 1
      }
      END { exit !found }
    '
}

# --- bump components: each ensure is check-then-act --------
ensure_pair() {
  if ! ip link show "$BUMP_OUT" >/dev/null 2>&1; then
    if ip addr show 2>/dev/null | grep -q 'inet 100\.64\.99\.'; then
      fatal "the bump addresses (100.64.99.0/30) are already in use in this namespace by something that is not Rose's pair; refusing to wire the bump"
    fi
    ip link add "$BUMP_OUT" type veth peer name "$BUMP_IN" || return 1
    log "created the bump pair $BUMP_OUT/$BUMP_IN"
  fi
  ip addr show dev "$BUMP_OUT" | grep -q "inet $BUMP_ADDR_OUT/$BUMP_PREFIX " \
    || ip addr add "$BUMP_ADDR_OUT/$BUMP_PREFIX" dev "$BUMP_OUT" || return 1
  ip addr show dev "$BUMP_IN" | grep -q "inet $BUMP_ADDR_IN/$BUMP_PREFIX " \
    || ip addr add "$BUMP_ADDR_IN/$BUMP_PREFIX" dev "$BUMP_IN" || return 1
  ip link set "$BUMP_OUT" up || return 1
  ip link set "$BUMP_IN" up || return 1
}
ensure_neigh() {
  mac=$(ip -o link show "$BUMP_IN" 2>/dev/null | sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p' | head -1)
  [ -n "$mac" ] || return 1
  ip neigh replace "$BUMP_ADDR_IN" lladdr "$mac" dev "$BUMP_OUT" nud permanent || return 1
}
ensure_sysctl() {
  f="$PROC_DIR/sys/net/ipv4/conf/$BUMP_IN/accept_local"
  [ -f "$f" ] || return 1
  [ "$(cat "$f" 2>/dev/null)" = "1" ] || echo 1 > "$f" || return 1
}
ensure_table2() {
  cur=$(ip route show table "$BUMP_TABLE" 2>/dev/null | grep '^default' || true)
  case "$cur" in
    "default dev $TUN"*) return 0 ;;
    *) ip route replace table "$BUMP_TABLE" default dev "$TUN" ${ADVMSS:+advmss "$ADVMSS"} || return 1 ;;
  esac
}
ensure_rule() {
  ip rule 2>/dev/null | grep -q "iif $BUMP_IN lookup $BUMP_TABLE" \
    || ip rule add priority "$BUMP_RULE_PRIO" iif "$BUMP_IN" lookup "$BUMP_TABLE" || return 1
}
ensure_main_route() {
  cur=$(ip route show table "$TUNTAB" 2>/dev/null | grep '^default' || true)
  case "$cur" in
    *" dev $BUMP_OUT "*"src $TUNIP"*) return 0 ;;
  esac
  case "$cur" in
    *" dev $TUN "*)
      a=$(printf '%s' "$cur" | sed -n 's/.*advmss \([0-9][0-9]*\).*/\1/p')
      [ -n "$a" ] && ADVMSS=$a
      ;;
  esac
  ip route replace table "$TUNTAB" default via "$BUMP_ADDR_IN" dev "$BUMP_OUT" \
    src "$TUNIP" ${ADVMSS:+advmss "$ADVMSS"} || return 1
  log "bump wired: table $TUNTAB default now leaves via $BUMP_OUT (src $TUNIP${ADVMSS:+, advmss $ADVMSS mirrored from the Gluetun route})"
}
ensure_nft() {
  nft list chain ip filter OUTPUT >/dev/null 2>&1 || return 1
  nft list chain ip filter OUTPUT 2>/dev/null | grep -q "$NFT_OUT_COMMENT" \
    || nft insert rule ip filter OUTPUT oifname "$BUMP_OUT" counter accept comment "$NFT_OUT_COMMENT" || return 1
  nft list chain ip filter FORWARD 2>/dev/null | grep -q "$NFT_FWD_COMMENT" \
    || nft insert rule ip filter FORWARD iifname "$BUMP_IN" oifname "$TUN" counter accept comment "$NFT_FWD_COMMENT" || return 1
}
ensure_attach() {
  if mgr watch --iterations 1 >/dev/null 2>&1; then
    if [ "$EPOCH_ADVANCED" = "0" ]; then
      read_epoch
      cur=$EPOCH
      tmp=$(mktemp "$SD/.epoch.XXXXXXXX") || fatal "cannot allocate epoch"
      if printf '%s\n' "$((cur + 1))" > "$tmp" && sync "$tmp" && mv -T "$tmp" "$EPOCH_FILE" && sync "$SD"; then
        EPOCH_ADVANCED=1
        log "attach verified; epoch counter advanced (next start presents $((cur + 1)))"
      else
        rm -f "$tmp"
        fatal "cannot persist the next epoch. Refusing to open egress"
      fi
    fi
    transition "protected (attach verified by watch)"
    return 0
  fi
  transition "tunnel up, bump wired, attach not yet verified"
  if ! mgr load-attach --iface "$BUMP_OUT" --obj "$OBJ" --bundle "$GEN_PREFIX.bundle.bin" >>"$ATTACH_LOG" 2>&1; then
    log "load-attach did not succeed; its output is in $ATTACH_LOG; retrying next pass"
    return 1
  fi
  log "load-attach complete on $BUMP_OUT"
  mgr watch --iterations 1 >/dev/null 2>&1
}

# --- teardown ------------------------------------------------
teardown() {
  trap - TERM INT
  log "shutdown: detaching; the egress guard stays up so egress fails closed"
  rm -f "$READY_FILE"
  if ! ensure_egress_block; then
    log "shutdown FATAL: complete egress guard could not be installed; leaving the live Rose attach/path in place"
    exit 1
  fi
  mgr detach --iface "$BUMP_OUT" >/dev/null 2>&1 || true
  TUNTAB=$(tun_table)
  if ip route show table "$TUNTAB" 2>/dev/null | grep -q " dev $BUMP_OUT "; then
    ip route replace table "$TUNTAB" default dev "$TUN" ${ADVMSS:+advmss "$ADVMSS"} >/dev/null 2>&1 || true
  fi
  for ch in OUTPUT FORWARD; do
    for h in $(nft -a list chain ip filter "$ch" 2>/dev/null | grep -E "$NFT_OUT_COMMENT|$NFT_FWD_COMMENT" | sed -n 's/.*# handle \([0-9][0-9]*\).*/\1/p'); do
      nft delete rule ip filter "$ch" handle "$h" >/dev/null 2>&1 || true
    done
  done
  ip rule del priority "$BUMP_RULE_PRIO" iif "$BUMP_IN" lookup "$BUMP_TABLE" >/dev/null 2>&1 || true
  ip route flush table "$BUMP_TABLE" >/dev/null 2>&1 || true
  ip link del "$BUMP_OUT" >/dev/null 2>&1 || true
  log "shutdown complete"
  exit 0
}
trap teardown TERM INT

log "supervisor up: state $SD, tunnel interface $TUN, bump $BUMP_OUT/$BUMP_IN ($BUMP_ADDR_OUT/$BUMP_PREFIX)"
while :; do
  protected_now=0
  if tunnel_ready; then
    case "$TUNIP" in
      100.64.99.*) fatal "the tunnel address $TUNIP collides with the bump subnet 100.64.99.0/30; refusing to wire the bump" ;;
    esac
    if ensure_pair && ensure_neigh && ensure_sysctl && ensure_table2 && ensure_rule && ensure_main_route && ensure_nft; then
      if ensure_attach; then
        protected_now=1
      fi
    else
      transition "tunnel up, bump reconcile incomplete (retrying)"
    fi
  else
    transition "waiting for the Gluetun tunnel ($TUN with an address and a policy-table default)"
  fi
  if [ "$protected_now" = "1" ]; then
    mark_protected || { mark_unprotected || fatal "failed to restore guard"; fatal "could not renew Rose packet admission"; }
  else
    mark_unprotected || fatal "egress guard could not be restored"
  fi
  sleep "$LOOP_SECONDS" & wait $!
done