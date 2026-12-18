#!/bin/bash
# Run the packaged init and stop scripts in an isolated test environment.
# Exercise epoch continuity, identity preservation, and interface selection.


set -u

ROOT_DIR=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
EBPF_DIR="$ROOT_DIR/src/ebpf"
SCRATCH=$(mktemp -d /tmp/rose-boottest.XXXXXX)
STATEDIR="$SCRATCH/state"
PAYLOAD="$SCRATCH/payload"
INITLOG="$SCRATCH/rose-init.log"
NSPID=""
CREATED_LOG=0
PASS=0
FAIL=0

ok()  { PASS=$((PASS + 1)); printf 'PASS: %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL: %s\n' "$1"; }

cleanup_all() {
  if [ -n "$NSPID" ]; then
    kill -9 "$NSPID" 2>/dev/null
    wait "$NSPID" 2>/dev/null
    NSPID=""
  fi
  rm -rf /sys/fs/bpf/404
  rmdir /var/lib/rose 2>/dev/null
  rmdir /opt/404 2>/dev/null
  if [ "$CREATED_LOG" = "1" ]; then
    rm -f /var/log/rose-init.log
  fi
  rm -rf "$SCRATCH"
}
trap cleanup_all EXIT

[ "$(id -u)" = "0" ] || { echo "boot-test: must run as root" >&2; exit 1; }
[ ! -e /var/lib/rose ] || { echo "boot-test: /var/lib/rose exists on this host; refusing (never touch a real install)" >&2; exit 1; }
[ ! -e /opt/404 ] || { echo "boot-test: /opt/404 exists on this host; refusing" >&2; exit 1; }
[ ! -e /sys/fs/bpf/404 ] || { echo "boot-test: /sys/fs/bpf/404 already exists; refusing" >&2; exit 1; }
for f in "$EBPF_DIR/rose_tc.bpf.o" "$EBPF_DIR/rose_tc.bpf.o.sha256" \
         "$EBPF_DIR/rose_ts_ingress.bpf.o" "$EBPF_DIR/rose_sockops.bpf.o" \
         "$EBPF_DIR/manager/rose_manager" "$EBPF_DIR/tools/rose_gen" \
         "$EBPF_DIR/tools/rose_gen.sha256" \
         "$EBPF_DIR/tools/rose_cohere.sh" "$EBPF_DIR/tools/rose_rotate.sh" \
         "$EBPF_DIR/profiles/sampled-linux.profile.json" \
         "$EBPF_DIR/profiles/populations.json" \
         "$ROOT_DIR/distro/rootfs/opt/404/404-init.sh" \
         "$ROOT_DIR/distro/rootfs/opt/404/rose-stop.sh"; do
  [ -f "$f" ] || { echo "boot-test: missing input $f (build first: make -C src/ebpf)" >&2; exit 1; }
done
DIST_ARTIFACT="$ROOT_DIR/dist/404-distro.tar.gz"
[ -f "$DIST_ARTIFACT" ] || { echo "boot-test: missing $DIST_ARTIFACT (build the distro first: ./distro/build.sh)" >&2; exit 1; }

# --- stage the payload in the image's layout ---
mkdir -p "$PAYLOAD/rose/manager" "$PAYLOAD/rose/tools" \
         "$PAYLOAD/rose/profiles" "$STATEDIR"
cp "$EBPF_DIR"/rose_tc.bpf.o "$EBPF_DIR"/rose_tc.bpf.o.sha256 \
   "$EBPF_DIR"/rose_ts_ingress.bpf.o "$EBPF_DIR"/rose_ts_ingress.bpf.o.sha256 \
   "$EBPF_DIR"/rose_sockops.bpf.o "$EBPF_DIR"/rose_sockops.bpf.o.sha256 \
   "$PAYLOAD/rose/"
cp "$EBPF_DIR/manager/rose_manager" "$PAYLOAD/rose/manager/"
cp "$EBPF_DIR/tools/rose_gen" "$EBPF_DIR/tools/rose_gen.sha256" \
   "$EBPF_DIR/tools/rose_cohere.sh" \
   "$EBPF_DIR/tools/rose_rotate.sh" "$PAYLOAD/rose/tools/"
cp "$EBPF_DIR/profiles/sampled-linux.profile.json" \
   "$EBPF_DIR/profiles/populations.json" "$PAYLOAD/rose/profiles/"
cp "$ROOT_DIR/distro/rootfs/opt/404/404-init.sh" \
   "$ROOT_DIR/distro/rootfs/opt/404/rose-stop.sh" "$PAYLOAD/"
mkdir -p "$PAYLOAD/profiles" "$PAYLOAD/config" "$SCRATCH/artifact-x"
tar -xzf "$DIST_ARTIFACT" -C "$SCRATCH/artifact-x" \
  ./opt/404/static ./opt/404/profiles ./opt/404/config || exit 1
cp "$SCRATCH/artifact-x/opt/404/static" "$PAYLOAD/static"
cp -R "$SCRATCH/artifact-x/opt/404/profiles/." "$PAYLOAD/profiles/"
cp -R "$SCRATCH/artifact-x/opt/404/config/." "$PAYLOAD/config/"
chmod 0755 "$PAYLOAD/static"
chmod 0755 "$PAYLOAD/404-init.sh" "$PAYLOAD/rose-stop.sh" \
           "$PAYLOAD/rose/tools/rose_cohere.sh" \
           "$PAYLOAD/rose/tools/rose_rotate.sh"
touch "$INITLOG"

mkdir -p /var/lib/rose /opt/404
if [ ! -e /var/log/rose-init.log ]; then
  touch /var/log/rose-init.log
  CREATED_LOG=1
fi

# start_ns MODE: MODE=one (wslb0 only, default via wslb0),
# MODE=two (wslb0 + wslc0, default via wslc0; cell f), or
# MODE=trap (wslb0 present but DOWN, wslc0 up with the
# default route; cell h, the stale-interface trap).
start_ns() {
  unshare -m -n bash -s -- "${NSD:-$STATEDIR}" "${NPD:-$PAYLOAD}" "$INITLOG" "$1" "${NSHIDE:-}" <<'EOS' &
    set -e
    mount --make-rprivate /
    chmod 0700 "$1"
    mount --bind "$1" /var/lib/rose
    mount --bind "$2" /opt/404
    mount --bind "$3" /var/log/rose-init.log
    # NSHIDE ($5=1): drop the host-propagated bpffs mount so
    # the packaged init's own bpffs mount phase actually runs
    # (its /proc/mounts check would otherwise see the host's
    # mount and skip; stacking anything over it does not help,
    # the covered mount stays listed and the pin would land
    # on the wrong filesystem).
    if [ "$5" = "1" ]; then umount /sys/fs/bpf 2>/dev/null || true; fi
    ip link set lo up
    ip link add wslb0 type veth peer name wslb1
    if [ "$4" != "trap" ]; then
      ip addr add 10.77.0.1/24 dev wslb0
      ip link set wslb0 up
      ip link set wslb1 up
    fi
    if [ "$4" = "two" ] || [ "$4" = "trap" ]; then
      ip link add wslc0 type veth peer name wslc1
      ip addr add 10.78.0.1/24 dev wslc0
      ip link set wslc0 up
      ip link set wslc1 up
      ip route add default dev wslc0
    else
      ip route add default dev wslb0
    fi
    exec sleep infinity
EOS
  NSPID=$!
  for i in $(seq 1 50); do
    if nsenter -t "$NSPID" -n ip link show wslb0 >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "boot-test: namespace did not come up" >&2
  return 1
}

stop_ns() {
  kill "$NSPID" 2>/dev/null
  wait "$NSPID" 2>/dev/null
  NSPID=""
  # A WSL restart is a fresh kernel: the pins die with it. The
  # state directory (the vhdx) persists.
  rm -rf /sys/fs/bpf/404
}

boot() {
  nsenter -t "$NSPID" -m -n /opt/404/404-init.sh \
    > "$SCRATCH/init-$1.out" 2>&1
  BOOT_RC=$?
  BOOT_EPOCH=$(grep -m1 '^profile ' "$STATEDIR/rose-state.txt" 2>/dev/null | awk '{print $4}')
  BOOT_DIGEST=$(grep -m1 '^profile ' "$STATEDIR/rose-state.txt" 2>/dev/null | awk '{print $5}')
}
counter() { cat "$STATEDIR/epoch" 2>/dev/null || echo unset; }
secret_hash() { sha256sum "$STATEDIR/identity-secret" 2>/dev/null | cut -d' ' -f1; }
state_epoch() { grep -m1 '^profile ' "$STATEDIR/rose-state.txt" 2>/dev/null | awk '{print $4}'; }

echo "boot-test: packaged boot acceptance (A86/A87/A94), scratch $SCRATCH"

# ================= boot 1: first boot ever =================
start_ns one || exit 1
# the link-local route must actually be here, or the boots
# below prove nothing about it. Poll briefly: addrconf creates
# it as the link comes up.
LLPRESENT=""
for i in $(seq 1 25); do
  if nsenter -t "$NSPID" -n ip -6 route show dev wslb0 2>/dev/null | grep -q '^fe80::/64'; then
    LLPRESENT=1; break
  fi
  sleep 0.2
done
[ -n "$LLPRESENT" ] && ok "boot 1: fe80::/64 link-local route present on the adapter (A95: left in place, not deleted)" || bad "boot 1: fe80::/64 link-local route present on the adapter (A95)"
boot b1
[ "$BOOT_RC" -eq 0 ] && ok "boot 1: packaged init succeeds on a fresh install" || bad "boot 1: packaged init succeeds on a fresh install (rc=$BOOT_RC; see $SCRATCH/init-b1.out)"
[ "$BOOT_EPOCH" = "1" ] && ok "boot 1: presents epoch 1 (the profile revision)" || bad "boot 1: presents epoch 1 (got '${BOOT_EPOCH:-none}')"
[ "$(counter)" = "2" ] && ok "boot 1: counter advanced to 2 after the verified attach" || bad "boot 1: counter advanced to 2 (got $(counter))"
D1=$BOOT_DIGEST
H1=$(secret_hash)
[ -n "$H1" ] && ok "boot 1: identity secret created" || bad "boot 1: identity secret created"

# ---- joint wiring J1: the STATIC bundle in this boot ----
# The expected STATIC digest is an INPUT, not a constant: the
# candidate build produces its own binary, so CI and local runs
# pass the digest of the binary they staged. Set
# STATIC_EXPECTED_SHA256 to that digest. Without it, the test
# falls back to the digest recorded beside the staged payload
# copy, which proves presence and integrity of the slot but
# cannot prove it is the intended build.
SLOT_RELEASE_SHA="${STATIC_EXPECTED_SHA256:-}"
if [ -z "$SLOT_RELEASE_SHA" ]; then
  SLOT_RELEASE_SHA=$(sha256sum "$PAYLOAD/static" | cut -d' ' -f1)
  echo "boot-test: STATIC_EXPECTED_SHA256 not set; checking the slot against the staged payload digest $SLOT_RELEASE_SHA"
fi
SLOT_HASH_NS=$(nsenter -t "$NSPID" -m sha256sum /opt/404/static 2>/dev/null | cut -d' ' -f1)
[ "$SLOT_HASH_NS" = "$SLOT_RELEASE_SHA" ] && ok "J1: the STATIC bundle is present at its slot in the boot, at the expected digest" || bad "J1: the STATIC bundle is present at its slot in the boot, at the expected digest (got '${SLOT_HASH_NS:-none}')"
[ -f "$PAYLOAD/profiles/manifest.json" ] && [ -f "$PAYLOAD/profiles/firefox-windows.json" ] && ok "J1: the STATIC catalog rides in the boot at /opt/404/profiles" || bad "J1: the STATIC catalog rides in the boot at /opt/404/profiles"
[ -f "$PAYLOAD/config/static.example.toml" ] && grep -q 'default_profile' "$PAYLOAD/config/static.example.toml" && ok "J1: the STATIC config rides at its implicit path with a selected default profile" || bad "J1: the STATIC config rides at its implicit path with a selected default profile"
[ -n "$H1" ] && [ -n "$BOOT_DIGEST" ] && [ "$SLOT_HASH_NS" = "$SLOT_RELEASE_SHA" ] && ok "J1: the manager's identity state (secret, epoch $BOOT_EPOCH, bundle digest) and the STATIC bundle coexist in one boot" || bad "J1: the manager's identity state and the STATIC bundle coexist in one boot"
if grep -q 'opt/404/static' "$ROOT_DIR/distro/rootfs/opt/404/404-init.sh" "$ROOT_DIR/distro/rootfs/opt/404/rose-stop.sh"; then
  bad "J1: the packaged init/stop never invoke the slot (the app layer's contract)"
else
  ok "J1: the packaged init/stop never invoke the slot (the app layer's contract)"
fi
stop_ns

# ================= boot 2: cell (a) =================
start_ns one || exit 1
boot b2
[ "$BOOT_RC" -eq 0 ] && ok "boot 2: packaged init succeeds" || bad "boot 2: packaged init succeeds (rc=$BOOT_RC)"
[ "$BOOT_EPOCH" = "2" ] && ok "boot 2: presents epoch 2" || bad "boot 2: presents epoch 2 (got '${BOOT_EPOCH:-none}')"
grep -q 'attach interface: wslb0 (recorded in the previous state file, up and carrying)' "$SCRATCH/init-b2.out" \
  && ok "boot 2: recorded interface reused while up and carrying (normal path unchanged)" || bad "boot 2: recorded interface reused while up and carrying"
[ -n "$BOOT_DIGEST" ] && [ "$BOOT_DIGEST" != "$D1" ] && ok "(a) two consecutive boots present different bundle digests" || bad "(a) two consecutive boots present different bundle digests"
[ "$(counter)" = "3" ] && ok "boot 2: counter advanced to 3" || bad "boot 2: counter advanced to 3 (got $(counter))"
[ "$(secret_hash)" = "$H1" ] && ok "(e) the valid identity secret is untouched across boots" || bad "(e) the valid identity secret is untouched across boots"
D2=$BOOT_DIGEST

# ================= cell (b): planned stop, then boot 3 =================
nsenter -t "$NSPID" -m -n /opt/404/rose-stop.sh > "$SCRATCH/stop-b.out" 2>&1
STOP_RC=$?
[ "$STOP_RC" -eq 0 ] && ok "planned stop (rose-stop.sh) succeeds" || bad "planned stop (rose-stop.sh) succeeds (rc=$STOP_RC)"
[ "$(counter)" = "3" ] && ok "(b) cleanup leaves the epoch counter untouched (still 3)" || bad "(b) cleanup leaves the epoch counter untouched (got $(counter))"
[ "$(secret_hash)" = "$H1" ] && ok "(b) cleanup leaves the identity secret untouched" || bad "(b) cleanup leaves the identity secret untouched"
[ ! -f "$STATEDIR/rose-state.txt" ] && ok "(b) cleanup did dispose of the state file (the counter is not state)" || bad "(b) cleanup did dispose of the state file"
stop_ns

start_ns one || exit 1
boot b3
[ "$BOOT_RC" -eq 0 ] && ok "boot 3: packaged init succeeds after a planned stop" || bad "boot 3: packaged init succeeds after a planned stop (rc=$BOOT_RC)"
[ "$BOOT_EPOCH" = "3" ] && ok "boot 3: presents epoch 3 from the counter alone (state was disposed)" || bad "boot 3: presents epoch 3 from the counter alone (got '${BOOT_EPOCH:-none}')"
[ -n "$BOOT_DIGEST" ] && [ "$BOOT_DIGEST" != "$D2" ] && [ "$BOOT_DIGEST" != "$D1" ] && ok "boot 3: a third distinct bundle digest" || bad "boot 3: a third distinct bundle digest"
[ "$(counter)" = "4" ] && ok "boot 3: counter advanced to 4" || bad "boot 3: counter advanced to 4 (got $(counter))"
stop_ns

# ================= cell (c): forced attach failure =================
cp "$PAYLOAD/rose/rose_tc.bpf.o" "$SCRATCH/rose_tc.bpf.o.good"
truncate -s 100 "$PAYLOAD/rose/rose_tc.bpf.o"
start_ns one || exit 1
boot c1
[ "$BOOT_RC" -ne 0 ] && ok "(c) a boot with a truncated egress object fails" || bad "(c) a boot with a truncated egress object fails (init rc=0)"
[ "$(counter)" = "4" ] && ok "(c) the failed boot does not advance the counter (still 4)" || bad "(c) the failed boot does not advance the counter (got $(counter))"
stop_ns
cp "$SCRATCH/rose_tc.bpf.o.good" "$PAYLOAD/rose/rose_tc.bpf.o"

start_ns one || exit 1
boot b4
[ "$BOOT_RC" -eq 0 ] && ok "boot 4: packaged init succeeds with the object restored" || bad "boot 4: packaged init succeeds with the object restored (rc=$BOOT_RC)"
[ "$BOOT_EPOCH" = "4" ] && ok "(c) the next good boot presents epoch 4, the epoch the failed boot would have presented" || bad "(c) the next good boot presents epoch 4 (got '${BOOT_EPOCH:-none}')"
[ "$(counter)" = "5" ] && ok "boot 4: counter advanced to 5" || bad "boot 4: counter advanced to 5 (got $(counter))"

# ================= cell (f): recorded passed over when not carrying =================
nsenter -t "$NSPID" -m -n /opt/404/rose/manager/rose_manager \
  detach --state-dir /var/lib/rose --iface wslb0 \
  --pin-dir /sys/fs/bpf/404 > "$SCRATCH/detach-f.out" 2>&1
DET_RC=$?
[ "$DET_RC" -eq 0 ] && [ -f "$STATEDIR/rose-state.txt" ] && ok "(f) setup: detach-only leaves the state record (iface wslb0)" || bad "(f) setup: detach-only leaves the state record (rc=$DET_RC)"
stop_ns
start_ns two || exit 1
boot f1
[ "$BOOT_RC" -eq 0 ] && ok "(f) boot succeeds with the default route on wslc0" || bad "(f) boot succeeds with the default route on wslc0 (rc=$BOOT_RC)"
grep -q 'WARNING: recorded attach interface wslb0 is up but the default route now leaves via wslc0' "$SCRATCH/init-f1.out" \
  && ok "(f) the init logs the switch away from the non-carrying recorded interface" || bad "(f) the init logs the switch away from the non-carrying recorded interface"
grep -q 'attach interface: wslc0 (default route)' "$SCRATCH/init-f1.out" \
  && ok "(f) the init chose the carrying default-route interface" || bad "(f) the init chose the carrying default-route interface"
nsenter -t "$NSPID" -n bpftool net show dev wslc0 2>/dev/null | grep -q 'rose_tc_egress' \
  && ok "(f) the egress program is attached on the carrying device wslc0" || bad "(f) the egress program is attached on the carrying device wslc0"
if nsenter -t "$NSPID" -n bpftool net show dev wslb0 2>/dev/null | grep -q 'rose_tc_egress'; then
  bad "(f) nothing is attached on the recorded-but-not-carrying device wslb0"
else
  ok "(f) nothing is attached on the recorded-but-not-carrying device wslb0"
fi
[ "$BOOT_EPOCH" = "5" ] && ok "boot (f): presents epoch 5" || bad "boot (f): presents epoch 5 (got '${BOOT_EPOCH:-none}')"
[ "$(counter)" = "6" ] && ok "boot (f): counter advanced to 6" || bad "boot (f): counter advanced to 6 (got $(counter))"

# ================= cell (d): rotation, then unclean shutdown =================
nsenter -t "$NSPID" -m -n env ROSE_STATE_DIR=/var/lib/rose \
  bash /opt/404/rose/tools/rose_rotate.sh \
  /opt/404/rose/profiles/sampled-linux.profile.json \
  /sys/fs/bpf/404 /var/lib/rose/identity-secret \
  > "$SCRATCH/rotate-d.out" 2>&1
ROT_RC=$?
[ "$ROT_RC" -eq 0 ] && ok "(d) setup: in-boot rotation succeeds (packaged rose_rotate.sh, ROSE_STATE_DIR set)" || bad "(d) setup: in-boot rotation succeeds (rc=$ROT_RC)"
[ "$(state_epoch)" = "6" ] && ok "(d) setup: the rotation advanced the state epoch to 6, past the counter's next value" || bad "(d) setup: state epoch is 6 (got '$(state_epoch)')"
RDIG=$(grep -m1 '^profile ' "$STATEDIR/rose-state.txt" | awk '{print $5}')
# Unclean shutdown: kill -9, no rose-stop, no cleanup.
kill -9 "$NSPID" 2>/dev/null
wait "$NSPID" 2>/dev/null
NSPID=""
rm -rf /sys/fs/bpf/404
start_ns one || exit 1
boot d1
[ "$BOOT_RC" -eq 0 ] && ok "(d) boot after the unclean shutdown succeeds" || bad "(d) boot after the unclean shutdown succeeds (rc=$BOOT_RC)"
[ "$BOOT_EPOCH" = "7" ] && ok "(d) the boot reconciles from the surviving state record and presents epoch 7 (counter alone said 6)" || bad "(d) the boot presents epoch 7 (got '${BOOT_EPOCH:-none}')"
grep -q 'recorded attach interface wslc0 no longer exists; falling back to the default route' "$SCRATCH/init-d1.out" \
  && grep -q 'attach interface: wslb0 (default route)' "$SCRATCH/init-d1.out" \
  && ok "(d) a vanished recorded interface falls back to the default route" || bad "(d) a vanished recorded interface falls back to the default route"
[ -n "$BOOT_DIGEST" ] && [ "$BOOT_DIGEST" != "$RDIG" ] && ok "(d) the post-crash bundle differs from the rotated bundle it replaces" || bad "(d) the post-crash bundle differs from the rotated bundle"
[ "$(counter)" = "8" ] && ok "(d) the counter advanced to 8 and so survived the unclean shutdown" || bad "(d) the counter advanced to 8 (got $(counter))"
stop_ns

# Use deterministic boundary inputs. Random first boots rarely hit LF.
key="$STATEDIR/identity-secret"
reject_identity() {
  local before prev rc
  before=$(secret_hash)
  prev=$(counter)
  boot "$1"
  rc=$BOOT_RC
  if [ "$rc" -ne 0 ] && [ "$(counter)" = "$prev" ] &&
     [ "$(secret_hash)" = "$before" ] && grep -q "FATAL: .*identity secret" "$SCRATCH/init-$1.out"; then
    ok "identity $1 refused without replacement or epoch advance"
  else
    bad "identity $1 should survive a refused boot (rc=$rc)"
  fi
}
binary_boot() {
  local before
  before=$(secret_hash)
  boot "$1"
  [ "$BOOT_RC" -eq 0 ] && [ "$BOOT_EPOCH" = "$2" ] &&
    [ -n "$before" ] && [ "$(secret_hash)" = "$before" ] &&
    ok "binary $1 key preserved at epoch $2" || bad "binary $1 key (rc=$BOOT_RC epoch=$BOOT_EPOCH)"
}

start_ns one || exit 1
printf 'short' > "$key"
reject_identity truncated
printf '%031d\r\n' 1 > "$key"
reject_identity short-crlf
printf '%031d\n' 1 > "$key"
chmod 0644 "$key"
reject_identity permissions
chmod 0600 "$key"
mv "$key" "$key.fixture"
reject_identity missing
ln -s "$key.fixture" "$key"
reject_identity symlink
[ -L "$key" ] || bad "identity symlink was replaced"
unlink "$key"
mv "$key.fixture" "$key"
binary_boot LF 8
stop_ns

start_ns one || exit 1
head -c 1048577 /dev/zero > "$key"
reject_identity oversized
printf '%030d\r\n' 1 > "$key"
binary_boot CRLF 9
stop_ns
head -c 1048576 /dev/zero > "$STATEDIR/identity-secret"
chmod 0600 "$STATEDIR/identity-secret"
HEXACT=$(secret_hash)
start_ns one || exit 1
boot g2
[ "$BOOT_RC" -eq 0 ] && ok "(g) boot succeeds with an exactly-1-MiB identity secret" || bad "(g) boot succeeds with an exactly-1-MiB identity secret (rc=$BOOT_RC)"
[ "$(secret_hash)" = "$HEXACT" ] && ok "(g) the exactly-1-MiB secret is untouched (the ceiling is over 1 MiB, as in rose_gen)" || bad "(g) the exactly-1-MiB secret is untouched"
[ "$BOOT_EPOCH" = "10" ] && ok "(g) epoch continuity is kept at the boundary boot (epoch 10)" || bad "(g) epoch continuity at the boundary boot (got '${BOOT_EPOCH:-none}')"
stop_ns

# ================= cell (h): the stale-interface trap =================
# State records wslb0 (the mode-one boots). Now wslb0 exists but
# is DOWN and the default route leaves via wslc0: the exact
# WiFi-to-Ethernet move. The boot must attach on wslc0.
start_ns trap || exit 1
boot h1
[ "$BOOT_RC" -eq 0 ] && ok "(h) boot succeeds with the recorded interface down" || bad "(h) boot succeeds with the recorded interface down (rc=$BOOT_RC)"
grep -q 'WARNING: recorded attach interface wslb0 still exists but is DOWN' "$SCRATCH/init-h1.out" \
  && ok "(h) the init logs the down recorded interface loudly" || bad "(h) the init logs the down recorded interface loudly"
grep -q 'attach interface: wslc0 (default route)' "$SCRATCH/init-h1.out" \
  && ok "(h) the init attaches on the carrying interface, not the dead recorded one" || bad "(h) the init attaches on the carrying interface"
nsenter -t "$NSPID" -n bpftool net show dev wslc0 2>/dev/null | grep -q 'rose_tc_egress' \
  && ok "(h) the egress program is attached on wslc0" || bad "(h) the egress program is attached on wslc0"
if nsenter -t "$NSPID" -n bpftool net show dev wslb0 2>/dev/null | grep -q 'rose_tc_egress'; then
  bad "(h) nothing is attached on the down recorded device wslb0"
else
  ok "(h) nothing is attached on the down recorded device wslb0"
fi
[ "$BOOT_EPOCH" = "11" ] && ok "(h) epoch continuity across the interface switch (epoch 11)" || bad "(h) epoch continuity across the interface switch (got '${BOOT_EPOCH:-none}')"
stop_ns

# ================= capability posture =================
# Cells P-a..P-e. The shipped init and stop now run a per-phase
# capability posture; this section proves it at the same level
# as the rest of this test: the real packaged scripts, real
# attaches, and CapEff sampled in-process during each phase.
#
# SAMPLING METHOD (and its disclosures): the phase processes
# are short-lived, so the samples are taken by shims staged in
# a posture payload in place of rose_manager, rose_gen, and
# rose_cohere.sh. Each shim appends its tag and its own
# /proc/self/status CapEff to cap-samples.txt in the state
# dir, then execs the real program staged beside it (.real).
# A shim is a process exec'd through the phase's caprun
# wrapper in the phase's slot, so its CapEff is the phase's
# effective set; the real program then execs under the
# identical bounding set. The bpffs mount (a bare PATH lookup
# in the init) is sampled the same way through a PATH shim
# that execs the real mount. The gen shim carries its own
# staged manifest (rose_gen.sha256 rewritten to the shim's
# hash) so cohere's verifier authentication (EXT-AUDIT-1
# residual) authenticates the shim it actually invokes; the
# shim execs the real rose_gen for the verification itself.
# Load-attach is sampled twice over: by the shim, and by the
# manager's own caps: line in the init log; a cell asserts
# the two agree.
[ -x /usr/bin/setpriv ] || { echo "boot-test: /usr/bin/setpriv missing (the posture wrapper); refusing" >&2; exit 1; }
STATEDIR2="$SCRATCH/state-posture"
PAYLOADP="$SCRATCH/payload-posture"
SHIMBIN="$SCRATCH/shimbin"
mkdir -p "$PAYLOADP/rose/manager" "$PAYLOADP/rose/tools" \
         "$PAYLOADP/rose/profiles" "$STATEDIR2" "$SHIMBIN"
cp "$EBPF_DIR"/rose_tc.bpf.o "$EBPF_DIR"/rose_tc.bpf.o.sha256 \
   "$EBPF_DIR"/rose_ts_ingress.bpf.o "$EBPF_DIR"/rose_ts_ingress.bpf.o.sha256 \
   "$EBPF_DIR"/rose_sockops.bpf.o "$EBPF_DIR"/rose_sockops.bpf.o.sha256 \
   "$PAYLOADP/rose/"
cp "$EBPF_DIR/manager/rose_manager" "$PAYLOADP/rose/manager/rose_manager.real"
cp "$EBPF_DIR/tools/rose_gen" "$PAYLOADP/rose/tools/rose_gen.real"
cp "$EBPF_DIR/tools/rose_cohere.sh" "$PAYLOADP/rose/tools/rose_cohere.sh.real"
cp "$EBPF_DIR/tools/rose_rotate.sh" "$PAYLOADP/rose/tools/"
cp "$EBPF_DIR/profiles/sampled-linux.profile.json" \
   "$EBPF_DIR/profiles/populations.json" "$PAYLOADP/rose/profiles/"
cp "$ROOT_DIR/distro/rootfs/opt/404/404-init.sh" \
   "$ROOT_DIR/distro/rootfs/opt/404/rose-stop.sh" "$PAYLOADP/"
chmod 0755 "$PAYLOADP/404-init.sh" "$PAYLOADP/rose-stop.sh" \
           "$PAYLOADP/rose/tools/rose_cohere.sh.real" \
           "$PAYLOADP/rose/tools/rose_rotate.sh" \
           "$PAYLOADP/rose/manager/rose_manager.real" \
           "$PAYLOADP/rose/tools/rose_gen.real"
cat > "$PAYLOADP/rose/manager/rose_manager" <<'SHIM'
#!/bin/sh
# boot-test sampling shim (test staging only; never shipped).
_tag="mgr:$1"
if [ "$1" = "watch" ]; then
  for _a in "$@"; do
    if [ "$_a" = "--settings" ]; then _tag="mgr:watch-settings"; fi
  done
fi
printf '%s %s\n' "$_tag" "$(grep '^CapEff:' /proc/self/status | cut -f2)" \
  >> /var/lib/rose/cap-samples.txt
exec "$0.real" "$@"
SHIM
cat > "$PAYLOADP/rose/tools/rose_gen" <<'SHIM'
#!/bin/sh
# boot-test sampling shim (test staging only; never shipped).
_tag="gen"
for _a in "$@"; do
  if [ "$_a" = "--verify-settings" ]; then _tag="gen-verify"; fi
done
printf '%s %s\n' "$_tag" "$(grep '^CapEff:' /proc/self/status | cut -f2)" \
  >> /var/lib/rose/cap-samples.txt
exec "$0.real" "$@"
SHIM
cat > "$PAYLOADP/rose/tools/rose_cohere.sh" <<'SHIM'
#!/bin/sh
# boot-test sampling shim (test staging only; never shipped).
printf '%s %s\n' "cohere" "$(grep '^CapEff:' /proc/self/status | cut -f2)" \
  >> /var/lib/rose/cap-samples.txt
exec "$0.real" "$@"
SHIM
chmod 0755 "$PAYLOADP/rose/manager/rose_manager" \
           "$PAYLOADP/rose/tools/rose_gen" \
           "$PAYLOADP/rose/tools/rose_cohere.sh"
sha256sum "$PAYLOADP/rose/tools/rose_gen" | awk '{print $1}' \
  > "$PAYLOADP/rose/tools/rose_gen.sha256"
# The mount shim's heredoc is QUOTED and the real mount's
# path is substituted in afterwards: an unquoted heredoc
# would expand the shim's $(...) and "$@" at staging time,
# baking the staging shell's own CapEff in as a constant
# and passing the real mount an empty argument (both
# failure modes were observed in this batch's first runs;
# the baked constant even masked itself, since the staging
# shell's full set has the same three mask bits as the
# privileged set).
cat > "$SHIMBIN/mount" <<'SHIM'
#!/bin/sh
# boot-test sampling shim (test staging only; never shipped).
printf '%s %s\n' "mount" "$(grep '^CapEff:' /proc/self/status | cut -f2)" \
  >> /var/lib/rose/cap-samples.txt
exec REAL_MOUNT_PATH "$@"
SHIM
sed -i "s|REAL_MOUNT_PATH|$(command -v mount)|" "$SHIMBIN/mount"
chmod 0755 "$SHIMBIN/mount"
SHIMRUNTIME=1
for shimf in "$PAYLOADP/rose/manager/rose_manager" "$PAYLOADP/rose/tools/rose_gen" \
             "$PAYLOADP/rose/tools/rose_cohere.sh" "$SHIMBIN/mount"; do
  grep -q '/proc/self/status' "$shimf" || SHIMRUNTIME=0
done
[ "$SHIMRUNTIME" = "1" ] \
  && ok "(P-b) setup: every sampling shim reads its own /proc/self/status at run time (no staged constants)" || bad "(P-b) setup: every sampling shim reads its own /proc/self/status at run time"
SHIMPATH="$SHIMBIN:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

capmask() {
  local v=$((16#$1))
  printf '%d%d%d' $(( (v >> 39) & 1 )) $(( (v >> 21) & 1 )) $(( (v >> 12) & 1 ))
}
expect_cap() { # $1 samples file, $2 tag, $3 want mask (BPF,SYS_ADMIN,NET_ADMIN), $4 label
  local line hex
  line=$(grep "^$2 " "$1" 2>/dev/null | tail -1)
  hex=$(printf '%s' "$line" | awk '{print $2}')
  if [ -n "$hex" ] && [ "$(capmask "$hex")" = "$3" ]; then
    ok "$4"
  else
    bad "$4 (tag $2: CapEff=${hex:-missing}, want BPF/SYS_ADMIN/NET_ADMIN mask $3)"
  fi
}

NSD="$STATEDIR2"; NPD="$PAYLOADP"; NSHIDE=1
start_ns one || exit 1
nsenter -t "$NSPID" -m -n env PATH="$SHIMPATH" /opt/404/404-init.sh \
  > "$SCRATCH/init-p1.out" 2>&1
PRC=$?
cp "$INITLOG" "$SCRATCH/initlog-p1.txt"
[ "$PRC" -eq 0 ] && ok "(P-a) the full boot sequence succeeds under the shipped capability posture" || bad "(P-a) the full boot sequence succeeds under the shipped capability posture (rc=$PRC; see $SCRATCH/init-p1.out)"
[ "$(grep -m1 '^profile ' "$STATEDIR2/rose-state.txt" 2>/dev/null | awk '{print $4}')" = "1" ] && ok "(P-a) the postured boot presents epoch 1 on a fresh install" || bad "(P-a) the postured boot presents epoch 1 on a fresh install"
SAMPLES2="$STATEDIR2/cap-samples.txt"
expect_cap "$SAMPLES2" mount 111 "(P-b) bpffs mount phase runs with exactly the privileged set"
expect_cap "$SAMPLES2" mgr:epoch-of 000 "(P-b) epoch-of phase runs with no capabilities"
expect_cap "$SAMPLES2" mgr:cleanup 000 "(P-b) pre-attach cleanup phase runs with no capabilities"
expect_cap "$SAMPLES2" gen 000 "(P-b) rose_gen phase runs with no capabilities"
expect_cap "$SAMPLES2" mgr:load-attach 111 "(P-b) load-attach phase runs with exactly the privileged set"
expect_cap "$SAMPLES2" mgr:watch 010 "(P-b) watch phase runs with CAP_SYS_ADMIN alone"
expect_cap "$SAMPLES2" cohere 001 "(P-b) cohere phase runs with CAP_NET_ADMIN alone"
expect_cap "$SAMPLES2" gen-verify 001 "(P-b) cohere's verifier child inherits cohere's set, not the union"
expect_cap "$SAMPLES2" mgr:watch-settings 010 "(P-b) watch --settings phase runs with CAP_SYS_ADMIN alone"
grep -m1 '^caps:' "$SCRATCH/initlog-p1.txt" | grep -q 'CAP_BPF=1 CAP_NET_ADMIN=1 CAP_SYS_ADMIN=1 CAP_PERFMON=0' \
  && ok "(P-b) the manager's own caps line agrees with the shim sample for load-attach" || bad "(P-b) the manager's own caps line agrees with the shim sample for load-attach"
nsenter -t "$NSPID" -m -n env PATH="$SHIMPATH" /opt/404/rose-stop.sh \
  > "$SCRATCH/stop-p.out" 2>&1
SRC=$?
[ "$SRC" -eq 0 ] && ok "(P-d) rose-stop completes under the posture" || bad "(P-d) rose-stop completes under the posture (rc=$SRC)"
expect_cap "$SAMPLES2" mgr:detach 111 "(P-d) detach phase runs with exactly the privileged set"
expect_cap "$SAMPLES2" mgr:cleanup 000 "(P-d) stop's cleanup phase runs with no capabilities"
if nsenter -t "$NSPID" -n bpftool net show dev wslb0 2>/dev/null | grep -q 'rose_tc_egress'; then
  bad "(P-d) the program is actually detached after the postured stop"
else
  ok "(P-d) the program is actually detached after the postured stop"
fi
stop_ns
unset NSD NPD NSHIDE

# ---------- P-c: cohere's phase without CAP_NET_ADMIN ----------
STATEDIR3="$SCRATCH/state-postneg"
PAYLOADN="$SCRATCH/payload-postneg"
mkdir -p "$STATEDIR3"
cp -r "$PAYLOADP" "$PAYLOADN"
sed -i 's/^CAP_COHERE=.*/CAP_COHERE="-all"/' "$PAYLOADN/404-init.sh"
grep -q '^CAP_COHERE="-all"$' "$PAYLOADN/404-init.sh" \
  && ok "(P-c) setup: the negative copy drops CAP_NET_ADMIN from cohere's phase" || bad "(P-c) setup: the negative copy drops CAP_NET_ADMIN from cohere's phase"
NSD="$STATEDIR3"; NPD="$PAYLOADN"; NSHIDE=1
start_ns one || exit 1
# Supply a carrying default route whose MSS must actually change.
# A direct on-link default can require no netlink write in this fixture.
nsenter -t "$NSPID" -n ip route replace default via 10.77.0.2 dev wslb0 advmss 500 || exit 1
nsenter -t "$NSPID" -n sysctl -w net.ipv4.ip_default_ttl=199 >/dev/null || exit 1
nsenter -t "$NSPID" -m -n env PATH="$SHIMPATH" /opt/404/404-init.sh \
  > "$SCRATCH/init-n1.out" 2>&1
NRC=$?
cp "$INITLOG" "$SCRATCH/initlog-n1.txt"
[ "$NRC" -ne 0 ] && ok "(P-c) the boot fails when cohere's phase lacks CAP_NET_ADMIN" || bad "(P-c) the boot fails when cohere's phase lacks CAP_NET_ADMIN (init rc=0)"
grep -q 'rose_cohere failed' "$SCRATCH/initlog-n1.txt" \
  && ok "(P-c) the failure is named in the init log" || bad "(P-c) the failure is named in the init log"
nsenter -t "$NSPID" -n bpftool net show dev wslb0 2>/dev/null | grep -q 'rose_tc_egress' \
  && ok "(P-c) the attach is left in place (the documented DIVERGED state, not a silent partial state)" || bad "(P-c) the attach is left in place after the coherence failure"
[ "$(cat "$STATEDIR3/epoch" 2>/dev/null)" = "2" ] \
  && ok "(P-c) the epoch counter advanced at the verified attach, before the coherence failure (the A86 contract)" || bad "(P-c) the epoch counter advanced at the verified attach (got $(cat "$STATEDIR3/epoch" 2>/dev/null || echo unset))"
nsenter -t "$NSPID" -m -n setpriv --bounding-set="-all,+sys_admin" \
  /opt/404/rose/manager/rose_manager watch --state-dir /var/lib/rose \
  --settings /var/lib/rose/default.settings --pin-dir /sys/fs/bpf/404 \
  --iterations 1 > "$SCRATCH/ws-n1.out" 2>&1
WRC=$?
[ "$WRC" -eq 6 ] && grep -q 'DIVERGED' "$SCRATCH/ws-n1.out" \
  && ok "(P-c) watch --settings names the resulting state DIVERGED (rc 6)" || bad "(P-c) watch --settings names the resulting state DIVERGED (rc=$WRC)"
stop_ns
unset NSD NPD NSHIDE

# ---------- P-e: control, the posture is additive ----------
STATEDIR4="$SCRATCH/state-postctl"
PAYLOADC="$SCRATCH/payload-control"
mkdir -p "$PAYLOADC/rose/manager" "$PAYLOADC/rose/tools" \
         "$PAYLOADC/rose/profiles" "$STATEDIR4"
cp "$EBPF_DIR"/rose_tc.bpf.o "$EBPF_DIR"/rose_tc.bpf.o.sha256 \
   "$EBPF_DIR"/rose_ts_ingress.bpf.o "$EBPF_DIR"/rose_ts_ingress.bpf.o.sha256 \
   "$EBPF_DIR"/rose_sockops.bpf.o "$EBPF_DIR"/rose_sockops.bpf.o.sha256 \
   "$PAYLOADC/rose/"
cp "$EBPF_DIR/manager/rose_manager" "$PAYLOADC/rose/manager/"
cp "$EBPF_DIR/tools/rose_gen" "$EBPF_DIR/tools/rose_gen.sha256" \
   "$EBPF_DIR/tools/rose_cohere.sh" \
   "$EBPF_DIR/tools/rose_rotate.sh" "$PAYLOADC/rose/tools/"
cp "$EBPF_DIR/profiles/sampled-linux.profile.json" \
   "$EBPF_DIR/profiles/populations.json" "$PAYLOADC/rose/profiles/"
cp "$ROOT_DIR/distro/rootfs/opt/404/rose-stop.sh" "$PAYLOADC/"
awk '
  /^# ROSE-POSTURE-BEGIN/ {
    print "# control copy: the posture block was replaced by the boot test (passthrough caprun)"
    print "CAP_PRIV= CAP_WATCH= CAP_COHERE= CAP_NONE="
    print "caprun() { shift; \"$@\"; }"
    skip = 1
    next
  }
  /^# ROSE-POSTURE-END/ { skip = 0; next }
  !skip
' "$ROOT_DIR/distro/rootfs/opt/404/404-init.sh" > "$PAYLOADC/404-init.sh"
chmod 0755 "$PAYLOADC/404-init.sh" "$PAYLOADC/rose-stop.sh" \
           "$PAYLOADC/rose/tools/rose_cohere.sh" \
           "$PAYLOADC/rose/tools/rose_rotate.sh"
if grep -q -- '--bounding-set' "$PAYLOADC/404-init.sh" || grep -q 'ROSE_CAP_POSTURE' "$PAYLOADC/404-init.sh"; then
  bad "(P-e) setup: the control copy carries no posture machinery"
else
  ok "(P-e) setup: the control copy carries no posture machinery (mechanical block replacement)"
fi
NSD="$STATEDIR4"; NPD="$PAYLOADC"
start_ns one || exit 1
nsenter -t "$NSPID" -m -n /opt/404/404-init.sh > "$SCRATCH/init-ctl.out" 2>&1
CRC=$?
[ "$CRC" -eq 0 ] && ok "(P-e) the same boot with the posture block replaced (passthrough caprun) still passes: the posture is additive" || bad "(P-e) the control boot still passes (rc=$CRC; see $SCRATCH/init-ctl.out)"
[ "$(grep -m1 '^profile ' "$STATEDIR4/rose-state.txt" 2>/dev/null | awk '{print $4}')" = "1" ] && ok "(P-e) the control boot presents epoch 1 on a fresh install" || bad "(P-e) the control boot presents epoch 1 on a fresh install"
stop_ns
unset NSD NPD

echo "=== RESULT (boot-test): PASS=$PASS FAIL=$FAIL ==="
[ "$FAIL" -eq 0 ]
