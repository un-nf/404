# Rose: the packet layer

Rose uses TCX to attach an eBPF program to a Linux egress interface. Its manager loads a versioned bundle compiled from a [packet profile](profiles/README.md). The goal is to reduce unusual combinations of outbound header values. Initial sequence numbers, retransmission timing, timestamp clock rate, and listening-server replies remain properties of the host stack.

For WSL2, use the [packaged instructions](../../distro/README.md). The following commands are for a native Linux test host.

## What it shapes

- TCP SYN option layout and values: MSS, window scale, window size, SACK, timestamps, option order, taken as one whole observed shape from `profiles/populations.json` (CESNET data, CC BY 4.0; see `profiles/ATTRIBUTION.md`), never assembled field by field into a combination no real stack produces.
- IPv4 TTL and IPv6 hop limit, as the host initial value. Socket-chosen TTLs pass through byte for byte, so traceroute still works. A source TTL of 255 is never rewritten; it fails the normalization test outright.
- DF and IP-ID as an atomic pair, TOS, flow label, and the coherence layer that keeps the local stack's own settings (sysctls, initial window, ECN) in agreement with the wire.

The bundle contract is the versioned ABI in `bpf/rose_abi.h` (112 bytes). The manager writes it through its own pinned maps. Nothing else writes Rose state.

## Build

Follow the [source build](../../README.md#build-from-source) for prerequisites. Rose requires TCX, libbpf 1.3 or later, and Clang 18 or 19. The default target builds the three host BPF objects, manager, tools, and hash sidecars. Docker uses a separate egress object with packet marking.

```bash
make -C src/ebpf CLANG=clang-19
src/ebpf/tools/abi_check
```

## Run it by hand (Linux)

Use an isolated machine with one active default route. Check which device carries traffic before running the commands. The example uses the explicit desktop profile and captures settings for review. Save both address families and inspect interface-specific routes before applying any changes. Keep the generated bundle, settings, and watch artifact together.

```bash
cd "$HOME/404"
sysctl net.ipv4.tcp_ecn net.ipv4.ip_default_ttl \
  net.ipv4.tcp_timestamps net.ipv4.tcp_sack \
  net.ipv4.tcp_window_scaling > "$HOME/404/rose-sysctls-before.txt"
ip -4 route show table main > "$HOME/404/rose-route-before.txt"
ip -6 route show table main > "$HOME/404/rose-route6-before.txt"
sudo install -d -m 700 /var/lib/rose
./src/ebpf/tools/rose_gen \
  --profile src/ebpf/profiles/linux-desktop.profile.json \
  --populations src/ebpf/profiles/populations.json \
  --out-prefix "$HOME/404/rose-bundle"
sudo env ROSE_STATE_DIR=/var/lib/rose \
  ./src/ebpf/manager/rose_manager load-attach \
  --iface "$(ip route show default | awk '{for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }}')" \
  --obj src/ebpf/rose_tc.bpf.o \
  --bundle "$HOME/404/rose-bundle.bundle.bin"
sudo env ROSE_STATE_DIR=/var/lib/rose \
  ./src/ebpf/manager/rose_manager watch --iterations 1 \
  --out "$HOME/404/rose-watch.txt"
sudo env ROSE_STATE_DIR=/var/lib/rose \
  ROSE_WATCH_ARTIFACT="$HOME/404/rose-watch.txt" \
  ./src/ebpf/tools/rose_cohere.sh "$HOME/404/rose-bundle.settings"
sudo env ROSE_STATE_DIR=/var/lib/rose \
  ./src/ebpf/manager/rose_manager watch --iterations 1 \
  --settings "$HOME/404/rose-bundle.settings"
sudo env ROSE_STATE_DIR=/var/lib/rose \
  ./src/ebpf/manager/rose_manager status
```

The final `watch` must read PROTECTED with coherence verified. Anything else is a named refusal, not a silent half-state: the manager journals intent before every effect, verifies by readback, and latches UNCERTAIN rather than guessing after a mismatch. Note that `tc filter show` shows nothing for a TCX attach; `watch` and `status` are the verification, not classic tc listing.

State (journal, latch, lock, coherence marker) lives in `/var/lib/rose` by default. `--state-dir DIR` on any verb, or the `ROSE_STATE_DIR` environment variable, moves it. The directory is not created for you; a missing one fails closed.

## Stop, residue, and cleanup

Use `status` to identify the original attachment before detaching, especially after a network change. For example, if the original interface was `eth0` and you used the default state and pin directories, run the following from the repository root.

```bash
sudo ./src/ebpf/manager/rose_manager status
sudo ./src/ebpf/manager/rose_manager detach --iface eth0
sudo ./src/ebpf/manager/rose_manager cleanup --iface eth0
```

Detach stops rewriting. Compare the current sysctls and routes with the saved values and restore only changes that still belong to this installation. Routes may have changed since activation. Preserve `/var/lib/rose`, especially the identity secret, epoch, journal, and any uncertainty latch. Use `make -C src/ebpf clean` to remove build products.

## Manager verbs

Run `rose_manager` with no arguments for the full usage.

Supported: `load-attach`, `apply`, `rotate`, `status`, `watch`, `detach`, `emergency-detach`, `cleanup`, `clear-latch`, `close-rotation-window`. Global options on any verb: `--journal FILE`, `--state-dir DIR`.


## Tools

- `tools/rose_gen` turns a profile plus populations into a bundle and settings. `--identity-secret FILE` and `--epoch N` make identity-seeded bundles; `--check-only` validates without writing.
- `tools/rose_cohere.sh` applies the coherence layer bound to a verified watch artifact.
- `tools/rose_rotate.sh` rotates within a boot.
- `tools/abi_check` prints the ABI size and fails on drift.
- `tools/mk_bundle` builds test bundles for the suites.

Profiles live in `profiles/`; the format is documented in `profiles/README.md`.

## Rotation

Rose rotation reads the current epoch, generates a candidate bundle, and verifies its installation and matching settings. A flow can keep a pin to its previous generation. Rotation can refuse to reuse an occupied slot. STATIC has its own [session control](../STATIC_proxy/README.md#control-api).

## Local checks

From the repository root, run `make -C src/ebpf check-input` and `src/ebpf/tools/abi_check` after building. Run `scripts/verify-bpf-load.sh src/ebpf/rose_*.bpf.o` only on a disposable Linux test rig with BPF permissions. See the [upgrade guide](../../docs/migration-v2.7.1.md) for older installations.
