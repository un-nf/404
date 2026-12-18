#!/bin/sh
# docker/stage.sh: stage the Rose payload for the Docker sidecar
# image build.
#
# The Docker chassis carries EXACTLY the payload the WSL distro
# carries: the same file list distro/build.sh stages into its
# image (the three BPF objects with their sha256 manifests, the
# manager and generator binaries with manifests generated the
# same way at staging time, the two tool scripts, the shipped
# profile + populations + exit-classes data). One engine, two
# chassis: a payload difference between the distro image and
# this one is a build bug, not a packaging choice, which is why
# this script mirrors build.sh's staging block file for file
# instead of inventing a second list.
#
# The STATIC slot (binary, profile catalog, config) is now
# staged here too (Docker STATIC batch, 2026-12-10, Seth's
# direction), at the same /opt/404 layout the distro image
# uses: /opt/404/static, /opt/404/profiles, and
# /opt/404/config/static.example.toml. One image therefore
# carries both halves of the engine; compose runs it twice,
# once as the rose shaping service and once as the static
# browser-layer service. Joint identity wiring is NOT part
# of this batch: STATIC runs its shipped catalog profile
# selection, and no seed, epoch, or rotation input is wired.
#
# STATIC inputs are explicit (see the input block below).
# The catalog manifest pin is the same recorded value
# distro/build.sh carries, so a swapped catalog with a
# regenerated manifest refuses here too. The binary digest
# is enforced when the caller supplies the expected value,
# which is how CI ties the image to the artifact it built
# from the same commit.
#
# Output: docker/context/artifacts/rose/... (a build
# intermediate; gitignored, removed by the docker suite's
# cleanup). The Dockerfile COPYs from there.
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
EBPF_DIR="$ROOT_DIR/src/ebpf"
CTX_DIR="$ROOT_DIR/docker/context"

if [ "${SKIP_BUILD:-0}" != "1" ]; then
  make -C "$EBPF_DIR" all rose_docker.bpf.o
fi

rm -rf "$CTX_DIR"
# --- STATIC slot inputs -------------------------------------
# Inputs are explicit. There are no machine-local defaults:
# a fresh checkout stages what this tree built, or what CI
# produced and you point at.
#
#   STATIC_BINARY         path to the static_proxy binary.
#                         Default: the in-tree release build
#                         (build it first, see docker/README.md).
#   STATIC_BINARY_SHA256  expected sha256 of that binary.
#                         When set, staging refuses on mismatch.
#                         CI sets this from the artifact it built.
#                         When unset, the computed digest is
#                         recorded in static.sha256 and printed,
#                         so the staged bytes are still named.
#   STATIC_PROFILES       profile catalog directory.
#                         Default: src/STATIC_proxy/profiles.
#   STATIC_CONFIG         config TOML.
#                         Default: src/STATIC_proxy/config/app.config.toml.
STATIC_BINARY=${STATIC_BINARY:-$ROOT_DIR/src/STATIC_proxy/target/release/static_proxy}
STATIC_PROFILES=${STATIC_PROFILES:-$ROOT_DIR/src/STATIC_proxy/profiles}
STATIC_CONFIG=${STATIC_CONFIG:-$ROOT_DIR/src/STATIC_proxy/config/app.config.toml}
STATIC_MANIFEST_EXPECTED=812fe725477117122376d572dd989aee5c5b77ed38a3afea0034df84fc6c8398

[ -f "$STATIC_BINARY" ] || {
  echo "missing STATIC binary: $STATIC_BINARY" >&2
  echo "build it first: cargo build --release --manifest-path src/STATIC_proxy/Cargo.toml" >&2
  echo "or point STATIC_BINARY at a binary CI produced for this commit" >&2
  exit 1
}
STATIC_ACTUAL=$(sha256sum "$STATIC_BINARY" | cut -d' ' -f1)
if [ -n "${STATIC_BINARY_SHA256:-}" ]; then
  [ "$STATIC_ACTUAL" = "$STATIC_BINARY_SHA256" ] || {
    echo "STATIC binary digest mismatch: $STATIC_BINARY hashes to $STATIC_ACTUAL, but STATIC_BINARY_SHA256 says $STATIC_BINARY_SHA256" >&2
    exit 1
  }
  echo "STATIC binary digest verified: $STATIC_BINARY_SHA256"
else
  STATIC_BINARY_SHA256=$STATIC_ACTUAL
  echo "STATIC binary digest recorded (no expected digest given): $STATIC_BINARY_SHA256"
fi
[ -f "$STATIC_PROFILES/manifest.json" ] || {
  echo "missing STATIC profile catalog: $STATIC_PROFILES (no manifest.json)" >&2
  exit 1
}
MANIFEST_GIVEN=$(sha256sum "$STATIC_PROFILES/manifest.json" | cut -d' ' -f1)
[ "$MANIFEST_GIVEN" = "$STATIC_MANIFEST_EXPECTED" ] || {
  echo "STATIC catalog manifest pin mismatch: the given catalog's manifest hashes to $MANIFEST_GIVEN, but stage.sh records $STATIC_MANIFEST_EXPECTED; reconcile the pin deliberately if the catalog input changed" >&2
  exit 1
}
echo "STATIC catalog manifest pin verified: $STATIC_MANIFEST_EXPECTED"
python3 - "$STATIC_PROFILES" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
entries = json.loads((root / "manifest.json").read_text(encoding="utf-8"))["profiles"]
declared = set()
for entry in entries:
    relative = entry["file_name"].lstrip("/")
    if not relative or relative.startswith("../") or "/../" in f"/{relative}/":
        raise SystemExit(f"unsafe STATIC catalog path: {relative!r}")
    if relative in declared:
        raise SystemExit(f"duplicate STATIC catalog path: {relative}")
    declared.add(relative)
    target = root / relative
    if not target.is_file():
        raise SystemExit(f"missing STATIC catalog file: {relative}")
    actual = hashlib.sha256(target.read_bytes()).hexdigest()
    if actual != entry["sha256"]:
        raise SystemExit(f"STATIC catalog hash mismatch: {relative}")

actual = {
    str(path.relative_to(root)).replace("\\", "/")
    for path in root.rglob("*.json")
    if path.name != "manifest.json"
}
if actual != declared:
    raise SystemExit(
        "STATIC catalog membership mismatch: "
        f"unlisted={sorted(actual - declared)} missing={sorted(declared - actual)}"
    )
PY
[ -f "$STATIC_CONFIG" ] || {
  echo "missing STATIC config: $STATIC_CONFIG" >&2
  exit 1
}

mkdir -p "$CTX_DIR/artifacts/rose/manager" \
         "$CTX_DIR/artifacts/rose/tools" \
         "$CTX_DIR/artifacts/rose/profiles" \
         "$CTX_DIR/artifacts/profiles" \
         "$CTX_DIR/artifacts/config"

# Never stage the host TCX object here. Its unmarked packets must fail closed.
cp "$EBPF_DIR/rose_docker.bpf.o" "$CTX_DIR/artifacts/rose/rose_tc.bpf.o"
sha256sum "$CTX_DIR/artifacts/rose/rose_tc.bpf.o" | cut -d' ' -f1 > "$CTX_DIR/artifacts/rose/rose_tc.bpf.o.sha256"
for obj in rose_ts_ingress.bpf.o rose_sockops.bpf.o; do
  cp "$EBPF_DIR/$obj" "$EBPF_DIR/$obj.sha256" "$CTX_DIR/artifacts/rose/"
done
cp "$EBPF_DIR/manager/rose_manager" "$CTX_DIR/artifacts/rose/manager/"
cp "$EBPF_DIR/tools/rose_gen" "$CTX_DIR/artifacts/rose/tools/"
cp "$EBPF_DIR/tools/rose_cohere.sh" "$EBPF_DIR/tools/rose_rotate.sh" \
   "$CTX_DIR/artifacts/rose/tools/"
cp "$EBPF_DIR/profiles/sampled-linux.profile.json" \
   "$EBPF_DIR/profiles/populations.json" \
   "$EBPF_DIR/profiles/ATTRIBUTION.md" \
   "$CTX_DIR/artifacts/rose/profiles/"
chmod 0755 "$CTX_DIR/artifacts/rose/tools/rose_cohere.sh" \
           "$CTX_DIR/artifacts/rose/tools/rose_rotate.sh"

# Binary manifests, generated from the just-built binaries at
# staging, in the objects' manifest format (the first 64 chars
# are the hash), exactly as distro/build.sh generates them.
( cd "$EBPF_DIR/manager" && sha256sum rose_manager | cut -d' ' -f1 > "$CTX_DIR/artifacts/rose/manager/rose_manager.sha256" )
( cd "$EBPF_DIR/tools" && sha256sum rose_gen | cut -d' ' -f1 > "$CTX_DIR/artifacts/rose/tools/rose_gen.sha256" )

# The STATIC slot, file for file as distro/build.sh stages
# it, plus a binary manifest beside the binary in the same
# format the Rose binaries carry.
cp "$STATIC_BINARY" "$CTX_DIR/artifacts/static"
chmod 0755 "$CTX_DIR/artifacts/static"
printf '%s\n' "$STATIC_BINARY_SHA256" > "$CTX_DIR/artifacts/static.sha256"
cp -R "$STATIC_PROFILES/." "$CTX_DIR/artifacts/profiles/"
cp "$STATIC_CONFIG" "$CTX_DIR/artifacts/config/static.example.toml"

if find "$CTX_DIR/artifacts" \
     \( -name 'ttl_editor*' -o -name 'rose_gw.bpf.o*' \
        -o -name 'rose_manager_experimental' \
        -o -name 'vpn-exit-classes.json' \) -print -quit | grep -q .; then
  echo "held or legacy payload leaked into Docker staging context" >&2
  exit 1
fi
grep -aq "host-only build" "$CTX_DIR/artifacts/rose/manager/rose_manager" || {
  echo "staged rose_manager is not the host-only build" >&2
  exit 1
}

echo "staged the Rose payload and the STATIC slot into $CTX_DIR/artifacts"