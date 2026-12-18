#!/bin/sh
# Package the Rose WSL distro and check the exported filesystem.

set -eu
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}

usage() {
  cat <<'USAGE'
Usage: ./distro/build.sh [options]

Options:
  --static-binary PATH   Path to the STATIC binary (installed
                         in the image as /opt/404/static)
  --static-profiles DIR  Path to the STATIC profile catalog
                         (installed in the image as
                         /opt/404/profiles, the binary's own
                         default discovery beside the binary)
  --static-config FILE   Path to the STATIC config TOML
                         (installed in the image as
                         /opt/404/config/static.example.toml,
                         the binary's implicit config path)
  --version VALUE        Version string to write into /opt/404/distro-version
  --output PATH          Output tar.gz path
  --image-tag VALUE      Docker image tag to use for the temporary build image
  --help                 Show this help text

The Rose payload is staged from the src/ebpf build outputs;
build it first with: make -C src/ebpf

TARGET_ARCH may be set in the environment (arm64 or amd64);
it defaults to the host architecture. A target arch with no
base digest recorded in build.sh refuses to build.
USAGE
}

ROOT_DIR=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
DISTRO_DIR="$ROOT_DIR/distro"
EBPF_DIR="$ROOT_DIR/src/ebpf"
DEFAULT_STATIC_BINARY="$ROOT_DIR/src/STATIC_proxy/target/x86_64-unknown-linux-musl/release/static_proxy"
DEFAULT_STATIC_PROFILES="$ROOT_DIR/src/STATIC_proxy/profiles"
DEFAULT_STATIC_CONFIG="$ROOT_DIR/src/STATIC_proxy/config/app.config.toml"
DEFAULT_OUTPUT="$ROOT_DIR/dist/404-distro.tar.gz"
DEFAULT_VERSION=${DISTRO_VERSION:-dev}
DEFAULT_IMAGE_TAG="404-distro-build:local"

STATIC_BINARY="$DEFAULT_STATIC_BINARY"
STATIC_PROFILES="$DEFAULT_STATIC_PROFILES"
STATIC_CONFIG="$DEFAULT_STATIC_CONFIG"
DISTRO_VERSION_VALUE="$DEFAULT_VERSION"
OUTPUT_PATH="$DEFAULT_OUTPUT"
IMAGE_TAG="$DEFAULT_IMAGE_TAG"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --static-binary)
      STATIC_BINARY="$2"
      shift 2
      ;;
    --static-profiles)
      STATIC_PROFILES="$2"
      shift 2
      ;;
    --static-config)
      STATIC_CONFIG="$2"
      shift 2
      ;;
    --version)
      DISTRO_VERSION_VALUE="$2"
      shift 2
      ;;
    --output)
      OUTPUT_PATH="$2"
      shift 2
      ;;
    --image-tag)
      IMAGE_TAG="$2"
      shift 2
      ;;
    --help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

command -v docker >/dev/null 2>&1 || {
  echo "docker is required to build the WSL distro tarball" >&2
  exit 1
}

[ -f "$STATIC_BINARY" ] || {
  echo "missing STATIC binary: $STATIC_BINARY" >&2
  echo "expected a prebuilt STATIC artifact" >&2
  exit 1
}

# The bundle is three parts (joint wiring J1, step 2 of the
# seam analysis in BUILDLOG): the binary alone cannot select
# a profile (proxy mode refuses to start without one), so
# the catalog and a config carrying a default profile are
# staged with it, in the layout the binary's own discovery
# dictates.
[ -f "$STATIC_PROFILES/manifest.json" ] || {
  echo "missing STATIC profile catalog: $STATIC_PROFILES (no manifest.json)" >&2
  exit 1
}
[ -f "$STATIC_CONFIG" ] || {
  echo "missing STATIC config: $STATIC_CONFIG" >&2
  exit 1
}

# --- base image pin (A88(i), checker R1): two records, compared ---
# build.sh's own record of the base pin. Dockerfile.build
# carries the same pin in its FROM line; the build asserts they
# agree FOR THE TARGET ARCH before anything is built. When the
# x86_64 cross-build records the amd64 digest here, the same
# assertion covers it; until then an amd64 build refuses.
BASE_TAG="debian:trixie-20261123-slim"
BASE_DIGEST_arm64="8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
BASE_DIGEST_amd64="8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"

TARGET_ARCH=${TARGET_ARCH:-}
if [ -z "$TARGET_ARCH" ]; then
  case "$(uname -m)" in
    aarch64|arm64) TARGET_ARCH=arm64 ;;
    x86_64|amd64) TARGET_ARCH=amd64 ;;
    *) echo "cannot map host architecture $(uname -m) to a target arch" >&2; exit 1 ;;
  esac
fi
case "$TARGET_ARCH" in
  arm64) BASE_DIGEST=$BASE_DIGEST_arm64 ;;
  amd64) BASE_DIGEST=$BASE_DIGEST_amd64 ;;
  *) echo "unknown target arch: $TARGET_ARCH (want arm64 or amd64)" >&2; exit 1 ;;
esac
[ -n "$BASE_DIGEST" ] || {
  echo "no base digest recorded in build.sh for target arch $TARGET_ARCH" >&2
  exit 1
}
FROM_LINE=$(grep -m1 '^FROM ' "$DISTRO_DIR/Dockerfile.build")
EXPECTED_FROM="FROM $BASE_TAG@sha256:$BASE_DIGEST"
[ "$FROM_LINE" = "$EXPECTED_FROM" ] || {
  echo "base pin mismatch: Dockerfile.build says:" >&2
  echo "  $FROM_LINE" >&2
  echo "build.sh expects for $TARGET_ARCH:" >&2
  echo "  $EXPECTED_FROM" >&2
  echo "the two records of the pin disagree; reconcile them deliberately" >&2
  exit 1
}
echo "base pin verified: $BASE_TAG@sha256:$BASE_DIGEST (target arch $TARGET_ARCH)"

# The STATIC slot expectation: the hash of the binary
# this build was given, recorded before staging; the census
# asserts the exported slot matches it.
SLOT_EXPECTED=$(sha256sum "$STATIC_BINARY" | cut -d' ' -f1)

# Pin the catalog manifest separately from its file checks.
# The exported manifest must match the pinned build input.
# Current values: the un-nf/404 v2.7.1 release catalog's
# manifest.json and the default profile its shipped config
# selects. The port supplies new values here when the catalog
# input changes.
STATIC_MANIFEST_EXPECTED=812fe725477117122376d572dd989aee5c5b77ed38a3afea0034df84fc6c8398
STATIC_DEFAULT_PROFILE=firefox-windows
MANIFEST_GIVEN=$(sha256sum "$STATIC_PROFILES/manifest.json" | cut -d' ' -f1)
if [ "$MANIFEST_GIVEN" != "$STATIC_MANIFEST_EXPECTED" ]; then
  echo "STATIC catalog manifest pin mismatch: the given catalog's manifest hashes to $MANIFEST_GIVEN, but build.sh records $STATIC_MANIFEST_EXPECTED; reconcile the pin deliberately if the catalog input changed" >&2
  exit 1
fi
echo "STATIC catalog manifest pin verified: $STATIC_MANIFEST_EXPECTED"

# --- payload inputs: the Rose stack from src/ebpf ---
PAYLOAD_FILES="
$EBPF_DIR/rose_tc.bpf.o
$EBPF_DIR/rose_tc.bpf.o.sha256
$EBPF_DIR/rose_ts_ingress.bpf.o
$EBPF_DIR/rose_ts_ingress.bpf.o.sha256
$EBPF_DIR/rose_sockops.bpf.o
$EBPF_DIR/rose_sockops.bpf.o.sha256
$EBPF_DIR/manager/rose_manager
$EBPF_DIR/tools/rose_gen
$EBPF_DIR/tools/rose_cohere.sh
$EBPF_DIR/tools/rose_rotate.sh
$EBPF_DIR/profiles/sampled-linux.profile.json
$EBPF_DIR/profiles/populations.json
$EBPF_DIR/profiles/ATTRIBUTION.md
"
for f in $PAYLOAD_FILES; do
  [ -f "$f" ] || {
    echo "missing Rose payload input: $f" >&2
    echo "build it first: make -C src/ebpf" >&2
    exit 1
  }
done

# A stale object/manifest pair must fail the build, not the
# boot: verify every object against its manifest NOW.
for obj in rose_tc.bpf.o rose_ts_ingress.bpf.o rose_sockops.bpf.o; do
  actual=$(sha256sum "$EBPF_DIR/$obj" | cut -d' ' -f1)
  expected=$(head -c 64 "$EBPF_DIR/$obj.sha256" | tr -d ' \n')
  [ "$actual" = "$expected" ] || {
    echo "object/manifest mismatch for $obj (computed $actual, manifest $expected)" >&2
    echo "regenerate with: make -C src/ebpf manifest" >&2
    exit 1
  }
done

TMP_DIR=$(mktemp -d)
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

mkdir -p "$TMP_DIR/artifacts/rose/manager" \
         "$TMP_DIR/artifacts/rose/tools" \
         "$TMP_DIR/artifacts/rose/profiles" \
         "$TMP_DIR/artifacts/profiles" \
         "$TMP_DIR/artifacts/config" \
         "$TMP_DIR/rootfs/opt/404" \
         "$TMP_DIR/rootfs/etc" \
         "$TMP_DIR/census"

cp -R "$DISTRO_DIR/rootfs/." "$TMP_DIR/rootfs/"
cp "$STATIC_BINARY" "$TMP_DIR/artifacts/static"
cp -R "$STATIC_PROFILES/." "$TMP_DIR/artifacts/profiles/"
# The config is staged under the binary's implicit-example
# filename whatever the source file is called: run from
# /opt/404 with no --config, the binary finds
# config/static.example.toml, and on Linux that load path
# forces the file keystore.
cp "$STATIC_CONFIG" "$TMP_DIR/artifacts/config/static.example.toml"
for obj in rose_tc.bpf.o rose_ts_ingress.bpf.o rose_sockops.bpf.o; do
  cp "$EBPF_DIR/$obj" "$EBPF_DIR/$obj.sha256" "$TMP_DIR/artifacts/rose/"
done
cp "$EBPF_DIR/manager/rose_manager" "$TMP_DIR/artifacts/rose/manager/"
cp "$EBPF_DIR/tools/rose_gen" "$TMP_DIR/artifacts/rose/tools/"
cp "$EBPF_DIR/tools/rose_cohere.sh" "$EBPF_DIR/tools/rose_rotate.sh" \
   "$TMP_DIR/artifacts/rose/tools/"
cp "$EBPF_DIR/profiles/sampled-linux.profile.json" \
   "$EBPF_DIR/profiles/populations.json" \
   "$EBPF_DIR/profiles/ATTRIBUTION.md" \
   "$TMP_DIR/artifacts/rose/profiles/"
chmod 0755 "$TMP_DIR/artifacts/rose/tools/rose_cohere.sh" \
           "$TMP_DIR/artifacts/rose/tools/rose_rotate.sh"

# Binary manifests: generated from the just-built
# binaries at staging, in the objects' manifest format (the
# first 64 chars are the hash), shipped beside the binaries,
# and verified twice: here against the staged copies, and in
# the census against the exported copies.
( cd "$EBPF_DIR/manager" && sha256sum rose_manager | cut -d' ' -f1 > "$TMP_DIR/artifacts/rose/manager/rose_manager.sha256" )
( cd "$EBPF_DIR/tools" && sha256sum rose_gen | cut -d' ' -f1 > "$TMP_DIR/artifacts/rose/tools/rose_gen.sha256" )
for pair in "manager rose_manager" "tools rose_gen"; do
  set -- $pair
  staged="$TMP_DIR/artifacts/rose/$1/$2"
  actual=$(sha256sum "$staged" | cut -d' ' -f1)
  expected=$(head -c 64 "$staged.sha256" | tr -d ' \n')
  [ "$actual" = "$expected" ] || {
    echo "binary/manifest mismatch for $2 at staging (computed $actual, manifest $expected)" >&2
    exit 1
  }
done

printf '%s\n' "$DISTRO_VERSION_VALUE" > "$TMP_DIR/rootfs/opt/404/distro-version"

docker build \
  --platform "linux/$TARGET_ARCH" \
  -f "$DISTRO_DIR/Dockerfile.build" \
  -t "$IMAGE_TAG" \
  "$TMP_DIR" >/dev/null

CONTAINER_ID=$(docker create "$IMAGE_TAG")
docker export "$CONTAINER_ID" > "$TMP_DIR/artifact.tar"
docker rm "$CONTAINER_ID" >/dev/null
tar -xf "$TMP_DIR/artifact.tar" -C "$TMP_DIR/census"
C="$TMP_DIR/census"

# --- payload census: the artifact is not written to the ---
# --- output path unless every check passes              ---
CENSUS_FAIL=0
census_ok() { printf 'census: PASS: %s\n' "$1"; }
census_bad() { printf 'census: FAIL: %s\n' "$1" >&2; CENSUS_FAIL=1; }

if [ -z "$(find "$C" -name 'ttl_editor*' -print -quit)" ]; then
  census_ok "no ttl_editor artifact anywhere in the tree"
else
  census_bad "a ttl_editor artifact is present in the tree"
fi

if ! grep -qi 'ttl_editor' "$C/etc/wsl.conf" \
     "$C/opt/404/404-init.sh" "$C/opt/404/rose-stop.sh" \
     "$C/opt/404/rose/tools/rose_cohere.sh" \
     "$C/opt/404/rose/tools/rose_rotate.sh" 2>/dev/null; then
  census_ok "no ttl_editor reference in wsl.conf, init, stop, or the shipped tools"
else
  census_bad "a ttl_editor reference survives in a shipped config or script"
fi

if [ -z "$(find "$C" -name 'bpftool*' -print -quit)" ]; then
  census_ok "no bpftool anywhere in the tree (banned from the runtime image)"
else
  census_bad "bpftool is present in the tree"
fi

for obj in rose_tc.bpf.o rose_ts_ingress.bpf.o rose_sockops.bpf.o; do
  if [ -f "$C/opt/404/rose/$obj" ] && [ -f "$C/opt/404/rose/$obj.sha256" ]; then
    actual=$(sha256sum "$C/opt/404/rose/$obj" | cut -d' ' -f1)
    expected=$(head -c 64 "$C/opt/404/rose/$obj.sha256" | tr -d ' \n')
    if [ "$actual" = "$expected" ]; then
      census_ok "$obj present with a matching sha256 manifest"
    else
      census_bad "$obj manifest mismatch inside the artifact"
    fi
  else
    census_bad "$obj or its manifest missing from the artifact"
  fi
done

for pair in "manager rose_manager" "tools rose_gen"; do
  set -- $pair
  if [ -f "$C/opt/404/rose/$1/$2" ] && [ -x "$C/opt/404/rose/$1/$2" ] \
     && [ -f "$C/opt/404/rose/$1/$2.sha256" ]; then
    actual=$(sha256sum "$C/opt/404/rose/$1/$2" | cut -d' ' -f1)
    expected=$(head -c 64 "$C/opt/404/rose/$1/$2.sha256" | tr -d ' \n')
    if [ "$actual" = "$expected" ]; then
      census_ok "$2 present, executable, with a matching sha256 manifest"
    else
      census_bad "$2 manifest mismatch inside the artifact"
    fi
  else
    census_bad "$2 or its manifest missing from the artifact, or not executable"
  fi
done

if ! grep -aq "host-only build" "$C/opt/404/rose/manager/rose_manager"; then
  census_bad "rose_manager does not contain the host-only held-command boundary"
else
  census_ok "rose_manager contains the host-only held-command boundary"
fi

if [ -f "$C/opt/404/rose/tools/rose_cohere.sh" ] \
   && [ -f "$C/opt/404/rose/tools/rose_rotate.sh" ]; then
  census_ok "rose_cohere.sh, rose_rotate.sh present"
else
  census_bad "a Rose tool script is missing from the artifact"
fi

# Architecture: e_machine from the ELF header of the
# shipped manager and of a base binary, read with od (no file(1)
# dependency); both must equal the declared target arch.
elf_machine() {
  od -An -tu1 -j18 -N2 "$1" 2>/dev/null | awk '{ print $1 + 256 * $2 }'
}
case "$TARGET_ARCH" in
  arm64) WANT_MACHINE=183 ;;
  amd64) WANT_MACHINE=62 ;;
esac
M_MGR=$(elf_machine "$C/opt/404/rose/manager/rose_manager")
M_BASE=$(elf_machine "$C/usr/bin/dash")
if [ "$M_MGR" = "$WANT_MACHINE" ] && [ "$M_BASE" = "$WANT_MACHINE" ]; then
  census_ok "exported architecture matches the target arch ($TARGET_ARCH, ELF machine $WANT_MACHINE)"
else
  census_bad "exported architecture mismatch: target $TARGET_ARCH wants ELF machine $WANT_MACHINE, manager reads $M_MGR, base dash reads $M_BASE"
fi

# No runtime state baked in: an image carrying an
# identity secret, a state file, a journal, a latch, a lock, or
# a coherence marker would ship one install's live state as
# every install's starting state.
RUNTIME_LEAK=$(find "$C" \( -name 'identity-secret*' -o -name 'rose-state.txt*' -o -name 'rose-journal.log' -o -name 'rose-uncertain.latch' -o -name 'rose-manager.lock' -o -name 'rose-coherence.applied' -o -name 'rose-vpn.txt*' -o -name 'rose-vpn.key' -o -name 'rose-vpn.resolv.bak' -o -name 'rose-vpn.provider' -o -name 'rose-vpn.tz.bak' -o -name 'rose-vpn.timezone.bak' \) -print -quit)
if [ -z "$RUNTIME_LEAK" ]; then
  census_ok "no runtime state baked into the image (no identity secret, state, journal, latch, lock, marker, or VPN state/key/provider/resolver/timezone backup)"
else
  census_bad "runtime state baked into the image: $RUNTIME_LEAK"
fi

if [ -f "$C/opt/404/rose/profiles/sampled-linux.profile.json" ] \
   && [ -f "$C/opt/404/rose/profiles/populations.json" ]; then
  census_ok "default sampled profile and populations data present"
else
  census_bad "profile or populations data missing from the artifact"
fi

# VALUES batch: the shipped populations file must be the licensed
# CESNET-built one, proven by its provenance tags (V-LIC-1: the
# thumbprint.me-derived file has no reuse grant and must never
# ship), and the attribution record must sit beside it.
POPS="$C/opt/404/rose/profiles/populations.json"
if [ -f "$POPS" ] && grep -q '"licence"' "$POPS" &&
   grep -q 'CC BY 4.0' "$POPS" && grep -q 'CESNET' "$POPS" &&
   ! grep -qi 'thumbprint' "$POPS"; then
  census_ok "shipped populations are the licensed CESNET build (provenance tags)"
else
  census_bad "shipped populations lack the licensed provenance tags (or carry the research-only source)"
fi
ATTR="$C/opt/404/rose/profiles/ATTRIBUTION.md"
if [ -f "$ATTR" ] && grep -q '10.5281/zenodo.14703490' "$ATTR" &&
   grep -q '10.5281/zenodo.17162434' "$ATTR"; then
  census_ok "populations attribution record present beside the data"
else
  census_bad "populations attribution record missing or incomplete"
fi

if grep -Eq '^command=.*boot-enabled.*exec /opt/404/404-init\.sh' "$C/etc/wsl.conf"; then
  census_ok "wsl.conf starts 404-init.sh only after activation"
else
  census_bad "wsl.conf is missing the [boot] command"
fi

if [ -x "$C/opt/404/404-init.sh" ] && [ -x "$C/opt/404/rose-stop.sh" ]; then
  census_ok "404-init.sh and rose-stop.sh present and executable"
else
  census_bad "init or stop script missing or not executable"
fi

if [ -x "$C/opt/404/static" ]; then
  SLOT_ACTUAL=$(sha256sum "$C/opt/404/static" | cut -d' ' -f1)
  if [ "$SLOT_ACTUAL" = "$SLOT_EXPECTED" ]; then
    census_ok "STATIC slot filled with the staged binary (expected $SLOT_EXPECTED, exported $SLOT_ACTUAL)"
  else
    census_bad "STATIC slot hash mismatch (expected $SLOT_EXPECTED, exported $SLOT_ACTUAL)"
  fi
else
  census_bad "STATIC slot empty or not executable"
fi

# Joint wiring J1: the slot is a bundle, not a lone binary.
# The catalog is verified against the bundle's own manifest
# (a sha256 per file, carried in the catalog itself), and
# the config must sit at the binary's implicit path carrying
# a selected default profile and a profiles path.
MANIFEST="$C/opt/404/profiles/manifest.json"
if [ -f "$MANIFEST" ]; then
  awk '/"file_name":/ { n=$0; sub(/.*: "/, "", n); sub(/".*/, "", n) } /"sha256":/ { h=$0; sub(/.*: "/, "", h); sub(/".*/, "", h); print n, h }' "$MANIFEST" > "$TMP_DIR/catalog-pairs.txt"
  CATALOG_FAIL=0
  CATALOG_COUNT=0
  while read -r entry_name entry_hash; do
    CATALOG_COUNT=$((CATALOG_COUNT + 1))
    case "$entry_name" in
      /*) catalog_relative=${entry_name#/} ;;
      *) catalog_relative=$entry_name ;;
    esac
    case "/$catalog_relative/" in
      *"/../"*|*"/./"*) CATALOG_FAIL=1; continue ;;
    esac
    staged_file="$C/opt/404/profiles/$catalog_relative"
    if [ ! -f "$staged_file" ]; then
      CATALOG_FAIL=1
      echo "census: catalog file missing from the artifact: $entry_name" >&2
    else
      actual=$(sha256sum "$staged_file" | cut -d' ' -f1)
      if [ "$actual" != "$entry_hash" ]; then
        CATALOG_FAIL=1
        echo "census: catalog hash mismatch: $entry_name" >&2
      fi
    fi
  done < "$TMP_DIR/catalog-pairs.txt"
  CATALOG_ACTUAL=$(find "$C/opt/404/profiles" -type f -name '*.json' \
    ! -name 'manifest.json' | wc -l | tr -d ' ')
  if [ "$CATALOG_FAIL" = "0" ] && [ "$CATALOG_COUNT" -gt 0 ] \
     && [ "$CATALOG_ACTUAL" = "$CATALOG_COUNT" ]; then
    census_ok "STATIC catalog complete: $CATALOG_COUNT files verified against the bundle manifest"
  else
    census_bad "STATIC catalog incomplete or hash-mismatched against the bundle manifest"
  fi
else
  census_bad "STATIC catalog manifest missing from the artifact"
fi

# The exported manifest must match the recorded build-input hash.
if [ -f "$MANIFEST" ] && [ "$(sha256sum "$MANIFEST" | cut -d' ' -f1)" = "$STATIC_MANIFEST_EXPECTED" ]; then
  census_ok "STATIC catalog manifest matches the recorded build-input pin (sha256 $STATIC_MANIFEST_EXPECTED)"
else
  census_bad "STATIC catalog manifest does not match the recorded build-input pin (expected $STATIC_MANIFEST_EXPECTED)"
fi

SLOT_CONFIG="$C/opt/404/config/static.example.toml"
CFG_DEFAULT=$(grep -o 'default_profile[^"]*"[^"]*"' "$SLOT_CONFIG" 2>/dev/null | sed 's/.*"\([^"]*\)"$/\1/')
if [ -f "$SLOT_CONFIG" ] && [ "$CFG_DEFAULT" = "$STATIC_DEFAULT_PROFILE" ] \
   && grep -q 'profiles_path' "$SLOT_CONFIG"; then
  census_ok "STATIC config at the implicit path selects the recorded default profile ($STATIC_DEFAULT_PROFILE)"
else
  census_bad "STATIC config missing at the implicit path, or its default profile is not the recorded $STATIC_DEFAULT_PROFILE (found '${CFG_DEFAULT:-none}')"
fi

if [ ! -e "$C/root/projects/rose-404" ] && [ ! -L "$C/root/projects/rose-404" ] \
   && [ -d "$C/var/lib/rose" ] && [ ! -L "$C/var/lib/rose" ] \
   && [ "$(stat -c %a "$C/var/lib/rose")" = "700" ]; then
  census_ok "DISTRO-A8 symlink retired: no /root/projects/rose-404 in the tree; /var/lib/rose is a real directory, mode 700 (the manager's --state-dir is the mechanism)"
else
  census_bad "DISTRO-A8 retirement violated: the symlink is present, or /var/lib/rose is not a real mode-700 directory"
fi

if [ "$(cat "$C/opt/404/distro-version")" = "$DISTRO_VERSION_VALUE" ]; then
  census_ok "distro-version matches the requested version ($DISTRO_VERSION_VALUE)"
else
  census_bad "distro-version does not match the requested version"
fi

if [ -x "$C/usr/bin/setpriv" ]; then
  census_ok "setpriv present and executable (the packaged scripts' capability wrapper, from the base image's util-linux; the per-phase posture cannot run without it)"
else
  census_bad "setpriv missing or not executable in the tree; the packaged capability posture cannot run"
fi

if [ -e "$C/opt/404/rose/profiles/vpn-exit-classes.json" ] \
   || [ -e "$C/opt/404/rose/rose_gw.bpf.o" ] \
   || [ -e "$C/opt/404/rose/manager/rose_manager_experimental" ]; then
  census_bad "held VPN, gateway, or experimental manager payload leaked into the host artifact"
else
  census_ok "host artifact excludes VPN data, gateway object, and experimental manager"
fi

if [ "$CENSUS_FAIL" -ne 0 ]; then
  echo "census FAILED; artifact NOT written to $OUTPUT_PATH" >&2
  exit 1
fi

mkdir -p "$(dirname "$OUTPUT_PATH")"
tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" \
    --owner=0 --group=0 --numeric-owner \
    -cf "$TMP_DIR/artifact.repro.tar" -C "$C" .
gzip -n -c "$TMP_DIR/artifact.repro.tar" > "$TMP_DIR/artifact.tar.gz"
cp "$TMP_DIR/artifact.tar.gz" "$OUTPUT_PATH"
printf 'built %s (%s bytes, sha256 %s)\n' \
  "$OUTPUT_PATH" \
  "$(wc -c < "$OUTPUT_PATH" | tr -d ' ')" \
  "$(sha256sum "$OUTPUT_PATH" | cut -d' ' -f1)"
