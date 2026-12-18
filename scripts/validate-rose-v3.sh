#!/bin/sh
# Explicit Rose v3 validation entrypoint for local CI runners.
# Privileged network suites must run on a disposable Linux VM.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
CLANG=${CLANG:-clang-18}
MODE=${1:-source}

case "$MODE" in
  source)
    ;;
  privileged)
    [ "$(id -u)" -eq 0 ] || {
      echo "privileged validation requires root in a disposable Linux rig" >&2
      exit 1
    }
    ;;
  docker)
    [ "$(id -u)" -eq 0 ] || {
      echo "docker validation requires root" >&2
      exit 1
    }
    ;;
  *)
    echo "usage: $0 [source|privileged|docker]" >&2
    exit 1
    ;;
esac

make -C "$ROOT/src/ebpf" clean
make -C "$ROOT/src/ebpf" CLANG="$CLANG" all
"$ROOT/src/ebpf/tools/abi_check"


for host_object in rose_tc.bpf.o rose_ts_ingress.bpf.o rose_sockops.bpf.o; do
  [ -f "$ROOT/src/ebpf/$host_object" ] || {
    echo "host BPF object missing: $host_object" >&2
    exit 1
  }
done
if [ -e "$ROOT/src/ebpf/rose_gw.bpf.o" ] ||
   [ -e "$ROOT/src/ebpf/manager/rose_manager_experimental" ]; then
  echo "default host build leaked gateway or experimental manager output" >&2
  exit 1
fi
if grep -q '\$EBPF_DIR/profiles/vpn-exit-classes.json' "$ROOT/distro/build.sh" ||
   grep -q '\$EBPF_DIR/rose_gw.bpf.o' "$ROOT/distro/build.sh" ||
   grep -q '\$EBPF_DIR/manager/rose_manager_experimental' "$ROOT/distro/build.sh"; then
  echo "held VPN/gateway payload is present in distro/build.sh" >&2
  exit 1
fi
if grep -q 'vpn-down' "$ROOT/distro/rootfs/opt/404/404-init.sh" ||
   grep -q 'vpn-down' "$ROOT/distro/rootfs/opt/404/rose-stop.sh"; then
  echo "host distro lifecycle dispatches a held VPN command" >&2
  exit 1
fi
if grep -Eq 'wireguard-tools|curl' "$ROOT/distro/Dockerfile.build"; then
  echo "host distro image contains a held VPN-only runtime package" >&2
  exit 1
fi
grep -q 'held VPN, gateway, or experimental manager payload leaked' \
  "$ROOT/distro/build.sh" || {
  echo "host artifact census lacks the held-payload tripwire" >&2
  exit 1
}

if grep -q 'pub mod ebpf' "$ROOT/src/STATIC_proxy/src/lib.rs"; then
  echo "legacy fingerprint_profiles writer is still linked into STATIC" >&2
  exit 1
fi
CATALOG_PIN=$(sha256sum "$ROOT/src/STATIC_proxy/profiles/manifest.json" | cut -d' ' -f1)
grep -q "STATIC_MANIFEST_EXPECTED=$CATALOG_PIN" "$ROOT/distro/build.sh" || {
  echo "STATIC catalog pin does not match the exact manifest" >&2
  exit 1
}
python3 - "$ROOT/src/STATIC_proxy/profiles" "$ROOT/src/STATIC_proxy/profiles/manifest.json" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

profiles = Path(sys.argv[1])
manifest = Path(sys.argv[2])
entries = json.loads(manifest.read_text(encoding="utf-8"))["profiles"]
declared = {entry["file_name"].lstrip("/") for entry in entries}
actual = {
    str(path.relative_to(profiles)).replace("\\", "/")
    for path in profiles.rglob("*.json")
    if path.name != "manifest.json"
}
if declared != actual:
    raise SystemExit(
        "STATIC catalog/manifest membership differs: "
        f"missing={sorted(actual-declared)} extra={sorted(declared-actual)}"
    )
for entry in entries:
    relative = entry["file_name"].lstrip("/")
    digest = hashlib.sha256((profiles / relative).read_bytes()).hexdigest()
    if digest != entry["sha256"]:
        raise SystemExit(f"STATIC catalog hash mismatch: {relative}")
PY

python3 "$ROOT/scripts/generate-sbom.py" \
  --cargo-lock "$ROOT/src/STATIC_proxy/Cargo.lock" \
  --output /tmp/404-v3-sbom.json

python3 - "$ROOT/src/STATIC_proxy/profiles" <<'PY'
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
for path in sorted(root.rglob("*.json")):
    if path.name == "manifest.json":
        continue
    json.loads(path.read_text(encoding="utf-8"))
PY

for compose in \
  "$ROOT/docker/examples/compose.wireguard.yml" \
  "$ROOT/docker/examples/compose.mullvad.yml" \
  "$ROOT/docker/examples/compose.proton.yml"
do
  docker compose -f "$compose" config -q
done

sh -n "$ROOT/docker/rose-guard.sh"
sh -n "$ROOT/docker/rose-healthcheck.sh"

grep -q 'COPY rose-guard.sh /opt/404/rose-guard.sh' \
  "$ROOT/docker/Dockerfile" || {
  echo "Docker image does not carry rose-guard.sh" >&2
  exit 1
}
grep -q 'ROSE-BUMP-OUT' "$ROOT/docker/rose-healthcheck.sh" &&
grep -q 'ROSE-BUMP-FWD' "$ROOT/docker/rose-healthcheck.sh" &&
grep -q 'nft list table inet rose_guard' "$ROOT/docker/rose-healthcheck.sh" || {
  echo "Docker healthcheck does not verify the live bump/guard state" >&2
  exit 1
}

pwsh -NoProfile -Command \
  '$errors=$null; [System.Management.Automation.Language.Parser]::ParseFile("'"$ROOT/scripts/migrate-v2.7.1.ps1"'",[ref]$null,[ref]$errors)|Out-Null; if($errors){$errors|Format-List -Force; exit 1}'

if [ "$MODE" = "privileged" ] || [ "$MODE" = "docker" ]; then
  bash "$ROOT/scripts/verify-bpf-load.sh" "$ROOT"/src/ebpf/rose_*.bpf.o
fi

echo "Rose v3 validation mode '$MODE' passed"