#!/bin/sh
# Verifier load smoke gate for compiler/kernel compatibility.
set -eu

[ "$#" -ge 1 ] || {
  echo "usage: $0 OBJECT..." >&2
  exit 1
}
command -v bpftool >/dev/null 2>&1 || {
  echo "verify-bpf-load: bpftool missing; the load gate cannot run" >&2
  exit 1
}

PIN_ROOT=${ROSE_LOAD_SMOKE_PIN_ROOT:-/sys/fs/bpf}
[ -d "$PIN_ROOT" ] || {
  echo "verify-bpf-load: $PIN_ROOT missing (bpffs not mounted?)" >&2
  exit 1
}
WORK="$PIN_ROOT/rose-load-smoke-$$"
mkdir "$WORK"
LOGDIR=$(mktemp -d)
cleanup() { rm -rf "$WORK" "$LOGDIR"; }
trap cleanup EXIT INT TERM

fail=0
index=0
for object in "$@"; do
  index=$((index + 1))
  [ -f "$object" ] || {
    echo "verify-bpf-load: FAIL $object (missing)" >&2
    fail=1
    continue
  }
  if bpftool prog loadall "$object" "$WORK/prog$index" \
      >"$LOGDIR/log$index" 2>&1; then
    echo "verify-bpf-load: PASS $object loads under kernel $(uname -r)"
    rm -rf "$WORK/prog$index"
  else
    echo "verify-bpf-load: FAIL $object rejected by the verifier:" >&2
    cat "$LOGDIR/log$index" >&2
    fail=1
  fi
done

exit "$fail"