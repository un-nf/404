#!/bin/sh
# check-reproducible.sh: two-build compare for the Rose eBPF
# payload. Builds src/ebpf twice from clean with a
# fixed SOURCE_DATE_EPOCH and compares every object and binary
# hash. A mismatch is a failure, named per file.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1700000000}
hashes() {
  cd "$ROOT/src/ebpf"
  sha256sum rose_tc.bpf.o rose_ts_ingress.bpf.o \
    rose_sockops.bpf.o manager/rose_manager \
    tools/rose_gen tools/mk_bundle tools/abi_check
}
make -C "$ROOT/src/ebpf" clean >/dev/null
make -C "$ROOT/src/ebpf" all >/dev/null
FIRST=$(hashes)
make -C "$ROOT/src/ebpf" clean >/dev/null
make -C "$ROOT/src/ebpf" all >/dev/null
SECOND=$(hashes)
if [ "$FIRST" = "$SECOND" ]; then
  echo "reproducible: two clean builds at SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH are byte-identical"
  printf '%s\n' "$FIRST"
else
  echo "reproducible: FAIL, builds differ:" >&2
  printf '%s\n' "$FIRST" > /tmp/rose-repro-first.$$
  printf '%s\n' "$SECOND" > /tmp/rose-repro-second.$$
  diff /tmp/rose-repro-first.$$ /tmp/rose-repro-second.$$ >&2 || true
  rm -f /tmp/rose-repro-first.$$ /tmp/rose-repro-second.$$
  exit 1
fi