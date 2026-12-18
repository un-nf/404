#!/bin/bash
# Generate and activate the next Rose bundle, then verify host settings.
# Usage: rose_rotate.sh PROFILE_JSON PIN_DIR SECRET_FILE [CGROUP_DIR]

set -u
PROFILE=${1:?usage: rose_rotate.sh PROFILE_JSON PIN_DIR SECRET_FILE [CGROUP_DIR]}
PIN_DIR=${2:?usage: rose_rotate.sh PROFILE_JSON PIN_DIR SECRET_FILE [CGROUP_DIR]}
SECRET=${3:?usage: rose_rotate.sh PROFILE_JSON PIN_DIR SECRET_FILE [CGROUP_DIR]}
CGROUP=${4:-}
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
GEN=$SCRIPT_DIR/rose_gen
MGR=$SCRIPT_DIR/../manager/rose_manager
SD_ARGS=()
if [ -n "${ROSE_STATE_DIR:-}" ]; then
	SD_ARGS=(--state-dir "$ROSE_STATE_DIR")
fi
POP=$SCRIPT_DIR/../profiles/populations.json
COHERE=$SCRIPT_DIR/rose_cohere.sh
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

PROFILE_ID=$(grep -o '"profile_id":[0-9]*' "$PROFILE" | head -1 | cut -d: -f2)
PROFILE_REV=$(grep -o '"revision":[0-9]*' "$PROFILE" | head -1 | cut -d: -f2)
CUR=$($MGR epoch-of "${SD_ARGS[@]}" --profile-id "$PROFILE_ID" 2>/dev/null)
case "$CUR" in
	''|none) BASE=${PROFILE_REV:-0} ;;
	*) BASE=$CUR ;;
esac
EPOCH=$((BASE + 1))
echo "rose_rotate: profile $PROFILE_ID epoch $BASE -> $EPOCH"

$GEN --profile "$PROFILE" --populations "$POP" \
	--identity-secret "$SECRET" --epoch "$EPOCH" \
	--out-prefix "$TMP/rot" > "$TMP/gen.log" 2>&1 || {
	cat "$TMP/gen.log" >&2
	echo "rose_rotate: generation failed" >&2
	exit 1
}
cat "$TMP/gen.log"

MODE=$(grep '^meta.derivation_mode=' "$TMP/rot.settings" 2>/dev/null | head -1 | cut -d= -f2)
OVERRIDE_ARGS=()
if [ "$MODE" != "derived-from-secret" ]; then
	OVERRIDE_ARGS=(--override --reason "rose_rotate: profile $PROFILE_ID values did not arrive as the identity secret's draw (derivation mode: ${MODE:-unknown}); rotating the installation's configured profile is a journaled operator decision")
fi

$MGR rotate "${SD_ARGS[@]}" --bundle "$TMP/rot.bundle.bin" --pin-dir "$PIN_DIR" "${OVERRIDE_ARGS[@]}" || {
	echo "rose_rotate: manager rotate failed" >&2
	exit 1
}

$MGR watch "${SD_ARGS[@]}" --pin-dir "$PIN_DIR" --out "$TMP/watch.txt" || {
	echo "rose_rotate: watch does not say PROTECTED after rotation" >&2
	exit 1
}
cat "$TMP/watch.txt"

# ROSE_STATE_DIR, when set, reaches cohere through the
# environment and points it at the same state directory.
ROSE_WATCH_ARTIFACT="$TMP/watch.txt" bash "$COHERE" \
	"$TMP/rot.settings" $CGROUP || {
	echo "rose_rotate: coherence application failed" >&2
	exit 1
}

# the rotation is not done when the writes land; it
# is done when watch VERIFIES the live stack state matches the
# new bundle. A half-landed apply (bundle flipped, sysctls in,
# a route write failed) ends here with DIVERGED, not with a
# success line: the report is the gate.
$MGR watch "${SD_ARGS[@]}" --pin-dir "$PIN_DIR" --settings "$TMP/rot.settings" \
	> "$TMP/watch-final.txt" || {
	echo "rose_rotate: post-coherence verification FAILED (watch does not confirm the stack matches the applied bundle):" >&2
	cat "$TMP/watch-final.txt" >&2
	exit 1
}
cat "$TMP/watch-final.txt"

# the settings verification above is the coherence proof
# that CLOSES the rotation-coherence window the manager opened
# at the flip. From here the standby generation's value no
# longer classifies default. A failed close fails the rotation:
# a window left open silently is the unbounded standby
# absorption this item exists to bound.
$MGR close-rotation-window "${SD_ARGS[@]}" --pin-dir "$PIN_DIR" || {
	echo "rose_rotate: rotation window close FAILED (the standby value still classifies default)" >&2
	exit 1
}
echo "rose_rotate: rotation window closed (standby absorption ended)"

DIGEST=$(grep -o 'digest=[0-9a-f]*' "$TMP/watch.txt" | head -1 | cut -d= -f2)
echo "rose_rotate: rotated; applied digest ${DIGEST:-<none>}"