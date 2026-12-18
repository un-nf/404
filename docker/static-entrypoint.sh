#!/bin/sh
# static-entrypoint.sh: the STATIC service in the Docker
# chassis (Docker STATIC batch, 2026-12-10).
#
# This container runs the same image as the rose service,
# with this entrypoint instead of the Rose supervisor. It
# shares the Gluetun namespace, so every container that
# joins the namespace reaches the proxy at 127.0.0.1:4040
# and the control plane at 127.0.0.1:4042, and STATIC's own
# upstream traffic egresses through the bump and the tunnel
# exactly like a client's: shaped by Rose, tunnelled by
# Gluetun. That composition is the point of the batch: the
# Docker route carries the browser layer and the network
# layer together, as the other routes do.
#
# Privilege posture: NONE. This service needs no added
# capabilities and must not be given any; it is a userspace
# proxy binding loopback ports in a namespace it shares.
# The compose examples carry no cap_add for it, and the
# docker suite asserts the posture from the outside.
#
# State: /var/lib/static, a named volume in compose. It
# holds the generated CA certificate and its key (under
# data/static_proxy/certs/, STATIC's managed app-data
# layout anchored into the volume by XDG_DATA_HOME), the
# control token, and the runtime config this script writes.
# Keep the volume across upgrades: deleting it mints a new
# CA, and every client that trusted the old one must trust
# the new one. No state is baked into the image.
#
# Configuration, by environment:
#   STATIC_PROFILE        catalog profile to present
#                         (default firefox-windows; one of
#                         chrome-windows, edge-windows,
#                         firefox-windows). This is STATIC's
#                         shipped catalog selection. Joint
#                         identity wiring (one draw, joint
#                         rotation with Rose) is NOT part of
#                         this chassis yet; it arrives with
#                         the identity contract.
#   STATIC_CONTROL_TOKEN  token for the control plane
#                         (X-404-Control-Token). If unset or
#                         left as the compose placeholder, a
#                         token is generated once into the
#                         state volume and reused; read it
#                         back with docker exec if you need
#                         it. The token never leaves the
#                         namespace: the control plane binds
#                         loopback only.
#
# Lifecycle: this script execs STATIC, so the container's
# lifetime is STATIC's. Compose restarts the service
# (restart: unless-stopped in the examples). If STATIC
# dies, proxied requests fail closed (connection refused
# at 127.0.0.1:4040) while direct traffic keeps flowing,
# tunnelled and shaped, without the browser layer; Rose
# shaping is a separate service and continues regardless.
# The docker suite proves that posture. Readiness is the
# control plane answering GET /status with ready true,
# which is also the compose healthcheck.

set -eu
umask 077

STATE=${STATIC_STATE_DIR:-/var/lib/static}
PROFILE=${STATIC_PROFILE:-firefox-windows}
TOKEN_FILE="$STATE/control-token"
CONFIG_FILE="$STATE/static.toml"

case "$PROFILE" in
  chrome-windows|edge-windows|firefox-windows) ;;
  *)
    echo "static-docker: FATAL: STATIC_PROFILE '$PROFILE' is not a catalog profile (chrome-windows, edge-windows, firefox-windows)" >&2
    exit 1
    ;;
esac
[ -x /opt/404/static ] || { echo "static-docker: FATAL: /opt/404/static missing from the image" >&2; exit 1; }
[ -f /opt/404/profiles/manifest.json ] || { echo "static-docker: FATAL: profile catalog missing from the image" >&2; exit 1; }

mkdir -p "$STATE/data"
[ ! -L "$STATE" ] && chmod 0700 "$STATE" || exit 1

TOKEN_TMP="$STATE/.control-token.tmp.$$"
CONFIG_TMP="$STATE/.static.toml.tmp.$$"
trap 'rm -f "$TOKEN_TMP" "$CONFIG_TMP"' EXIT INT TERM

if [ -L "$TOKEN_FILE" ] || { [ -e "$TOKEN_FILE" ] && [ ! -f "$TOKEN_FILE" ]; }; then
  echo "static-docker: FATAL: control token path is not a regular non-symlink file" >&2
  exit 1
fi

# Control token: an explicit environment value wins and is
# written into the volume (so the healthcheck and an
# operator read the same file the config points at); the
# placeholder or an unset value means generate-once.
case "${STATIC_CONTROL_TOKEN:-}" in
  ""|REPLACE_WITH_*)
    if [ ! -s "$TOKEN_FILE" ]; then
      (
        set -C
        head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$TOKEN_TMP"
        printf '\n' >> "$TOKEN_TMP"
      ) || { echo "static-docker: FATAL: cannot create a control token temporary file" >&2; exit 1; }
      chmod 0600 "$TOKEN_TMP"
      mv "$TOKEN_TMP" "$TOKEN_FILE"
      echo "static-docker: generated the control token into the state volume"
    fi
    ;;
  *)
    ( set -C; printf '%s\n' "$STATIC_CONTROL_TOKEN" > "$TOKEN_TMP" ) \
      || { echo "static-docker: FATAL: cannot create a control token temporary file" >&2; exit 1; }
    chmod 0600 "$TOKEN_TMP"
    mv "$TOKEN_TMP" "$TOKEN_FILE"
    ;;
esac
[ "$(stat -c %h "$TOKEN_FILE")" = 1 ] && [ "$(stat -c %s "$TOKEN_FILE")" -le 4096 ] || exit 1
chmod 0600 "$TOKEN_FILE"
unset STATIC_CONTROL_TOKEN

# Runtime config, rewritten every start from the
# environment so the volume never carries a stale profile
# choice. File keystore is the headless mode: the CA key
# persists in the volume, never in a keychain this chassis
# does not have. Loopback binds only, both planes.
(
  set -C
  cat > "$CONFIG_TMP" <<EOF
[listener]
bind_address = "127.0.0.1"
bind_port = 4040
proxy_protocol = "tls"

[control]
bind_address = "127.0.0.1"
token_path = "$TOKEN_FILE"

[tls]
keystore = { mode = "file" }

[pipeline]
profiles_path = "/opt/404/profiles"
default_profile = "$PROFILE"
js_debug = false
alt_svc_strategy = "normalize"
body_limits = { max_request_body_bytes = 16777216, max_response_body_bytes = 33554432, max_decompressed_html_bytes = 16777216 }

[http3]
enabled = false
bind_address = "127.0.0.1"
bind_port = 4041

[telemetry]
mode = "off"
EOF
) || { echo "static-docker: FATAL: cannot create the runtime config temporary file" >&2; exit 1; }
chmod 0600 "$CONFIG_TMP"
mv "$CONFIG_TMP" "$CONFIG_FILE"

# Anchor STATIC's managed app-data directory (CA cert, CA
# key blob, cache) inside the state volume. Without this
# it resolves under the container user's home and dies with
# the container, taking the trusted CA with it.
export XDG_DATA_HOME="$STATE/data"
export HOME="$STATE"

echo "static-docker: starting STATIC, profile $PROFILE, proxy 127.0.0.1:4040, control 127.0.0.1:4042, state $STATE"
set -- --config "$CONFIG_FILE" --profile "$PROFILE"
if [ -n "${STATIC_TIMEZONE:-}" ]; then set -- "$@" --timezone "$STATIC_TIMEZONE"; fi
exec /opt/404/static "$@"