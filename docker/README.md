# Docker beta

Build from the local checkout. The examples use **404-rose:local** and disable pulls for the Rose and STATIC services. No public image is required. Test with a dedicated Compose project and disposable provider credentials before relying on a particular VPN. The distribution supports native builds per architecture. An amd64 build does not qualify an arm64 image.

## Build and start

Use a Linux host with TCX, private bpffs mounts, and nftables, plus Docker Compose, Clang 18 or 19, libbpf development files, Rust, Node.js, and the [source build prerequisites](../README.md). From the checkout root, run the following.

```sh
npm ci --prefix src/STATIC_proxy/build
npm run build --prefix src/STATIC_proxy/build
export LIBCLANG_PATH="$(bash scripts/resolve-libclang-path.sh)"
CC=clang-19 CXX=clang++-19 cargo build --release --locked --manifest-path src/STATIC_proxy/Cargo.toml
CLANG=clang-19 ./docker/stage.sh
docker build -t 404-rose:local docker/
docker run --rm --network none --cap-drop ALL --entrypoint /opt/404/static 404-rose:local --config /opt/404/config/static.example.toml --validate-local
```

Choose [Proton](examples/compose.proton.yml), [Mullvad](examples/compose.mullvad.yml), or [generic WireGuard](examples/compose.wireguard.yml). Copy the example to a private directory outside the checkout before editing. Protect the file, fill the provider placeholders, and check for existing container names. Proton WireGuard requires a downloaded configuration. The alternate OpenVPN path uses the provider's separate VPN credentials. Never commit those values. For example, after preparing the private Proton file for a Paris exit, run the following.

```sh
cd "$HOME/404-docker"
chmod 600 compose.proton.yml
STATIC_TIMEZONE=Europe/Paris docker compose -f compose.proton.yml up -d
docker compose -f compose.proton.yml ps
```

Set `STATIC_TIMEZONE` in the private configuration for persistence. When changing exits, update the IANA zone and recreate STATIC. Without it, the system zone remains visible. `STATIC_PROFILE` accepts firefox-windows, chrome-windows, or edge-windows. STATIC and Rose have separate lifecycles.

## Where traffic goes

Gluetun owns the tunnel, DNS, and VPN kill switch. The Rose service routes locally originated traffic through the rose0 / rose1 veth pair before forwarding it to the tunnel. STATIC listens **inside that shared network namespace** on 127.0.0.1 ports 4040 (proxy) and 4042 (authenticated control). These addresses are not Windows or host loopback. Join only trusted clients, wait for Rose health, and configure an explicit proxy without direct fallback. Ports are not published. Gluetun needs NET_ADMIN and its tunnel device. Rose drops default capabilities and adds SYS_ADMIN and NET_ADMIN for private mounts, BPF, interfaces, policy routing, and nftables. SYS_ADMIN is a substantial privilege. STATIC drops all capabilities and uses a read-only root filesystem.

Export only the public CA after STATIC is healthy. Verify its fingerprint against the running service before trusting it in a dedicated client profile.

```sh
docker compose -f compose.proton.yml cp static:/var/lib/static/data/static_proxy/certs/static-ca.crt ./static-ca.crt
docker compose -f compose.proton.yml exec static sha256sum /var/lib/static/data/static_proxy/certs/static-ca.crt
sha256sum ./static-ca.crt
```

STATIC has plaintext access to proxied requests and responses. Its state volume holds the signing key, control token, and config. Rose keeps its identity, counter, and journal in a separate volume. Preserve both on updates. Do not use `down -v` for an upgrade. If a key is unavailable or mismatched, stop and restore the matching pair. Do not discard the old trust anchor during recovery.

## What readiness covers

The supervisor installs a startup block before wiring the bump. After a successful manager check it installs a second nftables policy and lifts the startup block. Direct tunnel output stays blocked. The Docker TCX object sets reserved mark bit 30 after resolving a valid bundle. The forward hook accepts only marked traffic arriving from rose1 for the leased tunnel and clears the bit. A detached program cannot mark new packets. Admission expires after 12 seconds without renewal. The normal supervisor interval is five seconds. A host TCX object cannot substitute for the Docker object.

Health checks include the marker file, watch, routes, forwarding rules, and live lease. The container does not apply host-wide coherence settings. This checks the dedicated egress path. Some packets intentionally pass through Rose unchanged. No guarantee applies before the first guard is installed, if a privileged peer removes the rules, or if another application bypasses this namespace. Reserve bit 30, the rose0 / rose1 interfaces, and the Rose tables for this deployment. Do not share the namespace with untrusted services. If the tunnel owner recreates its namespace, recreate dependent services and verify health again.

Test interrupted tunnels and provider reconnects locally before production use. Provider-specific behavior and public registry availability remain open. [Browser coverage and limits](../docs/browser-surfaces.md) also apply here.
