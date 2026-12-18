# v3.0 Release Notes

v3.0.0 is the first release candidate with Rose as its own Linux distribution. If you're coming from v2.7.1, the biggest change you'll see on Windows is how you start 404. You bring up Rose in WSL2, then start STATIC with the profile you want to use. Point one browser at `127.0.0.1:4040` and you can leave the rest of Windows on its existing connection. That browser's proxied requests go through STATIC inside the Rose WSL2 distribution.

If you already run STATIC on its own, you can keep doing that (native Windows and macOS proxy support will continue). The [source build](../README.md#build-from-source) still gives you a standalone proxy.

For [standalone desktop use](../src/STATIC_proxy/README.md#run-a-desktop-release), choose `404-static-windows-x64.zip`, `404-macos-x64.zip`, or `404-macos-aarch64.zip`. Each includes STATIC, the catalog, and a desktop configuration with per-flow logging off. The Windows WSL2 archive keeps its existing name, `404-windows-x64.zip`.

## Why we changed it

A website gets more than one look at your device. Before it sees an HTTP request, it's already seen how the connection opened. After the page loads, JavaScript can ask the browser about the machine it runs on. Changing a User-Agent string only changes one answer.

404 gives you control over more of those observations. Rose handles outgoing packets. STATIC handles the browser traffic you send through it. The aim is to reduce how much a site can learn from unusual combinations of settings. A site may still identify the browser, recognize the proxy, or associate visits through a login, cookies, storage, or other observations. We don't have a measured anonymity set or a guarantee that two sessions can't be linked.

## Upgrading from v2.7.1

- **Keep the old installation.** The [PowerShell migration script](../docs/migration-v2.7.1.md) stages a second WSL registration. It archives eligible Linux state and records the steps in a private journal. Check the source and destination names with `-DryRun` before supplying the tarball.
- **Check your CA and browser settings.** The script leaves Windows keychains, browser trust, and external profiles with their owners. Use the translated `migrated.toml` if you selected a profile during staging. Verify the certificate and key together before moving traffic.
- **Update control clients.** Every request needs the installation's token. Scripts using the old fixed token or a network control address will fail. The new control service only accepts loopback binds.
- **Check the packet hook.** Rose needs TCX. Inspect old filters, pinned objects, and existing attachments before enabling it. Resolve conflicts through the installation that owns them. Migration leaves live network settings, containers, and foreign objects alone.

Rollback before activation uses the original registration and verifies the staging records. Keep both copies until you've checked first start, identity continuity, and browser trust. The migrator doesn't undo changes made after activation.

## Rose

### The distro

The Alpine image and `ttl_editor` startup path from v2.6 have been replaced. The [WSL distro](../distro/README.md) packages a pinned Debian 13 slim filesystem, the Rose programs and manager, profile generator, host settings tools, STATIC binary, browser catalog, and config. You can import the tarball directly with WSL.

The first import leaves automatic attachment disabled. Run `/opt/404/404-init.sh --enable-on-boot` once to attach and verify Rose. Subsequent boots run init when the enablement marker is present. STATIC starts separately. This lets you choose the browser and timezone before the proxy starts accepting connections.

Rose checks the interface that carries the default route. If you dock, switch adapters, or change VPNs, check the interface again. WSL can be running even after Rose has reported a failed attach. The boot log is `/var/log/rose-init.log`.

### What changes

The packaged default is `sampled-linux` (profile 102). The explicit `linux-desktop` profile (101) is still available in the source tree. The generator draws a complete observed SYN shape, weighted by its frequency in the population file. Window, MSS, scale, and option order travel together. The [data attribution](../src/ebpf/profiles/ATTRIBUTION.md) covers the CESNET sources.

The egress program rebuilds eligible SYNs from a template and updates checksums incrementally. Rose also handles the initial IPv4 TTL and IPv6 hop limit, with exceptions for deliberately selected values such as traceroute probes. A value of 255 stays untouched. Timestamp offset mode pairs the outgoing change with an incoming correction. It leaves the rate of the stack's clock alone.

The generator also writes the host settings that go with the bundle. For example, changing the MSS in a SYN doesn't change the route the stack uses for later packets. The coherence step applies the matching settings and checks them against the active bundle. Use `watch --settings` for that check. A bare watch covers the attachment and traffic path.

### Rotation

The profile revision belongs to the profile author. The epoch belongs to the installation. Rose can sample again from the same profile at a new epoch. Some draws can repeat. An epoch increment alone doesn't tell you which packet fields changed.

The manager writes a standby slot, reads it back, then changes the active slot. New flows pick up the change at their SYN. An established flow can keep its earlier generation. Before reusing a slot, the manager checks the flow map against a bounded socket snapshot. Incomplete scans, corrupt rows, and truncated reads block reuse.

Rose and STATIC rotate independently. Restarting STATIC or calling `POST /profiles/rotate` leaves Rose's epoch alone. Rotating Rose doesn't close browser tabs, clear storage, or change the selected browser profile.

### State and recovery

- Rose keeps the installation secret, epoch, journal, and manager state under `/var/lib/rose` in the distro. All 32 bytes of a binary key count, including a final LF, or CRLF. Longer files retain the legacy rule of stripping one trailing line ending. Startup preserves invalid identity material for recovery and stops before cleanup.
- `epoch-of` checks state authentication and journal freshness. Settings carry `meta.derivation_version=v1`. The reader refuses v2 and unknown versions. The settings digest covers effective values and derivation mode. The recorded source hash only binds the input to an expected file when the generator is given a trusted pin.
- The manager journals changes and verifies writes. If an attachment succeeds and saving its state fails, the command fails and sets the uncertainty latch. Inspect the state and journal before clearing it.
- The privileged manager validates interface names and runs subprocesses by absolute path with a controlled environment. It drains the complete classic TC filter listing. Cleanup refuses links, FIFOs, devices, and oversized archive inputs.
- Detach stops packet rewriting. Host sysctls and route MSS settings can outlive it. Save their original values before a manual install and inspect them before restoring anything.

## STATIC

### Browser profiles and sessions

The catalog includes `firefox-windows`, `chrome-windows`, and `edge-windows`. Select the browser family you're actually running. STATIC warns once per session when the incoming document User-Agent clearly disagrees. A Chromium profile on Brave can still leave Brave recognizable.

Use `--timezone Europe/Paris` for a Paris VPN exit, for example. The CLI setting takes precedence over `[pipeline]` in the config. Update it when you change exits. Without a selection the browser keeps its native zone. STATIC doesn't look up your IP or change the system clock.

Rendering inputs are scoped to the session, profile, and origin. Repeated reads on a covered path can use the same input within a session. Another origin gets its own input. The runtime receives the scoped value instead of a process-wide startup seed. Canvas and audio hashes are results of reading the output.

- Canvas works on copies of supported readbacks. WebGL keeps the native device and capabilities and changes supported RGBA byte readbacks.
- Offline audio and analyser reads preserve exact silence. Worklets, live playback, and device-specific behavior still need separate checks.
- Font filtering uses whole Windows reference bundles. STATIC can't install a missing font, control every CSS fallback, or hide every layout difference.
- Timezone coverage includes supported local `Date` operations, `Intl` defaults, and `Temporal.Now.timeZoneId()` where available. An explicit timezone argument keeps its meaning.
- Eligible workers receive profile settings during startup. Cached workers, blob URLs, worklets, and restricted frames can still expose native behavior. See the [browser coverage table](../docs/browser-surfaces.md) for the limits of each surface.

### Sites that fetch parts of a page

Some sites ask for a fragment using a custom media type with ordinary HTML as a fallback. Earlier builds could replace that request with the profile's default `Accept` header. A server expecting the fragment type could return HTTP 406. STATIC now preserves the application's requested types on identified Fetch and XMLHttpRequest calls. It also leaves those HTML responses out of page injection and separates their cache entries from navigations.

STATIC preserves HTML meta policies containing ampersands. Splitting an encoded quote could invalidate a site's own script or style policy. When an enforcing policy requires Trusted Types or blocks string evaluation, the runtime skips the affected parent-driven frame setup. The main document can still receive its runtime.

### TLS, HTTP/2, and WebSockets

We replaced the upstream HTTP client. STATIC terminates browser TLS with rustls and opens its own verified connection to the origin through BoringSSL and btls. HTTP/1.1 upgrades and bounded HTTP/2 connection pools use the selected transport policy. The upstream trust bundle is separate from the browser's trust store.

Strict mode is the default. A profile that can't establish its configured transport fails. `--tls-compatibility` explicitly permits a warned fallback for eligible GET and HEAD transport failures. Verification of the hostname and certificate chain stays on. A fallback can change what the origin sees. A validated profile doesn't establish an exact browser ClientHello match.

A failed write doesn't authorize a second submission. If the upstream request fails before response delivery, STATIC can return a short 502 or 504 response. The proxy keeps request URLs out of those error bodies. Per-flow logging and in-memory retention now default to off.

### Certificate handling and local API

STATIC reuses a verified CA pair across restarts. It leaves an existing matching public certificate in place and creates new key files exclusively. Reading CA status no longer opens the signing key. A missing half or mismatched pair stops startup so you can recover the original.

Trusting this CA lets STATIC read the HTTPS requests and responses you route through it. That includes cookies, passwords, and form submissions. Import only the public `static-ca.crt` into the browser profile you intend to use. Protect the signing key and the account running the proxy.

The supplied configs use `127.0.0.1:4040` for browser traffic and `127.0.0.1:4042` for control. STATIC creates an owner-only token on first use and reuses it. Set `[control].token_path` to choose its location. Supply `X-404-Control-Token` on every control request. The server checks the local Host and, when present, the Origin. Windows requires a private user-only DACL. Stop STATIC and move an older broadly readable token aside before restarting, then update your clients.

The [API reference](../src/STATIC_proxy/README.md#control-api) covers status, CA management, profile selection, validation, rotation, telemetry, and shutdown. `--validate-local` checks the catalog and transport plans offline without starting a listener.

## Docker beta

The [Compose examples](../docker/README.md) cover Proton, Mullvad, and generic WireGuard. Build the image locally. Gluetun owns the tunnel, DNS, and VPN kill switch. Rose needs `SYS_ADMIN` and `NET_ADMIN` for its network namespace and packet path. STATIC runs with all Linux capabilities dropped.

The Docker egress program marks packets after resolving a valid bundle. Forwarding requires the mark and a live nftables lease for the tunnel. The lease expires after 12 seconds without renewal. This covers the guarded path inside the shared namespace. Provider reconnects and live-provider operation still need qualification. There is no published registry image in this candidate.

## Builds and dependency tracking

- Cargo builds use `Cargo.lock` and `--locked`. The JavaScript build uses `npm ci` and its own lockfile. Bundle verification checks the window, classic worker, and module worker outputs together.
- The Rose build accepts Clang 18 or 19 and requires libbpf 1.3 or later. A Clang 22 object exceeded the verifier limit on Linux 6.18. The [load check](../scripts/verify-bpf-load.sh) exercises the running kernel on a privileged test host. A successful compile only checks the build.
- amd64 and arm64 share a pinned Debian image index. The distro build passes the target platform to Docker and checks the exported files and ELF architecture.
- [SBOM generation](../scripts/generate-sbom.py) records the locked Rust packages and hashes of named artifacts in SPDX 2.3 JSON. The distro release workflow includes the SBOM hash and path in the signed manifest. The SBOM has no separate signature. This inventory doesn't cover every OS or npm dependency.
- `SOURCE_DATE_EPOCH` controls the build timestamp. The [repeat-build check](../scripts/check-reproducible.sh) compares two Rose builds. Full distro reproducibility and published signature verification remain open.

Before replacing an existing install, verify the actual archive, startup, upgrade, and rollback on the target machine. The local checks above cover individual parts of the candidate. They don't qualify every browser, kernel, or VPN provider.
