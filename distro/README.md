# Rose on WSL2

Rose is a Debian-based WSL2 distribution with a Linux packet rewriter and a separately launched STATIC proxy. The WSL kernel supplies TCX and BPF support. Importing a filesystem alone cannot add missing kernel features.

## First start

Use the [upgrade guide](../docs/migration-v2.7.1.md) if you have v2.7.1. For a clean installation, verify the candidate tarball and choose an unused registration name and directory. The PowerShell examples use `404-Rose`. Check `wsl --list --verbose` first.

```powershell
wsl --import 404-Rose "$env:LOCALAPPDATA\404\rose-wsl" "$HOME\404-distro.tar.gz" --version 2
wsl -d 404-Rose -u root --exec /opt/404/static --config /opt/404/config/static.example.toml --validate-local
```

Before enabling Rose, check for other BPF or TC owners and record the current interface, route, and stack settings. WSL distributions can share networking. Use an isolated environment for testing. Run the following only when ready to apply packet and host settings.

```powershell
wsl -d 404-Rose -u root --exec /opt/404/404-init.sh --enable-on-boot
wsl -d 404-Rose -u root --exec /opt/404/rose/manager/rose_manager watch --state-dir /var/lib/rose --pin-dir /sys/fs/bpf/404 --settings /var/lib/rose/default.settings --iterations 1
```

Look for `PROTECTED` with the settings check successful. Init selects a carrying interface, generates a bundle and settings, checks attachment, advances the epoch, applies host settings, and verifies them. The enablement marker is written after verification. For a one-time start, omit `--enable-on-boot`. Running init again is a new activation. Use watch for a status check.

## Start STATIC

```powershell
wsl -d 404-Rose -u root --exec /opt/404/static --config /opt/404/config/static.example.toml --profile firefox-windows --timezone Europe/Paris
```

Choose the matching browser family and change the example timezone to the VPN exit region or omit it for native time. Leave STATIC in the foreground. In a second PowerShell window, export the public certificate from this installation. Use an unused destination filename.

```powershell
wsl -d 404-Rose -u root --exec cat /root/.local/share/static_proxy/certs/static-ca.crt | Set-Content -Encoding ascii "$HOME\404-Rose-ca.crt"
wsl -d 404-Rose -u root --exec openssl x509 -in /root/.local/share/static_proxy/certs/static-ca.crt -noout -fingerprint -sha256
```

Compare the fingerprint in the browser before trusting the public CA. In Firefox, open Settings → Privacy & Security → Certificates → View Certificates → Authorities → Import. Choose the exported file and trust it for websites. Configure HTTP and HTTPS to use the HTTP proxy at `127.0.0.1:4040`. This assumes Windows can reach WSL localhost. You can use the proxy in just that browser profile. Windows traffic outside the proxy doesn't automatically pass through Rose.

See the [STATIC guide](../src/STATIC_proxy/README.md) for control authentication and [browser coverage](../docs/browser-surfaces.md) for session limits.

## Rotation, shutdown, and recovery

STATIC restarts and `POST /profiles/rotate` rotate only the browser session. The distro uses `sampled-linux.profile.json` and the secret at `/var/lib/rose/identity-secret`. A verified boot advances the Rose epoch. For an in-boot rotation, run the following from PowerShell with the packaged default profile active.

```powershell
wsl -d 404-Rose -u root --exec env ROSE_STATE_DIR=/var/lib/rose /opt/404/rose/tools/rose_rotate.sh /opt/404/rose/profiles/sampled-linux.profile.json /sys/fs/bpf/404 /var/lib/rose/identity-secret
```

The helper verifies the new settings before closing the rotation window. It uses temporary settings. The boot-time `default.settings` file describes the boot bundle and can be stale after manual rotation. Check the helper's final settings verdict before continuing.

Stop STATIC with Ctrl+C and restore the browser's previous proxy settings. For a planned detach, run `wsl -d 404-Rose -u root --exec /opt/404/rose-stop.sh`. To prevent automatic activation on the next boot, remove only the marker with `wsl -d 404-Rose -u root --exec rm -f /var/lib/rose/boot-enabled`. Detach can leave sysctls and route MSS settings in effect. Compare against your saved values before restoring them.

If startup fails, read `/var/log/rose-init.log`, and `/var/lib/rose/rose-journal.log`. A failed coherence step can leave an attachment in place. Inspect `rose_manager status --state-dir /var/lib/rose` inside the distro. Preserve the journal, latch, epoch, and secret. Resolve the cause of an uncertain operation before considering `clear-latch`. An invalid existing identity needs recovery from a trusted backup.

## Build and verify the archive

Start with the [Linux build](../README.md#build-from-source) on the target architecture. Install Docker and use a Linux STATIC binary compatible with the target root filesystem. The release workflow cross-builds a musl binary. For a local native amd64 build from the repository root, use the file-keystore config explicitly.

```sh
TARGET_ARCH=amd64 ./distro/build.sh --static-binary "$PWD/src/STATIC_proxy/target/release/static_proxy" --static-config "$PWD/src/STATIC_proxy/config/static.linux.toml" --version v3.0.0-rc.1
```

For arm64, supply matching arm64 tools and STATIC, then set `TARGET_ARCH=arm64`. The platform flag selects the Debian image. It doesn't cross-compile the supplied executables. The build checks the pinned index, ELF architecture, file hashes, catalog, and configuration before accepting `dist/404-distro.tar.gz`. Check the actual archive on a disposable registration. The [boot test](boot-test.sh) exercises privileged network operations and belongs on an isolated test machine.

The [release workflow](../.github/workflows/distro-release.yml) creates an SPDX inventory and signs the manifest. Its publication step is reserved for final version tags. The [publication checker](../scripts/verify-distro-publication.sh) needs an independently trusted public key. Local packaging alone establishes neither publisher identity nor successful startup.
