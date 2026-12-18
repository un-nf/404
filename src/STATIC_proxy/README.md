# STATIC

STATIC is a local HTTP and HTTPS proxy. It accepts a browser connection, opens a separate verified connection to the site, and applies the selected profile to covered traffic. Eligible HTML documents and worker scripts receive a JavaScript runtime. STATIC can run on its own or inside [Rose](../../distro/README.md).

## Run a desktop release

For native Windows x64, use `404-static-windows-x64.zip`. The separate `404-windows-x64.zip` contains the Rose WSL2 distribution. For macOS, choose `404-macos-aarch64.zip` on Apple Silicon or `404-macos-x64.zip` on Intel. The standalone executable also needs a catalog. The desktop ZIPs include the matching profiles and config.

Extract the ZIP and open a terminal in `404-runtime`. On Windows, run `.\static_proxy.exe --validate-local`. On macOS, run `./static_proxy --validate-local`. Once the catalog passes, replace `--validate-local` with `--profile firefox-windows` to start the proxy. Choose the profile for your browser and follow [the trust instructions](#connect-a-browser). A successful offline check doesn't install a CA or change proxy settings.

## Start from source

Use the [build instructions](../../README.md#build-from-source) first. From the repository root on Linux, check the catalog and start a Firefox session. The example assumes a Paris VPN exit. Omit `--timezone` for the native zone.

```sh
./src/STATIC_proxy/target/release/static_proxy --config src/STATIC_proxy/config/static.linux.toml --list-profiles
./src/STATIC_proxy/target/release/static_proxy --config src/STATIC_proxy/config/static.linux.toml --validate-local
./src/STATIC_proxy/target/release/static_proxy --config src/STATIC_proxy/config/static.linux.toml --profile firefox-windows --timezone Europe/Paris
```

For a development build, run `cargo run --locked --manifest-path src/STATIC_proxy/Cargo.toml -- --config src/STATIC_proxy/config/static.linux.toml --profile firefox-windows`. On native Windows and macOS use [the desktop config](config/app.config.toml) with the platform keystore. The [Linux config](config/static.linux.toml) uses file storage.

STATIC needs a profile from `--profile` or `[pipeline].default_profile`. With no explicit config, it looks for `config/static.example.toml` under the working directory, then falls back to built-in settings. Use an explicit config for repeatable paths and ports. `--profiles-path` overrides catalog discovery. `--mode control` starts the control service alone.

## Connect a browser

1. Start STATIC under the account that will own the CA. Check the public certificate path with `GET /ca/status`. The default Linux path is `$HOME/.local/share/static_proxy/certs/static-ca.crt`.
2. Import that public certificate as a trusted website authority in a dedicated browser profile. Keep `static-ca.key.dpapi` private. Despite the filename, Linux file mode stores a plaintext signing key.
3. Configure both HTTP and HTTPS to use the HTTP proxy at `127.0.0.1:4040`. Disable direct fallback for traffic you want to keep on that path. Other applications and protocols can use their own connections.
4. Load a page and inspect its certificate issuer. On Linux, the command below verifies a full HTTPS request with this CA. It tests the proxy path separately from browser trust and Rose attachment.

```sh
curl --noproxy "" --proxy http://127.0.0.1:4040 --cacert "$HOME/.local/share/static_proxy/certs/static-ca.crt" --head https://example.com/
```

STATIC sees plaintext, including credentials and cookies. Remove the CA from the browser's trusted authorities when you retire the installation. Keep the certificate and key together during upgrades. See [CA custody and browser coverage](../../docs/browser-surfaces.md).

## Control API

With the supplied configs, control listens on `http://127.0.0.1:4042`. All routes require exactly one `X-404-Control-Token` header. The token is created on first use in the account's local data directory unless `[control].token_path` is set. The server checks the loopback Host and port. If the request has an Origin it must match that authority.

Run these examples from the same Linux account as STATIC. The helper sends the token to curl over standard input. The first request is read-only. The next two change the selected profile and start a new session, respectively.

```sh
static_control() {
  printf 'X-404-Control-Token: %s\n' "$(cat "$HOME/.local/share/static_proxy/control-token")" | curl --noproxy '*' --fail-with-body --silent --show-error --header @- "$@"
}
static_control http://127.0.0.1:4042/profiles/active
static_control --json '{"profile":"chrome-windows"}' http://127.0.0.1:4042/profiles/select
static_control --request POST http://127.0.0.1:4042/profiles/rotate
```

| Method | Path | Result |
| --- | --- | --- |
| GET | `/status` | Process readiness and running mode |
| GET | `/ca/status` | Public certificate path, existence, and PEM |
| POST | `/ca/init` | Initialize missing CA material and return the public certificate |
| GET | `/profiles/catalog` | Available profiles and active selection |
| GET | `/profiles/active` | Current selection |
| POST | `/profiles/select` | Select a catalog key with `{"profile":"firefox-windows"}` |
| POST | `/profiles/rotate` | Rotate the STATIC session, returning HTTP 204 on success |
| POST | `/profiles/validate` | Return coherence warnings for a profile object supplied under `profile` |
| GET | `/telemetry/snapshot` | In-memory events, if enabled |
| POST | `/stop` | Request graceful shutdown |

Selection applies to the running process. Close old pages and workers before testing a new session. Restarting reads the config and CLI again. Use `--validate-local` to check the installed catalog and TLS plans offline. The API validation endpoint checks a supplied object for warnings.

## Transport and troubleshooting

- The browser connects to rustls. STATIC connects to the origin using btls and a separate trust bundle. A client-side `CertificateUnknown` alert indicates the client rejected the certificate. An `origin_tls` error occurs on the upstream connection.
- Strict transport policy is the default. `--tls-compatibility` permits a warned fallback on eligible GET and HEAD failures. Certificate and hostname verification still apply. Upgrades and HTTP/2 streams have their own connection handling.
- A proxy-generated 502 or 504 carries plain text. If a browser expected JavaScript, it may also report a MIME mismatch. Inspect the HTTP status and network error first.
- Per-flow telemetry defaults to off. Treat opt-in diagnostics and any retained events as private. Review [browser coverage](../../docs/browser-surfaces.md) before interpreting a fingerprint test or a failed page load.

## Development

Run `cargo test --locked --manifest-path src/STATIC_proxy/Cargo.toml --lib --bins` from the checkout root. The [runtime guide](assets/js/README.md) covers JavaScript builds, schemas, and tests. The [v3 notes](../../.REL_notes/RELEASE_v3.0.md) list compatibility changes.
