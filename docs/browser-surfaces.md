# STATIC browser coverage

This is a candidate for local testing. Set the browser's HTTP and HTTPS proxy to STATIC. Only requests that go through that proxy reach its rules. STATIC terminates TLS and sees plaintext, including cookies, passwords, and response bodies. The local account, proxy executable, CA key, and software that can read its memory or logs are trusted. Use an isolated browser profile and remove its CA trust when finished. Avoid logging request contents.

## Setup and rotation

Choose the profile matching the browser family. Use the VPN provider's exit city to choose an IANA timezone. For example, with a Paris exit in the packaged distro, run

```sh
/opt/404/static --config /opt/404/config/static.example.toml --profile chrome-windows --timezone Europe/Paris
```

Use `firefox-windows` with Firefox, `chrome-windows` with Chrome, and `edge-windows` with Edge. Brave has no dedicated profile. The Chrome profile is the closest family match, but websites can still recognize Brave. STATIC cannot replace a browser engine or the browser's own privacy settings.

STATIC warns at most once per session when a document request's incoming User-Agent clearly conflicts with the configured browser family. The warning is advisory. Other applications using the same proxy can trigger it. A missing warning does not establish a match. HTTP/2 forwarding failures report a coarse cause when available. A stream error alone cannot identify which page failed.

For a persistent choice, add `timezone = "Europe/Paris"` under `[pipeline]` in your private copy of the config. The command line takes precedence. An omitted zone preserves the browser default. There is no IP lookup or OS timezone change. After an exit change, update that choice and restart STATIC. An IP address alone cannot reliably identify an exit city.

Restart STATIC or request a new session from its Linux loopback control endpoint.

```sh
printf 'X-404-Control-Token: %s\n' "$(cat "$HOME/.local/share/static_proxy/control-token")" | curl --noproxy '*' --fail --request POST --header @- http://127.0.0.1:4042/profiles/rotate
```

Close old pages and workers when switching. Existing connections, previously injected documents, service workers, cookies, caches, logins, and browser storage can span sessions. Rose rotates independently.

| Surface | Mechanism | Limits |
|---|---|---|
| HTML fragments and navigation | STATIC uses Fetch Metadata to distinguish pages and frames from data. The shipped profiles preserve the application’s Accept header on identified Fetch and XMLHttpRequest calls. Raw HTML responses vary by request context so a cached fragment cannot stand in for a page in a compliant HTTP cache. | When Fetch Metadata is absent, STATIC uses request hints such as vendor media types and X-Requested-With. An unmarked HTML request can still look like a page. HTML inserted later by an application gets no separate runtime. |
| Child frames | STATIC skips parent-driven frame setup when an enforcing response header or HTML meta policy requires Trusted Types or prohibits string evaluation through `script-src` or its `default-src` fallback. Report-only headers do not disable setup. | Inherited blank and inline frames may retain native values. Separately fetched documents need their own runtime. Dynamically added policies and policies specific to a child can still block setup. |
| HTML script policy | STATIC inserts a same-origin runtime tag in eligible HTML. It preserves script source lists containing `'unsafe-inline'` because adding a nonce can disable the page's own scripts. | A site's policy can still block the runtime. An injected tag alone does not prove JavaScript protection. STATIC leaves meta policies containing an ampersand unchanged, including HTML character references. It cannot infer a nonce from those policies. |
| HTTP and navigator | Family rules and a shared materialized profile for eligible documents and worker scripts | Worker injection requires Fetch Metadata. In an isolated HTTP check, a worker without these headers disclosed the native zone, UA, and CPU count. Cached, blob, cross-origin, opaque, and already-running contexts can also escape injection. Browser engine, feature, and OS differences remain visible. |
| TLS and HTTP/2 | Require a configured plan by default. WebSocket upgrades use the same upstream client policy. Automatic library retries are off. | A plan is a configuration contract. Exact wire equivalence to a browser needs independent captures. Explicit `--tls-compatibility` allows a warned fallback on eligible transport errors. It can change the observed handshake. |
| Canvas | Origin and profile scoped readback changes on covered 2D paths | Readback can still be compared with other rendering paths. Resistance to recovery is unproven. |
| WebGL | Native capability reporting with scoped changes to supported RGBA byte readbacks | Other formats, packing modes, GPU computation, and hardware identity remain observable. |
| Audio | Scoped offline and analyser observations | Live playback, audio worklets, and unsupported APIs can reveal native characteristics. Covered readbacks preserve exact silence. Audio integrity across devices is unverified. |
| Fonts | Select a whole Windows reference bundle. Filter covered font queries against it. | No fonts are installed by the proxy. CSS layout, local font loading, missing fonts, fallback glyphs, and metrics can distinguish installations. |
| Timezone | Configured IANA zone in covered Date, Intl, and Temporal.Now.timeZoneId observations | No provider detection. Explicit zones keep their meaning. Other realms, native parsing, and historical timezone behavior can differ. |
| Screen, storage, media, and network | Best-effort JavaScript API overrides where installed | Physical resources, display layout, network behavior, and independently observable device capabilities remain visible. |

An observation that changes after rotation does not establish anonymity, membership in a common population, or cross-session unlinkability. BrowserLeaks can help inventory APIs. Use a controlled two-session exposure check to compare the same page, a worker, another origin, and a fresh session.

## Local validation and CA custody

Run `/opt/404/static --config /opt/404/config/static.example.toml --validate-local` to opt into a one-time offline catalog check. It builds the configured TLS and HTTP/2 plans without opening a listener, contacting a website, reading browser history, or using the signing key. There is no scheduled collection or recurring prompt. A successful check establishes configuration compatibility. It cannot tell you how common your browser is or whether two sessions can be linked.

New configurations disable per-flow telemetry. The legacy `stdout` and `json` settings explicitly enable local diagnostics and an in-memory history accessible through the authenticated control plane. These can expose destinations. Operational warnings may also identify connection details. Treat debug logs as sensitive.

STATIC terminates browser TLS with rustls. Its upstream transport uses BoringSSL through btls, Hyper for HTTP/1.1 upgrades, and a separate HTTP/2 client. Trust verification covers the certificate chain and hostname. The upstream trust bundle is independent of browser trust. Compatibility mode does not disable verification. A private origin trusted only by your OS can therefore fail. The proxy does not transparently follow redirects or retry a failed write.

Trust only your own public root in the browser profiles that need it. A process with the signing key can impersonate sites to those profiles. New roots have a ten-year validity period, cannot sign subordinate CAs, and issue 30-day server certificates. Keep an inventory of the fingerprint and expiry. Plan renewal before expiry. Verify a replacement in a test profile before switching traffic or removing the old root. If the signing key may have escaped, stop interception and remove trust in the affected root from every client.

On Windows, keychain mode protects the key with user-scoped DPAPI. On macOS it uses Keychain. File mode stores a plaintext secret and requires strict access control. Do not share it across machines or user accounts. Back up the encrypted volume or use an equivalent protected backup. A missing half or mismatched key blocks startup. Restore the matching pair and check the selected store. A public status response proves only that the certificate was readable. It does not test possession of the private key.
