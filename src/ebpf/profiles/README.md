# Rose profiles and the generator

`rose_gen` compiles one Rose profile JSON into three outputs that must never disagree:

| output | consumer |
|---|---|
| `<prefix>.bundle.bin` | the rose_bundle written to the BPF map by the manager |
| `<prefix>.settings` | the coherence applier: sysctls, sockops parameters, route MSS clamps |
| `<prefix>.expected` | the test oracles: expected JA4T and p0f ittl prefix for the profile |

## Profile schema

```jsonc
{
  "profile_id": 101,              // required, >= 1
  "revision": 1,                  // required, >= 1, monotonic per profile
  "name": "linux-desktop",
  "network": { "ttl_v4": 64, "hop_limit_v6": 64 },
  "tcp": {
    "window": 64240,              // SYN window (wire section)
    "mss_v4": 1460, "mss_v6": 1440,
    "wscale": 7,
    "options": ["mss", "sack", "ts", "nop", "ws"]   // ordered SYN layout
  },
  "stack": {                      // stack section: what the host does
    "timestamps": 1, "window_scaling": 1, "sack": 1, "ecn": 0,
    "default_ttl": 64,            // 0/absent = unset
    "rwnd_init": 64240,           // sockops initial receive window
    "window_clamp": 0,            // sockops TCP_WINDOW_CLAMP, 0 = unset
    "route_advmss_v4": 1460, "route_advmss_v6": 1440
  },
  "policies": {
    "df_ipid": "keep",            // or "df_set_ipid_zero" (atomic pair)
    "ts": "keep",                 // or "offset" with "ts_offset": <s32>
    "ts_offset": 0
  },
  "sample": { "population": "linux-desktop-syn", "seed": 7 }
}
```

## How Rose checks a profile

The wire section and the stack section describe the same connection from two sides. `rose_gen` rejects the profile (exit 2, no outputs written) when they disagree:

- `stack.rwnd_init`, when set, must equal `tcp.window`: the SYN must not advertise a window the stack does not use as its initial receive window.
- The template's option set must match the stack's feature switches: `ws` in the layout iff `window_scaling` is 1, `ts` iff `timestamps` is 1, `sack` iff `sack` is 1. A template that strips what the stack negotiated, or offers what the stack refuses, is a one-packet chimera.
- `stack.route_advmss_*`, when set, must equal `tcp.mss_*`: the route clamp is what makes the advertised MSS real rather than cosmetic.
- `stack.default_ttl`, when set, must equal `network.ttl_v4`: packets the rewriter passes (fragments, unsupported headers) leave with the stack's TTL; rewritten packets leave with the bundle's; the two must be the same value.
- `policies.ts = "offset"` requires a `ts` option in the layout and a nonzero `ts_offset`.

Range rules mirror the manager's validation (TTL 255 refused, window 0 refused, wscale <= 14, MSS 1..1460), so a profile the generator accepts is not refused by the manager for a reason the generator could have caught.

## Content digest

`profile_digest` in the bundle is the truncated SHA-256 of a canonical serialization of the *effective* profile (post-sampling): every field that lands in the bundle or the settings, in fixed order. It is computed from content, never from a caller seed string. The full SHA-256 is recorded in the settings file as `meta.content_digest_sha256`, and the manager's readback acknowledgement compares the map's digest against the bundle file's, which is this value.

## Population sampling

A `sample` block selects a whole SYN shape from `populations.json`, weighted by observed counts. The window, option layout, MSS, and window scale are sampled together. Explicit fields override sampled values. See [Attribution](ATTRIBUTION.md) for the source data.

## Atomic DF + IP-ID

`policies.df_ipid` is a single enum because the pair is atomic: there is no profile that sets DF without the IP-ID rule or the reverse. The bundle carries the pair as two policy fields and the manager requires them to agree; the kernel handles both in one branch. See `rose_abi.h` for the policy values.

## Fixture and installation seeds

Use a fixed `sample.seed` only for repeatable test fixtures. Every installation using the same fixed seed and population would draw the same shape.

With `rose_gen --identity-secret FILE [--epoch N]`, the sampler reads the first eight bytes of `SHA-256(secret || "rose-seed-v1" || be32(profile_id) || be64(epoch))` as a big-endian integer.

The manager tracks the epoch independently of the profile revision. `rose_rotate.sh` reads the recorded epoch and requests the next one. The same profile can draw a different shape without a revision change. Sampled values can repeat.

With an identity secret, one-shot generation defaults to the profile revision if `--epoch` is omitted. An explicit `sample.seed` is ignored in identity mode. For offset mode, the generator can draw a timestamp offset from the seeded stream when the profile omits it. An explicit `ts_offset` takes precedence.

## Identity secret provisioning

Generate a separate random secret per installation. Packaged init provisions one automatically. For manual provisioning use a cryptographically secure generator and a private directory. Keep the file owner-only, mode 0600 or 0400, and back it up securely. Never embed it in an image or commit it to source control.

Exactly 32 bytes count as a binary key, including any trailing LF or CRLF. For longer files one trailing LF or CRLF is stripped. The remaining key must contain at least 32 bytes. Preserve the original bytes across upgrades.

## Sampled shapes and mss_v6

Sampled shapes carry mss_v4 only: the population file records IPv4 observations. mss_v6 comes from the profile's explicit tcp.mss_v6 or from the standard default, mss_v4 - 20 (the IPv6 header is 20 bytes larger). This is intentional, not a gap: v6 follows the v4 observation by the fixed header delta unless a profile overrides it.
