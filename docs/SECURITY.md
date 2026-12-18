# Security Policy

## Reporting Security Issues

**Do not open public issues for security vulnerabilities.**

If you discover a security issue in 404, email us directly:

**support@404privacy.com**

Include:
- Description of the vulnerability
- Steps to reproduce
- Impact assessment (what can an attacker do?)
- Affected versions/components
- Any proof-of-concept code (if applicable)

We'll respond within 72 hours. If the issue is valid, we'll work with you on disclosure timing and credit.

## Scope

Security issues we care about:

### Critical
- Exposure or misuse of the STATIC CA signing key
- CSP breakage or XSS pathway openings
- Plaintext credential exposure beyond intended localhost MITM scope
- Remote code execution
- Privilege escalation
- Authentication bypass in proxy configuration
- Memory corruption that leads to code execution

### High Priority
- Header injection vulnerabilities
- CSP bypass that weakens site security
- JavaScript injection outside intended spoofing scope
- Profile data leakage between sessions
- Cryptographic implementation flaws

### Medium Priority
- Information disclosure (fingerprint config, metadata)
- Denial of service (local only)
- Logic errors in fingerprint spoofing that break anonymity
- Session handling bugs

### Out of Scope
- Issues requiring physical access to the user's machine
- Social engineering attacks
- Issues confined to third-party software. Report these to its maintainers and notify us privately if a shipped 404 build is affected.
- Browser bugs unrelated to 404's modifications
- Theoretical attacks without proof of concept

## What you trust

STATIC terminates HTTPS locally. It can see request and response bodies, credentials, cookies, and session tokens. Anyone who obtains the CA signing key can impersonate websites to clients that trust it. Use a dedicated browser profile, test accounts, and a protected OS account. Import only the public certificate and remove trust when retiring the installation.

New configurations disable per-flow logging and retention. Debug logs, telemetry snapshots, migration archives, and browser network exports can contain private data. Redact them before reporting a problem. Keep the control token private. The [control API](../src/STATIC_proxy/README.md#control-api) requires loopback and authentication even for status.

Rose runs privileged operations that can change packet handling, sysctls, and routes. Inspect existing attachments before activation. Verify the carrying interface after network changes. Preserve the identity file and journal when recovering from an uncertain operation. The [Docker beta](../docker/README.md) grants Rose SYS_ADMIN and NET_ADMIN. Only trusted services should share its network namespace.

See [CA custody](browser-surfaces.md#local-validation-and-ca-custody) for renewal and incident response and the [migration guide](migration-v2.7.1.md) for rollback boundaries.

## Development Security

If you're contributing to 404:

- Sign your commits (GPG)
- Never commit secrets, test credentials, or CA certificates
- Test changes in isolated environments
- Document security implications of new features
- Run static analysis and linters
- Review dependencies for known vulnerabilities

## Disclosure Policy

We follow coordinated disclosure:

1. You report the issue privately
2. We acknowledge and validate
3. We develop and test a fix
4. We agree on disclosure timeline (typically 90 days max)
5. We release the patch
6. We publish a security advisory
7. You get credit (if desired)

If you need to disclose publicly before we've patched, give us at least 7 days notice.

## Contact

**Email:** support@404privacy.com

**PGP:** (not yet available)

**Response time:** 72 hours for initial acknowledgment

Do not use Discord, GitHub issues, or social media for security reports.

## Build and dependency checks

Rose accepts Clang 18 or 19 and defaults to `clang-18`. The Makefile checks for libbpf 1.3 or later. A Clang 22 object hit the Linux 6.18 verifier limit at 1,000,001 instructions. Use `scripts/verify-bpf-load.sh` on an isolated privileged host to check the target kernel. Loading alone does not verify attachment or routing.

The distro workflow uses `scripts/generate-sbom.py` to produce SPDX 2.3 JSON from Cargo.lock and named artifact hashes. The signed manifest includes the SBOM hash and path. Verify the signature with an independently trusted key before trusting the hashes. Review Node and OS dependencies separately. `SOURCE_DATE_EPOCH` supplies a fixed timestamp. `scripts/check-reproducible.sh` compares two clean Rose builds.
