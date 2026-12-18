# 404

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0) ![Rust](https://img.shields.io/badge/rust-%23000000.svg?style=for-the-badge&logo=rust&logoColor=white) [![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/un-nf/404)

*404 acts as the middleman between you and those collecting your data.* [more...](https://404privacy.com)

## What 404 does

404 gives you two local tools for reducing the identifying details your browser and network stack expose. **STATIC** is a TLS-terminating proxy for applications you point at it. **Rose** runs on Linux and changes selected fields in outgoing packets. The WSL2 distro packages both. You can also run STATIC on its own.

**v3.0.0** Start with the [v3 release notes](.REL_notes/RELEASE_v3.0.md) for changes since v2.7.1, including the control API, migration, and dependency inventory. Keep your old installation until you verify the candidate.

## Choose a setup

| Where you run it | Start here |
| --- | --- |
| Windows with WSL2 | [Import Rose, verify it, and connect one browser](distro/README.md) |
| Existing v2.7.1 WSL installation | [Stage a separate upgrade and check rollback](docs/migration-v2.7.1.md) |
| Browser proxy only | [Run STATIC and trust its local CA](src/STATIC_proxy/README.md) |
| Native Linux | [Build from source](#build-from-source), then [attach Rose](src/ebpf/README.md) |
| Docker with a VPN | [Build the beta and check its guarded network path](docker/README.md) |

If you want Firefox on Windows to use both layers, run STATIC inside Rose. Trust that installation's public CA in Firefox and set its HTTP and HTTPS proxy to `127.0.0.1:4040`. You can leave the system proxy and routing settings alone. The browser sends requests to STATIC, which opens connections from inside the distro. Rose works on the attached Linux interface.

## Before you connect

STATIC can read the HTTPS traffic you send through it, including passwords, cookies, and response bodies. Use a separate browser profile and disposable accounts. Keep the signing key, control token, and diagnostic logs private. Remove the CA from your trust store when you retire the installation. See the [security policy](docs/SECURITY.md).

Use a matching browser profile. If you use a VPN, set `--timezone` to an IANA zone for the exit region and update it when you switch regions. The browser engine, installed fonts, and hardware can still be recognizable. The [coverage table](docs/browser-surfaces.md) explains which observations change and where native values remain visible.

STATIC and Rose rotate independently. Neither clears your cookies, signs you out, or hides traffic timing. An active proxy doesn't prove that Rose is attached. Verify the packet path with the settings-aware watch command in the guide for your platform.

## Build from source

These commands assume a Linux checkout at `$HOME/404`, Rust 1.89 or later with Cargo, a current Node.js toolchain with npm, and Debian packages providing Clang 19 and libbpf 1.3 or later. Use a kernel with TCX support for Rose. Run build commands as your regular user.

```bash
cd "$HOME/404"
sudo apt-get update
sudo apt-get install -y build-essential clang-19 llvm-19 libclang-19-dev libbpf-dev libelf-dev linux-libc-dev iproute2 pkg-config cmake ninja-build perl golang-go zlib1g-dev
npm ci --prefix src/STATIC_proxy/build
npm run build --prefix src/STATIC_proxy/build
export LIBCLANG_PATH="$(bash scripts/resolve-libclang-path.sh)"
CC=clang-19 CXX=clang++-19 cargo build --release --locked --manifest-path src/STATIC_proxy/Cargo.toml
make -C src/ebpf CLANG=clang-19
```

The last command builds Rose. For STATIC alone, you can stop after Cargo. Check the catalog offline, then start the proxy in the foreground.

```bash
./src/STATIC_proxy/target/release/static_proxy --config src/STATIC_proxy/config/static.linux.toml --validate-local
./src/STATIC_proxy/target/release/static_proxy --config src/STATIC_proxy/config/static.linux.toml --profile firefox-windows
```

Follow the [certificate instructions](src/STATIC_proxy/README.md#connect-a-browser) before sending HTTPS traffic. The supplied configs use port 4040 for the proxy and 4042 for the [authenticated control API](src/STATIC_proxy/README.md#control-api).

## Development and support

- [JavaScript runtime and tests](src/STATIC_proxy/assets/js/README.md)
- [Rose profile format](src/ebpf/profiles/README.md) and [population sources](src/ebpf/profiles/ATTRIBUTION.md)
- [Packaging and verification](distro/README.md#build-and-verify-the-archive)
- [Contributing](CONTRIBUTING.md), [manual](https://docs.404privacy.com/), and [Discord](https://discord.gg/X9QrVm6dqS)

Report security issues privately to support@404privacy.com. This software is provided without warranty.
