# Rose Docker image (VPN phase V4, 2026-12-09; STATIC slot
# added 2026-12-10): the Docker download chassis of the 404
# engine, one custom image carrying both halves.
#
# This image is NOT the WSL distro and does not replace it.
# It is a thin, pinned image (Debian slim, only the packages
# justified below, no bpftool, no wg) that compose runs
# TWICE in one shared namespace: once as the rose service
# (the default entrypoint; shaping, with exactly
# SYS_ADMIN + NET_ADMIN) and once as the static service
# (docker/static-entrypoint.sh; the browser-layer proxy,
# with no added capabilities at all). A Gluetun container
# owns the VPN tunnel and DNS in the namespace both join
# (network_mode: service:gluetun). Client containers join
# the same namespace the same way, inherit the tunnel and
# the shaping, and reach STATIC at 127.0.0.1:4040. See
# docker/README.md for the chassis design and
# docker/examples/ for runnable stacks.
#
# Base: the same pinned Debian slim as the distro image
# (distro/Dockerfile.build), same tag AND same manifest digest,
# for the same reason: reproduce or refuse. One base pin across
# the engine's chassis; a base bump is a deliberate act done in
# both Dockerfiles together.
FROM debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# Runtime packages, each justified, and each delta against the
# distro image's list justified the same way:
#   iproute2  - `ip`: the entrypoint's bump wiring (veth pair,
#               policy rule, route replacement) and the
#               manager's interface work.
#   libbpf1   - rose_manager's load/attach library (apt pulls
#               libelf1t64, zlib1g, libzstd1 with it). bpftool
#               is BANNED from every Rose runtime image
#               (decision of 2026-12-07) and is absent here.
#   nftables  - `nft`: the chassis glue's firewall interop.
#               Gluetun programs the shared namespace's filter
#               table through the nftables API, and Rose's two
#               bump accept rules must be written into that
#               same ruleset. (The iptables binary cannot be
#               used for this: it reads the legacy tables,
#               which are empty in a Gluetun namespace.) Not in
#               the distro image, which owns its whole
#               namespace and needs no foreign-ruleset interop.
#   curl +    - the manager's HTTP transport (its exit-probe
#   ca-certificates
#               code paths), kept so every manager verb an
#               operator runs inside this container behaves
#               exactly as it does in the distro.
# Deliberately absent, against the distro's list:
#   wireguard-tools - in this chassis GLUETUN owns the tunnel.
#               Nothing here may drive a second one. The
#               manager's vpn-* verbs are not part of this
#               chassis; without a wg binary they refuse
#               legibly instead of fighting Gluetun for the
#               namespace.
#   procps    - its only Rose consumer is rose_cohere.sh's
#               sysctl writes, and the chassis entrypoint does
#               not run cohere (the routing tables in this
#               namespace are Gluetun's; see the entrypoint
#               header). The one sysctl the glue itself needs
#               is written through its private proc mount.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl iproute2 libbpf1 nftables \
 && rm -rf /var/lib/apt/lists/*

# The payload: staged by docker/stage.sh from the src/ebpf
# build outputs, file for file the same payload the distro
# image carries, at the same /opt/404/rose layout the tools'
# relative-path assumptions expect.
COPY context/artifacts/rose/ /opt/404/rose/
COPY context/artifacts/static /opt/404/static
COPY context/artifacts/static.sha256 /opt/404/static.sha256
COPY context/artifacts/profiles/ /opt/404/profiles/
COPY context/artifacts/config/ /opt/404/config/
COPY rose-entrypoint.sh /opt/404/rose-entrypoint.sh
COPY rose-guard.sh /opt/404/rose-guard.sh
COPY rose-healthcheck.sh /opt/404/rose-healthcheck.sh
COPY static-entrypoint.sh /opt/404/static-entrypoint.sh

# /var/lib/rose is the manager's runtime home in this
# container too (state, journal, identity secret, epoch
# counter, generated bundles). Ship it as a named volume in
# compose so the install's identity survives container
# recreation; the directory itself is 0700, as in the distro.
# /var/lib/static is the static service's runtime home (its
# generated CA and key, control token, runtime config),
# likewise a named volume in compose so the CA a client
# trusted survives recreation; also 0700. No runtime state
# of either kind is baked into the image.
RUN chmod 0755 /opt/404/rose-entrypoint.sh /opt/404/rose-guard.sh /opt/404/rose-healthcheck.sh /opt/404/static-entrypoint.sh \
      /opt/404/static \
      /opt/404/rose/manager/rose_manager /opt/404/rose/tools/rose_gen \
      /opt/404/rose/tools/rose_cohere.sh /opt/404/rose/tools/rose_rotate.sh \
 && mkdir -p /var/lib/rose /var/lib/static \
 && chmod 0700 /var/lib/rose /var/lib/static

ENTRYPOINT ["/bin/sh", "/opt/404/rose-entrypoint.sh"]