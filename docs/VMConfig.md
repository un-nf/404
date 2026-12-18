# Testing Rose in a Linux VM

Use a disposable guest with TCX support and a mounted BPF filesystem. Follow the [native Linux instructions](../src/ebpf/README.md) in the guest. Check which guest interface carries the default route and run the settings-aware watch command there.

This procedure covers clients running inside the guest. The host manager has no per-device gateway controls. Changing a host's default route or enabling forwarding in the guest would require separate routing, firewall, and ownership checks. A successful guest watch result only describes the checked path.

For a Windows browser, follow the [WSL2 setup](../distro/README.md) to connect through STATIC. For a dedicated VPN namespace, review the [Docker beta](../docker/README.md).
