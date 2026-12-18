# Staging a v2.7.1 WSL upgrade

Use PowerShell 7. Stop the old app and its writers first. Keep the old registration and its Windows data. Verify the archive's provenance independently. A matching archive hash alone does not authenticate the publisher.

Check WSL names with `wsl --list --verbose`. The example assumes an old registration named `404` and a free destination named `404-Rose`. Select your existing browser family with `-Profile` (firefox-windows, chrome-windows, or edge-windows). Staging never scans Windows app data. Leave external profiles and keys with the application that owns them.

```powershell
./scripts/migrate-v2.7.1.ps1 -DryRun
./scripts/migrate-v2.7.1.ps1 -DistroTarball "$HOME\Downloads\404-distro.tar.gz" -Profile firefox-windows
```

Dry run checks the registration and destination. Applying stages a new, inactive registration. The private transaction directory under `%LOCALAPPDATA%\404\migration-v2.7.1` holds the journal and the old Linux state archive. The archive may contain keys. Protect it as carefully as the original. Linked or ambiguous state can halt staging. Never clear an uncertainty latch to get past migration.

The Linux transfer covers `/var/lib/rose`, `/var/lib/static`, `/root/.local/share/static_proxy`, and `/opt/404/certs`. Boot enablement, old runtime TOML, and control tokens are excluded from activation. STATIC generates its own token on first start. When you supply a profile, use `--config /opt/404/config/migrated.toml`. Check custom settings against the new file-keystore template.

**Stop before switching traffic.** The script does not export keychain keys, install browser trust, or verify provider state. Check identities, custom profiles, key permissions, and CA continuity. Keep the previous CA until browser trust in its replacement has been verified. Inspect existing pins, filters, network settings, and containers with their owning tools. The migrator leaves them in place. No automatic cleanup or post-activation downgrade is supported.

## Rollback before activation

If staging fails, continue using the unchanged original. Read the journal before retrying. For a completed staging transaction, pass the full private transaction directory to `./scripts/migrate-v2.7.1.ps1 -RollbackFrom` with the same source and destination names. It checks the stored archive hash, original marker, destination transaction ID, and lack of automatic boot. The original remains the rollback copy. No browser or routing settings are switched by staging. Both registrations and their files remain available. If either copy has been modified since staging, preserve both and reconcile changes before activating either.
