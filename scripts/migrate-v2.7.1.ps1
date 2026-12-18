[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$DistroName = "404",
    [string]$TargetDistroName = "404-Rose",
    [string]$DistroTarball,
    [string]$InstallRoot = (Join-Path $env:LOCALAPPDATA "404\rose-wsl"),
    [string]$BackupRoot = (Join-Path $env:LOCALAPPDATA "404\migration-v2.7.1"),
    [ValidateSet("chrome-windows", "edge-windows", "firefox-windows")]
    [string]$Profile,
    [string]$RollbackFrom,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

foreach ($name in @($DistroName, $TargetDistroName)) {
    if ($name -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$') {
        throw "Unsupported WSL name: $name"
    }
}
if ($DistroName -eq $TargetDistroName) {
    throw "The destination must be a separate WSL registration."
}
if ($DistroTarball) {
    $DistroTarball = (Resolve-Path -LiteralPath $DistroTarball).Path
}
if (-not $RollbackFrom -and -not $DryRun -and (-not $DistroTarball -or -not (Test-Path -LiteralPath $DistroTarball -PathType Leaf))) {
    throw "Supply the verified v3 distro tarball before applying migration."
}
if ($WhatIfPreference) { $DryRun = $true }

$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$runRoot = Join-Path $BackupRoot ($stamp + "-" + [guid]::NewGuid().ToString("N"))
$null = New-Item -ItemType Directory -Path $runRoot -Force -WhatIf:$false
$acl = Get-Acl -LiteralPath $runRoot
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User,
                  [Security.Principal.SecurityIdentifier]::new('S-1-5-18'))) {
    $acl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'
    ))
}
Set-Acl -LiteralPath $runRoot -AclObject $acl -WhatIf:$false
$journal = Join-Path $runRoot "migration-journal.txt"
$stateArchive = Join-Path $runRoot "preserved-state.tar.gz"

function Add-Journal {
    param([string]$Message)
    $line = "{0} {1}" -f (Get-Date -Format o), $Message
    $stream = [IO.File]::Open($journal, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try {
        $data = [Text.Encoding]::UTF8.GetBytes($line + [Environment]::NewLine)
        $stream.Write($data, 0, $data.Length)
        $stream.Flush($true)
    } finally { $stream.Dispose() }
    Write-Host $line
}

function Invoke-WslChecked {
    param([string]$Description, [string[]]$Arguments)
    Add-Journal "START $Description"
    & wsl.exe @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw "$Description failed with exit code $LASTEXITCODE"
    }
    Add-Journal "OK $Description"
}

function Get-LinuxPath {
    param([string]$Distro, [string]$WindowsPath)
    $result = & wsl.exe -d $Distro -u root --exec wslpath -a ($WindowsPath.Replace('\', '/'))
    if ($LASTEXITCODE -ne 0 -or -not $result) {
        throw "Cannot translate the archive path inside $Distro."
    }
    return $result.Trim()
}

try {
    $raw = & wsl.exe --list --quiet
    if ($LASTEXITCODE -ne 0) { throw "Cannot enumerate WSL distributions." }
    $distros = @($raw | ForEach-Object { ($_ -replace [char]0, "").Trim() } | Where-Object { $_ })
    if ($RollbackFrom) {
        if ($DryRun) { throw "Use rollback separately from dry run." }
        $previous = Get-Item -LiteralPath $RollbackFrom -Force
        if ($previous.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Linked snapshot refused." }
        $record = Get-Content -LiteralPath (Join-Path $previous.FullName 'transaction.json') -Raw | ConvertFrom-Json
        if ($record.source -ne $DistroName -or $record.target -ne $TargetDistroName -or
            $record.id -cnotmatch '^[a-f0-9]{32}$' -or $distros -notcontains $DistroName -or $distros -notcontains $TargetDistroName) {
            throw "Rollback requires both original registrations and the matching transaction."
        }
        if ((Get-FileHash -LiteralPath (Join-Path $previous.FullName 'preserved-state.tar.gz')).Hash -ne $record.archive) {
            throw "Snapshot checksum mismatch. Both registrations retained."
        }
        Invoke-WslChecked "verify unchanged original marker for rollback" @(
            "-d", $DistroName, "-u", "root", "--exec", "test", "-f", "/opt/404/ttl_editor.o"
        )
        Invoke-WslChecked "verify inactive target ownership before rollback" @(
            "-d", $TargetDistroName, "-u", "root", "--exec", "env", "EXPECTED=$($record.id)", "sh", "-ec",
            'test ! -e /var/lib/rose/boot-enabled && test "$(cat /etc/404-migration-id)" = "$EXPECTED"'
        )
        Add-Journal "ROLLED BACK before activation. Use the untouched $DistroName registration. The inactive $TargetDistroName and both snapshots were retained. No routes or browser settings changed."
        return
    }
    if ($distros -contains $TargetDistroName -or (Test-Path -LiteralPath $InstallRoot)) {
        throw "Destination registration or install path already exists. Consult its earlier migration journal."
    }
    $hasLegacy = $distros -contains $DistroName
    if ($hasLegacy) {
        & wsl.exe -d $DistroName -u root --exec sh -c 'test -f /opt/404/ttl_editor.o && test ! -L /opt/404/ttl_editor.o && test ! -e /opt/404/rose/manager/rose_manager'
        if ($LASTEXITCODE -ne 0) {
            throw "Legacy markers are missing or mixed. Source was left in place."
        }
        Add-Journal "Legacy registration $DistroName identified. Its original filesystem and registration remain available for rollback."
    } else {
        Add-Journal "No legacy WSL registration named $DistroName."
    }

    if ($DryRun) {
        Add-Journal "DRY-RUN would preserve state and import a separate $TargetDistroName registration."
        Add-Content -LiteralPath (Join-Path $runRoot "dry-run-complete.txt") -Value $stamp
        return
    }

    Add-Journal "External application data stays in place. Only Rose and STATIC state in the selected WSL registration is staged."
    if ($Profile) { Add-Journal "Selected STATIC profile $Profile" }
    if ($hasLegacy) {
        $archiveInLegacy = Get-LinuxPath $DistroName $stateArchive
        $preserve = @'
set -eu
umask 077
awk '$5 ~ /^\/var\/lib\/(rose|static)(\/|$)/ { exit 1 }' /proc/self/mountinfo || {
  echo "Refusing a mounted legacy state directory" >&2
  exit 1
}
for ancestor in /var /var/lib /root /root/.local /root/.local/share /opt /opt/404; do
  test ! -L "$ancestor"
done
set --
for item in var/lib/rose var/lib/static root/.local/share/static_proxy opt/404/certs; do
  if [ -L "/$item" ]; then
    echo "Refusing a state directory symlink: /$item" >&2
    exit 1
  fi
  if [ -e "/$item" ]; then
    test -d "/$item"
    awk -v path="/$item" '$5 == path || index($5, path "/") == 1 { exit 1 }' /proc/self/mountinfo
    unsafe=$(find "/$item" -xdev \( ! -type d ! -type f -o -type f -links +1 -o -type f -size +67108864c \) -print -quit)
    if [ -n "$unsafe" ]; then
      echo "Refusing a symlink or special state file: $unsafe" >&2
      exit 1
    fi
    set -- "$@" "$item"
  fi
done
tar -czf "$MIGRATION_ARCHIVE" -C / -T /dev/null "$@"
tar -tzf "$MIGRATION_ARCHIVE" >/dev/null
'@
        Invoke-WslChecked "archive legacy Rose and STATIC state" @(
            "-d", $DistroName, "-u", "root", "--exec", "env", "MIGRATION_ARCHIVE=$archiveInLegacy", "sh", "-c", $preserve
        )
        if (-not (Test-Path -LiteralPath $stateArchive -PathType Leaf)) {
            throw "Preservation did not produce an archive."
        }
    }

    $id = [guid]::NewGuid().ToString("N")
    $hash = if ($hasLegacy) { (Get-FileHash -LiteralPath $stateArchive).Hash } else { "" }
    @{source=$DistroName;target=$TargetDistroName;id=$id;archive=$hash} | ConvertTo-Json |
        Set-Content -LiteralPath (Join-Path $runRoot "transaction.json") -Encoding UTF8
    Add-Journal "START create new installation directory for transaction $id"
    $null = New-Item -ItemType Directory -Path $InstallRoot
    Invoke-WslChecked "import new WSL2 registration $TargetDistroName" @(
        "--import", $TargetDistroName, $InstallRoot, $DistroTarball, "--version", "2"
    )
    Invoke-WslChecked "check replacement payload before restoration" @(
        "-d", $TargetDistroName, "-u", "root", "--exec", "sh", "-c",
        'test -x /opt/404/rose/manager/rose_manager && test ! -e /opt/404/ttl_editor.o && test ! -e /var/lib/rose/boot-enabled'
    )
    Invoke-WslChecked "mark inactive migration target" @(
        "-d", $TargetDistroName, "-u", "root", "--exec", "env", "TXID=$id", "sh", "-ec",
        'umask 077; set -C; echo "$TXID" > /etc/404-migration-id; sync -f /etc'
    )
    if ($hasLegacy) {
        $archiveInTarget = Get-LinuxPath $TargetDistroName $stateArchive
        $restore = @'
set -eu
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
test "$(sha256sum "$MIGRATION_ARCHIVE" | cut -d" " -f1)" = "$ARCHIVE_HASH"
tar -xzpf "$MIGRATION_ARCHIVE" -C "$work"
for item in var/lib/rose var/lib/static root/.local/share/static_proxy opt/404/certs; do
  source="$work/$item"
  if [ -d "$source" ]; then
    unsafe=$(find "$source" ! -type d ! -type f -print -quit)
    test -z "$unsafe"
    install -d -m 0700 "/$item"
    for file in "$source"/* "$source"/.[!.]* "$source"/..?*; do
      [ -e "$file" ] || continue
      case "$item/${file##*/}" in
        var/lib/rose/boot-enabled|root/.local/share/static_proxy/control-token|var/lib/static/control-token|var/lib/static/static.toml|var/lib/static/static.runtime.toml)
          continue ;;
      esac
      destination="/$item/${file##*/}"
      test ! -e "$destination" && test ! -L "$destination" || exit 1
      cp -a -- "$file" "/$item/"
      if [ -f "$file" ]; then
        test "$(sha256sum < "$file")" = "$(sha256sum < "$destination")"
      fi
    done
    sync -f "/$item"
  fi
done
'@
        Invoke-WslChecked "restore preserved state to the inactive v3 registration" @(
            "-d", $TargetDistroName, "-u", "root", "--exec", "env", "ARCHIVE_HASH=$($hash.ToLowerInvariant())", "MIGRATION_ARCHIVE=$archiveInTarget", "sh", "-c", $restore
        )
    }

    if ($Profile) {
        Invoke-WslChecked "translate selected profile into separate v3 file-keystore config" @(
            "-d", $TargetDistroName, "-u", "root", "--exec", "env", "PROFILE=$Profile", "sh", "-ec",
            'umask 077; set -C; cd /opt/404/config; sed "s/^default_profile = .*/default_profile = \"$PROFILE\"/" static.example.toml > migrated.toml; grep -Fqx "default_profile = \"$PROFILE\"" migrated.toml; sync -f .'
        )
    }
    Add-Journal "PENDING: $TargetDistroName is staged. Verify first start before activating future boots. Legacy registrations, Windows app data, containers and volumes were retained."
    Add-Content -LiteralPath (Join-Path $runRoot "migration-pending-verification.txt") -Value $stamp
} catch {
    Add-Journal "FAILED: $($_.Exception.Message) Inspect the recorded phase before retrying. The source was retained."
    throw
}
