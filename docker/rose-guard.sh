#!/bin/sh
# Rose Docker egress guard. This file is sourced by rose-entrypoint.sh and
# deliberately has no top-level side effects.

guard_complete() {
  rules=$(nft list table inet rose_guard 2>/dev/null) || return 1
  printf '%s\n' "$rules" |
    grep -q 'chain output' || return 1
  printf '%s\n' "$rules" |
    grep -q 'chain forward' || return 1
  printf '%s\n' "$rules" |
    grep -q 'type filter hook output priority -20; policy accept;' || return 1
  printf '%s\n' "$rules" |
    grep -q 'type filter hook forward priority -20; policy accept;' || return 1
  [ "$(printf '%s\n' "$rules" |
    grep -c "oifname \"$TUN\".*drop.*comment \"ROSE-GUARD-TUN\"")" -eq 1 ] ||
    return 1
  [ "$(printf '%s\n' "$rules" |
    grep -c "oifname \"$BUMP_OUT\".*drop.*comment \"ROSE-GUARD-BUMP-OUT\"")" -eq 1 ] ||
    return 1
  [ "$(printf '%s\n' "$rules" |
    grep -c "oifname \"$BUMP_IN\".*drop.*comment \"ROSE-GUARD-BUMP-IN\"")" -eq 1 ] ||
    return 1
  [ "$(printf '%s\n' "$rules" |
    grep -c "iifname \"$BUMP_IN\" oifname \"$TUN\".*drop.*comment \"ROSE-GUARD-FORWARD\"")" -eq 1 ] ||
    return 1
}

ensure_egress_block() {
  guard_complete && return 0
  if nft list table inet rose_guard >/dev/null 2>&1; then
    nft -f - <<EOF
delete table inet rose_guard
add table inet rose_guard
add chain inet rose_guard output { type filter hook output priority -20; policy accept; }
add chain inet rose_guard forward { type filter hook forward priority -20; policy accept; }
add rule inet rose_guard output oifname "$TUN" counter drop comment "ROSE-GUARD-TUN"
add rule inet rose_guard output oifname "$BUMP_OUT" counter drop comment "ROSE-GUARD-BUMP-OUT"
add rule inet rose_guard output oifname "$BUMP_IN" counter drop comment "ROSE-GUARD-BUMP-IN"
add rule inet rose_guard forward iifname "$BUMP_IN" oifname "$TUN" counter drop comment "ROSE-GUARD-FORWARD"
EOF
  else
    nft -f - <<EOF
add table inet rose_guard
add chain inet rose_guard output { type filter hook output priority -20; policy accept; }
add chain inet rose_guard forward { type filter hook forward priority -20; policy accept; }
add rule inet rose_guard output oifname "$TUN" counter drop comment "ROSE-GUARD-TUN"
add rule inet rose_guard output oifname "$BUMP_OUT" counter drop comment "ROSE-GUARD-BUMP-OUT"
add rule inet rose_guard output oifname "$BUMP_IN" counter drop comment "ROSE-GUARD-BUMP-IN"
add rule inet rose_guard forward iifname "$BUMP_IN" oifname "$TUN" counter drop comment "ROSE-GUARD-FORWARD"
EOF
  fi
  guard_complete || return 1
  log "egress guard complete: tunnel/bump egress blocked until watch reads PROTECTED"
}
# The Docker TCX object alone sets bit 30 on local traffic after validating
# its generation. The mark never reaches the tunnel or the host build.
# Refresh in one nft transaction. Supervisor death expires the admission set.
renew_rose_lease() {
  old=""
  if nft list table inet rose_admission >/dev/null 2>&1; then
    nft list chain inet rose_admission forward | grep -q 'ROSE-ADMISSION-V1' || return 1
    old="delete table inet rose_admission"
  fi
  nft -f - <<EOF
$old
add table inet rose_admission
add set inet rose_admission live { type ifname; flags timeout; }
add element inet rose_admission live { "$TUN" timeout 12s }
add chain inet rose_admission output { type filter hook output priority -30; policy accept; }
add rule inet rose_admission output oifname "$TUN" counter drop
add rule inet rose_admission output oifname "$BUMP_IN" counter drop
add rule inet rose_admission output oifname "$BUMP_OUT" meta mark set meta mark & 0xbfffffff
add chain inet rose_admission forward { type filter hook forward priority -30; policy accept; }
add rule inet rose_admission forward iifname "$BUMP_IN" oifname @live meta mark & 0x40000000 == 0x40000000 meta mark set meta mark & 0xbfffffff counter accept comment "ROSE-ADMISSION-V1"
add rule inet rose_admission forward oifname "$TUN" counter drop
add rule inet rose_admission forward iifname "$BUMP_IN" counter drop
EOF
}
