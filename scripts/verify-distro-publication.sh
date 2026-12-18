#!/bin/sh
set -eu

usage() {
  cat <<'EOF'
Usage: ./scripts/verify-distro-publication.sh --base-url URL --version TAG --public-key FILE

Checks that:
  - URL/distro/manifest.json is reachable
  - URL/distro/manifest.json.sig is reachable
  - the detached signature verifies with the pinned public key
  - the stable manifest points at /distro/TAG/404-distro.tar.gz
  - the versioned tarball is reachable
  - the signed manifest points at and authenticates a versioned SBOM
  - the versioned SBOM is reachable

Example:
  ./scripts/verify-distro-publication.sh \
    --base-url https://updates.404privacy.com \
    --version v1.2.3
EOF
}

BASE_URL=""
EXPECTED_VERSION=""
PUBLIC_KEY=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --base-url)
      BASE_URL="$2"
      shift 2
      ;;
    --version)
      EXPECTED_VERSION="$2"
      shift 2
      ;;
    --public-key)
      PUBLIC_KEY="$2"
      shift 2
      ;;
    --help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

[ -n "$BASE_URL" ] || {
  echo "--base-url is required" >&2
  exit 1
}

[ -n "$EXPECTED_VERSION" ] || {
  echo "--version is required" >&2
  exit 1
}

[ -f "$PUBLIC_KEY" ] || {
  echo "--public-key must name the trusted distro manifest public key" >&2
  exit 1
}

command -v curl >/dev/null 2>&1 || {
  echo "curl is required" >&2
  exit 1
}

command -v node >/dev/null 2>&1 || {
  echo "node is required" >&2
  exit 1
}
trimmed_base_url=${BASE_URL%/}
manifest_url="$trimmed_base_url/distro/manifest.json"
signature_url="$trimmed_base_url/distro/manifest.json.sig"

tmp_manifest=$(mktemp)
tmp_signature=$(mktemp)
tmp_artifact=$(mktemp)
cleanup() {
  rm -f "$tmp_manifest" "$tmp_signature" "$tmp_artifact"
  [ -z "${tmp_sbom:-}" ] || rm -f "$tmp_sbom"
}
trap cleanup EXIT INT TERM

curl --fail --silent --show-error --location "$manifest_url" --output "$tmp_manifest"
curl --fail --silent --show-error --location "$signature_url" --output "$tmp_signature"
PUBLIC_KEY="$PUBLIC_KEY" \
MANIFEST_PATH="$tmp_manifest" \
SIGNATURE_PATH="$tmp_signature" \
node <<'EOF'
const { verify } = require('node:crypto');
const fs = require('node:fs');

const publicKey = fs.readFileSync(process.env.PUBLIC_KEY, 'utf8');
const manifest = fs.readFileSync(process.env.MANIFEST_PATH);
const signature = Buffer.from(
  fs.readFileSync(process.env.SIGNATURE_PATH, 'utf8').trim(),
  'base64',
);
if (!signature.length || !verify(null, manifest, publicKey, signature)) {
  throw new Error('stable distro manifest signature verification failed');
}
EOF

EXPECTED_VERSION="$EXPECTED_VERSION" \
MANIFEST_PATH="$tmp_manifest" \
BASE_URL="$trimmed_base_url" \
node <<'EOF'
const fs = require('node:fs');

const manifestPath = process.env.MANIFEST_PATH;
const expectedVersion = process.env.EXPECTED_VERSION;
const baseUrl = process.env.BASE_URL;

if (!manifestPath || !expectedVersion || !baseUrl) {
  throw new Error('MANIFEST_PATH, EXPECTED_VERSION, and BASE_URL are required');
}

const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
const expectedArtifactPath = `/distro/${expectedVersion}/404-distro.tar.gz`;
const expectedSbomPath = `/distro/${expectedVersion}/404-distro.sbom.spdx.json`;

if (manifest.version !== expectedVersion) {
  throw new Error(`stable manifest version mismatch: expected ${expectedVersion}, got ${manifest.version}`);
}

if (manifest.artifact_path !== expectedArtifactPath) {
  throw new Error(
    `stable manifest artifact_path mismatch: expected ${expectedArtifactPath}, got ${manifest.artifact_path}`,
  );
}

if (manifest.sbom_path !== expectedSbomPath) {
  throw new Error(
    `stable manifest sbom_path mismatch: expected ${expectedSbomPath}, got ${manifest.sbom_path}`,
  );
}
if (!/^[0-9a-f]{64}$/.test(manifest.sbom_sha256 || "")) {
  throw new Error("stable manifest sbom_sha256 is missing or invalid");
}

const tarballUrl = `${baseUrl}${manifest.artifact_path}`;
process.stdout.write(`${tarballUrl}\n`);
EOF

tarball_url=$(EXPECTED_VERSION="$EXPECTED_VERSION" MANIFEST_PATH="$tmp_manifest" BASE_URL="$trimmed_base_url" node <<'EOF'
const fs = require('node:fs');

const manifest = JSON.parse(fs.readFileSync(process.env.MANIFEST_PATH, 'utf8'));
process.stdout.write(`${process.env.BASE_URL}${manifest.artifact_path}`);
EOF
)

curl --fail --silent --show-error --location \
  --output "$tmp_artifact" "$tarball_url"
EXPECTED_ARTIFACT_SHA=$(node -e 'const fs=require("fs"); const m=JSON.parse(fs.readFileSync(process.argv[1],"utf8")); process.stdout.write(m.sha256)' "$tmp_manifest")
[ -n "$EXPECTED_ARTIFACT_SHA" ] || {
  echo "stable manifest is missing the artifact sha256" >&2
  exit 1
}
ACTUAL_ARTIFACT_SHA=$(sha256sum "$tmp_artifact" | cut -d' ' -f1)
[ "$ACTUAL_ARTIFACT_SHA" = "$EXPECTED_ARTIFACT_SHA" ] || {
  echo "published distro artifact hash mismatch" >&2
  exit 1
}

sbom_url=$(BASE_URL="$trimmed_base_url" node -e 'const fs=require("fs"); const m=JSON.parse(fs.readFileSync(process.argv[1],"utf8")); process.stdout.write(process.env.BASE_URL + m.sbom_path)' "$tmp_manifest")
tmp_sbom=$(mktemp)
curl --fail --silent --show-error --location "$sbom_url" --output "$tmp_sbom"
EXPECTED_SBOM_SHA=$(node -e 'const fs=require("fs"); const m=JSON.parse(fs.readFileSync(process.argv[1],"utf8")); process.stdout.write(m.sbom_sha256)' "$tmp_manifest")
ACTUAL_SBOM_SHA=$(sha256sum "$tmp_sbom" | cut -d' ' -f1)
rm -f "$tmp_sbom"
[ "$ACTUAL_SBOM_SHA" = "$EXPECTED_SBOM_SHA" ] || {
  echo "published SBOM hash mismatch" >&2
  exit 1
}

echo "Verified stable distro manifest: $manifest_url"
echo "Verified stable distro signature: $signature_url"
echo "Verified versioned tarball: $tarball_url"
echo "Verified signed-manifest SBOM: $sbom_url"