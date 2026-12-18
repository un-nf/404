#!/usr/bin/env python3
"""Generate a deterministic SPDX 2.3 JSON SBOM.

Inputs are read, never fetched: the Cargo.lock package set and
any artifact files named on the command line (hashed). The
creation time comes from SOURCE_DATE_EPOCH (default 0) so two
runs over the same inputs produce byte-identical output. Signing is a release step, not this script's job:
the SBOM is an input to the signed manifest, and this script
claims no signature it did not make.

Usage: generate-sbom.py [--cargo-lock PATH] [--name NAME]
                         [--output PATH] [ARTIFACT...]
"""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import sys
import tomllib


def parse_cargo_lock(path):
    with pathlib.Path(path).open("rb") as lock:
        packages = tomllib.load(lock)["package"]
    if not packages:
        raise ValueError(f"{path} contains no Cargo packages")
    return sorted(packages, key=lambda p: (p["name"], p["version"]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cargo-lock", default="src/STATIC_proxy/Cargo.lock")
    ap.add_argument("--name", default="404")
    ap.add_argument("--output", default="-")
    ap.add_argument("artifacts", nargs="*")
    args = ap.parse_args()

    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0") or "0")
    created = datetime.datetime.fromtimestamp(
        epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    packages = []
    for i, pkg in enumerate(parse_cargo_lock(args.cargo_lock)):
        entry = {
            "SPDXID": f"SPDXRef-Package-cargo-{i}",
            "name": pkg["name"],
            "versionInfo": pkg["version"],
            "downloadLocation": pkg.get("source", "NOASSERTION"),
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
        }
        if pkg.get("checksum"):
            entry["checksums"] = [{
                "algorithm": "SHA256",
                "checksumValue": pkg["checksum"],
            }]
        packages.append(entry)

    files = []
    for i, artifact in enumerate(sorted(args.artifacts)):
        data = pathlib.Path(artifact).read_bytes()
        files.append({
            "SPDXID": f"SPDXRef-File-{i}",
            "fileName": artifact,
            "checksums": [{
                "algorithm": "SHA256",
                "checksumValue": hashlib.sha256(data).hexdigest(),
            }],
            "licenseConcluded": "NOASSERTION",
            "licenseInfoInFiles": ["NOASSERTION"],
            "copyrightText": "NOASSERTION",
        })

    digest = hashlib.sha256(json.dumps(
        {"packages": packages, "files": files},
        sort_keys=True).encode()).hexdigest()
    doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": args.name,
        "documentNamespace": f"https://404privacy.com/sbom/{args.name}-{digest}",
        "creationInfo": {
            "created": created,
            "creators": ["Tool: 404 generate-sbom.py"],
        },
        "packages": packages,
        "files": files,
        "hasExtractedLicensingInfos": [],
    }
    out = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    if args.output == "-":
        sys.stdout.write(out)
    else:
        pathlib.Path(args.output).write_text(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
