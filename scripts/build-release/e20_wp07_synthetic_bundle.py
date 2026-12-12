"""Synthetic release bundle and SPDX 2.3 SBOM for UAD-E20-WP07 (#1457).

Python 3.12+ standard library only. No network. No subprocess.

The WP07 release receipt (``tests/fixtures/release/e20-wp07/receipt.json``)
describes the artifact ``uad-alpha-synthetic-bundle-0.1.0``. No compiled
runtime exists yet (ADR 0003 runtime lock is open), so this artifact is a
SYNTHETIC bundle: a deterministic USTAR tar archive that holds only the two
pinned input files of the receipt. This script:

1. builds the bundle bytes in memory (fixed order, mtime 0, uid/gid 0,
   mode 0644, empty owner names), so two builds give the same bytes;
2. computes the bundle SHA-256 (the receipt ``artifact.checksum``);
3. writes a minimal SPDX 2.3 JSON SBOM that describes the bundle and each
   file in it, with SHA-1 and SHA-256 checksums.

The bundle holds first-party data files only. It has no third-party
components, so the SBOM lists none. A compiled runtime binary SBOM stays
``not_run`` until ADR 0003 selects the runtime.

Usage::

    python3 scripts/build-release/e20_wp07_synthetic_bundle.py --write
    python3 scripts/build-release/e20_wp07_synthetic_bundle.py --check
    python3 scripts/build-release/e20_wp07_synthetic_bundle.py --bundle-out /tmp/bundle.tar
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[2]

ARTIFACT_ID = "uad-alpha-synthetic-bundle-0.1.0"
ARTIFACT_VERSION = "0.1.0-alpha.0+synthetic"
TOOL_NAME = "uad-e20-wp07-synthetic-bundle-1.0.0"
#: Fixed SBOM creation time (same epoch as daemon/scripts/repro_build_and_sbom.py).
SOURCE_DATE_EPOCH = 1733616000
#: Bundle members, in archive order. These are the receipt's pinned inputs.
BUNDLE_MEMBERS: tuple[str, ...] = (
    "schemas/observations/v1.json",
    "tests/fixtures/observations/dual-source.json",
)
SBOM_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp07" / "sbom.spdx.json"
NAMESPACE_BASE = "https://github.com/Pick-Your-AI/universal-asset-discovery/spdx"


class BundleError(Exception):
    """Fail-closed error: a member is missing or a check does not match."""


def _read_member(root: Path, rel_path: str) -> bytes:
    path = root / rel_path
    if not path.is_file():
        raise BundleError(f"bundle member is missing: {rel_path}")
    return path.read_bytes()


def build_bundle(root: Path = ROOT) -> bytes:
    """Return the deterministic USTAR bytes of the synthetic bundle."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for rel_path in BUNDLE_MEMBERS:
            data = _read_member(root, rel_path)
            info = tarfile.TarInfo(name=rel_path)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.type = tarfile.REGTYPE
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def bundle_checksum(bundle: bytes) -> str:
    """Return the receipt form ``sha256:<64 hex>`` of the bundle bytes."""
    return "sha256:" + hashlib.sha256(bundle).hexdigest()


def _spdx_file_id(index: int) -> str:
    return f"SPDXRef-File-{index}"


def build_sbom(root: Path = ROOT) -> dict:
    """Return the SPDX 2.3 document that describes the synthetic bundle."""
    bundle = build_bundle(root)
    bundle_sha256 = hashlib.sha256(bundle).hexdigest()
    files = []
    file_sha1s = []
    for index, rel_path in enumerate(BUNDLE_MEMBERS, 1):
        data = _read_member(root, rel_path)
        sha1 = hashlib.sha1(data).hexdigest()
        file_sha1s.append(sha1)
        files.append(
            {
                "SPDXID": _spdx_file_id(index),
                "fileName": "./" + rel_path,
                "checksums": [
                    {"algorithm": "SHA1", "checksumValue": sha1},
                    {"algorithm": "SHA256", "checksumValue": hashlib.sha256(data).hexdigest()},
                ],
                "licenseConcluded": "NOASSERTION",
                "copyrightText": "NOASSERTION",
            }
        )
    # SPDX 2.3 clause 7.9: SHA-1 of the sorted, concatenated file SHA-1 values.
    verification_code = hashlib.sha1("".join(sorted(file_sha1s)).encode("ascii")).hexdigest()
    package_id = "SPDXRef-Package-" + ARTIFACT_ID.replace(".", "-")
    relationships = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": package_id,
        }
    ]
    for index in range(1, len(BUNDLE_MEMBERS) + 1):
        relationships.append(
            {
                "spdxElementId": package_id,
                "relationshipType": "CONTAINS",
                "relatedSpdxElement": _spdx_file_id(index),
            }
        )
    created = datetime.fromtimestamp(SOURCE_DATE_EPOCH, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": ARTIFACT_ID,
        "documentNamespace": f"{NAMESPACE_BASE}/{ARTIFACT_ID}-{bundle_sha256}",
        "creationInfo": {
            "created": created,
            "creators": [f"Tool: {TOOL_NAME}"],
            "comment": (
                "Synthetic bundle for the UAD-E20-WP07 dry run: a deterministic USTAR tar "
                "of the receipt's pinned input files. It is not a runtime binary. It has no "
                "third-party components. Compiled runtime binary SBOM is not_run pending "
                "ADR 0003."
            ),
        },
        "documentDescribes": [package_id],
        "packages": [
            {
                "SPDXID": package_id,
                "name": ARTIFACT_ID,
                "versionInfo": ARTIFACT_VERSION,
                "packageFileName": f"{ARTIFACT_ID}.tar",
                "supplier": "NOASSERTION",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": True,
                "packageVerificationCode": {"packageVerificationCodeValue": verification_code},
                "checksums": [{"algorithm": "SHA256", "checksumValue": bundle_sha256}],
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "NOASSERTION",
                "copyrightText": "NOASSERTION",
                "primaryPackagePurpose": "ARCHIVE",
            }
        ],
        "files": files,
        "relationships": relationships,
    }


def sbom_bytes(root: Path = ROOT) -> bytes:
    """Return the canonical on-disk bytes of the SBOM (sorted keys, LF end)."""
    return (json.dumps(build_sbom(root), indent=2, sort_keys=True) + "\n").encode("utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="write the SBOM fixture")
    mode.add_argument("--check", action="store_true", help="fail if the SBOM fixture is stale")
    mode.add_argument("--bundle-out", type=Path, help="write the bundle tar to this path")
    args = parser.parse_args(argv)

    bundle = build_bundle()
    checksum = bundle_checksum(bundle)
    if args.bundle_out is not None:
        args.bundle_out.write_bytes(bundle)
    elif args.write:
        SBOM_PATH.write_bytes(sbom_bytes())
    elif args.check:
        if not SBOM_PATH.is_file() or SBOM_PATH.read_bytes() != sbom_bytes():
            print(f"stale or missing SBOM: {SBOM_PATH.relative_to(ROOT)}", file=sys.stderr)
            return 1
    print(checksum)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
