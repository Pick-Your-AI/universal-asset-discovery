"""Offline mobile platform research validation for docs/planning/e01/mobile-research.md (#219).

Replays the Android scoped-inventory and iOS sandbox/managed-device scope
comparison against synthetic in-memory device records and verifies the hard
rules: denied package visibility, privacy-limited application data and
unsupported device types are differentiated, and attestation is never treated
as inventory. Standard library only (Python 3.12+); no network, no secrets.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e01 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

MOBILE_DOC = ROOT / "docs" / "planning" / "e01" / "mobile-research.md"
FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e01" / "mobile-research.json"

SUPPORTED_DEVICE_TYPES = {"smartphone", "tablet", "managed_device"}


def classify_mobile_inventory(device: dict) -> dict:
    """Classify the mobile inventory scope; attestation is never inventory."""
    device_type = device.get("device_type")
    if device_type not in SUPPORTED_DEVICE_TYPES:
        return {"disposition": "unsupported", "reason": "unsupported_device_type"}

    platform = device.get("platform")
    if platform == "android":
        visibility = device.get("package_visibility", "scoped")
        if visibility == "denied":
            return {"disposition": "denied", "reason": "denied_package_visibility"}
        return {
            "disposition": "scoped",
            "platform": "android",
            "requirements": {
                "os_version": device.get("os_version"),
                "permissions": device.get("permissions", []),
                "store_policy": device.get("store_policy"),
                "managed_enrollment": device.get("managed_enrollment", False),
            },
            "attestation": "not_inventory",
        }
    if platform == "ios":
        managed = bool(device.get("managed_enrollment"))
        scope = "managed" if managed else "sandbox"
        return {
            "disposition": "scoped",
            "platform": "ios",
            "scope": scope,
            "requirements": {
                "os_version": device.get("os_version"),
                "store_policy": device.get("store_policy"),
                "managed_enrollment": managed,
            },
            "attestation": "not_inventory",
        }
    return {"disposition": "unsupported", "reason": "unsupported_platform"}


def _load_fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _cases() -> list[dict]:
    return _load_fixture()["cases"]


# ----------------------------------------------------------------- tests

def test_each_case() -> None:
    for case in _cases():
        result = classify_mobile_inventory(case["device"])
        for key, value in case["expected"].items():
            assert result.get(key) == value, f"{case['case_id']}: {key} {result.get(key)!r} != {value!r}"


def test_denied_package_visibility_is_distinct() -> None:
    case = next(c for c in _cases() if c["case_id"] == "denied_package_visibility")
    result = classify_mobile_inventory(case["device"])
    assert result["disposition"] == "denied"
    assert result["reason"] == "denied_package_visibility"
    # It is never conflated with "unsupported" or a scoped result.
    assert "scope" not in result and "requirements" not in result


def test_ios_sandbox_is_privacy_limited() -> None:
    case = next(c for c in _cases() if c["case_id"] == "ios_sandbox_privacy_limited")
    result = classify_mobile_inventory(case["device"])
    assert result["scope"] == "sandbox"
    assert result["requirements"]["managed_enrollment"] is False


def test_unsupported_device_type_is_explicit() -> None:
    case = next(c for c in _cases() if c["case_id"] == "unsupported_device_type")
    result = classify_mobile_inventory(case["device"])
    assert result["disposition"] == "unsupported"
    assert result["reason"] == "unsupported_device_type"


def test_attestation_is_not_inventory() -> None:
    for case in _cases():
        result = classify_mobile_inventory(case["device"])
        if result["disposition"] == "scoped":
            assert result["attestation"] == "not_inventory", case["case_id"]


# ------------------------------------------------------------ doc checks

def _doc() -> str:
    return MOBILE_DOC.read_text(encoding="utf-8")


def test_doc_has_required_sections() -> None:
    doc = _doc()
    for section in ("## 1. Purpose", "## 3. Requirements"):
        assert section in doc, section


def test_doc_marks_requirements() -> None:
    doc = _doc()
    for phrase in ("OS version", "permissions", "managed enrollment", "store policy"):
        assert phrase.lower() in doc.lower(), phrase


def test_doc_states_attestation_is_not_inventory() -> None:
    doc = _doc()
    assert "attestation is not inventory" in doc.lower()


def test_doc_does_not_assume_app_visibility_or_attestation() -> None:
    doc = _doc()
    assert "no app visibility" in doc.lower()
    assert "attestation" in doc.lower()


def test_doc_links_resolve() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith(("http", "#")):
            continue
        resolved = (MOBILE_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


def test_doc_and_fixture_commit_no_secrets() -> None:
    doc = _doc()
    fixture = FIXTURE.read_text(encoding="utf-8")
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "token:", "password"):
        assert marker not in doc, marker
        assert marker not in fixture, marker
