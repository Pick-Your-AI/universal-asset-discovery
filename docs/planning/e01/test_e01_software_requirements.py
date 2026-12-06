"""Offline software discovery requirements validation for docs/planning/e01/software-requirements.md (#184).

Replays product identity vs install evidence through a minimal stdlib model and
verifies: license-unknown is valid, version tokens are not global identity,
side-by-side editions and installations coexist, and package aliases, portable
apps and two installs of one product are exercised. Standard library only
(Python 3.12+); no network, no secrets.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e01 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

DOC = ROOT / "docs" / "planning" / "e01" / "software-requirements.md"
FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e01" / "software-requirements.json"

INSTALL_REQUIRED_FIELDS = {"vendor", "product_name", "version", "platform"}


def _norm(value: object) -> str:
    return str(value or "").strip().lower()


def product_identity_key(install: dict, aliases: dict[str, str] | None = None) -> tuple[str, str]:
    """Product identity is (vendor, product_name); version is never identity."""
    aliases = aliases or {}
    vendor = _norm(install["vendor"])
    name = _norm(install["product_name"])
    name = _norm(aliases.get(name, name))
    return (vendor, name)


def license_is_valid(product: dict) -> bool:
    """A missing or explicitly unknown license is a valid state."""
    license_value = product.get("license")
    return license_value is None or (isinstance(license_value, str) and license_value.strip() != "")


def install_evidence_is_valid(install: dict) -> bool:
    """Install evidence carries versions, edition, platform and package-manager context."""
    return all(install.get(field) not in (None, "") for field in INSTALL_REQUIRED_FIELDS)


def group_by_identity(installs: list[dict], aliases: dict[str, str] | None = None) -> dict[tuple[str, str], list[dict]]:
    grouped: dict[tuple[str, str], list[dict]] = {}
    for install in installs:
        grouped.setdefault(product_identity_key(install, aliases), []).append(install)
    return grouped


def _load_fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


# ----------------------------------------------------------------- tests

def test_license_unknown_is_valid() -> None:
    fixture = _load_fixture()
    for product in fixture["products"]:
        assert license_is_valid(product), product


def test_version_tokens_are_not_identity() -> None:
    fixture = _load_fixture()
    installs = fixture["installs"]
    aliases = fixture["aliases"]
    a = next(i for i in installs if i["version"] == "3.11.9")
    b = next(i for i in installs if i["version"] == "3.12.3")
    assert product_identity_key(a, aliases) == product_identity_key(b, aliases)
    assert a["version"] != b["version"]
    other = [i for i in installs if i["vendor"] == "Example Corp"]
    assert product_identity_key(a, aliases) != product_identity_key(other[0], aliases)


def test_side_by_side_editions_share_identity() -> None:
    fixture = _load_fixture()
    aliases = fixture["aliases"]
    installs = fixture["installs"]
    community = next(i for i in installs if i["edition"] == "Community")
    enterprise = next(i for i in installs if i["edition"] == "Enterprise")
    assert product_identity_key(community, aliases) == product_identity_key(enterprise, aliases)
    assert community["edition"] != enterprise["edition"]


def test_two_installs_of_one_product_are_separate_evidence() -> None:
    fixture = _load_fixture()
    installs = [i for i in fixture["installs"] if i["vendor"] == "Example Corp"]
    grouped = group_by_identity(installs)
    assert len(grouped) == 1
    (group,) = grouped.values()
    assert len(group) == 2
    assert {i["version"] for i in group} == {"2.0.0", "2.1.0"}
    assert {i["install_location"] for i in group} == {"C:\\tools\\sidecar", "D:\\portable\\sidecar"}


def test_package_aliases_resolve_to_one_product() -> None:
    fixture = _load_fixture()
    aliases = fixture["aliases"]
    installs = fixture["installs"]
    python3 = next(i for i in installs if i["product_name"] == "python3")
    python = next(i for i in installs if i["product_name"] == "python")
    assert product_identity_key(python3, aliases) == product_identity_key(python, aliases)
    assert _norm(aliases["python3"]) == "python"


def test_portable_app_is_valid_install_evidence() -> None:
    fixture = _load_fixture()
    portable = next(i for i in fixture["installs"] if i["package_manager"] is None)
    assert install_evidence_is_valid(portable)
    assert portable["install_location"]


def test_install_evidence_requires_context() -> None:
    fixture = _load_fixture()
    base = dict(fixture["installs"][0])
    for field in INSTALL_REQUIRED_FIELDS:
        broken = dict(base)
        broken[field] = ""
        assert not install_evidence_is_valid(broken), field


# ------------------------------------------------------------ doc checks

def _doc() -> str:
    return DOC.read_text(encoding="utf-8")


def test_doc_has_required_sections() -> None:
    doc = _doc()
    for section in ("## 1. Purpose", "## 3. Requirements"):
        assert section in doc, section


def test_doc_separates_identity_from_install_evidence() -> None:
    doc = _doc()
    assert "product identity" in doc.lower()
    assert "install evidence" in doc.lower()


def test_doc_marks_license_unknown_valid_and_identity_rules() -> None:
    doc = _doc()
    assert "license unknown" in doc.lower() or "unknown license" in doc.lower()
    assert "version tokens are not global identity" in doc.lower()
    assert "side-by-side" in doc.lower()


def test_doc_exercises_aliases_portable_and_two_installs() -> None:
    doc = _doc()
    for phrase in ("package aliases", "portable apps", "two installs"):
        assert phrase in doc.lower(), phrase


def test_doc_links_resolve() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith(("http", "#")):
            continue
        resolved = (DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


def test_doc_and_fixture_commit_no_secrets() -> None:
    doc = _doc()
    fixture = FIXTURE.read_text(encoding="utf-8")
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "token:", "password"):
        assert marker not in doc, marker
        assert marker not in fixture, marker
