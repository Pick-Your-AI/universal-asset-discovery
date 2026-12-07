"""Offline platform compatibility matrix validation for docs/planning/e01/compatibility.md (#221).

Verifies the inputs, expected outputs, owner gates, and published capability
matrix with independent support, access, and license columns. Enforces the
hard rules: every claimed supported/partial cell links an existing synthetic
fixture or pinned upstream contract, no inherited parity is allowed across
versions/OS/arch/editions/families, untested combinations carry explicit owners
instead of empty cells, and no live network, compute scheduling, or unit
identifiers appear. Standard library only (Python 3.12+); 100% offline.
ZERO __init__.py in docs/planning/e01/.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e01 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

COMPAT_DOC = ROOT / "docs" / "planning" / "e01" / "compatibility.md"

VALID_SUPPORT = frozenset({"supported", "partial", "untested", "unsupported"})
VALID_ACCESS = frozenset(
    {
        "read_only_user",
        "requires_admin",
        "requires_root",
        "requires_observer_token",
        "edition_gated",
        "requires_consent_rpc_auth",
        "permission_gated",
        "sandbox_only",
        "requires_mdm",
        "denied_or_excluded",
    }
)
VALID_LICENSE_STATES = frozenset(
    {
        "cleared_api_boundary",
        "review_required",
        "platform_sdk_terms_review",
        "unknown",
    }
)
VALID_GATE_STATUS = frozenset({"evidence_pinned", "open_owner_gate", "closed_unsupported"})
VALID_OWNERS = frozenset(
    {
        "platform-collectors",
        "mobile-platform",
        "legal-licensing",
        "security-privacy",
        "product-management",
    }
)
EMPTY_MARKERS = frozenset({"", "-", "tbd", "n/a", "na", "todo", "null"})
FORBIDDEN_COMPUTE_TERMS = frozenset(
    {"compute_participation", "benchmark_launch", "schedule_work", "write_command", "run_benchmarks"}
)
FORBIDDEN_UNIT_KEYS = frozenset({"device_uuid", "serial_number", "account_id", "mac_address"})
EXPECTED_HEADERS = (
    "Row ID",
    "Source",
    "Version",
    "OS/Arch",
    "Collection Context",
    "Support",
    "Access",
    "License",
    "Evidence Ref",
    "Owner",
    "Gate Status",
)


@dataclass(frozen=True)
class MatrixRow:
    """Single row parsed from the published compatibility capability matrix."""

    row_id: str
    source: str
    version: str
    os_arch: str
    collection_context: str
    support: str
    access: str
    license: str
    evidence_ref: str
    owner: str
    gate_status: str

    @property
    def composite_key(self) -> tuple[str, str, str, str]:
        return (self.source, self.version, self.os_arch, self.collection_context)

    @property
    def license_state(self) -> str:
        return self.license.split()[0]


def _extract_block(doc: str, name: str) -> str:
    begin = f"<!-- BEGIN {name} -->"
    end = f"<!-- END {name} -->"
    assert begin in doc and end in doc, f"missing {name} markers"
    return doc.split(begin, 1)[1].split(end, 1)[0]


def _parse_matrix() -> list[MatrixRow]:
    doc = COMPAT_DOC.read_text(encoding="utf-8")
    block = _extract_block(doc, "matrix")
    lines = [line.strip() for line in block.splitlines() if line.strip().startswith("|")]
    assert len(lines) >= 3, "matrix table must have header, separator, and data rows"
    headers = tuple(cell.strip() for cell in lines[0].strip("|").split("|"))
    assert headers == EXPECTED_HEADERS, f"unexpected headers: {headers}"
    rows: list[MatrixRow] = []
    for raw_line in lines[2:]:
        cells = [cell.strip() for cell in raw_line.strip("|").split("|")]
        assert len(cells) == len(EXPECTED_HEADERS), f"malformed row: {raw_line}"
        rows.append(MatrixRow(*cells))
    return rows


def _extract_md_links(text: str) -> list[str]:
    return [match.group(1).strip() for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", text)]


def _resolve_repo_path(target: str) -> Path:
    return (COMPAT_DOC.parent / target.split("#", 1)[0]).resolve()


def evaluate_matrix_entry(entry: dict) -> dict:
    """Evaluate one compatibility input record against the WP13-T01 contract."""
    for forbidden_key in FORBIDDEN_UNIT_KEYS:
        if forbidden_key in entry:
            return {"disposition": "refused", "reason": "unit_data_leak_forbidden"}

    required_fields = (
        "row_id",
        "source",
        "version",
        "os_arch",
        "collection_context",
        "support",
        "access",
        "license",
        "owner",
    )
    for field_name in required_fields:
        value = entry.get(field_name)
        if value is None or (isinstance(value, str) and value.strip().lower() in EMPTY_MARKERS):
            if field_name == "owner" and entry.get("support") == "untested":
                return {"disposition": "refused", "reason": "untested_requires_owner"}
            return {"disposition": "refused", "reason": "empty_cell_forbidden"}

    context = str(entry["collection_context"])
    if context in FORBIDDEN_COMPUTE_TERMS:
        return {"disposition": "refused", "reason": "passive_boundary_violation"}

    support = str(entry["support"])
    access = str(entry["access"])
    license_state = str(entry["license"]).split()[0]
    if support not in VALID_SUPPORT or access not in VALID_ACCESS or license_state not in VALID_LICENSE_STATES:
        return {"disposition": "refused", "reason": "invalid_column_domain"}

    owner = str(entry["owner"])
    if owner not in VALID_OWNERS:
        return {"disposition": "refused", "reason": "unknown_owner"}

    if support in {"supported", "partial"}:
        evidence_ref = entry.get("evidence_ref")
        if not isinstance(evidence_ref, str) or evidence_ref.strip().lower() in EMPTY_MARKERS:
            return {"disposition": "refused", "reason": "missing_evidence_for_supported_claim"}
        links = _extract_md_links(evidence_ref) or [evidence_ref.strip()]
        for link in links:
            if link.startswith("http"):
                return {"disposition": "refused", "reason": "unpinned_or_missing_evidence_ref"}
            resolved = _resolve_repo_path(link)
            if not resolved.exists() or not str(resolved).startswith(str(ROOT)):
                return {"disposition": "refused", "reason": "unpinned_or_missing_evidence_ref"}

        evidence_scope = entry.get("evidence_scope")
        if not isinstance(evidence_scope, dict):
            return {"disposition": "refused", "reason": "missing_evidence_for_supported_claim"}
        for key in ("source", "version", "os_arch", "collection_context"):
            if evidence_scope.get(key) != entry.get(key):
                return {"disposition": "refused", "reason": "inherited_parity_forbidden"}

        gate_status = (
            "open_owner_gate"
            if license_state == "review_required" or access in {"requires_root", "requires_admin", "edition_gated"}
            else "evidence_pinned"
        )
        return {
            "disposition": "accepted",
            "support": support,
            "access": access,
            "license": license_state,
            "owner": owner,
            "gate_status": gate_status,
            "collection_target": "user_data",
        }

    if support == "untested":
        return {
            "disposition": "accepted",
            "support": "untested",
            "access": access,
            "license": license_state,
            "owner": owner,
            "gate_status": "open_owner_gate",
            "collection_target": "user_data",
        }

    return {
        "disposition": "accepted",
        "support": "unsupported",
        "access": access,
        "license": license_state,
        "owner": owner,
        "gate_status": "closed_unsupported",
        "collection_target": "user_data",
    }


def combine_matrix_entries(entries: list[dict]) -> dict:
    """Combine per-(source, version, os_arch, collection_context) entries."""
    seen_keys: set[tuple[str, str, str, str]] = set()
    rows: list[dict] = []
    for entry in entries:
        result = evaluate_matrix_entry(entry)
        if result["disposition"] != "accepted":
            return result
        key = (entry["source"], entry["version"], entry["os_arch"], entry["collection_context"])
        if key in seen_keys:
            return {"disposition": "refused", "reason": "duplicate_matrix_key"}
        seen_keys.add(key)
        rows.append(result)
    return {"disposition": "accepted", "rows": rows}


# ----------------------------------------------------------------- matrix tests

def test_matrix_parses_with_required_columns_and_no_empty_cells() -> None:
    rows = _parse_matrix()
    assert len(rows) >= 20
    seen_ids: set[str] = set()
    seen_keys: set[tuple[str, str, str, str]] = set()
    for row in rows:
        assert row.row_id not in seen_ids, row.row_id
        seen_ids.add(row.row_id)
        assert row.composite_key not in seen_keys, row.composite_key
        seen_keys.add(row.composite_key)
        for value in (
            row.row_id,
            row.source,
            row.version,
            row.os_arch,
            row.collection_context,
            row.support,
            row.access,
            row.license,
            row.evidence_ref,
            row.owner,
            row.gate_status,
        ):
            assert value.strip().lower() not in EMPTY_MARKERS, (row.row_id, value)
        assert row.support in VALID_SUPPORT, row.row_id
        assert row.access in VALID_ACCESS, row.row_id
        assert row.license_state in VALID_LICENSE_STATES, row.row_id
        assert row.owner in VALID_OWNERS, row.row_id
        assert row.gate_status in VALID_GATE_STATUS, row.row_id


def test_all_five_upstream_dependencies_represented() -> None:
    sources = {row.source for row in _parse_matrix()}
    for required_source in ("osquery", "fleet", "boinc", "fah-client-bastet", "android", "ios"):
        assert required_source in sources, required_source


def test_independent_support_access_license_columns() -> None:
    rows = _parse_matrix()
    supported_rows = [r for r in rows if r.support == "supported"]
    access_values = {r.access for r in supported_rows}
    license_values = {r.license_state for r in supported_rows}
    assert len(access_values) >= 4, access_values
    assert len(license_values) >= 3, license_values
    # Disjoint vocabularies ensure columns cannot collapse into each other.
    assert not (VALID_SUPPORT & VALID_ACCESS)
    assert not (VALID_SUPPORT & VALID_LICENSE_STATES)
    assert not (VALID_ACCESS & VALID_LICENSE_STATES)


def test_every_claimed_supported_cell_links_existing_fixture_or_pinned_contract() -> None:
    rows = _parse_matrix()
    claimed = [r for r in rows if r.support in {"supported", "partial"}]
    assert claimed, "expected claimed supported/partial rows"
    for row in claimed:
        links = _extract_md_links(row.evidence_ref)
        assert links, f"{row.row_id} missing linked fixture or pinned upstream contract"
        for target in links:
            assert not target.startswith("http"), f"{row.row_id} uses unpinned HTTP link {target}"
            resolved = _resolve_repo_path(target)
            assert resolved.exists(), f"{row.row_id} link missing: {target}"
            assert str(resolved).startswith(str(ROOT)), target


def test_no_inherited_parity_in_published_matrix() -> None:
    rows = _parse_matrix()
    by_key = {row.composite_key: row for row in rows}
    # x86-64 / Intel support never grants ARM64 parity.
    assert by_key[("osquery", "5.18.1", "linux/x86-64", "local_user_passive")].support == "supported"
    assert by_key[("osquery", "5.18.1", "linux/arm64", "local_user_passive")].support == "untested"
    assert by_key[("osquery", "5.18.1", "darwin/x86-64", "local_user_passive")].support == "supported"
    assert by_key[("osquery", "5.18.1", "darwin/arm64", "local_user_passive")].support == "untested"
    assert by_key[("osquery", "5.18.1", "windows/x86-64", "local_user_passive")].support == "supported"
    assert by_key[("osquery", "5.18.1", "windows/arm64", "local_user_passive")].support == "untested"
    # Bastet v8.x never grants legacy v7.6.x or v7-era web control parity.
    assert by_key[("fah-client-bastet", "v8.x", "linux/x86-64", "local_websocket_read")].support == "supported"
    assert by_key[("fah-client-legacy", "v7.6.x", "linux/x86-64", "local_legacy_http_telnet")].support == "untested"
    assert by_key[("fah-web-control", "v7-era", "linux/x86-64", "browser_local_ui")].support == "unsupported"
    # Android ARM64 never grants Android x86-64 parity; iOS MDM never grants unmanaged full parity.
    assert by_key[("android", "14", "android/arm64", "mobile_scoped_user")].support == "supported"
    assert by_key[("android", "14", "android/x86-64", "mobile_scoped_user")].support == "untested"
    assert by_key[("ios", "17", "ios/arm64", "mobile_mdm_managed")].support == "supported"
    assert by_key[("ios", "17", "ios/arm64", "mobile_scoped_user")].support == "partial"


def test_untested_cells_have_explicit_owners_and_open_gate() -> None:
    untested = [row for row in _parse_matrix() if row.support == "untested"]
    assert len(untested) >= 6
    for row in untested:
        assert row.owner in VALID_OWNERS, row.row_id
        assert row.gate_status == "open_owner_gate", row.row_id


# --------------------------------------------------------------- evaluator tests

def _sample_supported_entry() -> dict:
    return {
        "row_id": "SYN-OSQ-01",
        "source": "osquery",
        "version": "5.18.1",
        "os_arch": "linux/x86-64",
        "collection_context": "local_user_passive",
        "support": "supported",
        "access": "read_only_user",
        "license": "cleared_api_boundary",
        "evidence_ref": "[osquery-research.json](../../../tests/fixtures/planning/e01/osquery-research.json)",
        "evidence_scope": {
            "source": "osquery",
            "version": "5.18.1",
            "os_arch": "linux/x86-64",
            "collection_context": "local_user_passive",
        },
        "owner": "platform-collectors",
    }


def test_evaluator_accepts_valid_supported_claim() -> None:
    result = evaluate_matrix_entry(_sample_supported_entry())
    assert result["disposition"] == "accepted"
    assert result["support"] == "supported"
    assert result["gate_status"] == "evidence_pinned"
    assert result["collection_target"] == "user_data"


def test_evaluator_accepts_untested_with_owner_and_unknown_license() -> None:
    entry = {
        "row_id": "SYN-FLT-06",
        "source": "fleet",
        "version": "fleet-v4.62.0",
        "os_arch": "chromeos/x86-64",
        "collection_context": "remote_observer_api_free",
        "support": "untested",
        "access": "requires_observer_token",
        "license": "unknown",
        "owner": "platform-collectors",
    }
    result = evaluate_matrix_entry(entry)
    assert result["disposition"] == "accepted"
    assert result["support"] == "untested"
    assert result["license"] == "unknown"
    assert result["gate_status"] == "open_owner_gate"


def test_evaluator_accepts_unsupported_row() -> None:
    entry = {
        "row_id": "SYN-OSQ-09",
        "source": "osquery",
        "version": "5.18.1",
        "os_arch": "freebsd/x86-64",
        "collection_context": "local_user_passive",
        "support": "unsupported",
        "access": "denied_or_excluded",
        "license": "review_required",
        "owner": "platform-collectors",
    }
    result = evaluate_matrix_entry(entry)
    assert result["disposition"] == "accepted"
    assert result["gate_status"] == "closed_unsupported"


def test_evaluator_rejects_supported_without_evidence() -> None:
    entry = _sample_supported_entry()
    entry["evidence_ref"] = ""
    result = evaluate_matrix_entry(entry)
    assert result["disposition"] == "refused"
    assert result["reason"] == "missing_evidence_for_supported_claim"


def test_evaluator_rejects_supported_with_missing_or_external_ref() -> None:
    for bad_ref in ("../../../tests/fixtures/planning/e01/does-not-exist.json", "https://example.invalid/spec"):
        entry = _sample_supported_entry()
        entry["evidence_ref"] = bad_ref
        result = evaluate_matrix_entry(entry)
        assert result["disposition"] == "refused", bad_ref
        assert result["reason"] == "unpinned_or_missing_evidence_ref", bad_ref


def test_evaluator_rejects_inherited_parity() -> None:
    for field_name, override_value in (
        ("os_arch", "linux/arm64"),
        ("version", "5.14.1"),
        ("collection_context", "local_root_passive"),
        ("source", "fah-client-legacy"),
    ):
        entry = _sample_supported_entry()
        entry[field_name] = override_value
        result = evaluate_matrix_entry(entry)
        assert result["disposition"] == "refused", field_name
        assert result["reason"] == "inherited_parity_forbidden", field_name


def test_evaluator_rejects_empty_cell_and_missing_owner_on_untested() -> None:
    missing_owner = {
        "row_id": "SYN-UNTESTED",
        "source": "osquery",
        "version": "5.18.1",
        "os_arch": "linux/arm64",
        "collection_context": "local_user_passive",
        "support": "untested",
        "access": "read_only_user",
        "license": "review_required",
        "owner": "",
    }
    assert evaluate_matrix_entry(missing_owner) == {
        "disposition": "refused",
        "reason": "untested_requires_owner",
    }
    blank_access = dict(missing_owner, owner="platform-collectors", access="TBD")
    assert evaluate_matrix_entry(blank_access) == {
        "disposition": "refused",
        "reason": "empty_cell_forbidden",
    }


def test_evaluator_rejects_collapsed_columns() -> None:
    entry = _sample_supported_entry()
    entry["support"] = "requires_root"
    assert evaluate_matrix_entry(entry) == {
        "disposition": "refused",
        "reason": "invalid_column_domain",
    }


def test_evaluator_rejects_compute_or_mutation_context() -> None:
    entry = _sample_supported_entry()
    entry["collection_context"] = "benchmark_launch"
    assert evaluate_matrix_entry(entry) == {
        "disposition": "refused",
        "reason": "passive_boundary_violation",
    }


def test_evaluator_rejects_unit_identifiers_and_duplicates() -> None:
    for sensitive in sorted(FORBIDDEN_UNIT_KEYS):
        entry = _sample_supported_entry()
        entry[sensitive] = "synthetic-placeholder-value"
        assert evaluate_matrix_entry(entry) == {
            "disposition": "refused",
            "reason": "unit_data_leak_forbidden",
        }
    first = _sample_supported_entry()
    second = _sample_supported_entry()
    second["row_id"] = "SYN-OSQ-02"
    combined = combine_matrix_entries([first, second])
    assert combined == {"disposition": "refused", "reason": "duplicate_matrix_key"}


# --------------------------------------------------------------- doc sync tests

def test_doc_has_required_sections_and_blocks() -> None:
    doc = COMPAT_DOC.read_text(encoding="utf-8")
    for section in (
        "## 1. Purpose",
        "## 2. Inputs",
        "## 3. Expected outputs",
        "## 4. Owner gates",
        "## 5. Published capability matrix",
        "## 6. Relation to the three collections",
        "## 7. Verification",
    ):
        assert section in doc, section
    for block in ("inputs", "outputs", "gates", "matrix"):
        assert _extract_block(doc, block), block


def test_doc_links_resolve() -> None:
    doc = COMPAT_DOC.read_text(encoding="utf-8")
    for target in _extract_md_links(doc):
        if target.startswith(("http", "#")):
            continue
        resolved = _resolve_repo_path(target)
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


def test_no_network_and_no_secrets() -> None:
    doc_raw = COMPAT_DOC.read_text(encoding="utf-8")
    doc_text = doc_raw.lower()
    for needle in ("urlopen", "requests.get", "requests.post", "http.client"):
        assert needle not in doc_text, needle
    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            assert "socket" not in stripped and "urllib" not in stripped and "requests" not in stripped, stripped
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc_raw, marker
    assert not re.search(r"(password|token|client_secret|api_key)\s*[:=]\s*\S+", doc_raw, re.IGNORECASE)
