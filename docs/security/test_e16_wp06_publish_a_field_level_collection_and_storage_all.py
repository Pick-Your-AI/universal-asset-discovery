"""Field-level collection and storage allowlist tests for #1160 (UAD-E16-WP06-T01).

Verifies:
  - Every allowlisted field declares purpose, sensitivity, destination, and
    retention class; unknown fields never silently flow through (#1160).
  - BOINC and Folding@home adapter inputs retain source lineage (`source_id`,
    `source_record_id`, `device_id`, `observed_at`, `ingested_at`, `raw_digest`)
    without unnecessary identifiers, and duplicate names with differing
    `source_id` values remain distinct (#1225 / ST01).
  - Catalog projections (`hardware_catalog`, `software_catalog`) gate out
    tenant identifiers, unit serials, device UUIDs, user names, host network
    details, and unknown fields against golden snapshots (#1226 / ST02).
  - Documentation tables in `docs/security/minimization.md` stay in strict
    1-to-1 sync with `tests/fixtures/security/minimization.json`.

Standard library only (Python 3.12+); offline, synthetic data only.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]  # docs/security -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "minimization.json"
MINIMIZATION_DOC = ROOT / "docs" / "security" / "minimization.md"

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

FORBIDDEN_CATALOG_KEYS = frozenset(
    {
        "tenant_id",
        "device_id",
        "device_uuid",
        "unit_serial",
        "serial_number",
        "username",
        "user_name",
        "donor",
        "donor_name",
        "account_id",
        "email",
        "hostname",
        "domain_name",
        "ip_addr",
        "mac_address",
        "host_cpid",
        "cpid",
        "passkey",
        "auth_token",
        "observation_id",
        "raw_value",
    }
)

REQUIRED_ENVELOPE_CONTEXT_FIELDS = (
    "tenant_id",
    "device_id",
    "observation_id",
    "source_id",
    "source_record_id",
    "observed_at",
    "ingested_at",
    "collector_version",
    "schema_version",
)


def _fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _doc() -> str:
    return MINIMIZATION_DOC.read_text(encoding="utf-8")


def _canonical_sha256(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _entries_to_dict(entries: list[dict[str, Any]]) -> dict[str, Any]:
    return {entry["field"]: copy.deepcopy(entry["value"]) for entry in entries}


def _find_nested_keys(payload: Any, forbidden: frozenset[str]) -> list[str]:
    hits: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            if str(key).lower() in forbidden:
                hits.append(str(key))
            hits.extend(_find_nested_keys(value, forbidden))
    elif isinstance(payload, list):
        for item in payload:
            hits.extend(_find_nested_keys(item, forbidden))
    return sorted(set(hits))


class MinimizationGate:
    """Deny-by-default collection allowlist and catalog projection gate."""

    def __init__(self, fixture: dict[str, Any]) -> None:
        self._fixture = fixture
        self._allowlist_by_scope: dict[str, dict[str, dict[str, Any]]] = {}
        for entry in fixture["field_allowlist"]:
            self._allowlist_by_scope.setdefault(entry["scope"], {})[entry["field"]] = entry
        self._prohibited_by_field: dict[str, dict[str, Any]] = {
            entry["field"]: entry for entry in fixture["prohibited_fields"]
        }

    def transform_adapter_input(
        self,
        adapter: str,
        envelope_context: dict[str, Any],
        raw_input: dict[str, Any],
    ) -> dict[str, Any]:
        if adapter not in ("boinc", "foldingathome"):
            raise ValueError(f"unsupported adapter: {adapter!r}")

        for ctx_key in REQUIRED_ENVELOPE_CONTEXT_FIELDS:
            if ctx_key not in envelope_context or not envelope_context[ctx_key]:
                return {
                    "decision": "rejected",
                    "destination": "rejected",
                    "output": None,
                    "rejected_fields": [{"field": ctx_key, "reason": "missing_required_context"}],
                }
        for uuid_key in ("tenant_id", "device_id", "observation_id", "source_id"):
            if not UUID_RE.match(str(envelope_context[uuid_key])):
                return {
                    "decision": "rejected",
                    "destination": "rejected",
                    "output": None,
                    "rejected_fields": [{"field": uuid_key, "reason": "invalid_uuid"}],
                }

        adapter_rules = self._allowlist_by_scope.get(adapter, {})
        approved_payload: dict[str, Any] = {}
        rejected_fields: list[dict[str, str]] = []

        for field_name, field_value in raw_input.items():
            prohibited = self._prohibited_by_field.get(field_name)
            if prohibited is not None and prohibited["scope"] != "catalog_only":
                rejected_fields.append({"field": field_name, "reason": prohibited["reason"]})
                continue
            rule = adapter_rules.get(field_name)
            if rule is None:
                rejected_fields.append({"field": field_name, "reason": "unknown_field_not_allowlisted"})
                continue
            approved_payload[field_name] = copy.deepcopy(field_value)

        missing_required = [
            name
            for name, rule in adapter_rules.items()
            if rule["requirement"] == "required" and name not in approved_payload
        ]
        if missing_required:
            for req in missing_required:
                rejected_fields.append({"field": req, "reason": "missing_required_field"})
            return {
                "decision": "rejected",
                "destination": "rejected",
                "output": None,
                "rejected_fields": rejected_fields,
            }

        raw_digest = _canonical_sha256(approved_payload)
        output = {
            "tenant_id": envelope_context["tenant_id"],
            "device_id": envelope_context["device_id"],
            "observation_id": envelope_context["observation_id"],
            "source_id": envelope_context["source_id"],
            "source_record_id": envelope_context["source_record_id"],
            "observed_at": envelope_context["observed_at"],
            "ingested_at": envelope_context["ingested_at"],
            "collector_version": envelope_context["collector_version"],
            "schema_version": envelope_context["schema_version"],
            "adapter": adapter,
            "destination": "user_data",
            "retention_class": "raw_data",
            "raw_digest": raw_digest,
            "normalized_value": {
                "claims": approved_payload,
                "unverified": True,
                "compute_participation": False,
            },
            "catalog_id": None,
            "match_confidence": None,
        }
        decision = "accepted_minimized" if rejected_fields else "accepted"
        return {
            "decision": decision,
            "destination": "user_data",
            "output": output,
            "rejected_fields": rejected_fields,
        }

    def project_to_catalog(
        self,
        target_catalog: str,
        candidate_input: dict[str, Any],
    ) -> dict[str, Any]:
        if target_catalog not in ("hardware_catalog", "software_catalog"):
            raise ValueError(f"unsupported catalog target: {target_catalog!r}")

        catalog_rules = self._allowlist_by_scope.get(target_catalog, {})
        projected: dict[str, Any] = {}
        rejected_fields: list[dict[str, str]] = []

        for field_name, field_value in candidate_input.items():
            prohibited = self._prohibited_by_field.get(field_name)
            if prohibited is not None:
                rejected_fields.append({"field": field_name, "reason": prohibited["reason"]})
                continue
            if field_name not in catalog_rules:
                rejected_fields.append({"field": field_name, "reason": "unknown_field_not_allowlisted"})
                continue
            nested_leaks = _find_nested_keys(field_value, FORBIDDEN_CATALOG_KEYS)
            if nested_leaks:
                rejected_fields.append(
                    {"field": field_name, "reason": "prohibited_nested_unit_or_tenant_field"}
                )
                continue
            projected[field_name] = copy.deepcopy(field_value)

        return {
            "target_catalog": target_catalog,
            "projected": projected,
            "rejected_fields": rejected_fields,
        }


# ------------------------------------------------------------- metadata checks

def test_fixture_metadata_is_synthetic_and_secret_free() -> None:
    fixture = _fixture()
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    rendered = json.dumps(fixture)
    for marker in ("BEGIN PRIVATE KEY", "-----BEGIN", "ghp_", "github_pat_", "AKIA"):
        assert marker not in rendered, marker


def test_every_allowlisted_field_has_purpose_sensitivity_destination_and_retention() -> None:
    fixture = _fixture()
    valid_sensitivity = set(fixture["sensitivity_classes"])
    valid_retention = set(fixture["retention_classes"])
    valid_destinations = set(fixture["destinations"]) - {"rejected"}

    seen_pairs: set[tuple[str, str]] = set()
    for entry in fixture["field_allowlist"]:
        pair = (entry["scope"], entry["field"])
        assert pair not in seen_pairs, f"duplicate allowlist entry: {pair}"
        seen_pairs.add(pair)
        assert entry["purpose"].strip(), pair
        assert entry["sensitivity"] in valid_sensitivity, pair
        assert entry["destination"] in valid_destinations, pair
        assert entry["retention_class"] in valid_retention, pair
        assert entry["requirement"] in ("required", "optional", "projected"), pair


# ------------------------------------------------------ adapter transformation

def test_adapter_cases_and_rejected_field_reasons() -> None:
    fixture = _fixture()
    gate = MinimizationGate(fixture)
    kinds = {case["kind"] for case in fixture["adapter_cases"]}
    assert {"positive", "negative", "boundary"} <= kinds

    for case in fixture["adapter_cases"]:
        raw_input = _entries_to_dict(case["input_entries"])
        result = gate.transform_adapter_input(
            adapter=case["adapter"],
            envelope_context=case["envelope_context"],
            raw_input=raw_input,
        )
        expected = case["expected"]
        assert result["decision"] == expected["decision"], case["case_id"]
        assert result["destination"] == expected["destination"], case["case_id"]
        assert result["rejected_fields"] == expected["rejected_fields"], case["case_id"]

        if expected["decision"] == "rejected":
            assert result["output"] is None, case["case_id"]
        else:
            output = result["output"]
            assert output is not None, case["case_id"]
            assert list(output["normalized_value"]["claims"].keys()) == expected["approved_fields"], (
                case["case_id"]
            )
            assert output["normalized_value"]["unverified"] is True, case["case_id"]
            assert output["normalized_value"]["compute_participation"] is False, case["case_id"]
            for ctx_key in REQUIRED_ENVELOPE_CONTEXT_FIELDS:
                assert output[ctx_key] == case["envelope_context"][ctx_key], (
                    case["case_id"],
                    ctx_key,
                )
            assert output["raw_digest"].startswith("sha256:"), case["case_id"]
            # Rejected fields must never influence raw_digest or appear anywhere in output.
            rendered_output = json.dumps(output)
            for rejected in expected["rejected_fields"]:
                rejected_name = rejected["field"]
                assert rejected_name not in output["normalized_value"]["claims"], rejected_name
                if rejected_name in raw_input and isinstance(raw_input[rejected_name], str):
                    assert raw_input[rejected_name] not in rendered_output, rejected_name


def test_unknown_fields_never_silently_flow_through() -> None:
    fixture = _fixture()
    gate = MinimizationGate(fixture)
    ctx = copy.deepcopy(fixture["adapter_cases"][0]["envelope_context"])
    raw_input = _entries_to_dict(fixture["adapter_cases"][0]["input_entries"])
    raw_input["arbitrary_unclassified_key"] = "synthetic-unexpected-value"
    raw_input["nested_surprise"] = {"secret_like": "synthetic-never-flow"}

    result = gate.transform_adapter_input("boinc", ctx, raw_input)
    assert result["decision"] == "accepted_minimized"
    assert result["rejected_fields"] == [
        {"field": "arbitrary_unclassified_key", "reason": "unknown_field_not_allowlisted"},
        {"field": "nested_surprise", "reason": "unknown_field_not_allowlisted"},
    ]
    claims = result["output"]["normalized_value"]["claims"]
    assert "arbitrary_unclassified_key" not in claims
    assert "nested_surprise" not in claims

    missing_ctx = dict(ctx)
    missing_ctx.pop("source_id")
    ctx_fail = gate.transform_adapter_input("boinc", missing_ctx, raw_input)
    assert ctx_fail["decision"] == "rejected"
    assert ctx_fail["rejected_fields"] == [{"field": "source_id", "reason": "missing_required_context"}]


# -------------------------------------- duplicate names & differing source_ids

def test_duplicate_names_with_differing_source_ids_preserve_distinct_lineage() -> None:
    fixture = _fixture()
    gate = MinimizationGate(fixture)

    for case in fixture["duplicate_name_differing_source_cases"]:
        outputs: list[dict[str, Any]] = []
        for record in case["records"]:
            raw_input = _entries_to_dict(record["input_entries"])
            result = gate.transform_adapter_input(
                adapter=record["adapter"],
                envelope_context=record["envelope_context"],
                raw_input=raw_input,
            )
            assert result["decision"] == "accepted_minimized", case["case_id"]
            output = result["output"]
            assert output is not None
            outputs.append(output)

        assert len(outputs) == 2
        assert outputs[0]["source_id"] != outputs[1]["source_id"]
        assert outputs[0]["source_record_id"] != outputs[1]["source_record_id"]
        assert outputs[0]["raw_digest"] != outputs[1]["raw_digest"]
        assert outputs[0]["device_id"] == outputs[1]["device_id"]
        assert outputs[0]["observed_at"] == outputs[1]["observed_at"]
        assert outputs[0]["ingested_at"] != outputs[1]["ingested_at"]
        assert outputs[0]["normalized_value"]["claims"]["p_model"] == case["shared_product_label"]
        assert (
            outputs[1]["normalized_value"]["claims"]["info.gpus"][0]["description"]
            == case["shared_product_label"]
        )
        for output in outputs:
            rendered = json.dumps(output)
            assert "synthetic-cpid-dup-001" not in rendered
            assert "synthetic-donor-dup" not in rendered


# -------------------------------------------- catalog projection gate & golden

def test_catalog_projection_golden_snapshots_omit_tenant_serial_and_device_uuid() -> None:
    fixture = _fixture()
    gate = MinimizationGate(fixture)

    for case in fixture["catalog_projection_cases"]:
        candidate_input = _entries_to_dict(case["input_entries"])
        result = gate.project_to_catalog(case["target_catalog"], candidate_input)
        assert result["rejected_fields"] == case["expected_rejected_fields"], case["case_id"]
        assert result["projected"] == case["expected_golden_output"], case["case_id"]

        # Verify absence of any tenant identifiers, serials, or device UUIDs at any depth.
        leaks = _find_nested_keys(result["projected"], FORBIDDEN_CATALOG_KEYS)
        assert leaks == [], (case["case_id"], leaks)


def test_catalog_projection_rejects_nested_prohibited_fields_and_unknown_target() -> None:
    fixture = _fixture()
    gate = MinimizationGate(fixture)

    nested_bad = {
        "catalog_id": "33333333-3333-4333-8333-333333333399",
        "manufacturer": "ExampleHardwareCorp",
        "specifications": {"cores": 8, "serial_number": "synthetic-nested-serial"},
        "source_references": [{"url": "https://example.invalid/ref", "tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}],
    }
    res = gate.project_to_catalog("hardware_catalog", nested_bad)
    assert res["projected"] == {
        "catalog_id": "33333333-3333-4333-8333-333333333399",
        "manufacturer": "ExampleHardwareCorp",
    }
    assert res["rejected_fields"] == [
        {"field": "specifications", "reason": "prohibited_nested_unit_or_tenant_field"},
        {"field": "source_references", "reason": "prohibited_nested_unit_or_tenant_field"},
    ]

    try:
        gate.project_to_catalog("user_data", {"catalog_id": "x"})
    except ValueError as err:
        assert "unsupported catalog target" in str(err)
    else:
        raise AssertionError("expected ValueError for unsupported catalog target")


# ------------------------------------------------------------------ doc-sync

def _parse_markdown_table(doc: str, marker_name: str) -> list[list[str]]:
    begin = f"<!-- BEGIN {marker_name} -->"
    end = f"<!-- END {marker_name} -->"
    block = doc.split(begin, 1)[1].split(end, 1)[0]
    rows: list[list[str]] = []
    header_seen = False
    for line in block.strip().splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells or all(c.startswith("-") for c in cells):
            continue
        if not header_seen:
            header_seen = True
            continue
        rows.append(cells)
    return rows


def test_doc_allowlist_and_prohibited_tables_match_fixture() -> None:
    fixture = _fixture()
    doc = _doc()

    allowlist_rows = _parse_markdown_table(doc, "field-allowlist")
    expected_allowlist = [
        [
            entry["field"],
            entry["scope"],
            entry["requirement"],
            entry["purpose"],
            entry["sensitivity"],
            entry["destination"],
            entry["retention_class"],
        ]
        for entry in fixture["field_allowlist"]
    ]
    assert allowlist_rows == expected_allowlist

    prohibited_rows = _parse_markdown_table(doc, "prohibited-fields")
    expected_prohibited = [
        [
            entry["field"],
            entry["scope"],
            entry["reason"],
            entry["sensitivity"],
            entry["destination"],
            entry["retention_class"],
        ]
        for entry in fixture["prohibited_fields"]
    ]
    assert prohibited_rows == expected_prohibited


def test_doc_links_resolve_and_contain_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (MINIMIZATION_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "AKIA"):
        assert marker not in doc, marker
