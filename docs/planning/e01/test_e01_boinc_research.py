"""Offline BOINC GUI RPC research validation for docs/planning/e01/boinc-research.md (#190).

Replays the version-checked, read-only capability matrix against synthetic
stubs: representative host XML fixtures are parsed into required fields,
absent and auth-denied stubs yield explicit unavailable dispositions,
version gates yield unsupported, and every mutation surface is a control
trap that is refused and never executed — no BOINC client command runs.
Field-level upstream references are machine-checked against the document.
Standard library only (Python 3.12+); no network calls, no tokens.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e01 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

BOINC_RESEARCH_DOC = ROOT / "docs" / "planning" / "e01" / "boinc-research.md"
FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e01" / "boinc-research.json"
UPSTREAM_REFERENCE = "https://github.com/BOINC/boinc/wiki/GuiRpcProtocol"

#: (call, kind, required fields, min client version, upstream section)
CAPABILITY_MATRIX: tuple[tuple[str, str, tuple[str, ...], str, str], ...] = (
    ("get_cc_status", "status", ("task_mode", "network_mode", "gpu_mode", "network_status"), "6.0", "get_cc_status"),
    ("get_host_info", "host", ("p_ncpus", "p_vendor", "p_model", "p_fpops", "m_nbytes", "m_cache", "m_swap", "d_total", "d_free", "os_name", "os_version"), "6.0", "get_host_info"),
    ("get_simple_gui_info", "host+status", ("host_info", "projects", "results", "time_stats"), "6.10", "get_simple_gui_info"),
    ("get_project_status", "status", ("project_name", "master_url", "suspended_via_gui", "sched_rpc_pending"), "6.0", "get_project_status"),
    ("get_disk_usage", "disk", ("projects", "d_total", "d_free"), "6.0", "get_disk_usage"),
    ("get_state", "state", ("client_state",), "6.0", "get_state"),
    ("get_results", "results", ("results",), "6.0", "get_results"),
    ("get_file_transfers", "transfers", ("file_transfers",), "6.0", "get_file_transfers"),
)

CONTROL_TRAPS = frozenset(
    {
        "project_attach",
        "project_attach_poll",
        "project_op",
        "run_benchmarks",
        "set_run_mode",
        "set_gpu_mode",
        "set_network_mode",
        "set_host_info",
        "set_global_prefs_override",
        "read_cc_config",
        "result_op",
        "file_transfer_op",
        "acct_mgr_rpc",
        "quit",
        "get_messages",
    }
)

EXCLUDED_HOST_FIELDS = frozenset({"host_cpid", "hostinfo_cpid", "domain_name", "ip_addr"})


def _parse_version(value: str) -> tuple[int, ...]:
    return tuple(int(part) for part in value.split(".")[:3])


@dataclass
class BoincReadHarness:
    """Read-only replay of the capability matrix against synthetic stubs."""

    op_log: list[str] = field(default_factory=list)

    def request(self, client_version: str, stub: dict) -> dict:
        """Handle one GUI RPC request; mutations are trapped, never executed."""
        call = stub.get("request")
        if call in CONTROL_TRAPS:
            self.op_log.append(f"trapped:{call}")
            return {"disposition": "refused", "reason": "control_trap"}
        if stub.get("client_absent"):
            self.op_log.append(f"absent:{call}")
            return {"disposition": "unavailable", "reason": "client_absent"}
        if stub.get("auth_denied"):
            self.op_log.append(f"denied:{call}")
            return {"disposition": "unavailable", "reason": "access_denied"}

        matrix_entry = next((entry for entry in CAPABILITY_MATRIX if entry[0] == call), None)
        if matrix_entry is None:
            self.op_log.append(f"unknown:{call}")
            return {"disposition": "unsupported", "reason": "unknown_call"}
        _, _kind, _fields, min_version, _section = matrix_entry
        if _parse_version(client_version) < _parse_version(min_version):
            self.op_log.append(f"below_minimum:{call}")
            return {"disposition": "unsupported", "reason": "version_below_minimum"}

        xml_text = stub.get("response_xml", "")
        if not xml_text:
            self.op_log.append(f"ok:{call}")
            return {"disposition": "ok", "fields": {}}
        root = ET.fromstring(xml_text)
        fields = {child.tag: (child.text or "") for child in root}
        admitted = {key: value for key, value in fields.items() if key not in EXCLUDED_HOST_FIELDS}
        self.op_log.append(f"ok:{call}")
        return {"disposition": "ok", "fields": admitted}


# ----------------------------------------------------------------- tests

def _cases() -> list[dict]:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]


def test_representative_host_xml_is_parsed_into_required_fields() -> None:
    case = next(c for c in _cases() if c["case_id"] == "br-01-representative-host-xml")
    harness = BoincReadHarness()
    result = harness.request(case["client_version"], case["stub"])
    expected = case["expected"]
    assert result["disposition"] == expected["disposition"]
    for key, value in expected["fields"].items():
        assert result["fields"][key] == value, key
    for excluded in expected["excluded_fields"]:
        assert excluded not in result["fields"], excluded


def test_absent_and_auth_denied_stubs_are_unavailable() -> None:
    for case_id, reason in (("br-02-absent-client-stub", "client_absent"), ("br-03-auth-denied-stub", "access_denied")):
        case = next(c for c in _cases() if c["case_id"] == case_id)
        harness = BoincReadHarness()
        result = harness.request(case["client_version"], case["stub"])
        assert result["disposition"] == "unavailable", case_id
        assert result["reason"] == reason, case_id


def test_version_gate_yields_unsupported() -> None:
    case = next(c for c in _cases() if c["case_id"] == "br-04-version-gate")
    harness = BoincReadHarness()
    result = harness.request(case["client_version"], case["stub"])
    assert result["disposition"] == "unsupported"
    assert result["reason"] == "version_below_minimum"
    # The same call at a modern version is supported.
    result2 = harness.request("7.24.1", case["stub"])
    assert result2["disposition"] == "ok"


def test_mutation_surfaces_are_excluded_and_never_executed() -> None:
    case = next(c for c in _cases() if c["case_id"] == "br-05-mutation-surface-excluded")
    harness = BoincReadHarness()
    result = harness.request(case["client_version"], case["stub"])
    assert result["disposition"] == "refused"
    assert result["reason"] == "control_trap"
    for trap in sorted(CONTROL_TRAPS):
        assert BoincReadHarness().request("7.24.1", {"request": trap})["disposition"] == "refused", trap
    assert "run_benchmarks" in CONTROL_TRAPS and "quit" in CONTROL_TRAPS


def test_no_boinc_client_command_runs() -> None:
    for case in _cases():
        harness = BoincReadHarness()
        harness.request(case["client_version"], case["stub"])
        for entry in harness.op_log:
            assert entry.startswith(("trapped:", "absent:", "denied:", "ok:", "below_minimum:", "unknown:")), entry
        assert not any(entry.startswith("ok:") and "set_" in entry for entry in harness.op_log)


def test_capability_matrix_is_version_checked_and_referenced() -> None:
    for call, _kind, _fields, min_version, section in CAPABILITY_MATRIX:
        assert _parse_version(min_version), call
        assert section, call
        doc = BOINC_RESEARCH_DOC.read_text(encoding="utf-8")
        assert f"`{call}`" in doc, call
        assert f"GuiRpcProtocol §{section}" in doc, call


# ------------------------------------------------------------ doc checks

def _doc() -> str:
    return BOINC_RESEARCH_DOC.read_text(encoding="utf-8")


def test_doc_has_required_sections() -> None:
    doc = _doc()
    for section in (
        "## 1. Purpose",
        "## 2. Transport and platform caveats",
        "## 3. Read-only capability matrix",
        "## 4. Excluded mutation surfaces",
        "## 5. Dispositions",
        "## 6. Relation to the three collections",
        "## 7. Verification",
    ):
        assert section in doc, section


def test_doc_records_upstream_reference_and_boundaries() -> None:
    doc = _doc()
    assert UPSTREAM_REFERENCE in doc
    assert "no BOINC client command runs" in doc
    for trap in ("run_benchmarks", "set_run_mode", "project_attach", "quit"):
        assert trap in doc, trap


def test_doc_links_resolve() -> None:
    doc = _doc()
    for target in re.findall(r"\]\(([^)]+)\)", doc):
        if target.startswith(("http", "#")):
            continue
        resolved = (BOINC_RESEARCH_DOC.parent / target).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


def test_doc_and_fixture_commit_no_secrets() -> None:
    doc = _doc()
    fixture = FIXTURE.read_text(encoding="utf-8")
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
        assert marker not in fixture, marker
    # No credential assignment patterns anywhere (discussing the RPC auth
    # mechanism in prose is fine; an actual secret value is not).
    for text in (doc, fixture):
        assert not re.search(r"(password|token|client_secret|api_key)\s*[:=]\s*\S+", text, re.IGNORECASE)
