"""Executable contract verifier for UAD-E19-WP07-T01 (#1416) and ST01 (#1437).

Verifies doc parity, pinned SHA-256 source digests, disposable-workspace execution
of the tutorial script extracted from docs/collectors/development.md under a
forbidden-launch sentinel, and cross-contract compliance with:
  - packages/uad_collector_interface/interface.py
  - schemas/observations/observation-envelope/observation_envelope.py
  - packages/uad_provenance/source_provenance.py
  - collectors/foldingathome/explicit-workload-opt-in/workload_consent.py
  - collectors/foldingathome/resource-limitations/fah_resource_controls.py
  - collectors/boinc/error-handling/boinc_errors.py

100% offline, Python 3.12+ stdlib only, synthetic fixtures only.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_collector_interface.interface import (  # noqa: E402
    Bounds,
    CancelResult,
    CollectResult,
    Collector,
    CollectorContext,
    CollectorState,
    HealthResult,
    OperationStatus,
    ProbeResult,
)
from uad_provenance.source_provenance import canonical, match_id, sha256  # noqa: E402


def _load_module(mod_name: str, path: Path) -> Any:
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load module from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


OBS_ENVELOPE = _load_module(
    "uad_e19_wp07_obs_envelope",
    ROOT / "schemas" / "observations" / "observation-envelope" / "observation_envelope.py",
)
FAH_CONSENT = _load_module(
    "uad_e19_wp07_fah_consent",
    ROOT / "collectors" / "foldingathome" / "explicit-workload-opt-in" / "workload_consent.py",
)
FAH_LIMITS = _load_module(
    "uad_e19_wp07_fah_limits",
    ROOT / "collectors" / "foldingathome" / "resource-limitations" / "fah_resource_controls.py",
)
BOINC_ERRORS = _load_module(
    "uad_e19_wp07_boinc_errors",
    ROOT / "collectors" / "boinc" / "error-handling" / "boinc_errors.py",
)

FORBIDDEN_CATALOG_KEYS = frozenset(
    {
        "serial_number",
        "unit_serial",
        "physical_serial",
        "tenant_id",
        "user_id",
        "device_id",
        "device_uuid",
        "enrollment_id",
        "observation_id",
        "installation_id",
        "hostname",
        "mac_address",
        "asset_tag",
        "system_uuid",
        "smbios_uuid",
        "raw_value",
        "raw_payload",
    }
)


def extract_marked_block(doc_text: str, marker: str) -> str:
    """Return text between <!-- BEGIN marker --> and <!-- END marker -->."""
    pattern = re.compile(
        rf"<!--\s*BEGIN\s+{re.escape(marker)}\s*-->(.*?)<!--\s*END\s+{re.escape(marker)}\s*-->",
        re.DOTALL,
    )
    match = pattern.search(doc_text)
    if match is None:
        raise ValueError(f"missing marked block: {marker}")
    return match.group(1).strip()


def extract_tutorial_script(doc_text: str) -> str:
    """Extract the Python source code from the tutorial-adapter-script block."""
    block = extract_marked_block(doc_text, "tutorial-adapter-script")
    fence = re.search(r"```python\n(.*?)```", block, re.DOTALL)
    if fence is None:
        raise ValueError("tutorial-adapter-script block does not contain a python fence")
    return fence.group(1).strip() + "\n"


def parse_markdown_table(block_text: str) -> list[dict[str, str]]:
    """Parse a GitHub-flavored markdown table into normalized row dicts."""
    lines = [line.strip() for line in block_text.splitlines() if line.strip().startswith("|")]
    if len(lines) < 3:
        raise ValueError("expected header, separator, and at least one row")
    headers = [cell.strip().replace("`", "") for cell in lines[0].strip("|").split("|")]
    rows: list[dict[str, str]] = []
    for raw_line in lines[2:]:
        cells = [cell.strip().replace("`", "") for cell in raw_line.strip("|").split("|")]
        if len(cells) != len(headers):
            raise ValueError(f"column mismatch: {cells!r} vs {headers!r}")
        rows.append(dict(zip(headers, cells)))
    return rows


def verify_pinned_inputs(repo_root: Path, fixture: dict[str, Any]) -> list[str]:
    """Verify every pinned file exists and matches its SHA-256 digest."""
    errors: list[str] = []
    for entry in fixture.get("pinned_inputs", []):
        rel_path = entry["path"]
        target = repo_root / rel_path
        if not target.is_file():
            errors.append(f"pinned_missing:{rel_path}")
            continue
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != entry["sha256"]:
            errors.append(f"pinned_digest_mismatch:{rel_path}:{actual}!={entry['sha256']}")
    return errors


def verify_doc_parity(doc_text: str, fixture: dict[str, Any]) -> list[str]:
    """Verify markdown tables and ST01 consent-design links in development.md match the fixture."""
    errors: list[str] = []

    status_rows = parse_markdown_table(extract_marked_block(doc_text, "status-mapping-table"))
    doc_dispositions = [row["Disposition"] for row in status_rows]
    fix_dispositions = [row["disposition"] for row in fixture["status_mapping_table"]]
    if doc_dispositions != fix_dispositions:
        errors.append(f"status_table_dispositions_mismatch:{doc_dispositions}!={fix_dispositions}")
    for doc_row, fix_row in zip(status_rows, fixture["status_mapping_table"]):
        if doc_row["Adapter Status (OperationStatus)"] != fix_row["adapter_status"]:
            errors.append(f"status_mismatch:{fix_row['disposition']}")
        if doc_row["Retryable"] != str(fix_row["retryable"]).lower():
            errors.append(f"retryable_mismatch:{fix_row['disposition']}")
        if doc_row["Envelope quality.state"] != fix_row["quality_state"]:
            errors.append(f"quality_state_mismatch:{fix_row['disposition']}")
        if doc_row["Emit Records"] != str(fix_row["emit_records"]).lower():
            errors.append(f"emit_records_mismatch:{fix_row['disposition']}")

    ts_rows = parse_markdown_table(extract_marked_block(doc_text, "timestamp-normalization-rules"))
    if [r["Rule ID"] for r in ts_rows] != [r["rule_id"] for r in fixture["timestamp_normalization_rules"]]:
        errors.append("timestamp_rules_mismatch")

    key_rows = parse_markdown_table(extract_marked_block(doc_text, "source-key-rules"))
    if [r["Key Name"] for r in key_rows] != [r["key_name"] for r in fixture["source_key_rules"]]:
        errors.append("source_key_rules_mismatch")

    consent_rows = parse_markdown_table(extract_marked_block(doc_text, "consent-separation-table"))
    if [r["Capability"] for r in consent_rows] != [r["capability"] for r in fixture["consent_separation_rules"]]:
        errors.append("consent_separation_mismatch")

    required_consent_links = (
        "../security/consent.md",
        "../planning/e03/limits.md",
        "../planning/e05/workload-consent.md",
        "../planning/e05/resource-controls.md",
    )
    for link in required_consent_links:
        if link not in doc_text:
            errors.append(f"missing_consent_design_link:{link}")

    return errors


def load_tutorial_module_in_workspace(
    doc_text: str,
    fixture: dict[str, Any],
    workspace_dir: Path,
    *,
    module_name: str = "e19_wp07_disposable_tutorial",
) -> tuple[Any, Path]:
    """Write extracted tutorial script and fixture copy into workspace_dir and load it."""
    workspace_dir.mkdir(parents=True, exist_ok=True)
    script_path = workspace_dir / "tutorial_probe.py"
    fixture_copy_path = workspace_dir / "fixture.json"
    script_path.write_text(extract_tutorial_script(doc_text), encoding="utf-8")
    fixture_copy_path.write_text(json.dumps(fixture, indent=2), encoding="utf-8")

    spec = importlib.util.spec_from_file_location(module_name, script_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"failed to load tutorial script from {script_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod, fixture_copy_path


def find_forbidden_keys_in_object(obj: Any) -> list[str]:
    """Walk nested dicts/lists and return any forbidden catalog unit/tenant keys."""
    found: list[str] = []

    def _walk(node: Any, prefix: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                key_lower = str(k).lower()
                if key_lower in FORBIDDEN_CATALOG_KEYS:
                    found.append(f"{prefix}.{k}" if prefix else str(k))
                _walk(v, f"{prefix}.{k}" if prefix else str(k))
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{prefix}[{idx}]")

    _walk(obj, "")
    return found


@dataclass
class SyntheticTutorialCollector(Collector):
    """Collector ABC adapter wrapping the tutorial probe for contract testing."""

    tutorial_mod: Any
    defaults: dict[str, Any]
    case: dict[str, Any]
    _cancelled: bool = field(default=False, init=False)
    _last_status: OperationStatus = field(default=OperationStatus.OK, init=False)
    _source_reads: int = field(default=0, init=False)

    def probe(self, ctx: CollectorContext | None = None) -> ProbeResult:
        ctx = ctx if ctx is not None else CollectorContext()
        if self._cancelled or ctx.cancelled:
            self._last_status = OperationStatus.CANCELLED
            return ProbeResult(status=OperationStatus.CANCELLED, side_effects=False)
        if ctx.expired:
            self._last_status = OperationStatus.TIMEOUT
            return ProbeResult(status=OperationStatus.TIMEOUT, side_effects=False)
        behavior = self.case["probe_behavior"]
        consent = self.case["consent"]
        if consent.get("passive_discovery") != "active":
            self._last_status = OperationStatus.ERROR
            return ProbeResult(
                status=OperationStatus.ERROR,
                supported=(),
                unsupported=("passive_install_discovery",),
                side_effects=False,
            )
        if not behavior.get("supported", True):
            self._last_status = OperationStatus.UNSUPPORTED
            return ProbeResult(
                status=OperationStatus.UNSUPPORTED,
                supported=(),
                unsupported=("passive_install_discovery",),
                side_effects=False,
            )
        self._last_status = OperationStatus.OK
        return ProbeResult(
            status=OperationStatus.OK,
            supported=("passive_install_discovery", "host_cpu_count"),
            unsupported=("workload_execution",),
            side_effects=False,
        )

    def collect(
        self,
        ctx: CollectorContext | None = None,
        bounds: Bounds | None = None,
    ) -> CollectResult:
        ctx = ctx if ctx is not None else CollectorContext()
        bounds = bounds if bounds is not None else Bounds()
        if self._cancelled or ctx.cancelled:
            self._last_status = OperationStatus.CANCELLED
            return CollectResult(status=OperationStatus.CANCELLED)
        if ctx.expired:
            self._last_status = OperationStatus.TIMEOUT
            return CollectResult(status=OperationStatus.TIMEOUT)

        probe = self.tutorial_mod.InProcessSyntheticProbe(defaults=self.defaults)
        with self.tutorial_mod.ForbiddenLaunchSentinel():
            result = probe.probe_and_collect(self.case)
        self._source_reads += probe.source_reads

        status = OperationStatus(result["collect_status"])
        self._last_status = status
        envelopes = tuple(result["envelopes"])
        truncated = len(envelopes) > bounds.max_records
        emitted = envelopes[: bounds.max_records]
        partial = status is OperationStatus.PARTIAL or truncated
        return CollectResult(
            status=OperationStatus.PARTIAL if (partial and status is OperationStatus.OK) else status,
            records=emitted,
            partial=partial,
            truncated=truncated,
        )

    def cancel(self) -> CancelResult:
        self._cancelled = True
        self._last_status = OperationStatus.CANCELLED
        return CancelResult(status=OperationStatus.OK, acknowledged=True)

    def health(self) -> HealthResult:
        if self._cancelled:
            return HealthResult(state=CollectorState.CANCELLED, status=OperationStatus.OK)
        if self._last_status is OperationStatus.ERROR:
            return HealthResult(
                state=CollectorState.UNHEALTHY,
                status=OperationStatus.ERROR,
                detail="consent opt-out or permission denied",
            )
        return HealthResult(state=CollectorState.IDLE, status=OperationStatus.OK)


def validate_report_against_repo_contracts(
    report: dict[str, Any],
    fixture: dict[str, Any],
) -> list[str]:
    """Cross-check tutorial output against repo envelope, provenance, error, and consent contracts."""
    errors: list[str] = []
    defaults = fixture["defaults"]

    if report["sentinel_blocked_calls"] != 0:
        errors.append(f"sentinel_blocked_calls_nonzero:{report['sentinel_blocked_calls']}")
    if report["total_workload_launches"] != 0:
        errors.append(f"workload_launches_nonzero:{report['total_workload_launches']}")

    for case_res in report["results"]:
        cid = case_res["case_id"]
        for env in case_res.get("envelopes", []):
            validation_errs = OBS_ENVELOPE.validate(env)
            if validation_errs:
                errors.append(f"envelope_invalid:{cid}:{validation_errs}")

            expected_idem = OBS_ENVELOPE.idempotency_key(
                env["tenant_id"], env["source_id"], env["source_record_id"]
            )
            if env["idempotency_key"] != expected_idem:
                errors.append(f"idempotency_key_mismatch:{cid}")

            raw_digest = sha256(canonical(env["raw_value"]["payload"]))
            expected_match = match_id(
                env["tenant_id"], env["source_id"], env["source_record_id"], raw_digest
            )
            if env["normalized_value"]["match_id"] != expected_match:
                errors.append(f"match_id_mismatch:{cid}")

            if env["catalog_id"] is not None or env["match_confidence"] is not None:
                errors.append(f"unexpected_catalog_match:{cid}")

        # Validate error taxonomy alignment with collectors/boinc/error-handling
        if case_res["disposition"] == "permission_denied":
            cat, retryable = BOINC_ERRORS.TAXONOMY["permission_denied"]
            if case_res["category"] != cat or case_res["retryable"] != retryable:
                errors.append(f"boinc_error_taxonomy_mismatch:{cid}")
            if case_res["error_envelope"]["payload"] != BOINC_ERRORS.REDACTION_SENTINEL:
                errors.append(f"redaction_sentinel_mismatch:{cid}")

        if case_res["disposition"] == "timeout":
            cat, retryable = BOINC_ERRORS.TAXONOMY["timeout"]
            if case_res["category"] != cat or case_res["retryable"] != retryable:
                errors.append(f"timeout_taxonomy_mismatch:{cid}")

    # Cross-check ST01 workload refusal via WorkloadConsent and FAH resource limits
    consent_ledger = FAH_CONSENT.WorkloadConsent()
    if consent_ledger.policy("synthetic-tutorial-workload") is not FAH_CONSENT.WorkloadPolicy.DENY_COMPUTE:
        errors.append("workload_consent_default_not_deny")
    if consent_ledger.control_plane_calls != 0:
        errors.append("workload_consent_control_plane_calls_nonzero")

    decision = FAH_LIMITS.evaluate_policy(
        ceilings={},
        consent={"state": "off", "expires_at": None},
        request={"cmd": "launch", "installation_id": defaults["installation_id"]},
        now=defaults["ingested_at"],
    )
    if decision.decision != FAH_LIMITS.REFUSE_COMMAND or decision.command_accepted is not False:
        errors.append("fah_resource_controls_did_not_refuse_command")

    return errors
