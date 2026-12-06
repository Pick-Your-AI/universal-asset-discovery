"""Version constraint validation and evaluation (#721, UAD-E10-WP12-T01).

Validates and evaluates version constraints using the ecosystem comparators in
``package-identifiers/versions.py``. Standard library only; Python 3.12+.

Rules:

* The exact input constraint syntax is retained and re-served; parsing is pure
  (regex over strings) and never executes untrusted code (no ``eval``/``exec``).
* Every operator is compared with the ecosystem comparator; an invalid or
  unknown operator is reported explicitly (``unknown_operators``), never
  silently dropped.
* The result records the pinned comparator/version per term and the candidate's
  prerelease status.
* An unsupported ecosystem is refused.
* software_catalog never stores device installations: tenant, device,
  installation and serial keys are refused at any depth (#714 rule).
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"

_VERSIONS_DIR = str(Path(__file__).resolve().parents[1] / "package-identifiers")
if _VERSIONS_DIR not in sys.path:
    sys.path.insert(0, _VERSIONS_DIR)
from versions import VALID_ECOSYSTEMS, compare_versions  # noqa: E402

OPERATOR_RE = re.compile(r"^\s*(\^|~|~=|===|==|!=|>=|<=|>|<|=|\*|x)?\s*(.*)$")

#: Operators allowed per ecosystem (anything else is explicit ``unknown``).
ECOSYSTEM_OPERATORS = {
    "semver": {"^", "~", ">=", "<=", ">", "<", "=", "==", "*", "x", ""},
    "pep440": {"==", "!=", ">=", "<=", ">", "<", "~=", "===", ""},
    "deb": {">=", "<=", ">", "<", "=", "==", ""},
    "rpm": {">=", "<=", ">", "<", "=", "==", ""},
    "msi": {">=", "<=", ">", "<", "=", "==", ""},
    "brew": {"=", "==", ""},
    "macos_bundle": {"=", "==", ""},
}

FORBIDDEN_KEYS = {
    "serial_number", "unit_serial", "physical_serial", "device_id", "device_uuid",
    "tenant_id", "user_id", "principal_id", "enrollment_id", "installation_id",
    "installed_at", "installed_on", "host_id", "hostname", "mac_address",
    "raw_value", "raw_payload",
}
FORBIDDEN_KEY_SUBSTRINGS = ("serial", "install")


def find_forbidden_keys(payload: Any) -> list[str]:
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = key.lower()
            if (key in FORBIDDEN_KEYS or any(token in lowered for token in FORBIDDEN_KEY_SUBSTRINGS)) and value is not None:
                found.append(key)
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


def _is_prerelease(version: str) -> bool:
    # semver "-rc", pep440 a/b/rc/pre/dev/post markers, rpm "~" snapshot.
    if "-" in version:
        return True
    if re.search(r"(?:^|[.\-])(?:a|b|c|rc|alpha|beta|pre|preview|dev)(?:\.?\d+)?$", version, re.IGNORECASE):
        return True
    if "~" in version:
        return True
    return False


def _caret_upper(version: str) -> str:
    parts = version.split(".")
    while len(parts) < 3:
        parts.append("0")
    if parts[0] != "0":
        return f"{int(parts[0]) + 1}.0.0"
    if parts[1] != "0":
        return f"0.{int(parts[1]) + 1}.0"
    return f"0.0.{int(parts[2]) + 1}"


def _tilde_upper(version: str) -> str:
    parts = version.split(".")
    while len(parts) < 2:
        parts.append("0")
    return f"{parts[0]}.{int(parts[1]) + 1}.0"


def _term_satisfied(operator: str, candidate: str, version: str, ecosystem: str) -> bool:
    """Evaluate one constraint term against the ecosystem comparator."""
    if operator in ("*", "x", ""):
        return True
    if operator == "===":
        return candidate == version  # PEP 440 arbitrary equality
    if operator == "~=":
        # PEP 440 compatible release: prefix match and candidate >= version.
        result = compare_versions(ecosystem, candidate, version)["result"]
        return candidate.startswith(version.rstrip(".*")) and result is not None and result >= 0
    if operator == "^":
        lower = compare_versions(ecosystem, candidate, version)["result"]
        upper = compare_versions(ecosystem, candidate, _caret_upper(version))["result"]
        return lower is not None and upper is not None and lower >= 0 and upper < 0
    if operator == "~":
        lower = compare_versions(ecosystem, candidate, version)["result"]
        upper = compare_versions(ecosystem, candidate, _tilde_upper(version))["result"]
        return lower is not None and upper is not None and lower >= 0 and upper < 0
    comparison = compare_versions(ecosystem, candidate, version)
    result = comparison["result"]
    if result is None:
        return False
    return {
        ">": result > 0,
        ">=": result >= 0,
        "<": result < 0,
        "<=": result <= 0,
        "=": result == 0,
        "==": result == 0,
        "!=": result != 0,
    }[operator]


@dataclass
class VersionConstraintStore:
    """Evaluates version constraints against ecosystem comparators."""

    def evaluate(self, operation: dict) -> dict:
        ecosystem = operation.get("ecosystem")
        constraint = operation.get("constraint")
        candidate = operation.get("candidate_version")

        if ecosystem not in VALID_ECOSYSTEMS:
            return {"disposition": "refused", "reason": "unsupported_ecosystem"}
        if not isinstance(constraint, str) or not constraint.strip():
            return {"disposition": "refused", "reason": "invalid_constraint"}
        if not isinstance(candidate, str) or not candidate.strip():
            return {"disposition": "refused", "reason": "invalid_candidate"}

        allowed = ECOSYSTEM_OPERATORS[ecosystem]
        terms: list[dict] = []
        unknown_operators: list[str] = []

        for raw_term in constraint.split(","):
            match = OPERATOR_RE.match(raw_term.strip())
            operator = match.group(1) or ""
            version = (match.group(2) or "").strip()
            if not version and operator not in ("*", "x", ""):
                unknown_operators.append(raw_term.strip())
                continue
            if operator not in allowed:
                unknown_operators.append(raw_term.strip())
                continue
            comparison = compare_versions(ecosystem, candidate, version) if version else {"state": "opaque", "result": 0}
            satisfied = _term_satisfied(operator, candidate, version, ecosystem) if version else True
            terms.append({
                "operator": operator or "=",
                "version": version,
                "satisfied": satisfied,
                "comparison_state": comparison["state"],
            })

        if unknown_operators:
            return {
                "disposition": "accepted",
                "satisfies": False,
                "reason": "unknown_operator",
                "constraint": constraint,
                "candidate": candidate,
                "ecosystem": ecosystem,
                "terms": terms,
                "prerelease": _is_prerelease(candidate),
                "unknown_operators": unknown_operators,
            }

        return {
            "disposition": "accepted",
            "satisfies": all(term["satisfied"] for term in terms),
            "reason": "ok",
            "constraint": constraint,
            "candidate": candidate,
            "ecosystem": ecosystem,
            "terms": terms,
            "prerelease": _is_prerelease(candidate),
            "unknown_operators": [],
        }

    def apply(self, operation: dict) -> dict:
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}
        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {"disposition": "refused", "reason": "forbidden_installation_or_tenant_data", "forbidden_fields": forbidden}
        op_type = operation.get("operation", "evaluate")
        if op_type == "evaluate":
            return self.evaluate(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
