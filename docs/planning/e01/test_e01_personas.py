"""Offline persona and permission contract for docs/planning/e01/personas.md (#178).

Machine-checks the four personas (device owner, enrolled fleet admin,
catalog curator, auditor) plus the non-member: distinct visibility and
permission scope, one success and one constrained failure scenario per
persona, and the visibility gate that refuses tenant observation views for
non-members and curators. Standard library only (Python 3.12+); no network,
no secrets.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e01 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

PERSONAS_DOC = ROOT / "docs" / "planning" / "e01" / "personas.md"

PERSONA_NAMES = ("device-owner", "fleet-admin", "catalog-curator", "auditor")

OBSERVATION_SCOPES = {
    "device-owner": "own",
    "fleet-admin": "tenant",
    "catalog-curator": "none",
    "auditor": "tenant",
    "non-member": "none",
}


@dataclass
class PersonaRow:
    persona: str
    visibility: str
    permission_scope: str
    constraints: str


@dataclass
class ScenarioRow:
    persona: str
    kind: str
    description: str


@dataclass
class PersonaReview:
    rows: list[PersonaRow] = field(default_factory=list)
    scenarios: list[ScenarioRow] = field(default_factory=list)

    def by_name(self, persona: str) -> PersonaRow | None:
        for row in self.rows:
            if row.persona == persona:
                return row
        return None


def parse_manifest(document: Path) -> PersonaReview:
    text = document.read_text(encoding="utf-8")
    review = PersonaReview()
    manifest = re.search(r"<!-- personas-manifest\n(.*?)\n-->", text, re.DOTALL)
    assert manifest is not None, "personas-manifest block missing"
    for line in manifest.group(1).splitlines():
        line = line.strip()
        if not line:
            continue
        persona, visibility, scope, constraints = line.split("|")
        review.rows.append(
            PersonaRow(persona.strip(), visibility.strip(), scope.strip(), constraints.strip())
        )
    scenarios = re.search(r"<!-- personas-scenarios\n(.*?)\n-->", text, re.DOTALL)
    assert scenarios is not None, "personas-scenarios block missing"
    for line in scenarios.group(1).splitlines():
        line = line.strip()
        if not line:
            continue
        persona, kind, description = line.split("|")
        review.scenarios.append(ScenarioRow(persona.strip(), kind.strip(), description.strip()))
    return review


def load_review() -> PersonaReview:
    return parse_manifest(PERSONAS_DOC)


# ---------------------------------------------------------------- visibility gate

def can_view_tenant_observations(persona: str, observation_scope: str) -> dict:
    """Tenant observation visibility gate (fixture-only)."""
    allowed = OBSERVATION_SCOPES.get(persona)
    if allowed is None:
        return {"disposition": "refused", "reason": "unknown_persona"}
    if allowed == "none":
        return {"disposition": "refused", "reason": "tenant_observation_denied"}
    if allowed == "own":
        if observation_scope != "own":
            return {"disposition": "refused", "reason": "cross_user_denied"}
        return {"disposition": "accepted", "reason": "ok"}
    if observation_scope != "tenant":
        return {"disposition": "refused", "reason": "cross_tenant_denied"}
    return {"disposition": "accepted", "reason": "ok"}


# ---------------------------------------------------------------- contract tests

def test_four_personas_with_distinct_scope() -> None:
    review = load_review()
    names = [row.persona for row in review.rows]
    assert "non-member" in names
    for persona in PERSONA_NAMES:
        assert persona in names, f"missing persona {persona}"
    visibilities = [row.visibility for row in review.rows]
    assert len(visibilities) == len(set(visibilities)), "visibility scopes are not distinct"
    scopes = [row.permission_scope for row in review.rows]
    assert len(scopes) == len(set(scopes)), "permission scopes are not distinct"


def test_success_and_failure_scenario_per_persona() -> None:
    review = load_review()
    for persona in PERSONA_NAMES:
        kinds = {scenario.kind for scenario in review.scenarios if scenario.persona == persona}
        assert kinds == {"success", "failure"}, f"{persona} scenarios incomplete: {kinds}"
        for scenario in review.scenarios:
            if scenario.persona == persona:
                assert scenario.description, persona
    # Exactly one of each kind per persona.
    counts = {}
    for scenario in review.scenarios:
        counts.setdefault((scenario.persona, scenario.kind), 0)
        counts[(scenario.persona, scenario.kind)] += 1
    assert all(count == 1 for count in counts.values())


def test_non_member_and_curator_cannot_view_tenant_observations() -> None:
    for persona in ("non-member", "catalog-curator"):
        result = can_view_tenant_observations(persona, "tenant")
        assert result["disposition"] == "refused"
        assert result["reason"] == "tenant_observation_denied"
        for scope in ("own", "other", "tenant"):
            assert can_view_tenant_observations(persona, scope)["disposition"] == "refused"


def test_owner_and_admin_visibility_bounded() -> None:
    assert can_view_tenant_observations("device-owner", "own")["disposition"] == "accepted"
    assert can_view_tenant_observations("device-owner", "other")["reason"] == "cross_user_denied"
    assert can_view_tenant_observations("fleet-admin", "tenant")["disposition"] == "accepted"
    assert can_view_tenant_observations("fleet-admin", "other")["reason"] == "cross_tenant_denied"


def test_auditor_read_only_never_mutates() -> None:
    review = load_review()
    auditor = review.by_name("auditor")
    assert auditor is not None
    assert "read-only" in auditor.permission_scope
    assert "no mutation" in auditor.constraints
    # Scenario failure for the auditor is a mutation attempt.
    failure = next(s for s in review.scenarios if s.persona == "auditor" and s.kind == "failure")
    assert "mutation" in failure.description or "mutat" in failure.description


def test_no_network_and_no_secrets() -> None:
    doc_text = PERSONAS_DOC.read_text(encoding="utf-8").lower()
    for needle in ("urlopen", "requests.get", "requests.post", "http.client"):
        assert needle not in doc_text, f"document carries network primitive {needle}"
    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            assert "socket" not in stripped and "urllib" not in stripped and "requests" not in stripped, stripped
    for row in load_review().rows:
        for field_value in (row.persona, row.visibility, row.permission_scope, row.constraints):
            lowered = field_value.lower()
            for needle in ("password", "secret", "api_key", "token"):
                assert needle not in lowered, f"{row.persona} carries secret-bearing word {needle!r}"
