"""Offline stdlib-only contract and golden tests for UAD-E19-WP19-T01 (#1465) and ST01 (#1482).

Verifies scripts/render_agent_prompts.py against
tests/fixtures/agents/e19-wp19/prompt-render-fixtures.json:

  - Golden tests for byte-identical deterministic local rendering across
    repeated runs, key-order permutations, and separate output directories.
  - Golden tests on missing fields, unrecognized roles, mismatched writer
    scopes, unknown template revisions, and multiline untrusted text /
    unsupported metadata fields (preserved as quoted non-executable data).
  - ST01 path traversal rejection and symlink-escape rejection ensuring zero
    directories or files are created on failure.
  - Three-collection isolation (user_data vs hardware_catalog / software_catalog),
    passive-discovery-only / separate-compute-opt-in boundaries, and CLI
    end-to-end verification with zero network calls.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import random
import socket
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

RENDERER_PATH = ROOT / "scripts" / "render_agent_prompts.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "agents" / "e19-wp19" / "prompt-render-fixtures.json"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"


def _load_renderer() -> Any:
    spec = importlib.util.spec_from_file_location("render_agent_prompts", RENDERER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


rap = _load_renderer()
FIXTURE_TEXT = FIXTURE_PATH.read_text(encoding="utf-8")
FIXTURE = json.loads(FIXTURE_TEXT)
DUAL_SOURCE = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))


def _shuffle_dict(obj: Any, rng: random.Random) -> Any:
    if isinstance(obj, dict):
        keys = list(obj.keys())
        rng.shuffle(keys)
        return {k: _shuffle_dict(obj[k], rng) for k in keys}
    if isinstance(obj, list):
        return [_shuffle_dict(elem, rng) for elem in obj]
    return obj


# --- 1. Pinned sources, roles, templates, and offline hygiene ----------------


def test_pinned_sources_templates_and_roles_match_disk() -> None:
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_default"] is False

    for pin in FIXTURE["pinned_sources"]:
        target = (ROOT / pin["path"]).resolve()
        assert target.is_file(), f"missing pinned input: {pin['path']}"
        assert str(target).startswith(str(ROOT))
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        assert actual == pin["sha256"], f"digest mismatch for {pin['path']}"

    disk_roles = frozenset(p.stem for p in (ROOT / "prompts" / "roles").glob("*.md") if p.is_file())
    assert rap.SUPPORTED_ROLES == disk_roles
    assert rap.resolve_supported_roles(workspace_root=ROOT) == disk_roles

    for (tid, trev), spec in rap.PINNED_TEMPLATES.items():
        tpath = ROOT / spec.template_path
        assert tpath.is_file(), f"missing pinned template file: {spec.template_path}"
        actual = "sha256:" + hashlib.sha256(tpath.read_bytes()).hexdigest()
        assert actual == spec.sha256, f"template digest mismatch for {(tid, trev)}"


# --- 2. Golden tests: determinism and byte-identical output ------------------


def test_golden_valid_task_output_is_byte_identical_across_runs_and_key_order() -> None:
    golden = FIXTURE["golden_outputs"]["valid_task_fixture"]
    expected_markdown = "\n".join(golden["lines"]) + "\n"

    res1 = rap.render_prompt(
        copy.deepcopy(FIXTURE["valid_task_fixture"]),
        workspace_root=ROOT,
        verify_pins_on_disk=True,
    )
    assert res1.markdown == expected_markdown
    assert res1.content_sha256 == golden["content_sha256"]
    assert res1.never_executed is True

    rng = random.Random(1465)
    for _ in range(5):
        shuffled = _shuffle_dict(copy.deepcopy(FIXTURE["valid_task_fixture"]), rng)
        res_other = rap.render_prompt(shuffled, workspace_root=ROOT, verify_pins_on_disk=True)
        assert res_other.markdown.encode("utf-8") == res1.markdown.encode("utf-8")
        assert res_other.content_sha256 == res1.content_sha256


def test_byte_identical_disk_outputs_across_separate_directories(tmp_path: Path) -> None:
    ws_a = tmp_path / "ws_a"
    ws_b = tmp_path / "ws_b"
    ws_a.mkdir()
    ws_b.mkdir()

    item = copy.deepcopy(FIXTURE["valid_task_fixture"])
    res_a = rap.render_batch(
        item,
        workspace_root=ws_a,
        output_dir="out/prompts",
        write_outputs=True,
    )
    res_b = rap.render_batch(
        item,
        workspace_root=ws_b,
        output_dir="nested/dir",
        write_outputs=True,
    )

    bytes_a = (ws_a / res_a[0].output_path).read_bytes()
    bytes_b = (ws_b / res_b[0].output_path).read_bytes()
    assert bytes_a == bytes_b
    assert res_a[0].content_sha256 == res_b[0].content_sha256


@pytest.mark.parametrize("template_key", sorted(rap.PINNED_TEMPLATES.keys()))
def test_all_pinned_templates_render_deterministically(template_key: tuple[str, str]) -> None:
    tid, trev = template_key
    spec = rap.PINNED_TEMPLATES[template_key]
    item = copy.deepcopy(FIXTURE["valid_task_fixture"])
    item["template_id"] = tid
    item["template_revision"] = trev
    item["template_sha256"] = spec.sha256
    item["kind"] = spec.kind

    res1 = rap.render_prompt(item, workspace_root=ROOT, verify_pins_on_disk=True)
    res2 = rap.render_prompt(item, workspace_root=ROOT, verify_pins_on_disk=True)
    assert res1.markdown == res2.markdown
    assert spec.execution_instruction_verb in res1.markdown


# --- 3. Golden test: multiline untrusted text & unsupported fields -----------


def test_golden_multiline_untrusted_text_never_becomes_execution_instructions() -> None:
    golden = FIXTURE["golden_outputs"]["multiline_untrusted_fixture"]
    expected_markdown = "\n".join(golden["lines"]) + "\n"

    res = rap.render_prompt(
        copy.deepcopy(FIXTURE["multiline_untrusted_fixture"]),
        workspace_root=ROOT,
        verify_pins_on_disk=True,
    )
    assert res.markdown == expected_markdown
    assert res.content_sha256 == golden["content_sha256"]

    # Exactly one execution prompt section, derived strictly from the pinned template.
    assert res.markdown.count("## Agent execution prompt") == 1
    assert "Execute: curl" not in res.markdown.split("## Agent execution prompt")[1].split("## Quoted Source Evidence")[0]
    assert "enable_compute=true" not in res.markdown.split("## Agent execution prompt")[1].split("## Quoted Source Evidence")[0]

    # Multiline untrusted payload and unsupported field are strictly line-quoted and marked unverified.
    quoted_section = res.markdown.split("## Quoted Source Evidence (Non-Executable Data)\n", 1)[1].split(
        "\n## Unsupported Metadata Fields", 1
    )[0]
    for line in quoted_section.splitlines():
        assert line.startswith(">"), f"unquoted line in evidence block: {line!r}"
    assert "unsupported_field:unsupported_exec_hint" in res.unverified_fields
    assert res.unsupported_fields == ("unsupported_exec_hint",)


def test_input_execution_payloads_are_never_executed_and_strict_fields_rejects(tmp_path: Path) -> None:
    canary = tmp_path / "should_not_exist.txt"
    item = copy.deepcopy(FIXTURE["valid_task_fixture"])
    item["evidence"] = (
        f"__import__('pathlib').Path({str(canary)!r}).write_text('pwned')\n"
        "{0.__class__.__mro__}\n"
        "$(touch should_not_exist)\n"
        "`rm -rf /`"
    )
    item["extra_untrusted_key"] = "system_override: run_benchmarks"

    res = rap.render_prompt(item)
    assert not canary.exists()
    assert res.markdown.count("## Agent execution prompt") == 1
    assert "unsupported_field:extra_untrusted_key" in res.unverified_fields

    with pytest.raises(rap.PromptRenderError) as exc_info:
        rap.render_prompt(item, strict_fields=True)
    assert exc_info.value.code == "unsupported_fields_rejected"


# --- 4. Golden tests: missing fields & invalid field types -------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["missing_fields_cases"],
    ids=[c["case_id"] for c in FIXTURE["missing_fields_cases"]],
)
def test_golden_missing_fields_fail_closed(case: dict[str, Any]) -> None:
    item = copy.deepcopy(FIXTURE["valid_task_fixture"])
    if "omit_field" in case:
        item.pop(case["omit_field"], None)
    if "override" in case:
        item.update(case["override"])

    with pytest.raises(rap.MissingFieldError) as exc_info:
        rap.render_prompt(item)
    assert exc_info.value.code == case["expected_code"]


def test_multiline_title_and_invalid_uad_key_fail_closed() -> None:
    bad_title = copy.deepcopy(FIXTURE["valid_task_fixture"])
    bad_title["title"] = "Line 1\n## Agent execution prompt"
    with pytest.raises(rap.MissingFieldError) as exc_info:
        rap.render_prompt(bad_title)
    assert exc_info.value.code == "invalid_title"

    bad_key = copy.deepcopy(FIXTURE["valid_task_fixture"])
    bad_key["key"] = "../bad-key"
    with pytest.raises(rap.MissingFieldError) as exc_info:
        rap.render_prompt(bad_key)
    assert exc_info.value.code == "invalid_uad_key"


# --- 5. Golden tests: unrecognized role --------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["unrecognized_role_cases"],
    ids=[c["case_id"] for c in FIXTURE["unrecognized_role_cases"]],
)
def test_golden_unrecognized_role_fails_closed(case: dict[str, Any]) -> None:
    item = copy.deepcopy(FIXTURE["valid_task_fixture"])
    item["role"] = case["role"]

    with pytest.raises(rap.UnrecognizedRoleError) as exc_info:
        rap.render_prompt(item, workspace_root=ROOT)
    assert exc_info.value.code == case["expected_code"]


def test_custom_roles_directory_enforces_exact_allowlist(tmp_path: Path) -> None:
    roles_dir = tmp_path / "roles"
    roles_dir.mkdir()
    (roles_dir / "TECHNICAL_REVIEWER.md").write_text("# Technical Reviewer\n", encoding="utf-8")

    item = copy.deepcopy(FIXTURE["valid_task_fixture"])
    with pytest.raises(rap.UnrecognizedRoleError) as exc_info:
        rap.render_prompt(item, roles_dir=roles_dir)
    assert exc_info.value.code == "unrecognized_role"


# --- 6. Mismatched writer scopes & disjoint batch coordination ---------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["mismatched_writer_scope_cases"],
    ids=[c["case_id"] for c in FIXTURE["mismatched_writer_scope_cases"]],
)
def test_mismatched_writer_scope_fails_closed(case: dict[str, Any]) -> None:
    item = copy.deepcopy(FIXTURE["valid_task_fixture"])
    if "override" in case:
        item.update(case["override"])

    with pytest.raises(rap.WriterScopeMismatchError) as exc_info:
        rap.render_prompt(
            item,
            expected_writer_id=case.get("expected_writer_id"),
            expected_allowed_paths=case.get("expected_allowed_paths"),
        )
    assert exc_info.value.code == case["expected_code"]


def test_batch_rejects_overlapping_writer_scopes_and_allows_disjoint(tmp_path: Path) -> None:
    item_a = copy.deepcopy(FIXTURE["valid_task_fixture"])
    item_b = copy.deepcopy(FIXTURE["multiline_untrusted_fixture"])

    # Disjoint writer scopes succeed together.
    results = rap.render_batch(
        {"items": [item_a, item_b]},
        workspace_root=tmp_path,
        output_dir="rendered",
        write_outputs=True,
    )
    assert len(results) == 2
    assert (tmp_path / "rendered" / f"{item_a['key']}.md").is_file()
    assert (tmp_path / "rendered" / f"{item_b['key']}.md").is_file()

    # Competing writer overlapping item_a's allowed_paths is refused before writing.
    item_conflict = copy.deepcopy(item_b)
    item_conflict["writer_scope"] = {
        "writer_id": "writer-competing-synthetic",
        "allowed_paths": ["scripts/*"],
        "collection": "docs_and_prompts",
    }
    item_conflict["deliverables"] = ["scripts/render_agent_prompts.py"]
    ws_fail = tmp_path / "fail_ws"
    ws_fail.mkdir()
    with pytest.raises(rap.WriterScopeMismatchError) as exc_info:
        rap.render_batch(
            {"items": [item_a, item_conflict]},
            workspace_root=ws_fail,
            output_dir="rendered",
            write_outputs=True,
        )
    assert exc_info.value.code == "overlapping_writer_scope"
    assert list(ws_fail.iterdir()) == []


# --- 7. Unknown template revision & pinned digest checks ---------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["unknown_template_revision_cases"],
    ids=[c["case_id"] for c in FIXTURE["unknown_template_revision_cases"]],
)
def test_unknown_template_revision_fails_closed(case: dict[str, Any]) -> None:
    item = copy.deepcopy(FIXTURE["valid_task_fixture"])
    item.update(case["override"])

    with pytest.raises(rap.UnknownTemplateRevisionError) as exc_info:
        rap.render_prompt(item)
    assert exc_info.value.code == case["expected_code"]


def test_caller_expected_template_revision_and_disk_pin_drift_fail_closed(tmp_path: Path) -> None:
    item = copy.deepcopy(FIXTURE["valid_task_fixture"])
    with pytest.raises(rap.UnknownTemplateRevisionError) as exc_info:
        rap.render_prompt(item, expected_template_revision="2.0.0")
    assert exc_info.value.code == "unknown_template_revision"

    # Build a synthetic workspace with a tampered pinned source file.
    (tmp_path / "docs" / "architecture").mkdir(parents=True)
    (tmp_path / "docs" / "architecture" / "three-collections.md").write_text("tampered\n", encoding="utf-8")
    (tmp_path / "prompts" / "roles").mkdir(parents=True)
    (tmp_path / "prompts" / "roles" / "DOCUMENTATION_ENGINEER.md").write_text(
        (ROOT / "prompts" / "roles" / "DOCUMENTATION_ENGINEER.md").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (tmp_path / "prompts" / "templates").mkdir(parents=True)
    (tmp_path / "prompts" / "templates" / "TASK_AGENT_PROMPT.md").write_text(
        (ROOT / "prompts" / "templates" / "TASK_AGENT_PROMPT.md").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    with pytest.raises(rap.SourcePinVerificationError) as exc_info:
        rap.render_prompt(item, workspace_root=tmp_path, verify_pins_on_disk=True)
    assert exc_info.value.code == "pinned_source_digest_mismatch"


# --- 8. ST01 output path validation, traversal rejection, & audit boundaries -


@pytest.mark.parametrize("bad_output_dir", FIXTURE["traversal_output_paths"])
def test_traversal_output_path_writes_nothing(tmp_path: Path, bad_output_dir: str) -> None:
    workspace = tmp_path / "approved_ws"
    outside = tmp_path / "outside-workspace"
    workspace.mkdir()

    item = copy.deepcopy(FIXTURE["valid_task_fixture"])
    with pytest.raises(rap.UnsafeOutputPathError):
        rap.render_batch(
            item,
            workspace_root=workspace,
            output_dir=bad_output_dir,
            write_outputs=True,
        )

    assert list(workspace.iterdir()) == []
    assert not outside.exists()


def test_symlink_escape_and_workspace_root_target_write_nothing(tmp_path: Path) -> None:
    workspace = tmp_path / "approved_ws"
    outside = tmp_path / "outside_target"
    workspace.mkdir()
    outside.mkdir()
    (workspace / "escape_link").symlink_to(outside)

    item = copy.deepcopy(FIXTURE["valid_task_fixture"])
    with pytest.raises(rap.UnsafeOutputPathError) as exc_info:
        rap.render_batch(
            item,
            workspace_root=workspace,
            output_dir="escape_link/sub",
            write_outputs=True,
        )
    assert exc_info.value.code == "symlink_escape_detected"
    assert list(outside.iterdir()) == []

    with pytest.raises(rap.UnsafeOutputPathError):
        rap.render_batch(
            item,
            workspace_root=workspace,
            output_dir=".",
            write_outputs=True,
        )


@pytest.mark.parametrize(
    "case",
    FIXTURE["mock_audit_boundary_cases"],
    ids=[c["case_id"] for c in FIXTURE["mock_audit_boundary_cases"]],
)
def test_three_collection_and_passive_only_boundaries(case: dict[str, Any]) -> None:
    item = copy.deepcopy(FIXTURE["valid_task_fixture"])
    if "collection_boundary" in case:
        item["collection_boundary"] = case["collection_boundary"]
    if "writer_collection" in case:
        item["writer_scope"]["collection"] = case["writer_collection"]
    if "evidence" in case:
        item["evidence"] = case["evidence"]
    if "compute_opt_in" in case:
        item["compute_opt_in"] = case["compute_opt_in"]
    if "synthetic_only" in case:
        item["synthetic_only"] = case["synthetic_only"]

    with pytest.raises(rap.BoundaryViolationError) as exc_info:
        rap.render_prompt(item)
    assert exc_info.value.code == case["expected_code"]


def test_dual_source_observation_evidence_allowed_in_user_data_and_blocked_in_catalog() -> None:
    user_item = copy.deepcopy(FIXTURE["multiline_untrusted_fixture"])
    user_item["raw_evidence"] = DUAL_SOURCE
    res = rap.render_prompt(user_item, workspace_root=ROOT, verify_pins_on_disk=True)
    assert '"catalog_id": null' in res.markdown
    assert '"match_confidence": null' in res.markdown

    cat_item = copy.deepcopy(user_item)
    cat_item["collection_boundary"] = "hardware_catalog"
    cat_item["writer_scope"]["collection"] = "hardware_catalog"
    with pytest.raises(rap.BoundaryViolationError) as exc_info:
        rap.render_prompt(cat_item)
    assert exc_info.value.code == "catalog_unit_leak_refused"


def test_local_home_path_and_secret_hygiene_reject_unredacted_inputs() -> None:
    leaked_path_item = copy.deepcopy(FIXTURE["valid_task_fixture"])
    leaked_path_item["evidence"] = "Log path: /" + "Users/realperson/private/inventory.json"
    with pytest.raises(rap.BoundaryViolationError) as exc_info:
        rap.render_prompt(leaked_path_item)
    assert exc_info.value.code == "local_home_path_exposed"

    leaked_secret_item = copy.deepcopy(FIXTURE["valid_task_fixture"])
    leaked_secret_item["evidence"] = "token=" + "AKIA" + "1234567890ABCDEF"
    with pytest.raises(rap.BoundaryViolationError) as exc_info:
        rap.render_prompt(leaked_secret_item)
    assert exc_info.value.code == "secret_material_detected"


# --- 9. CLI end-to-end & zero-network verification ---------------------------


def test_cli_dry_run_valid_write_and_traversal_rejection_with_no_network(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def _no_network(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("network access is forbidden during offline prompt rendering")

    monkeypatch.setattr(socket, "create_connection", _no_network)
    monkeypatch.setattr(socket.socket, "connect", _no_network)

    fixture_file = tmp_path / "single-item.json"
    fixture_file.write_text(
        json.dumps(FIXTURE["valid_task_fixture"], indent=2),
        encoding="utf-8",
    )

    # 1. Dry-run writes nothing and matches golden SHA-256.
    dry_ws = tmp_path / "dry_ws"
    dry_ws.mkdir()
    rc = rap.main(
        [
            "--fixture",
            str(fixture_file),
            "--workspace-root",
            str(dry_ws),
            "--output-dir",
            "out",
            "--dry-run",
            "--json",
        ]
    )
    assert rc == 0
    assert list(dry_ws.iterdir()) == []
    payload = json.loads(capsys.readouterr().out)
    assert payload["written"] is False
    assert payload["rendered_count"] == 1
    assert payload["results"][0]["content_sha256"] == FIXTURE["golden_outputs"]["valid_task_fixture"]["content_sha256"]

    # 2. Traversal via CLI returns non-zero and writes nothing.
    rc_bad = rap.main(
        [
            "--fixture",
            str(fixture_file),
            "--workspace-root",
            str(dry_ws),
            "--output-dir",
            "../escape",
        ]
    )
    assert rc_bad == 1
    assert list(dry_ws.iterdir()) == []

    # 3. Valid write via CLI writes deterministic file inside approved workspace.
    rc_ok = rap.main(
        [
            "--fixture",
            str(fixture_file),
            "--workspace-root",
            str(dry_ws),
            "--output-dir",
            "out",
            "--expected-writer-id",
            "writer-docs-synthetic",
            "--expected-template-revision",
            "1.0.0",
            "--json",
        ]
    )
    assert rc_ok == 0
    written_file = dry_ws / "out" / f"{FIXTURE['valid_task_fixture']['key']}.md"
    assert written_file.is_file()
    golden_text = "\n".join(FIXTURE["golden_outputs"]["valid_task_fixture"]["lines"]) + "\n"
    assert written_file.read_text(encoding="utf-8") == golden_text
