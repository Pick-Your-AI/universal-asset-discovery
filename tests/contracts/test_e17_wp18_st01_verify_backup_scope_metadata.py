"""Offline stdlib-only contract tests for UAD-E17-WP18-T01-ST01 (#1318).

Verifies backup scope, recovery role boundaries, separate encryption-key custody
references (zero key bytes in manifests, receipts, or audit logs), manifest
metadata (source_revision, retention_class, digests), and fail-closed archive
tamper / checksum mismatch blocking before import against:
  - ``ops/backup/backup-policy.yaml``
  - ``ops/backup/e17_wp18_generate_encrypted_database_back.py``
  - ``tests/fixtures/ops/e17-wp18-st01/verify_backup_scope_metadata.json``

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import base64
import copy
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
BACKUP_DIR = ROOT / "ops" / "backup"
POLICY_PATH = BACKUP_DIR / "backup-policy.yaml"
MODULE_PATH = BACKUP_DIR / "e17_wp18_generate_encrypted_database_back.py"
DOC_PATH = ROOT / "docs" / "release" / "generate-encrypted-database-back.md"
ST01_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "ops" / "e17-wp18-st01" / "verify_backup_scope_metadata.json"
)

SYNTHETIC_KEY_V2 = bytes.fromhex("102132435465768798a9bacbdcedfe0f102132435465768798a9bacbdcedfe0f")
SYNTHETIC_KEY_V3 = bytes.fromhex("554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766")
SYNTHETIC_KEY_V1 = bytes.fromhex("f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f")
SYNTHETIC_WRONG_KEY = bytes.fromhex("aa" * 32)
KEY_BYTES_BY_REF_VER: dict[tuple[str, str], bytes] = {
    ("kms://synthetic-kms/uad-backup-primary", "v2026-12-07"): SYNTHETIC_KEY_V2,
    ("vault://synthetic-vault/uad-backup-archive", "v2026-12-07"): SYNTHETIC_KEY_V3,
    ("kms://example-kms/uad-backup-rotated", "v2026-11-01"): SYNTHETIC_KEY_V1,
}


def _load_parent_module() -> Any:
    """Load parent T01 module using a unique sys.modules key before exec_module."""
    mod_name = "uad_e17_wp18_t01_backup_st01"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01 = _load_parent_module()
ST01_FIXTURE = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))


@pytest.fixture
def offline_guard(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail closed if any test attempts live network or subprocess execution."""
    blocked_calls: list[str] = []

    def _trap(label: str):
        def _fail(*args: Any, **kwargs: Any) -> None:
            blocked_calls.append(label)
            raise AssertionError(f"Offline ST01 contract test must not call {label}")

        return _fail

    monkeypatch.setattr(socket, "create_connection", _trap("socket.create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", _trap("socket.getaddrinfo"))
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap(f"subprocess.{attr}"))
    return blocked_calls


def _build_key_ring(entries: list[dict[str, Any]] | None = None) -> Any:
    specs = entries if entries is not None else ST01_FIXTURE["positive_key_refs"]
    key_entries = []
    for item in specs:
        key_bytes = KEY_BYTES_BY_REF_VER[(item["key_ref"], item["key_version"])]
        key_entries.append(
            T01.KeyEntry(
                provider=item["provider"],
                key_ref=item["key_ref"],
                key_version=item["key_version"],
                key_bytes=key_bytes,
                status=item["status"],
                wrapped_key_ref=item.get("wrapped_key_ref"),
            )
        )
    return T01.SyntheticKeyRing(key_entries)


def _new_seeded_target(db_name: str = "uad_backup_test_st01_primary") -> Any:
    target = T01.DisposableDatabaseTarget(
        db_name,
        source_revision="git-synthetic-e17-wp18-rev-001",
    )
    target.seed_synthetic_three_collections()
    return target


def _synthetic_secret_value(value_kind: str) -> str:
    if value_kind == "synthetic_32_byte_hex":
        return "0123456789abcdef" * 4
    if value_kind == "synthetic_base64_blob":
        return base64.b64encode(SYNTHETIC_KEY_V2).decode("ascii")
    if value_kind == "synthetic_pem_marker":
        return "-----BEGIN " + "PRIVATE KEY-----"
    if value_kind == "synthetic_pg_dsn":
        return "postgresql://synthetic_user:synthetic_placeholder_pass@127.0.0.1:5432/uad_backup_test"
    raise AssertionError(f"Unknown value_kind: {value_kind}")


# ---------------------------------------------------------------------------
# 1. Fixture hygiene, policy invariants, and repo layout boundaries
# ---------------------------------------------------------------------------


def test_st01_fixture_policy_and_layout_invariants() -> None:
    assert ST01_FIXTURE["work_item"] == "UAD-E17-WP18-T01-ST01"
    assert ST01_FIXTURE["issue"] == 1318
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E17-WP18-T01"
    assert ST01_FIXTURE["parent_issue"] == 1295
    assert ST01_FIXTURE["deliverables"] == ["ops/backup/backup-policy.yaml"]
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["contains_real_user_data"] is False
    assert ST01_FIXTURE["contains_production_keys"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False

    assert T01.assert_fixture_clean(ST01_FIXTURE) == []
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (BACKUP_DIR / "__init__.py").exists()

    policy = T01.load_backup_policy(POLICY_PATH)
    assert T01.validate_backup_policy(policy) == []
    assert policy["child_ref"] == 1318
    for key, expected_val in policy["architectural_invariants"].items():
        assert ST01_FIXTURE["architectural_invariants"][key] == expected_val
    assert policy["database_target"]["required_tables"] == ST01_FIXTURE["architectural_invariants"]["required_tables"]

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "#1318" in doc_text
    assert "uad_backup_reader" in doc_text
    assert "platform_backups" in doc_text


# ---------------------------------------------------------------------------
# 2. Recovery role boundaries (uad_backup_reader vs all forbidden roles)
# ---------------------------------------------------------------------------


def test_policy_enumerates_all_forbidden_roles_and_least_privilege_attributes() -> None:
    policy = T01.load_backup_policy(POLICY_PATH)
    roles_cfg = policy["roles"]
    assert roles_cfg["backup_role"] == "uad_backup_reader"
    assert set(roles_cfg["forbidden_backup_roles"]) == set(T01.FORBIDDEN_BACKUP_ROLES)
    assert "uad_backup_reader" not in roles_cfg["forbidden_backup_roles"]

    neg_fixture_roles = {
        case["role"]
        for case in ST01_FIXTURE["recovery_role_cases"]
        if not case["expected_allowed"]
    }
    assert T01.FORBIDDEN_BACKUP_ROLES <= neg_fixture_roles

    # Policy validator rejects swapping backup_role or weakening privilege flags.
    bad_policy = copy.deepcopy(policy)
    bad_policy["roles"]["forbidden_backup_roles"].append("uad_backup_reader")
    assert any("uad_backup_reader" in issue for issue in T01.validate_backup_policy(bad_policy))

    bad_privs = copy.deepcopy(policy)
    bad_privs["roles"]["backup_role_privileges"]["write_privileges_allowed"] = True
    assert any("write_privileges_allowed" in issue for issue in T01.validate_backup_policy(bad_privs))

    bad_rls = copy.deepcopy(policy)
    bad_rls["roles"]["backup_role_privileges"]["bypassrls"] = False
    assert any("bypassrls" in issue for issue in T01.validate_backup_policy(bad_rls))


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["recovery_role_cases"],
    ids=lambda c: c["case_id"],
)
def test_recovery_role_boundaries(
    case: dict[str, Any],
    tmp_path: Path,
    offline_guard: list[str],
) -> None:
    policy = T01.load_backup_policy(POLICY_PATH)
    target = _new_seeded_target()
    key_ring = _build_key_ring()
    store = T01.BackupStore(tmp_path / "backups", policy_path=POLICY_PATH)
    role = case["role"]

    try:
        if case["expected_allowed"]:
            assert policy["roles"]["backup_role"] == role
            assert policy["roles"]["backup_role_privileges"] == case["expected_privileges"]

            export = target.export_snapshot(
                role=role,
                method="base_backup_with_wal",
                consistent_at_utc="2026-12-07T08:00:00Z",
            )
            assert export["schemas"] == ["user_data", "hardware_catalog", "software_catalog"]

            res = store.generate_encrypted_backup(
                target,
                key_ring,
                backup_id="uad-st01-role-ok-001",
                backup_role=role,
                created_at_utc="2026-12-07T08:00:00Z",
                completed_at_utc="2026-12-07T08:00:05Z",
                nonce=b"\x21" * 12,
            )
            assert res["manifest"]["backup_role"] == role
            assert T01.validate_backup_manifest(res["manifest"], policy=policy) == []
        else:
            with pytest.raises(T01.BackupPolicyError, match=case["expected_export_error"]):
                target.export_snapshot(
                    role=role,
                    method="base_backup_with_wal",
                    consistent_at_utc="2026-12-07T08:00:00Z",
                )

            with pytest.raises(T01.BackupPolicyError, match=case["expected_export_error"]):
                store.generate_encrypted_backup(
                    target,
                    key_ring,
                    backup_id=f"uad-st01-role-deny-{role}",
                    backup_role=role,
                    created_at_utc="2026-12-07T08:00:00Z",
                    completed_at_utc="2026-12-07T08:00:05Z",
                )

            # Mutated manifest carrying a non-backup role must also fail validation.
            good = store.generate_encrypted_backup(
                target,
                key_ring,
                backup_id="uad-st01-role-base-001",
                created_at_utc="2026-12-07T08:01:00Z",
                completed_at_utc="2026-12-07T08:01:05Z",
                nonce=b"\x22" * 12,
            )
            bad_manifest = copy.deepcopy(good["manifest"])
            bad_manifest["backup_role"] = role
            issues = T01.validate_backup_manifest(bad_manifest, policy=policy)
            assert any(case["expected_manifest_error"] in issue for issue in issues), issues
    finally:
        target.close()

    assert offline_guard == []


# ---------------------------------------------------------------------------
# 3. Separate encryption-key reference & zero key bytes in logs / receipts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "key_spec",
    ST01_FIXTURE["positive_key_refs"],
    ids=lambda k: f"{k['provider']}@{k['key_version']}",
)
def test_separate_key_reference_custody_keeps_key_bytes_out_of_artifacts(
    key_spec: dict[str, Any],
    tmp_path: Path,
    offline_guard: list[str],
) -> None:
    target = _new_seeded_target()
    key_ring = _build_key_ring()
    store = T01.BackupStore(tmp_path / "backups", policy_path=POLICY_PATH)

    try:
        if key_spec["allow_encrypt"]:
            res = store.generate_encrypted_backup(
                target,
                key_ring,
                backup_id=f"uad-st01-key-{key_spec['provider']}",
                key_ref=key_spec["key_ref"],
                key_version=key_spec["key_version"],
                created_at_utc="2026-12-07T08:10:00Z",
                completed_at_utc="2026-12-07T08:10:05Z",
                nonce=b"\x23" * 12,
            )
            manifest = res["manifest"]
            receipt = res["receipt"]
            kms = manifest["encryption"]["kms"]
            assert kms["provider"] == key_spec["provider"]
            assert kms["key_ref"] == key_spec["key_ref"]
            assert kms["key_version"] == key_spec["key_version"]
            assert set(kms) <= {"provider", "key_ref", "key_version", "wrapped_key_ref"}

            entry = key_ring.get_for_decrypt(key_spec["key_ref"], key_spec["key_version"])
            raw_hex = entry.key_bytes.hex()
            raw_b64 = base64.b64encode(entry.key_bytes).decode("ascii")

            serialized_artifacts = [
                json.dumps(manifest),
                json.dumps(receipt),
                store.latest_pointer_path.read_text(encoding="utf-8"),
                store.audit_log_path.read_text(encoding="utf-8"),
            ]
            for text in serialized_artifacts:
                assert raw_hex not in text
                assert raw_b64 not in text
            assert T01.find_secrets(manifest) == []
            assert T01.find_secrets(receipt) == []
        else:
            # decrypt_only_authorized key cannot encrypt new snapshots
            with pytest.raises(T01.BackupVerificationError, match="not active"):
                store.generate_encrypted_backup(
                    target,
                    key_ring,
                    backup_id=f"uad-st01-key-ro-{key_spec['provider']}",
                    key_ref=key_spec["key_ref"],
                    key_version=key_spec["key_version"],
                    created_at_utc="2026-12-07T08:10:00Z",
                )
            # ...but can decrypt an older snapshot created when that key was active
            active_ring = _build_key_ring([{**key_spec, "status": "active"}])
            old_snap = store.generate_encrypted_backup(
                target,
                active_ring,
                backup_id=f"uad-st01-key-old-{key_spec['provider']}",
                key_ref=key_spec["key_ref"],
                key_version=key_spec["key_version"],
                created_at_utc="2026-12-07T08:11:00Z",
                completed_at_utc="2026-12-07T08:11:05Z",
                nonce=b"\x24" * 12,
            )
            verified = T01.verify_and_decrypt_backup(
                old_snap["manifest"], old_snap["archive_bytes"], key_ring
            )
            assert verified["receipt"]["promotable"] is True
            assert SYNTHETIC_KEY_V1.hex() not in json.dumps(verified["receipt"])
    finally:
        target.close()

    assert offline_guard == []


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["negative_key_custody_cases"],
    ids=lambda c: c["case_id"],
)
def test_negative_key_custody_and_leak_controls(
    case: dict[str, Any],
    tmp_path: Path,
) -> None:
    target = _new_seeded_target()
    key_ring = _build_key_ring()
    store = T01.BackupStore(tmp_path / "backups", policy_path=POLICY_PATH)

    try:
        good = store.generate_encrypted_backup(
            target,
            key_ring,
            backup_id="uad-st01-custody-base-001",
            created_at_utc="2026-12-07T08:20:00Z",
            completed_at_utc="2026-12-07T08:20:05Z",
            nonce=b"\x25" * 12,
        )
        manifest = copy.deepcopy(good["manifest"])
        receipt = copy.deepcopy(good["receipt"])
        mode = case["mode"]

        if mode == "ring_register":
            candidate_key_ref = "".join(case["candidate_parts"])
            with pytest.raises(T01.BackupPolicyError, match=case["expected_error"]):
                T01.SyntheticKeyRing(
                    [
                        T01.KeyEntry(
                            provider=case["provider"],
                            key_ref=candidate_key_ref,
                            key_version=case["key_version"],
                            key_bytes=SYNTHETIC_KEY_V2,
                            status=case["status"],
                        )
                    ]
                )
        elif mode == "manifest_key_ref":
            manifest["encryption"]["kms"]["key_ref"] = "".join(case["candidate_parts"])
            issues = T01.validate_backup_manifest(manifest)
            assert any(case["expected_error"] in issue for issue in issues), issues
        elif mode == "fixture_hygiene":
            mutated_fixture = copy.deepcopy(ST01_FIXTURE)
            mutated_fixture["positive_key_refs"][0]["key_ref"] = "".join(case["candidate_parts"])
            issues = T01.assert_fixture_clean(mutated_fixture)
            assert any(case["expected_error"] in issue for issue in issues), issues
        elif mode == "manifest_kms_inject":
            field_name = "_".join(case["field_parts"])
            manifest["encryption"]["kms"][field_name] = _synthetic_secret_value(case["value_kind"])
            issues = T01.validate_backup_manifest(manifest)
            assert any(case["expected_error"] in issue for issue in issues), issues
        elif mode == "receipt_inject":
            field_name = "_".join(case["field_parts"])
            receipt[field_name] = _synthetic_secret_value(case["value_kind"])
            issues = T01.validate_receipt(receipt, manifest)
            assert any(case["expected_error"] in issue for issue in issues), issues
        elif mode == "audit_event_inject":
            with pytest.raises(T01.BackupPolicyError, match=case["expected_error"]):
                store._append_audit_event(
                    backup_id="uad-st01-custody-leak-001",
                    outcome="failed_preserved_prior",
                    timestamp_utc="2026-12-07T08:21:00Z",
                    detail=_synthetic_secret_value(case["value_kind"]),
                    key_ref="kms://synthetic-kms/uad-backup-primary",
                    key_version="v2026-12-07",
                )
            assert "127.0.0.1:5432" not in store.audit_log_path.read_text(encoding="utf-8")
        else:
            raise AssertionError(f"Unsupported mode: {mode}")
    finally:
        target.close()


def test_wrong_and_revoked_keys_fail_closed_without_leaking_key_bytes(tmp_path: Path) -> None:
    target = _new_seeded_target()
    key_ring = _build_key_ring()
    store = T01.BackupStore(tmp_path / "backups", policy_path=POLICY_PATH)

    try:
        res = store.generate_encrypted_backup(
            target,
            key_ring,
            backup_id="uad-st01-wrong-revoked-001",
            created_at_utc="2026-12-07T08:30:00Z",
            completed_at_utc="2026-12-07T08:30:05Z",
            nonce=b"\x26" * 12,
        )
        manifest = res["manifest"]
        archive = res["archive_bytes"]

        wrong_ring = T01.SyntheticKeyRing(
            [
                T01.KeyEntry(
                    provider="synthetic-kms",
                    key_ref="kms://synthetic-kms/uad-backup-primary",
                    key_version="v2026-12-07",
                    key_bytes=SYNTHETIC_WRONG_KEY,
                    status="active",
                )
            ]
        )
        with pytest.raises(T01.BackupVerificationError, match="AEAD authentication tag mismatch"):
            T01.verify_and_decrypt_backup(manifest, archive, wrong_ring)

        revoked_ring = T01.SyntheticKeyRing(
            [
                T01.KeyEntry(
                    provider="synthetic-kms",
                    key_ref="kms://synthetic-kms/uad-backup-primary",
                    key_version="v2026-12-07",
                    key_bytes=SYNTHETIC_KEY_V2,
                    status="revoked_unavailable",
                )
            ]
        )
        with pytest.raises(T01.BackupVerificationError, match="revoked_unavailable"):
            T01.verify_and_decrypt_backup(manifest, archive, revoked_ring)
    finally:
        target.close()


# ---------------------------------------------------------------------------
# 4. Manifest scope, metadata, three-collection isolation, and lineage checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "profile",
    ST01_FIXTURE["positive_backup_profiles"],
    ids=lambda p: p["profile_id"],
)
def test_manifest_metadata_and_three_collection_scope(
    profile: dict[str, Any],
    tmp_path: Path,
    offline_guard: list[str],
) -> None:
    target = T01.DisposableDatabaseTarget(
        "uad_backup_test_st01_scope",
        migration_version=profile["migration_version"],
        source_revision=profile["source_revision"],
    )
    target.seed_synthetic_three_collections()
    key_ring = _build_key_ring()
    store = T01.BackupStore(tmp_path / "backups", policy_path=POLICY_PATH)
    scope_exp = ST01_FIXTURE["three_collection_scope_expectations"]

    try:
        res = store.generate_encrypted_backup(
            target,
            key_ring,
            backup_id=profile["backup_id"],
            environment=profile["environment"],
            backup_role=profile["backup_role"],
            method=profile["method"],
            key_ref=profile["key_ref"],
            key_version=profile["key_version"],
            created_at_utc=profile["created_at_utc"],
            completed_at_utc=profile["completed_at_utc"],
            nonce=b"\x27" * 12,
        )
        manifest = res["manifest"]
        archive = res["archive_bytes"]
        receipt = res["receipt"]

        assert manifest["source_revision"] == profile["source_revision"]
        assert manifest["migration_version"] == profile["migration_version"]
        assert manifest["retention_class"] == profile["retention_class"] == "platform_backups"
        assert manifest["backup_role"] == "uad_backup_reader"
        assert manifest["artifact"]["ciphertext_sha256"] == T01.sha256_bytes(archive)
        assert manifest["artifact"]["ciphertext_bytes"] == len(archive)
        assert manifest["encryption"]["kms"]["key_ref"] == profile["key_ref"]
        assert manifest["coverage"]["schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
        assert T01.validate_backup_manifest(manifest, policy=store.policy) == []
        assert T01.validate_receipt(receipt, manifest) == []

        verified = T01.verify_and_decrypt_backup(manifest, archive, key_ring, policy=store.policy)
        tables_data = verified["payload"]["tables_data"]
        assert set(tables_data) == set(ST01_FIXTURE["architectural_invariants"]["required_tables"])

        # Unit-specific records stay inside user_data; catalogs exclude unit columns.
        forbidden_cols = set(scope_exp["forbidden_catalog_columns"])
        for catalog_table in ("hardware_catalog.hardware_products", "software_catalog.software_releases"):
            for row in tables_data[catalog_table]:
                assert not (forbidden_cols & set(row))

        # Lineage fields and explicit unverified defaults are preserved across backup/restore.
        obs_row = tables_data["user_data.observations"][0]
        assert set(scope_exp["required_observation_lineage_fields"]) <= set(obs_row)
        for k, v in scope_exp["expected_unverified_observation_defaults"].items():
            assert obs_row[k] == v

        raw_row = tables_data["user_data.raw_envelopes"][0]
        assert set(scope_exp["required_raw_envelope_lineage_fields"]) <= set(raw_row)

        hw_row = tables_data["hardware_catalog.hardware_products"][0]
        for k, v in scope_exp["expected_unverified_hardware_defaults"].items():
            assert hw_row[k] == v

        dev_row = tables_data["user_data.devices"][0]
        for k, v in scope_exp["expected_passive_discovery_device_defaults"].items():
            assert dev_row[k] == v
    finally:
        target.close()

    assert offline_guard == []


def test_catalog_forbidden_unit_column_rejected_during_export() -> None:
    target = _new_seeded_target("uad_backup_test_st01_catguard")
    try:
        target._conn.execute("ALTER TABLE hardware_catalog__hardware_products ADD COLUMN serial_number TEXT")
        target._conn.commit()
        with pytest.raises(T01.BackupPolicyError, match="forbidden unit columns"):
            target.export_snapshot(
                role="uad_backup_reader",
                consistent_at_utc="2026-12-07T08:40:00Z",
            )
    finally:
        target.close()


def _apply_metadata_mutation(manifest: dict[str, Any], mutation: str) -> dict[str, Any]:
    m = copy.deepcopy(manifest)
    if mutation == "delete_source_revision":
        del m["source_revision"]
    elif mutation == "blank_source_revision":
        m["source_revision"] = "   "
    elif mutation == "delete_retention_class":
        del m["retention_class"]
    elif mutation == "wrong_retention_class":
        m["retention_class"] = "tenant_custom_retention"
    elif mutation == "malformed_ciphertext_sha256":
        m["artifact"]["ciphertext_sha256"] = "not-a-64-hex-digest"
    elif mutation == "empty_plaintext_sha256":
        m["artifact"]["plaintext_sha256"] = ""
    elif mutation == "empty_aad_sha256":
        m["verification"]["aad_sha256"] = ""
    elif mutation == "pending_verification_status":
        m["verification"]["status"] = "pending"
    elif mutation == "test_decrypt_false":
        m["verification"]["test_decrypt_verified"] = False
    elif mutation == "drop_software_catalog_schema":
        m["coverage"]["schemas"] = ["user_data", "hardware_catalog"]
    elif mutation == "add_unscoped_table":
        m["coverage"]["tables"].append(
            {
                "schema": "public",
                "table": "uad_extra",
                "rows": 0,
                "sha256": "0" * 64,
            }
        )
    elif mutation == "invalid_environment":
        m["environment"] = "dev_ad_hoc"
    else:
        raise AssertionError(f"Unknown metadata mutation: {mutation}")
    return m


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["negative_metadata_controls"],
    ids=lambda c: c["case_id"],
)
def test_negative_manifest_metadata_controls(case: dict[str, Any], tmp_path: Path) -> None:
    target = _new_seeded_target()
    key_ring = _build_key_ring()
    store = T01.BackupStore(tmp_path / "backups", policy_path=POLICY_PATH)
    try:
        good = store.generate_encrypted_backup(
            target,
            key_ring,
            backup_id="uad-st01-meta-base-001",
            created_at_utc="2026-12-07T08:50:00Z",
            completed_at_utc="2026-12-07T08:50:05Z",
            nonce=b"\x28" * 12,
        )
        mutated = _apply_metadata_mutation(good["manifest"], case["mutation"])
        issues = T01.validate_backup_manifest(mutated, policy=store.policy)
        assert issues, f"Expected validation failure for {case['case_id']}"
        assert any(case["expected_error_substring"] in issue for issue in issues), issues
    finally:
        target.close()


# ---------------------------------------------------------------------------
# 5. Archive tamper & checksum mismatch block retrieval BEFORE import
# ---------------------------------------------------------------------------


def _tamper_backup(
    manifest: dict[str, Any],
    archive_bytes: bytes,
    tamper_kind: str,
    *,
    recompute_manifest_sha: bool,
) -> tuple[dict[str, Any], bytes]:
    m = copy.deepcopy(manifest)
    data = bytearray(archive_bytes)

    if tamper_kind == "flip_ciphertext_byte":
        data[len(T01.MAGIC_ENVELOPE_HEADER) + 12] ^= 0x01
    elif tamper_kind == "truncate_archive":
        data = data[:-12]
    elif tamper_kind == "append_byte":
        data.append(0x00)
    elif tamper_kind == "corrupt_magic_header":
        data[:5] = b"BAD1!"
    elif tamper_kind == "flip_tag_byte":
        data[-1] ^= 0x80
    elif tamper_kind == "mutate_aad_migration_version":
        m["migration_version"] = "20261207_999_tampered"
    elif tamper_kind == "mutate_table_sha256":
        m["coverage"]["tables"][0]["sha256"] = "a" * 64
    elif tamper_kind == "mutate_plaintext_sha256":
        m["artifact"]["plaintext_sha256"] = "b" * 64
    else:
        raise AssertionError(f"Unknown tamper_kind: {tamper_kind}")

    tampered_bytes = bytes(data)
    if recompute_manifest_sha:
        m["artifact"]["ciphertext_bytes"] = len(tampered_bytes)
        m["artifact"]["ciphertext_sha256"] = T01.sha256_bytes(tampered_bytes)
    return m, tampered_bytes


def _verify_then_import(
    manifest: dict[str, Any],
    archive_bytes: bytes,
    key_ring: Any,
    policy: dict[str, Any],
    imported_batches: list[dict[str, Any]],
) -> None:
    verified = T01.verify_and_decrypt_backup(
        manifest, archive_bytes, key_ring, policy=policy
    )
    imported_batches.append(verified["payload"]["tables_data"])


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["archive_tamper_controls"],
    ids=lambda c: c["case_id"],
)
def test_tamper_fixture_archive_fails_before_import(
    case: dict[str, Any],
    tmp_path: Path,
    offline_guard: list[str],
) -> None:
    target = _new_seeded_target()
    key_ring = _build_key_ring()
    store = T01.BackupStore(tmp_path / "backups", policy_path=POLICY_PATH)

    try:
        good = store.generate_encrypted_backup(
            target,
            key_ring,
            backup_id="uad-st01-tamper-base-001",
            created_at_utc="2026-12-07T09:10:00Z",
            completed_at_utc="2026-12-07T09:10:05Z",
            nonce=b"\x29" * 12,
        )
        tampered_manifest, tampered_archive = _tamper_backup(
            good["manifest"],
            good["archive_bytes"],
            case["tamper_kind"],
            recompute_manifest_sha=case["recompute_manifest_sha"],
        )

        imported_batches: list[dict[str, Any]] = []
        decrypt_calls: list[int] = []
        real_open = T01.open_archive_envelope

        def _spy_open(envelope: bytes, key: bytes, aad: bytes) -> bytes:
            decrypt_calls.append(len(envelope))
            return real_open(envelope, key, aad)

        with unittest.mock.patch.object(T01, "open_archive_envelope", side_effect=_spy_open):
            with pytest.raises(
                T01.BackupVerificationError, match=case["expected_error_substring"]
            ):
                _verify_then_import(
                    tampered_manifest,
                    tampered_archive,
                    key_ring,
                    store.policy,
                    imported_batches,
                )

        assert imported_batches == []
        if case["must_block_before_decrypt"]:
            assert decrypt_calls == []
    finally:
        target.close()

    assert offline_guard == []


def test_tampered_retained_archive_file_on_disk_blocks_retrieval_before_import(
    tmp_path: Path,
    offline_guard: list[str],
) -> None:
    target = _new_seeded_target()
    key_ring = _build_key_ring()
    store = T01.BackupStore(tmp_path / "backups", policy_path=POLICY_PATH)

    try:
        res = store.generate_encrypted_backup(
            target,
            key_ring,
            backup_id="uad-st01-disk-tamper-001",
            created_at_utc="2026-12-07T09:20:00Z",
            completed_at_utc="2026-12-07T09:20:05Z",
            nonce=b"\x2A" * 12,
        )
        archive_path = res["snapshot_dir"] / "backup.bin.enc"
        raw = bytearray(archive_path.read_bytes())
        raw[24] ^= 0x5A
        archive_path.write_bytes(bytes(raw))

        retained_manifest = store.get_last_retained_manifest()
        retained_archive = store.get_last_retained_archive()
        assert retained_manifest is not None and retained_archive is not None

        imported_batches: list[dict[str, Any]] = []
        with unittest.mock.patch.object(
            T01,
            "open_archive_envelope",
            side_effect=AssertionError("checksum mismatch must block retrieval before decryption"),
        ):
            with pytest.raises(
                T01.BackupVerificationError, match="Checksum mismatch blocks retrieval"
            ):
                _verify_then_import(
                    retained_manifest,
                    retained_archive,
                    key_ring,
                    store.policy,
                    imported_batches,
                )
        assert imported_batches == []
    finally:
        target.close()

    assert offline_guard == []
