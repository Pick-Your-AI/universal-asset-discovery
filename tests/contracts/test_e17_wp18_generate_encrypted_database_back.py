"""Offline stdlib-only contract tests for encrypted database backups and manifests
(UAD-E17-WP18-T01 #1295, parent #1274, child #1318).

Covers:
  - ops/backup/backup-policy.yaml schema, role, retention, UTC, and custody rules.
  - Pure-stdlib RFC 8439 ChaCha20-Poly1305 AEAD verification against RFC test vector.
  - Disposable three-collection DB backup & manifest generation (consistency point,
    migration_version, source_revision, ciphertext_sha256, retention_class, UTC).
  - Full AEAD test decryption and verification receipt validation.
  - Interrupted export injection preserving prior known-good snapshot & last retained manifest.
  - Checksum mismatch, ciphertext tamper, AAD mismatch, wrong/missing/revoked key,
    role boundary, LSN/timestamp boundary, and secret/fixture hygiene checks.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
BACKUP_DIR = ROOT / "ops" / "backup"
POLICY_PATH = BACKUP_DIR / "backup-policy.yaml"
MODULE_PATH = BACKUP_DIR / "e17_wp18_generate_encrypted_database_back.py"
FIXTURE_PATH = BACKUP_DIR / "e17-wp18-backup-fixtures.json"
DOC_PATH = ROOT / "docs" / "release" / "generate-encrypted-database-back.md"

_SPEC = importlib.util.spec_from_file_location(
    "e17_wp18_generate_encrypted_database_back",
    MODULE_PATH,
)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
TEST_KEY_BYTES_V1 = bytes.fromhex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
TEST_KEY_BYTES_V2 = bytes.fromhex("ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100")
TEST_KEY_REF = "kms://synthetic-kms/uad-backup-primary"


def _make_key_ring(*, status_v2: str = "active", status_v1: str = "decrypt_only_authorized"):
    return _MOD.SyntheticKeyRing(
        [
            _MOD.KeyEntry(
                provider="synthetic-kms",
                key_ref=TEST_KEY_REF,
                key_version="v2026-12-07",
                key_bytes=TEST_KEY_BYTES_V2,
                status=status_v2,
                wrapped_key_ref=f"{TEST_KEY_REF}/wrapped/20261207",
            ),
            _MOD.KeyEntry(
                provider="synthetic-kms",
                key_ref=TEST_KEY_REF,
                key_version="v2026-11-01",
                key_bytes=TEST_KEY_BYTES_V1,
                status=status_v1,
                wrapped_key_ref=f"{TEST_KEY_REF}/wrapped/20261101",
            ),
        ]
    )


def _make_target(db_name: str = "uad_backup_test_primary"):
    target = _MOD.DisposableDatabaseTarget(db_name)
    target.seed_synthetic_three_collections()
    return target


# ---------------------------------------------------------------------------
# 1. Deliverables, layout, and policy contract
# ---------------------------------------------------------------------------


def test_deliverables_layout_and_doc_contract() -> None:
    assert POLICY_PATH.is_file(), POLICY_PATH
    assert MODULE_PATH.is_file(), MODULE_PATH
    assert FIXTURE_PATH.is_file(), FIXTURE_PATH
    assert DOC_PATH.is_file(), DOC_PATH
    assert not (ROOT / "db").exists()
    assert not (BACKUP_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    policy = _MOD.load_backup_policy(POLICY_PATH)
    assert _MOD.validate_backup_policy(policy) == []
    assert policy["work_item"] == "UAD-E17-WP18-T01"
    assert policy["issue_ref"] == 1295
    assert policy["parent_ref"] == 1274
    assert policy["synthetic_only"] is True
    assert policy["operational_approval_granted"] is False

    doc = DOC_PATH.read_text(encoding="utf-8")
    for required_token in (
        "ops/backup/backup-policy.yaml",
        "uad_backup_reader",
        "platform_backups",
        "user_data",
        "hardware_catalog",
        "software_catalog",
        "UAD-E17-WP18-T01",
    ):
        assert required_token in doc


def test_policy_negative_mutations() -> None:
    base = _MOD.load_backup_policy(POLICY_PATH)

    bad_role = copy.deepcopy(base)
    bad_role["roles"]["backup_role"] = "uad_tenant_reader"
    assert any("backup_role" in i for i in _MOD.validate_backup_policy(bad_role))

    bad_compute = copy.deepcopy(base)
    bad_compute["architectural_invariants"]["compute_execution_controls_present"] = True
    assert any("compute_execution_controls_present" in i for i in _MOD.validate_backup_policy(bad_compute))

    bad_schema = copy.deepcopy(base)
    bad_schema["database_target"]["required_schemas"] = ["user_data", "hardware_catalog"]
    assert any("required_schemas" in i for i in _MOD.validate_backup_policy(bad_schema))

    bad_plaintext = copy.deepcopy(base)
    bad_plaintext["encryption"]["allow_plaintext_fallback"] = True
    assert any("plaintext fallback" in i for i in _MOD.validate_backup_policy(bad_plaintext))

    bad_preserve = copy.deepcopy(base)
    bad_preserve["atomic_snapshot_protocol"]["on_failure"]["preserve_prior_known_good_snapshot"] = False
    assert any("prior known-good snapshot" in i for i in _MOD.validate_backup_policy(bad_preserve))

    bad_hygiene = copy.deepcopy(base)
    bad_hygiene["fixture_hygiene"]["keep_production_keys_out_of_fixtures"] = False
    assert any("production keys" in i for i in _MOD.validate_backup_policy(bad_hygiene))


# ---------------------------------------------------------------------------
# 2. Pure-stdlib RFC 8439 ChaCha20-Poly1305 AEAD vector & tamper tests
# ---------------------------------------------------------------------------


def test_rfc8439_chacha20_poly1305_test_vector() -> None:
    """Verify stdlib ChaCha20-Poly1305 implementation matches RFC 8439 Section 2.8.2."""
    key = bytes.fromhex(
        "808182838485868788898a8b8c8d8e8f"
        "909192939495969798999a9b9c9d9e9f"
    )
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    plaintext = (
        b"Ladies and Gentlemen of the class of '99: "
        b"If I could offer you only one tip for the future, sunscreen would be it."
    )
    expected_ct = bytes.fromhex(
        "d31a8d34648e60db7b86afbc53ef7ec2"
        "a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b"
        "1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58"
        "fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b"
        "6116"
    )
    expected_tag = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")

    ct, tag = _MOD.chacha20_poly1305_seal(key, nonce, plaintext, aad=aad)
    assert ct == expected_ct
    assert tag == expected_tag

    recovered = _MOD.chacha20_poly1305_open(key, nonce, ct, tag, aad=aad)
    assert recovered == plaintext

    with pytest.raises(_MOD.BackupVerificationError):
        _MOD.chacha20_poly1305_open(key, nonce, ct, tag, aad=aad + b"\x00")


# ---------------------------------------------------------------------------
# 3. Fixture hygiene (no user_data or production keys in fixtures)
# ---------------------------------------------------------------------------


def test_fixture_file_is_clean_and_manifest_valid() -> None:
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_user_data"] is False
    assert FIXTURE["contains_production_keys"] is False
    assert _MOD.assert_fixture_clean(FIXTURE) == []

    policy = _MOD.load_backup_policy(POLICY_PATH)
    assert _MOD.validate_backup_manifest(FIXTURE["valid_manifest_example"], policy=policy) == []


def test_fixture_hygiene_rejects_user_data_production_keys_and_secrets() -> None:
    bad_prod_key = copy.deepcopy(FIXTURE)
    bad_prod_key["valid_manifest_example"]["encryption"]["kms"]["key_ref"] = "kms://prod-kms/uad-main"
    assert any("production key_ref" in i for i in _MOD.assert_fixture_clean(bad_prod_key))

    bad_user_rows = copy.deepcopy(FIXTURE)
    bad_user_rows["user_data_rows"] = [{"device_id": "synthetic-device-01"}]
    assert any("user_data rows" in i for i in _MOD.assert_fixture_clean(bad_user_rows))

    bad_serial = copy.deepcopy(FIXTURE)
    bad_serial["extra"] = {"serial_number": "synthetic-serial-01"}
    assert any("user_data-sensitive" in i for i in _MOD.assert_fixture_clean(bad_serial))

    bad_pem = copy.deepcopy(FIXTURE)
    bad_pem["extra"] = {"blob": "-----BEGIN " + "PRIVATE KEY-----"}
    assert any("PEM key block" in i for i in _MOD.assert_fixture_clean(bad_pem))


# ---------------------------------------------------------------------------
# 4. Positive disposable DB backup, manifest, and test-decryption verification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("method", ["base_backup_with_wal", "logical_dump"])
def test_generate_and_decrypt_verified_backup(tmp_path: Path, method: str) -> None:
    target = _make_target()
    key_ring = _make_key_ring()
    store = _MOD.BackupStore(tmp_path / "backups", policy_path=POLICY_PATH)

    try:
        result = store.generate_encrypted_backup(
            target,
            key_ring,
            backup_id=f"uad-synthetic-{method}-001",
            environment="local_test",
            method=method,
            key_ref=TEST_KEY_REF,
            key_version="v2026-12-07",
            created_at_utc="2026-12-07T03:00:00Z",
            completed_at_utc="2026-12-07T03:00:10Z",
            nonce=b"\x01" * 12,
        )
        assert result["status"] == "committed"
        manifest = result["manifest"]
        receipt = result["receipt"]
        archive = result["archive_bytes"]

        # Manifest captures all required metadata
        assert manifest["migration_version"] == "20261207_001_three_collections"
        assert manifest["source_revision"] == "git-synthetic-rev-0001"
        assert manifest["retention_class"] == "platform_backups"
        assert manifest["backup_role"] == "uad_backup_reader"
        assert manifest["created_at_utc"].endswith("Z")
        assert manifest["completed_at_utc"].endswith("Z")
        assert manifest["artifact"]["ciphertext_sha256"] == _MOD.sha256_bytes(archive)
        assert manifest["encryption"]["kms"]["key_ref"] == TEST_KEY_REF
        assert manifest["encryption"]["kms"]["key_version"] == "v2026-12-07"
        assert _MOD.find_secrets(manifest) == []
        assert _MOD.find_secrets(receipt) == []

        # Key bytes never appear anywhere on disk in manifest, receipt, or audit log
        raw_hex = TEST_KEY_BYTES_V2.hex()
        assert raw_hex not in json.dumps(manifest)
        assert raw_hex not in json.dumps(receipt)
        assert raw_hex not in store.audit_log_path.read_text(encoding="utf-8")

        # Re-open and decrypt from retained disk artifacts
        retained_manifest = store.get_last_retained_manifest()
        retained_archive = store.get_last_retained_archive()
        assert retained_manifest == manifest
        assert retained_archive == archive

        verified = _MOD.verify_and_decrypt_backup(
            retained_manifest, retained_archive, key_ring, policy=store.policy
        )
        assert _MOD.validate_receipt(verified["receipt"], retained_manifest) == []
        tables_data = verified["payload"]["tables_data"]
        assert set(tables_data) == set(_MOD.REQUIRED_TABLES)
        assert len(tables_data["user_data.observations"]) == 1
        assert tables_data["user_data.observations"][0]["catalog_id"] is None
        assert tables_data["user_data.observations"][0]["unverified"] == 1
        assert len(tables_data["hardware_catalog.hardware_products"]) == 1
        assert len(tables_data["software_catalog.software_releases"]) == 1
    finally:
        target.close()


# ---------------------------------------------------------------------------
# 5. Interrupted export preserves prior known-good snapshot & last manifest
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "failure_mode,expected_exc",
    [
        ("interrupted_export", _MOD.BackupInterruptedError),
        ("corrupt_ciphertext", _MOD.BackupVerificationError),
        ("checksum_mismatch", _MOD.BackupVerificationError),
    ],
)
def test_failure_leaves_prior_known_good_snapshot_and_manifest_intact(
    tmp_path: Path, failure_mode: str, expected_exc: type[Exception]
) -> None:
    target = _make_target()
    key_ring = _make_key_ring()
    store = _MOD.BackupStore(tmp_path / "backups", policy_path=POLICY_PATH)

    try:
        good = store.generate_encrypted_backup(
            target,
            key_ring,
            backup_id="uad-synthetic-good-001",
            created_at_utc="2026-12-07T04:00:00Z",
            completed_at_utc="2026-12-07T04:00:05Z",
            nonce=b"\x02" * 12,
        )
        prior_pointer_bytes = store.latest_pointer_path.read_bytes()
        prior_manifest_bytes = (good["snapshot_dir"] / "manifest.json").read_bytes()
        prior_archive_bytes = (good["snapshot_dir"] / "backup.bin.enc").read_bytes()

        # Advance DB state before injecting failure on backup #2
        target.mutate_synthetic_observation(
            "00000000-0000-4000-8000-000000000402",
            "2026-12-07T04:05:00Z",
        )

        with pytest.raises(expected_exc):
            store.generate_encrypted_backup(
                target,
                key_ring,
                backup_id="uad-synthetic-failed-002",
                created_at_utc="2026-12-07T04:10:00Z",
                completed_at_utc="2026-12-07T04:10:05Z",
                nonce=b"\x03" * 12,
                inject_failure=failure_mode,
            )

        # Staging directory must be clean and failed snapshot must not exist
        assert list(store.staging_dir.iterdir()) == []
        assert not (store.snapshots_dir / "uad-synthetic-failed-002").exists()

        # Prior known-good pointer, manifest, and encrypted archive are untouched
        assert store.latest_pointer_path.read_bytes() == prior_pointer_bytes
        assert (good["snapshot_dir"] / "manifest.json").read_bytes() == prior_manifest_bytes
        assert (good["snapshot_dir"] / "backup.bin.enc").read_bytes() == prior_archive_bytes

        # Inspect last retained manifest and confirm it remains decryptable and valid
        last_manifest = store.get_last_retained_manifest()
        last_archive = store.get_last_retained_archive()
        assert last_manifest is not None and last_archive is not None
        assert last_manifest["backup_id"] == "uad-synthetic-good-001"
        verified = _MOD.verify_and_decrypt_backup(last_manifest, last_archive, key_ring)
        assert len(verified["payload"]["tables_data"]["user_data.observations"]) == 1

        # Audit log records failure without any key bytes or user_data
        audit_text = store.audit_log_path.read_text(encoding="utf-8")
        lines = [json.loads(line) for line in audit_text.splitlines() if line.strip()]
        assert lines[-1]["backup_id"] == "uad-synthetic-failed-002"
        assert lines[-1]["outcome"] == "failed_preserved_prior"
        assert TEST_KEY_BYTES_V2.hex() not in audit_text
    finally:
        target.close()


# ---------------------------------------------------------------------------
# 6. Tamper, wrong key, revoked key, and rotation compatibility tests
# ---------------------------------------------------------------------------


def test_tamper_checksum_mismatch_and_key_custody_failures(tmp_path: Path) -> None:
    target = _make_target()
    key_ring = _make_key_ring()
    store = _MOD.BackupStore(tmp_path / "backups", policy_path=POLICY_PATH)

    try:
        res = store.generate_encrypted_backup(
            target,
            key_ring,
            backup_id="uad-synthetic-tamper-001",
            created_at_utc="2026-12-07T05:00:00Z",
            completed_at_utc="2026-12-07T05:00:05Z",
            nonce=b"\x04" * 12,
        )
        manifest = res["manifest"]
        archive = res["archive_bytes"]

        # 1. Checksum mismatch blocks retrieval before decryption
        tampered_archive = bytearray(archive)
        tampered_archive[20] ^= 0x01
        with pytest.raises(_MOD.BackupVerificationError, match="Checksum mismatch blocks retrieval"):
            _MOD.verify_and_decrypt_backup(manifest, bytes(tampered_archive), key_ring)

        # 2. Tampered ciphertext with updated sha256 fails AEAD tag verification
        tampered_manifest = copy.deepcopy(manifest)
        tampered_manifest["artifact"]["ciphertext_sha256"] = _MOD.sha256_bytes(bytes(tampered_archive))
        with pytest.raises(_MOD.BackupVerificationError, match="AEAD authentication tag mismatch"):
            _MOD.verify_and_decrypt_backup(tampered_manifest, bytes(tampered_archive), key_ring)

        # 3. Altered migration_version fails AAD check
        aad_drift = copy.deepcopy(manifest)
        aad_drift["migration_version"] = "20261207_999_tampered"
        with pytest.raises(_MOD.BackupVerificationError, match="aad_sha256"):
            _MOD.verify_and_decrypt_backup(aad_drift, archive, key_ring)

        # 4. Wrong key material fails AEAD tag verification
        wrong_ring = _MOD.SyntheticKeyRing(
            [
                _MOD.KeyEntry(
                    provider="synthetic-kms",
                    key_ref=TEST_KEY_REF,
                    key_version="v2026-12-07",
                    key_bytes=b"\xAA" * 32,
                    status="active",
                )
            ]
        )
        with pytest.raises(_MOD.BackupVerificationError, match="AEAD authentication tag mismatch"):
            _MOD.verify_and_decrypt_backup(manifest, archive, wrong_ring)

        # 5. Missing or revoked key fails closed
        empty_ring = _MOD.SyntheticKeyRing([])
        with pytest.raises(_MOD.BackupVerificationError, match="Missing decryption key"):
            _MOD.verify_and_decrypt_backup(manifest, archive, empty_ring)

        revoked_ring = _make_key_ring(status_v2="revoked_unavailable")
        with pytest.raises(_MOD.BackupVerificationError, match="revoked_unavailable"):
            _MOD.verify_and_decrypt_backup(manifest, archive, revoked_ring)

        # 6. Key rotation: decrypt_only_authorized key decrypts older snapshot but cannot encrypt new ones
        v1_snap = store.generate_encrypted_backup(
            target,
            _MOD.SyntheticKeyRing(
                [
                    _MOD.KeyEntry(
                        provider="synthetic-kms",
                        key_ref=TEST_KEY_REF,
                        key_version="v2026-11-01",
                        key_bytes=TEST_KEY_BYTES_V1,
                        status="active",
                    )
                ]
            ),
            backup_id="uad-synthetic-rot-001",
            key_version="v2026-11-01",
            created_at_utc="2026-12-07T05:10:00Z",
            completed_at_utc="2026-12-07T05:10:05Z",
            nonce=b"\x05" * 12,
        )
        decrypted_v1 = _MOD.verify_and_decrypt_backup(
            v1_snap["manifest"], v1_snap["archive_bytes"], key_ring
        )
        assert decrypted_v1["receipt"]["promotable"] is True
        with pytest.raises(_MOD.BackupVerificationError, match="not active"):
            store.generate_encrypted_backup(
                target,
                key_ring,
                backup_id="uad-synthetic-rot-002",
                key_version="v2026-11-01",
                created_at_utc="2026-12-07T05:20:00Z",
                completed_at_utc="2026-12-07T05:20:05Z",
            )
    finally:
        target.close()


# ---------------------------------------------------------------------------
# 7. Negative manifest, boundary, role, and target-guard tests
# ---------------------------------------------------------------------------


def _apply_mutation(manifest: dict, case_id: str) -> dict:
    m = copy.deepcopy(manifest)
    if case_id == "missing_migration_version":
        del m["migration_version"]
    elif case_id == "wrong_retention_class":
        m["retention_class"] = "per_tenant_ad_hoc"
    elif case_id == "naive_timestamp":
        m["created_at_utc"] = "2026-12-07T02:00:00"
    elif case_id == "non_utc_offset_timestamp":
        m["completed_at_utc"] = "2026-12-07T04:00:00+02:00"
    elif case_id == "completed_before_created":
        m["created_at_utc"] = "2026-12-07T03:00:00Z"
        m["completed_at_utc"] = "2026-12-07T02:59:59Z"
    elif case_id == "stop_lsn_before_start_lsn":
        m["consistency_point"]["start_lsn"] = "0/3000100"
        m["consistency_point"]["stop_lsn"] = "0/3000028"
    elif case_id == "plaintext_fallback_attempt":
        m["encryption"]["encrypted"] = False
    elif case_id == "forbidden_backup_role":
        m["backup_role"] = "uad_tenant_reader"
    elif case_id == "missing_catalog_schema":
        m["coverage"]["schemas"] = ["user_data", "hardware_catalog"]
    else:
        raise AssertionError(f"Unknown case_id: {case_id}")
    return m


@pytest.mark.parametrize(
    "case",
    FIXTURE["negative_mutation_cases"],
    ids=lambda c: c["case_id"],
)
def test_manifest_negative_mutations(case: dict) -> None:
    mutated = _apply_mutation(FIXTURE["valid_manifest_example"], case["case_id"])
    issues = _MOD.validate_backup_manifest(mutated)
    assert issues, f"Expected failure for {case['case_id']}"
    assert any(case["expected_error_substring"] in issue for issue in issues), issues


def test_boundary_timestamps_lsn_and_role_guards(tmp_path: Path) -> None:
    # Equal created/completed UTC with +00:00 suffix and equal start/stop LSN are valid
    boundary = copy.deepcopy(FIXTURE["valid_manifest_example"])
    boundary["created_at_utc"] = "2026-12-07T02:00:00+00:00"
    boundary["completed_at_utc"] = "2026-12-07T02:00:00+00:00"
    boundary["consistency_point"]["stop_lsn"] = boundary["consistency_point"]["start_lsn"]
    assert _MOD.validate_backup_manifest(boundary) == []

    # Non-disposable database name is refused
    with pytest.raises(_MOD.BackupPolicyError, match="Refusing non-disposable"):
        _MOD.DisposableDatabaseTarget("production_uad_main")

    # Non-backup role is refused during export
    target = _make_target()
    key_ring = _make_key_ring()
    store = _MOD.BackupStore(tmp_path / "backups", policy_path=POLICY_PATH)
    try:
        # Forbid non-backup roles
        for forbidden_role in ("uad_tenant_reader", "uad_ingest_writer", "uad_app_reader"):
            with pytest.raises(_MOD.BackupPolicyError, match="not permitted"):
                store.generate_encrypted_backup(
                    target,
                    key_ring,
                    backup_id=f"uad-role-{forbidden_role}",
                    backup_role=forbidden_role,
                    created_at_utc="2026-12-07T06:00:00Z",
                )
    finally:
        target.close()


def test_sequential_snapshots_then_interrupted_export_preserves_latest(tmp_path: Path) -> None:
    target = _make_target()
    key_ring = _make_key_ring()
    store = _MOD.BackupStore(tmp_path / "backups", policy_path=POLICY_PATH)
    policy = store.policy

    try:
        snap1 = store.generate_encrypted_backup(
            target,
            key_ring,
            backup_id="uad-seq-001",
            created_at_utc="2026-12-07T07:00:00Z",
            completed_at_utc="2026-12-07T07:00:05Z",
            nonce=b"\x10" * 12,
        )
        assert set(policy["manifest_contract"]["required_fields"]) <= set(snap1["manifest"])

        target.mutate_synthetic_observation(
            "00000000-0000-4000-8000-000000000403",
            "2026-12-07T07:05:00Z",
        )
        snap2 = store.generate_encrypted_backup(
            target,
            key_ring,
            backup_id="uad-seq-002",
            created_at_utc="2026-12-07T07:10:00Z",
            completed_at_utc="2026-12-07T07:10:05Z",
            nonce=b"\x11" * 12,
        )
        assert store.get_last_retained_manifest()["backup_id"] == "uad-seq-002"

        # Now interrupt backup #3 and inspect last retained manifest
        with pytest.raises(_MOD.BackupInterruptedError):
            store.generate_encrypted_backup(
                target,
                key_ring,
                backup_id="uad-seq-003",
                created_at_utc="2026-12-07T07:20:00Z",
                completed_at_utc="2026-12-07T07:20:05Z",
                nonce=b"\x12" * 12,
                inject_failure="interrupted_export",
            )

        last_manifest = store.get_last_retained_manifest()
        last_archive = store.get_last_retained_archive()
        assert last_manifest == snap2["manifest"]
        verified = _MOD.verify_and_decrypt_backup(last_manifest, last_archive, key_ring)
        assert len(verified["payload"]["tables_data"]["user_data.observations"]) == 2
    finally:
        target.close()


def test_receipt_and_coverage_negative_controls_and_secret_scanner() -> None:
    manifest = copy.deepcopy(FIXTURE["valid_manifest_example"])

    # Boolean row count rejected
    bool_rows = copy.deepcopy(manifest)
    bool_rows["coverage"]["tables"][0]["rows"] = True
    assert any("non-negative integer" in i for i in _MOD.validate_backup_manifest(bool_rows))

    # Missing required table rejected
    missing_tbl = copy.deepcopy(manifest)
    missing_tbl["coverage"]["tables"].pop()
    assert any("must cover exactly" in i for i in _MOD.validate_backup_manifest(missing_tbl))

    # Secret-like fields and PEM blocks rejected in manifest & receipt
    secret_manifest = copy.deepcopy(manifest)
    secret_manifest["encryption"]["kms"]["dek"] = "synthetic-test-dek-value"
    assert any("secret" in i for i in _MOD.validate_backup_manifest(secret_manifest))

    receipt = {
        "receipt_version": "1.0.0",
        "backup_id": manifest["backup_id"],
        "manifest_sha256": _MOD.canonical_sha256(manifest),
        "verified_at_utc": "2026-12-07T02:01:15Z",
        "source_revision": manifest["source_revision"],
        "migration_version": manifest["migration_version"],
        "retention_class": manifest["retention_class"],
        "ciphertext_sha256": manifest["artifact"]["ciphertext_sha256"],
        "decrypt_verified": True,
        "table_digests_verified": True,
        "promotable": True,
        "checks": [{"name": "aead_decrypt", "status": "pass"}],
    }
    assert _MOD.validate_receipt(receipt, manifest) == []

    bad_receipt_hash = copy.deepcopy(receipt)
    bad_receipt_hash["manifest_sha256"] = "0" * 64
    assert any("manifest_sha256" in i for i in _MOD.validate_receipt(bad_receipt_hash, manifest))

    bad_receipt_fail = copy.deepcopy(receipt)
    bad_receipt_fail["checks"] = [{"name": "aead_decrypt", "status": "fail"}]
    assert any("failed check" in i for i in _MOD.validate_receipt(bad_receipt_fail, manifest))

    bad_receipt_secret = copy.deepcopy(receipt)
    bad_receipt_secret["note"] = "-----BEGIN " + "PRIVATE KEY-----"
    assert any("PEM key block" in i for i in _MOD.validate_receipt(bad_receipt_secret, manifest))
