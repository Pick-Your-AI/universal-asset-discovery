"""Offline contract tests for at-rest encryption and keys by data class (#1211).

Covers UAD-E16-WP09-T01 (#1211) and its subtasks:
  - UAD-E16-WP09-T01-ST01 (#1231): encrypted store & key custody mapping,
    non-leaking state reporting via FakeStorageProvider with nonproduction policy
  - UAD-E16-WP09-T01-ST02 (#1232): two-key rotation & recovery verification,
    missing-key / revoked-key / unreadable-ciphertext fail-closed behavior,
    and prohibition of plaintext fallback
  - Inventory rollout gate: missing backup or local queue encryption claim
    blocks rollout; all durable sensitive copies require encryption control or
    explicit unsupported/not_admitted disposition

Python 3.12+ standard library only; 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
import hashlib
import hmac
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent  # docs/security
ROOT = HERE.parents[1]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "encryption-rest.json"
DOC_PATH = HERE / "encryption-rest.md"

VALID_DISPOSITIONS = frozenset({"encrypted_controlled", "unsupported", "not_admitted"})
SENSITIVE_STORE_KINDS = frozenset({"database", "backup_storage", "local_durable_queue", "object_staging"})
FORBIDDEN_CATALOG_FIELDS = frozenset({"device_id", "unit_serial", "serial_number", "tenant_id", "user_id", "raw_value"})
FORBIDDEN_KEY_NAMES = frozenset({
    "client_secret",
    "api_key",
    "password",
    "passphrase",
    "secret",
    "private_key",
    "access_key",
    "token",
    "dek",
    "data_key",
    "key_material",
    "plaintext_key",
    "credential",
    "serial_number",
})
SECRET_VALUE_PATTERNS = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private key block"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), "GitHub token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), "Slack token"),
    (re.compile(r"\bsk[-_]live_[A-Za-z0-9]{10,}"), "Stripe live key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "JWT"),
)


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _contains_key_material(payload: object) -> bool:
    """Return True if any forbidden key-material field or PEM/secret pattern appears."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            if str(key).lower() in FORBIDDEN_KEY_NAMES:
                return True
            if _contains_key_material(value):
                return True
    elif isinstance(payload, list):
        return any(_contains_key_material(item) for item in payload)
    elif isinstance(payload, str):
        for pattern, _ in SECRET_VALUE_PATTERNS:
            if pattern.search(payload):
                return True
    return False


# ------------------------------------------------------- rollout gate (T01)


@dataclass(frozen=True)
class InventoryReview:
    rollout_allowed: bool
    blocking_reasons: tuple[str, ...]


def evaluate_storage_inventory(stores: list[dict]) -> InventoryReview:
    """Evaluate a storage inventory; fail closed on missing or unsafe controls."""
    if not stores:
        return InventoryReview(rollout_allowed=False, blocking_reasons=("empty_storage_inventory",))

    reasons: list[str] = []
    for store in stores:
        store_kind = store.get("store_kind")
        collection = store.get("collection")
        disposition = store.get("disposition")
        encrypted = store.get("encrypted")
        admitted = store.get("admitted_for_rollout")

        # Catalog collections must never carry unit-specific fields.
        if collection in ("hardware_catalog", "software_catalog"):
            declared_fields = set(store.get("declared_fields", ()))
            if declared_fields & FORBIDDEN_CATALOG_FIELDS:
                reasons.append("catalog_boundary_violation")

        if store_kind not in SENSITIVE_STORE_KINDS:
            reasons.append("unknown_store_kind")
            continue

        # Missing encryption claim check (explicit None or missing).
        if encrypted is None:
            if store_kind == "backup_storage":
                reasons.append("missing_backup_encryption_claim")
            elif store_kind == "local_durable_queue":
                reasons.append("missing_local_queue_encryption_claim")
            else:
                reasons.append("missing_encryption_claim")
            continue

        if disposition not in VALID_DISPOSITIONS:
            if store_kind == "backup_storage":
                reasons.append("missing_backup_encryption_claim")
            elif store_kind == "local_durable_queue":
                reasons.append("missing_local_queue_encryption_claim")
            else:
                reasons.append("invalid_disposition")
            continue

        if disposition in ("unsupported", "not_admitted"):
            if admitted is not False:
                reasons.append("unsupported_store_admitted")
            continue

        # disposition == "encrypted_controlled"
        if encrypted is not True:
            reasons.append("unprotected_sensitive_store")
            continue

        if not store.get("custody_verified"):
            reasons.append("unverified_encryption_claim")
            continue

        required_custody = (
            store.get("key_owner"),
            store.get("key_ref"),
            store.get("key_version"),
            store.get("evidence"),
        )
        if not all(isinstance(v, str) and v.strip() and v != "none" for v in required_custody):
            reasons.append("missing_key_custody_metadata")

    deduped = tuple(dict.fromkeys(reasons))
    return InventoryReview(rollout_allowed=not deduped, blocking_reasons=deduped)


def _apply_inventory_mutation(stores: list[dict], mutation: dict | None) -> list[dict]:
    cloned = copy.deepcopy(stores)
    if mutation is None:
        return cloned
    target_id = mutation["target_store_id"]
    patch = mutation["patch"]
    matched = False
    for store in cloned:
        if store["store_id"] == target_id:
            store.update(patch)
            matched = True
            break
    assert matched, f"unknown target_store_id {target_id}"
    return cloned


# ---------------------------------------------- fake storage provider (ST01)


class FakeStorageProvider:
    """Offline fake storage provider using nonproduction policy metadata."""

    SAFE_FIELDS = (
        "store_id",
        "data_class",
        "store_kind",
        "collection",
        "platform",
        "disposition",
        "encrypted",
        "cipher",
        "key_owner",
        "key_ref",
        "key_version",
        "custody_verified",
        "evidence",
    )

    def __init__(self, policy_environment: str, stores: list[dict]) -> None:
        assert "nonprod" in policy_environment
        self.policy_environment = policy_environment
        self._stores = {s["store_id"]: copy.deepcopy(s) for s in stores}
        self.unavailable = False

    def report_state(self, store_id: str, *, raw_override: dict | None = None) -> tuple[str, dict | str]:
        if self.unavailable:
            return "failed_closed", "custody_unverified"
        record = copy.deepcopy(self._stores[store_id])
        if raw_override is not None:
            record.update(raw_override)
        if _contains_key_material(record):
            return "rejected", "key_material_exposure_detected"
        report = {field: record[field] for field in self.SAFE_FIELDS}
        report["policy_environment"] = self.policy_environment
        return "reported", report


# --------------------------------------- mock two-key rotation/restore (ST02)


@dataclass(frozen=True)
class KeyEntry:
    key_ref: str
    key_version: str
    state: str  # active | decrypt_only_authorized | revoked_unavailable
    custodian: str


@dataclass(frozen=True)
class EncryptedSnapshot:
    snapshot_id: str
    key_ref: str
    key_version: str
    aad: str
    ciphertext_hex: str
    mac_hex: str
    tombstoned_records: int


class MockKeyCustodyRing:
    """In-memory mock key ring; derives synthetic-only nonprod test bytes at runtime."""

    def __init__(self, keys: list[dict]) -> None:
        self._entries: dict[tuple[str, str], KeyEntry] = {}
        for item in keys:
            entry = KeyEntry(
                key_ref=item["key_ref"],
                key_version=item["key_version"],
                state=item["state"],
                custodian=item["custodian"],
            )
            self._entries[(entry.key_ref, entry.key_version)] = entry

    def _derive_test_bytes(self, key_ref: str, key_version: str) -> bytes:
        label = f"synthetic-nonprod-test-only:{key_ref}:{key_version}".encode("utf-8")
        return hashlib.sha256(label).digest()

    def active_version_for(self, key_ref: str) -> str:
        for (ref, ver), entry in self._entries.items():
            if ref == key_ref and entry.state == "active":
                return ver
        raise KeyError(f"no active key for {key_ref}")

    def seal_for_test(
        self,
        *,
        snapshot_id: str,
        key_ref: str,
        header_key_version: str,
        signing_key_version: str,
        plaintext_records: list[dict],
        tombstoned_records: int = 0,
    ) -> EncryptedSnapshot:
        raw = json.dumps(plaintext_records, sort_keys=True, separators=(",", ":")).encode("utf-8")
        kbytes = self._derive_test_bytes(key_ref, signing_key_version)
        # Deterministic stream XOR for offline synthetic test envelope (not production crypto).
        pad = hashlib.sha256(kbytes + snapshot_id.encode("utf-8")).digest()
        cipher_bytes = bytes(b ^ pad[i % len(pad)] for i, b in enumerate(raw))
        aad = f"{snapshot_id}|{key_ref}|{header_key_version}"
        mac = hmac.new(kbytes, aad.encode("utf-8") + cipher_bytes, hashlib.sha256).hexdigest()
        return EncryptedSnapshot(
            snapshot_id=snapshot_id,
            key_ref=key_ref,
            key_version=header_key_version,
            aad=aad,
            ciphertext_hex=cipher_bytes.hex(),
            mac_hex=mac,
            tombstoned_records=tombstoned_records,
        )

    def restore(
        self,
        snapshot: EncryptedSnapshot,
        *,
        allow_plaintext_fallback: bool = False,
    ) -> tuple[str, str, dict]:
        if allow_plaintext_fallback:
            return "failed_closed", "plaintext_fallback_forbidden", {"plaintext_fallback_used": False}

        entry = self._entries.get((snapshot.key_ref, snapshot.key_version))
        if entry is None:
            return "failed_closed", "restore_failed_missing_key", {"plaintext_fallback_used": False}
        if entry.state == "revoked_unavailable":
            return "failed_closed", "restore_failed_key_revoked", {"plaintext_fallback_used": False}
        if entry.state not in ("active", "decrypt_only_authorized"):
            return "failed_closed", "restore_failed_missing_key", {"plaintext_fallback_used": False}

        kbytes = self._derive_test_bytes(snapshot.key_ref, snapshot.key_version)
        try:
            cipher_bytes = bytes.fromhex(snapshot.ciphertext_hex)
        except ValueError:
            return "failed_closed", "restore_failed_unreadable_ciphertext", {"plaintext_fallback_used": False}

        expected_aad = f"{snapshot.snapshot_id}|{snapshot.key_ref}|{snapshot.key_version}"
        if snapshot.aad != expected_aad:
            return "failed_closed", "restore_failed_unreadable_ciphertext", {"plaintext_fallback_used": False}

        expected_mac = hmac.new(kbytes, expected_aad.encode("utf-8") + cipher_bytes, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_mac, snapshot.mac_hex):
            return "failed_closed", "restore_failed_unreadable_ciphertext", {"plaintext_fallback_used": False}

        pad = hashlib.sha256(kbytes + snapshot.snapshot_id.encode("utf-8")).digest()
        plain = bytes(b ^ pad[i % len(pad)] for i, b in enumerate(cipher_bytes))
        records = json.loads(plain.decode("utf-8"))
        # Reconcile tombstoned records before promotion (never resurrect deleted records).
        kept = [r for r in records if not r.get("tombstoned", False)]
        reason = "ok_authorized_old_key" if entry.state == "decrypt_only_authorized" else "ok"
        return (
            "restored",
            reason,
            {
                "plaintext_fallback_used": False,
                "tombstones_reconciled": True,
                "kept_count": len(kept),
                "removed_count": len(records) - len(kept),
            },
        )


# --------------------------------------------------------------------- tests


def test_fixture_is_synthetic_and_secret_free() -> None:
    fixture = _fixture()
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert "nonprod" in fixture["policy_environment"]
    assert not _contains_key_material(fixture), "fixture contains forbidden key-material field or pattern"
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    assert "Example CPU A" not in raw
    assert "BEGIN PRIVATE KEY" not in raw


def test_three_collections_and_platform_responsibilities_defined() -> None:
    fixture = _fixture()
    data_classes = fixture["data_classes"]
    assert data_classes["user_data_restricted"]["collection"] == "user_data"
    assert data_classes["user_data_restricted"]["unit_specific_allowed"] is True
    assert data_classes["user_data_restricted"]["passive_discovery_isolated_from_compute"] is True

    catalog_dc = data_classes["catalog_public_curated"]
    assert catalog_dc["unit_specific_allowed"] is False
    assert catalog_dc["tenant_scoped"] is False
    assert {"device_id", "unit_serial", "tenant_id", "raw_value"} <= set(catalog_dc["forbidden_fields"])

    queue_dc = data_classes["collector_local_queue"]
    assert queue_dc["collection"] == "user_data"
    assert queue_dc["preserves_source_payload_lineage"] is True
    assert queue_dc["passive_discovery_isolated_from_compute"] is True

    platforms = fixture["platform_responsibilities"]
    assert set(platforms) == {"server_managed_pg", "macos", "linux", "windows", "unmanaged_no_hw_keystore"}
    for name, info in platforms.items():
        assert info["application_owns"], name
        assert info["missing_facility_disposition"], name


def test_all_durable_sensitive_copies_have_control_or_explicit_disposition() -> None:
    fixture = _fixture()
    stores = fixture["stores"]
    review = evaluate_storage_inventory(stores)
    assert review.rollout_allowed is True, review.blocking_reasons
    assert review.blocking_reasons == ()

    dispositions = {s["disposition"] for s in stores}
    assert dispositions == VALID_DISPOSITIONS

    # Confirm all three store types (databases, backups, local queues) are covered.
    kinds = {s["store_kind"] for s in stores}
    assert {"database", "backup_storage", "local_durable_queue"} <= kinds


def test_inventory_rollout_gate_cases() -> None:
    fixture = _fixture()
    base_stores = fixture["stores"]
    cases = fixture["inventory_cases"]
    kinds = {c["kind"] for c in cases}
    assert {"positive", "negative", "boundary"} <= kinds

    for case in cases:
        mutated = _apply_inventory_mutation(base_stores, case["mutation"])
        review = evaluate_storage_inventory(mutated)
        expected = case["expected"]
        assert review.rollout_allowed is expected["rollout_allowed"], case["case_id"]
        assert list(review.blocking_reasons) == expected["blocking_reasons"], case["case_id"]


def test_inventory_gate_blocks_empty_or_invalid_disposition() -> None:
    empty = evaluate_storage_inventory([])
    assert not empty.rollout_allowed
    assert empty.blocking_reasons == ("empty_storage_inventory",)

    unknown_disp = evaluate_storage_inventory([
        {
            "store_id": "synthetic_unknown",
            "store_kind": "object_staging",
            "collection": "user_data",
            "disposition": "pending_review",
            "encrypted": False,
        }
    ])
    assert not unknown_disp.rollout_allowed
    assert unknown_disp.blocking_reasons == ("invalid_disposition",)


def test_fake_storage_provider_reports_state_without_exposing_key_material() -> None:
    fixture = _fixture()
    provider = FakeStorageProvider(fixture["policy_environment"], fixture["stores"])

    # Every declared store can be queried cleanly without exposing key material.
    for store in fixture["stores"]:
        decision, payload = provider.report_state(store["store_id"])
        assert decision == "reported", store["store_id"]
        assert isinstance(payload, dict)
        assert not _contains_key_material(payload), store["store_id"]
        assert payload["key_owner"] == store["key_owner"]
        assert payload["key_ref"] == store["key_ref"]
        assert payload["disposition"] == store["disposition"]

    for case in fixture["provider_status_cases"]:
        provider.unavailable = bool(case.get("simulate_provider_unavailable"))
        raw_override = {"key_material": "synthetic-test-leak-never-allowed"} if case.get("simulate_material_leak") else None
        decision, result = provider.report_state(case["store_id"], raw_override=raw_override)
        expected = case["expected"]
        assert decision == expected["decision"], case["case_id"]
        if decision == "reported":
            assert isinstance(result, dict)
            assert result["encrypted"] is expected["encrypted"], case["case_id"]
            assert result["disposition"] == expected["disposition"], case["case_id"]
            assert not _contains_key_material(result), case["case_id"]
        else:
            assert result == expected["reason"], case["case_id"]


def test_two_key_rotation_and_fail_closed_recovery() -> None:
    fixture = _fixture()
    ring = MockKeyCustodyRing(fixture["key_ring_metadata"]["keys"])
    assert ring.active_version_for("kms://synthetic-example/uad-backup-archive") == "v2026-06-01"

    cases = fixture["rotation_recovery_cases"]
    kinds = {c["kind"] for c in cases}
    assert {"positive", "negative", "boundary"} <= kinds

    for case in cases:
        tombstoned = case.get("tombstoned_records", 0)
        records = [
            {"id": "rec-kept-1", "tombstoned": False, "collection": "user_data"},
            *({"id": f"rec-del-{i}", "tombstoned": True, "collection": "user_data"} for i in range(tombstoned)),
        ]
        signing_ver = case.get("encrypt_with_version", case["key_version"])
        snapshot = ring.seal_for_test(
            snapshot_id=case["snapshot_id"],
            key_ref=case["key_ref"],
            header_key_version=case["key_version"],
            signing_key_version=signing_ver,
            plaintext_records=records,
            tombstoned_records=tombstoned,
        )
        if case.get("corrupt_ciphertext"):
            # Flip a byte in the ciphertext to simulate unreadable/tampered data.
            bad_hex = ("00" if snapshot.ciphertext_hex[:2] != "00" else "ff") + snapshot.ciphertext_hex[2:]
            snapshot = EncryptedSnapshot(
                snapshot_id=snapshot.snapshot_id,
                key_ref=snapshot.key_ref,
                key_version=snapshot.key_version,
                aad=snapshot.aad,
                ciphertext_hex=bad_hex,
                mac_hex=snapshot.mac_hex,
                tombstoned_records=snapshot.tombstoned_records,
            )

        decision, reason, facts = ring.restore(
            snapshot,
            allow_plaintext_fallback=bool(case.get("allow_plaintext_fallback", False)),
        )
        expected = case["expected"]
        assert decision == expected["decision"], case["case_id"]
        assert reason == expected["reason"], case["case_id"]
        assert facts["plaintext_fallback_used"] is expected["plaintext_fallback_used"], case["case_id"]
        if decision == "restored":
            assert facts["tombstones_reconciled"] is True
            assert facts["kept_count"] == 1
            assert facts["removed_count"] == tombstoned


# ------------------------------------------------------------------ doc-sync


def test_doc_store_matrix_matches_fixture_stores() -> None:
    fixture = _fixture()
    doc = _doc()
    block = doc.split("<!-- BEGIN store-matrix -->", 1)[1].split("<!-- END store-matrix -->", 1)[0]
    parsed: list[tuple[str, ...]] = []
    for line in block.strip().splitlines():
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        if len(cells) != 9 or cells[0].startswith("-") or cells[0] == "Store ID" or not cells[0]:
            continue
        parsed.append(tuple(cells))

    expected = [
        (
            s["store_id"],
            s["data_class"],
            s["store_kind"],
            s["collection"],
            s["disposition"],
            s["key_owner"],
            s["key_ref"],
            s["failure_behavior"],
            s["evidence"],
        )
        for s in fixture["stores"]
    ]
    assert parsed == expected


def test_doc_links_resolve_and_doc_contains_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for pattern, label in SECRET_VALUE_PATTERNS:
        assert not pattern.search(doc), f"doc contains {label}"
    for phrase in (
        "user_data",
        "hardware_catalog",
        "software_catalog",
        "unsupported",
        "not_admitted",
        "never fall back to plaintext",
    ):
        assert phrase in doc, phrase
