"""Contract verification for UAD-E11-WP08-T01 (#779) Apple supervised qualification.

Stdlib-only (plus pytest runner); 100% offline with synthetic data only.
Verifies ``collectors/apple/supervised/`` and
``docs/architecture/contracts/e11-08-apple-supervised.md`` against the
acceptance and testing requirements:
- Authoritative permission record selects supervised-only fields when
  enrollment proves it; unknown supervision fails closed.
- Exact query and OS qualification across iOS, iPadOS, and macOS.
- Synthetic supervised, device-unsupervised, BYOD, unmanaged, unverified,
  unknown, expired, contradiction, and revocation lifecycles.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
SUP_DIR = ROOT / "collectors" / "apple" / "supervised"
FIXTURE_PATH = SUP_DIR / "fixtures.json"
DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-08-apple-supervised.md"


def _load_module(name: str, path: Path) -> ModuleType:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_module(
    "e11_wp08_supervised_policy", SUP_DIR / "e11_wp08_supervised_policy.py"
)
sup = _load_module(
    "e11_wp08_apple_supervised", SUP_DIR / "e11_wp08_apple_supervised.py"
)

_FIXTURE = sup.load_fixture(FIXTURE_PATH)


def _perm(case: dict[str, Any]) -> Any:
    return sup.PermissionRecord(**{**_FIXTURE["base_permission"], **case["permission"]})


def _query(case: dict[str, Any]) -> Any:
    return sup.QueryContext(**{**_FIXTURE["base_query"], **case["query"]})


def _case(case_id: str) -> dict[str, Any]:
    return next(c for c in _FIXTURE["cases"] if c["id"] == case_id)


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_is_synthetic_pinned_and_complete() -> None:
    assert _FIXTURE["synthetic"] is True
    meta = _FIXTURE["apple_supervised"]
    assert meta["documentation_root"] == policy.APPLE_MDM_DOCUMENTATION_ROOT
    assert meta["supervision_guide"] == policy.SUPERVISION_DEPLOYMENT_GUIDE
    assert meta["read_at"] == policy.DOCUMENTATION_READ_AT
    assert set(meta["project_platforms"]) == policy.PROJECT_PLATFORMS
    assert meta["platform_matrix_status"] == "not-yet-verified"

    tags = {tag for case in _FIXTURE["cases"] for tag in case["tags"]}
    assert sup.REQUIRED_TAGS <= tags


@pytest.mark.parametrize(
    "case",
    _FIXTURE["cases"],
    ids=[case["id"] for case in _FIXTURE["cases"]],
)
def test_replay_case_matches_expected(case: dict[str, Any]) -> None:
    perm = _perm(case)
    query = _query(case)
    record = sup.evaluate_supervised_response(perm, query, case["response"])
    expected = case["expected"]

    assert record.status == expected["status"]
    assert (
        record.qualification.supervised_fields_allowed
        is expected["supervised_fields_allowed"]
    )
    assert list(record.qualification.selected_fields) == expected["selected_fields"]
    assert (
        list(record.qualification.excluded_supervised_fields)
        == expected["excluded_supervised_fields"]
    )
    assert (
        dict(record.qualification.unsupported_for_os_fields)
        == expected["unsupported_for_os_fields"]
    )
    assert list(record.partial_reasons) == expected["partial_reasons"]
    assert list(record.retained_payload_fields) == expected["retained_payload_fields"]
    assert list(record.redacted_fields) == expected["redacted_fields"]
    assert list(record.user_data_fields) == expected["user_data_fields"]

    dumped = record.to_dict()
    assert dumped["source"] == sup.SOURCE
    assert dumped["collection"] == "user_data"
    assert dumped["platform_matrix_status"] == "not-yet-verified"
    assert dumped["zero_device_control_commands"] is True
    assert dumped["passive_discovery_only"] is True
    assert dumped["compute_opt_in_granted"] is False
    assert dumped["source_record_id"].startswith(
        f"apple-supervised:{query.command}:"
    )
    assert (
        record.source_record_id
        == sup.evaluate_supervised_response(perm, query, case["response"]).source_record_id
    )


def test_supervised_selects_supervised_only_fields_when_proven() -> None:
    ios_case = _case("supervised-ios-device-information")
    ios_rec = sup.evaluate_supervised_response(
        _perm(ios_case), _query(ios_case), ios_case["response"]
    )
    assert ios_rec.status == "complete"
    assert ios_rec.qualification.supervised_fields_allowed is True
    for field in (
        "IsActivationLockEnabled",
        "IsActivationLockSupported",
        "IsMDMLostModeEnabled",
        "IsDeviceLocatorServiceEnabled",
    ):
        assert field in ios_rec.device_information
        assert field in ios_rec.qualification.selected_fields
    assert (
        ios_rec.qualification.unsupported_for_os_fields["IsMultiUser"]
        == "unsupported_on_os"
    )

    ipad_case = _case("supervised-ipados-shared-ipad-device-information")
    ipad_rec = sup.evaluate_supervised_response(
        _perm(ipad_case), _query(ipad_case), ipad_case["response"]
    )
    assert ipad_rec.status == "complete"
    assert ipad_rec.device_information["IsMultiUser"] is True
    assert ipad_rec.device_information["EthernetMAC"] == "02:00:00:00:02:03"

    mac_case = _case("supervised-macos-security-info")
    mac_rec = sup.evaluate_supervised_response(
        _perm(mac_case), _query(mac_case), mac_case["response"]
    )
    assert mac_rec.status == "complete"
    assert mac_rec.security_info["RemoteDesktopEnabled"] is False
    assert mac_rec.security_info["AuthenticatedRootVolumeEnabled"] is True
    assert (
        mac_rec.qualification.unsupported_for_os_fields["HardwareEncryptionCaps"]
        == "unsupported_on_os"
    )


def test_unknown_unverified_and_unmanaged_supervision_fail_closed() -> None:
    for case_id, expected_status, expected_reason in (
        ("unknown-supervision-fails-closed", "unsupported", "unknown_supervision_fail_closed"),
        ("unmanaged-ios-fails-closed", "unsupported", "unmanaged_device"),
        ("unverified-supervised-ios-fails-closed", "denied", "unverified_enrollment"),
        ("expired-supervised-ios-fails-closed", "denied", "permission_expired"),
        ("contradiction-supervised-payload-false-fails-closed", "denied", "supervision_contradiction"),
    ):
        case = _case(case_id)
        rec = sup.evaluate_supervised_response(
            _perm(case), _query(case), case["response"]
        )
        assert rec.status == expected_status
        assert rec.qualification.supervised_fields_allowed is False
        assert rec.qualification.selected_fields == ()
        assert rec.partial_reasons == (expected_reason,)
        assert rec.device_information == {}
        assert rec.installed_applications == ()
        assert rec.security_info == {}

    # Supervised enrollment_mode with supervision_proven=False or proof='unknown' fails closed.
    bad_proof = sup.PermissionRecord(
        **{
            **_FIXTURE["base_permission"],
            "supervision_proven": False,
            "supervision_proof": "unknown",
        }
    )
    query = sup.QueryContext(**_FIXTURE["base_query"])
    rec = sup.evaluate_supervised_response(
        bad_proof, query, _case("supervised-ios-device-information")["response"]
    )
    assert rec.status == "unsupported"
    assert rec.partial_reasons == ("unknown_supervision_fail_closed",)
    assert rec.qualification.supervised_fields_allowed is False
    assert rec.device_information == {}

    # Unsupervised/BYOD payload falsely claiming IsSupervised=true fails closed.
    unsup_perm = sup.PermissionRecord(
        **{
            **_FIXTURE["base_permission"],
            "enrollment_mode": "device_enrolled_unsupervised",
            "supervision_proven": False,
            "supervision_proof": "none",
        }
    )
    spoofed_resp = {
        "Status": "Acknowledged",
        "UDID": "EXAMPLE-SPOOF-UDID",
        "QueryResponses": {"IsSupervised": True, "IsActivationLockEnabled": True},
    }
    spoof_rec = sup.evaluate_supervised_response(unsup_perm, query, spoofed_resp)
    assert spoof_rec.status == "denied"
    assert spoof_rec.partial_reasons == ("supervision_contradiction",)
    assert spoof_rec.device_information == {}


def test_revocation_transition_terminates_supervised_selection() -> None:
    revoked_case = _case("revoked-supervised-ios-fails-closed")
    prior_overrides = revoked_case["revocation_step"]["prior_active_permission"]
    active_perm = sup.PermissionRecord(
        **{**_FIXTURE["base_permission"], **revoked_case["permission"], **prior_overrides}
    )
    query = _query(revoked_case)
    response = revoked_case["response"]

    # Before revocation: supervised-only fields are authorized and retained.
    before = sup.evaluate_supervised_response(active_perm, query, response)
    assert before.status == "complete"
    assert before.qualification.supervised_fields_allowed is True
    assert before.device_information["IsActivationLockEnabled"] is True
    assert before.device_information["IsMDMLostModeEnabled"] is False

    # After revocation: same query + payload fails closed with zero retained fields.
    revoked_perm = sup.revoke_permission(
        active_perm,
        revoked_at=revoked_case["revocation_step"]["revoked_at"],
        reason=revoked_case["revocation_step"]["reason"],
    )
    assert revoked_perm == _perm(revoked_case)
    after = sup.evaluate_supervised_response(revoked_perm, query, response)
    assert after.status == "denied"
    assert after.qualification.supervised_fields_allowed is False
    assert after.partial_reasons == ("enrollment_revoked",)
    assert after.device_information == {}
    assert after.enrollment_identifiers == {}
    assert "IsActivationLockEnabled" in after.redacted_fields
    assert "IsMDMLostModeEnabled" in after.redacted_fields
    assert "EXAMPLE-REVOKED-SERIAL-0009" not in json.dumps(after.to_dict())


def test_exact_query_and_os_boundaries() -> None:
    base_perm = _FIXTURE["base_permission"]
    base_query = _FIXTURE["base_query"]

    # Exact boundary: IsMultiUser requires iPadOS 9.3+.
    perm_9_2 = sup.PermissionRecord(
        **{**base_perm, "platform": "ipados", "os_version": "9.2"}
    )
    q_9_2 = sup.QueryContext(
        **{**base_query, "platform": "ipados", "os_version": "9.2"}
    )
    qual_9_2 = sup.qualify_capabilities(perm_9_2, q_9_2)
    assert "IsMultiUser" not in qual_9_2.selected_fields
    assert (
        qual_9_2.unsupported_for_os_fields["IsMultiUser"]
        == "os_version_below_field_minimum"
    )
    assert "IsActivationLockEnabled" in qual_9_2.selected_fields

    perm_9_3 = sup.PermissionRecord(
        **{**base_perm, "platform": "ipados", "os_version": "9.3"}
    )
    q_9_3 = sup.QueryContext(
        **{**base_query, "platform": "ipados", "os_version": "9.3"}
    )
    qual_9_3 = sup.qualify_capabilities(perm_9_3, q_9_3)
    assert "IsMultiUser" in qual_9_3.selected_fields

    # Exact boundary: InstalledApplicationList requires iOS 5.0+.
    perm_ios_4_3 = sup.PermissionRecord(
        **{**base_perm, "platform": "ios", "os_version": "4.3"}
    )
    q_apps_4_3 = sup.QueryContext(
        **{
            **base_query,
            "command": "InstalledApplicationList",
            "platform": "ios",
            "os_version": "4.3",
        }
    )
    qual_apps_4_3 = sup.qualify_capabilities(perm_ios_4_3, q_apps_4_3)
    assert qual_apps_4_3.disposition == "unsupported"
    assert qual_apps_4_3.reasons == ("os_version_below_command_minimum",)

    # Unknown OS fails closed.
    perm_unknown_os = sup.PermissionRecord(
        **{**base_perm, "platform": "custom_os", "os_version": "1.0"}
    )
    q_unknown_os = sup.QueryContext(
        **{**base_query, "platform": "custom_os", "os_version": "1.0"}
    )
    qual_unknown_os = sup.qualify_capabilities(perm_unknown_os, q_unknown_os)
    assert qual_unknown_os.disposition == "unsupported"
    assert qual_unknown_os.reasons == ("unsupported_os",)


def test_permission_scope_os_mismatch_and_byod_managed_apps_gate() -> None:
    perm = sup.PermissionRecord(**_FIXTURE["base_permission"])
    base_query = _FIXTURE["base_query"]

    # Cross-tenant mismatch fails closed.
    wrong_tenant = sup.QueryContext(
        **{**base_query, "tenant_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}
    )
    assert sup.qualify_capabilities(perm, wrong_tenant).reasons == (
        "permission_scope_mismatch",
    )

    # Cross-device mismatch fails closed.
    wrong_device = sup.QueryContext(
        **{**base_query, "device_id": "11111111-1111-4111-8111-111111111199"}
    )
    assert sup.qualify_capabilities(perm, wrong_device).reasons == (
        "permission_scope_mismatch",
    )

    # OS mismatch between permission and query fails closed.
    wrong_os = sup.QueryContext(**{**base_query, "os_version": "18.1"})
    assert sup.qualify_capabilities(perm, wrong_os).reasons == ("os_context_mismatch",)

    # BYOD InstalledApplicationList requires managed_apps_only=True.
    byod_perm = sup.PermissionRecord(
        **{
            **_FIXTURE["base_permission"],
            "enrollment_mode": "byod_user_enrollment",
            "supervision_proven": False,
            "supervision_proof": "none",
        }
    )
    byod_apps_unscoped = sup.QueryContext(
        **{
            **base_query,
            "command": "InstalledApplicationList",
            "managed_apps_only": False,
        }
    )
    res = sup.evaluate_supervised_response(
        byod_perm, byod_apps_unscoped, {"Status": "Acknowledged", "InstalledApplicationList": []}
    )
    assert res.status == "denied"
    assert res.partial_reasons == ("managed_apps_only_required",)


def test_device_control_and_supervised_bypass_commands_refused() -> None:
    perm = sup.PermissionRecord(**_FIXTURE["base_permission"])
    for cmd in (
        "EraseDevice",
        "DeviceLock",
        "RestartDevice",
        "InstallProfile",
        "ActivationLockBypassCode",
        "ClearActivationLockBypassCode",
        "EnableLostMode",
        "RunBenchmark",
    ):
        assert policy.classify_command(cmd) == "refused"
        q = sup.QueryContext(**{**_FIXTURE["base_query"], "command": cmd})
        rec = sup.evaluate_supervised_response(
            perm, q, {"Status": "Acknowledged", cmd: "EXAMPLE-SECRET"}
        )
        assert rec.status == "unsupported"
        assert rec.partial_reasons == ("device_control_or_unknown_command",)
        assert rec.qualification.supervised_fields_allowed is False
        assert rec.to_dict()["zero_device_control_commands"] is True


def test_redaction_and_three_collections_catalog_isolation() -> None:
    for sensitive in (
        "EXAMPLE-PUSH-TOKEN-NEVER-RETAINED",
        "EXAMPLE-BYPASS-CODE-NEVER-RETAINED",
    ):
        c = _case("supervised-ios-device-information")
        rec = sup.evaluate_supervised_response(_perm(c), _query(c), c["response"])
        assert sensitive not in json.dumps(rec.to_dict())

    sec_case = _case("supervised-macos-security-info")
    sec_rec = sup.evaluate_supervised_response(
        _perm(sec_case), _query(sec_case), sec_case["response"]
    )
    assert "EXAMPLE-RECOVERY-KEY-NEVER-RETAINED" not in json.dumps(sec_rec.to_dict())
    assert "EXAMPLE-BOOTSTRAP-TOKEN-NEVER-RETAINED" not in json.dumps(
        sec_rec.to_dict()
    )

    for case in _FIXTURE["cases"]:
        rec = sup.evaluate_supervised_response(
            _perm(case), _query(case), case["response"]
        )
        proj = sup.catalog_projection(rec)
        serialized = json.dumps(proj)
        for forbidden in (
            "SerialNumber",
            "UDID",
            "IMEI",
            "MEID",
            "WiFiMAC",
            "IsActivationLockEnabled",
            "IsMultiUser",
            "IsMDMLostModeEnabled",
            "IsSupervised",
            "permission_record_id",
            rec.permission.tenant_id,
            rec.permission.device_id,
        ):
            assert forbidden not in serialized, (case["id"], forbidden)

    # Catalog projection emits only catalog-safe product/OS/app metadata.
    c = _case("supervised-ios-device-information")
    rec = sup.evaluate_supervised_response(_perm(c), _query(c), c["response"])
    with_apps = sup.SupervisedEvaluationRecord(
        **{
            **rec.__dict__,
            "device_information": {
                **rec.device_information,
                "ModelName": "iPhone17,1",
            },
            "installed_applications": (
                {
                    "Identifier": "com.example.app",
                    "Name": "App",
                    "Version": "1.0",
                    "Source": "VPP",
                    "BundleSize": 100,
                },
            ),
        }
    )
    proj = sup.catalog_projection(with_apps)
    assert proj["software_catalog"]["applications"] == [
        {"Identifier": "com.example.app", "Name": "App", "Version": "1.0", "Source": "VPP"}
    ]
    with pytest.raises(sup.SupervisedContractError):
        sup.catalog_projection("not-a-record")  # type: ignore[arg-type]

    # Confirm catalog_admission treats unknown fields and unit fields as user_data_only.
    assert policy.catalog_admission("x.IsActivationLockEnabled") == "user_data_only"
    assert policy.catalog_admission("x.IsMultiUser") == "user_data_only"
    assert policy.catalog_admission("x.permission_record_id") == "user_data_only"
    assert policy.catalog_admission("x.UnrecognizedField") == "user_data_only"
    assert policy.catalog_admission("x.ModelName") == "catalog_safe"


def test_malformed_and_status_responses_fail_cleanly() -> None:
    perm = sup.PermissionRecord(**_FIXTURE["base_permission"])
    q = sup.QueryContext(**_FIXTURE["base_query"])

    assert sup.evaluate_supervised_response(perm, q, "not-an-object").partial_reasons == (
        "response_not_an_object",
    )
    assert sup.evaluate_supervised_response(
        perm, q, {"Status": "BogusStatus"}
    ).partial_reasons == ("unknown_response_status",)
    assert sup.evaluate_supervised_response(
        perm, q, {"Status": "NotNow"}
    ).status == "deferred"
    assert sup.evaluate_supervised_response(
        perm, q, {"Status": "Idle"}
    ).status == "partial"
    assert sup.evaluate_supervised_response(
        perm, q, {"Status": "CommandFormatError"}
    ).status == "malformed"
    err = sup.evaluate_supervised_response(
        perm,
        q,
        {
            "Status": "Error",
            "ErrorChain": [
                {
                    "ErrorCode": 12001,
                    "ErrorDomain": "EXAMPLE-MDM",
                    "USEnglishDescription": "Synthetic MDM error",
                }
            ],
        },
    )
    assert err.status == "denied"
    assert err.partial_reasons == ("error_chain",)
    assert err.errors[0]["error_code"] == 12001
    assert sup.evaluate_supervised_response(
        perm, q, {"Status": "Acknowledged"}
    ).partial_reasons == ("missing_query_responses",)


def test_validation_and_fixture_mutations_fail_closed() -> None:
    base = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))

    for mutator in (
        lambda d: d.update({"synthetic": False}),
        lambda d: d["apple_supervised"].update({"platform_matrix_status": "verified"}),
        lambda d: d["cases"][0].update({"tags": ["supervised", "bogus"]}),
        lambda d: d["cases"][1].update({"id": d["cases"][0]["id"]}),
        lambda d: [c["tags"].remove("revocation") for c in d["cases"] if "revocation" in c["tags"]],
    ):
        candidate = copy.deepcopy(base)
        mutator(candidate)
        with pytest.raises(sup.SupervisedContractError):
            sup.validate_fixture(candidate)

    # Invalid PermissionRecord / QueryContext / OS version inputs fail closed.
    with pytest.raises(sup.SupervisedContractError):
        sup.parse_os_version("18.2-beta")
    with pytest.raises(sup.SupervisedContractError):
        sup.PermissionRecord(**{**_FIXTURE["base_permission"], "passive_only": False})
    with pytest.raises(sup.SupervisedContractError):
        sup.PermissionRecord(
            **{**_FIXTURE["base_permission"], "compute_opt_in_granted": True}
        )
    with pytest.raises(sup.SupervisedContractError):
        sup.QueryContext(**{**_FIXTURE["base_query"], "queried_at": "2026-02-30T00:00:00Z"})

    with tempfile.TemporaryDirectory() as tmp:
        broken = Path(tmp) / "broken.json"
        broken.write_text("{bad json", encoding="utf-8")
        with pytest.raises(sup.SupervisedContractError):
            sup.load_fixture(broken)


def test_contract_document_matches_code_and_fixture() -> None:
    text = DOC_PATH.read_text(encoding="utf-8")
    assert (
        _block(text, "PERMISSION DISPOSITION TABLE")
        == policy.render_permission_disposition_table()
    )
    assert (
        _block(text, "CAPABILITY MATRIX TABLE")
        == policy.render_capability_matrix_table()
    )
    assert _block(text, "CASE TABLE") == sup.render_case_table(_FIXTURE)
