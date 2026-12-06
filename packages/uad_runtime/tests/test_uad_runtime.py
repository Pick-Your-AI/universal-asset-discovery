"""Offline tests for the passive collector plugin architecture contract (UAD-E03-WP01-T01)."""

from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
PACKAGES_DIR = REPO_ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_runtime import (  # noqa: E402
    PYTHON_FLOOR,
    PYTHON_FLOOR_STR,
    DuplicatePluginError,
    IsolationViolationError,
    ManifestSchemaError,
    OutputValidationError,
    PermissionViolationError,
    PluginContractError,
    PluginRegistry,
    VersionMismatchError,
)


def _load_fixture_bundle() -> dict:
    fixture_path = REPO_ROOT / "tests/fixtures/planning/e03/plugins.json"
    return json.loads(fixture_path.read_text(encoding="utf-8"))


def _load_dual_source_observations() -> list[dict]:
    obs_path = REPO_ROOT / "tests/fixtures/observations/dual-source.json"
    return json.loads(obs_path.read_text(encoding="utf-8"))


class CollectorPluginArchitectureTests(unittest.TestCase):
    """Verify plugin descriptor loading, passive permission guards, and output validation."""

    def setUp(self) -> None:
        self.bundle = _load_fixture_bundle()
        self.valid_boinc = deepcopy(self.bundle["valid_manifests"][0])
        self.valid_fah = deepcopy(self.bundle["valid_manifests"][1])

    def test_loads_valid_synthetic_manifests(self) -> None:
        registry = PluginRegistry()
        for raw_manifest in self.bundle["valid_manifests"]:
            decision = registry.evaluate_load(raw_manifest)
            self.assertEqual(decision.decision, "ALLOW", decision)
            self.assertEqual(decision.code, "LOADED")
            self.assertIsNotNone(decision.manifest)

        self.assertEqual(
            registry.list_plugins(),
            ("boinc-passive-mock", "fah-bastet-passive-mock"),
        )

    def test_negative_fixture_cases_are_denied_with_expected_codes(self) -> None:
        for case in self.bundle["negative_cases"]:
            with self.subTest(case_id=case["case_id"]):
                registry = PluginRegistry()
                decision = registry.evaluate_load(case["manifest"])
                self.assertEqual(decision.decision, "DENY")
                self.assertEqual(decision.code, case["expected_code"])
                self.assertIsNone(decision.manifest)
                self.assertEqual(registry.list_plugins(), ())

    def test_rejects_duplicate_plugin_id(self) -> None:
        registry = PluginRegistry()
        registry.register(self.valid_boinc)

        duplicate = deepcopy(self.valid_boinc)
        duplicate["version"] = "0.2.0"

        with self.assertRaises(DuplicatePluginError) as ctx:
            registry.register(duplicate)
        self.assertEqual(ctx.exception.code, "DUPLICATE_PLUGIN_ID")

    def test_rejects_version_mismatch_ranges(self) -> None:
        registry = PluginRegistry(runtime_version=(1, 0, 0))

        inverted_range = deepcopy(self.valid_boinc)
        inverted_range["min_runtime_version"] = "1.0.0"
        inverted_range["max_runtime_version"] = "0.9.0"
        with self.assertRaises(VersionMismatchError) as ctx_inv:
            registry.register(inverted_range)
        self.assertEqual(ctx_inv.exception.code, "INVALID_VERSION_RANGE")

        newer_registry = PluginRegistry(runtime_version=(1, 5, 0))
        too_old_max = deepcopy(self.valid_boinc)
        too_old_max["min_runtime_version"] = "1.0.0"
        too_old_max["max_runtime_version"] = "1.2.0"
        with self.assertRaises(VersionMismatchError) as ctx:
            newer_registry.register(too_old_max)
        self.assertEqual(ctx.exception.code, "MAX_RUNTIME_VERSION_MISMATCH")

    def test_rejects_forbidden_permissions_in_allowed_list(self) -> None:
        for forbidden_perm, expected_code in (
            ("project_attach", "IMPLICIT_ENROLLMENT_FORBIDDEN"),
            ("shell_exec", "REMOTE_EXECUTION_FORBIDDEN"),
            ("run_benchmarks", "WORKLOAD_START_FORBIDDEN"),
            ("config_write", "CONFIG_MUTATION_FORBIDDEN"),
            ("catalog_direct_write", "COLLECTION_ISOLATION_FORBIDDEN"),
        ):
            with self.subTest(permission=forbidden_perm):
                registry = PluginRegistry()
                bad = deepcopy(self.valid_boinc)
                bad["permissions"]["allowed"] = ["local_rpc_read", forbidden_perm]
                with self.assertRaises(PermissionViolationError) as ctx:
                    registry.register(bad)
                self.assertEqual(ctx.exception.code, expected_code)

    def test_rejects_unsafe_isolation_and_excessive_budget(self) -> None:
        registry = PluginRegistry()

        no_sandbox = deepcopy(self.valid_boinc)
        no_sandbox["isolation"]["process_isolation"] = "none"
        with self.assertRaises(IsolationViolationError) as ctx:
            registry.register(no_sandbox)
        self.assertEqual(ctx.exception.code, "UNSAFE_PROCESS_ISOLATION")

        unrestricted_net = deepcopy(self.valid_boinc)
        unrestricted_net["isolation"]["network_egress"] = "unrestricted"
        with self.assertRaises(IsolationViolationError) as ctx_net:
            registry.register(unrestricted_net)
        self.assertEqual(ctx_net.exception.code, "UNSAFE_NETWORK_EGRESS")

        excessive_cpu = deepcopy(self.valid_boinc)
        excessive_cpu["isolation"]["resource_budget"]["max_cpu_percent"] = 90
        with self.assertRaises(IsolationViolationError) as ctx_cpu:
            registry.register(excessive_cpu)
        self.assertEqual(ctx_cpu.exception.code, "BUDGET_OUT_OF_BOUNDS")

        path_traversal = deepcopy(self.valid_boinc)
        path_traversal["isolation"]["allowed_read_paths"] = ["/etc/../root/secret"]
        with self.assertRaises(IsolationViolationError) as ctx_path:
            registry.register(path_traversal)
        self.assertEqual(ctx_path.exception.code, "PATH_TRAVERSAL_DISALLOWED")

    def test_requires_declared_unknowns_and_valid_schema(self) -> None:
        registry = PluginRegistry()

        guessing_allowed = deepcopy(self.valid_boinc)
        guessing_allowed["capabilities"]["declared_unknowns"] = False
        with self.assertRaises(ManifestSchemaError) as ctx:
            registry.register(guessing_allowed)
        self.assertEqual(ctx.exception.code, "DECLARED_UNKNOWNS_REQUIRED")

        missing_id = deepcopy(self.valid_boinc)
        del missing_id["plugin_id"]
        with self.assertRaises(ManifestSchemaError) as ctx_missing:
            registry.register(missing_id)
        self.assertEqual(ctx_missing.exception.code, "MISSING_REQUIRED_FIELDS")

    def test_enforces_signature_when_required(self) -> None:
        strict_registry = PluginRegistry(require_signature=True)
        # Signed BOINC fixture passes; unsigned FAH fixture is denied.
        strict_registry.register(self.valid_boinc)
        with self.assertRaises(PluginContractError) as ctx:
            strict_registry.register(self.valid_fah)
        self.assertEqual(ctx.exception.code, "SIGNATURE_REQUIRED")

    def test_runtime_action_guard_allows_declared_reads_and_blocks_writes(self) -> None:
        registry = PluginRegistry()
        registry.register(self.valid_boinc)

        # Declared passive RPC read succeeds
        registry.authorize_action("boinc-passive-mock", "boinc.get_host_info")
        registry.authorize_action("boinc-passive-mock", "runtime.buffer_observation")

        # Undeclared passive read (websocket not declared by BOINC mock) is denied
        with self.assertRaises(PermissionViolationError) as ctx_missing:
            registry.authorize_action("boinc-passive-mock", "fah.read_websocket_state")
        self.assertEqual(ctx_missing.exception.code, "MISSING_DECLARED_PERMISSION")

        # Write / workload / remote-exec actions are permanently blocked
        for blocked_action in (
            "boinc.project_attach",
            "boinc.run_benchmarks",
            "boinc.set_run_mode",
            "fah.cmd_state",
            "runtime.exec_shell",
            "runtime.implicit_enroll",
        ):
            with self.subTest(action=blocked_action):
                with self.assertRaises(PermissionViolationError) as ctx_blocked:
                    registry.authorize_action("boinc-passive-mock", blocked_action)
                self.assertEqual(ctx_blocked.exception.code, "FORBIDDEN_RUNTIME_ACTION")

        # Unknown action fails closed
        with self.assertRaises(PermissionViolationError) as ctx_unknown:
            registry.authorize_action("boinc-passive-mock", "boinc.undocumented_call")
        self.assertEqual(ctx_unknown.exception.code, "UNLISTED_RUNTIME_ACTION")

    def test_output_validator_accepts_canonical_v1_and_blocks_catalog_contamination(self) -> None:
        registry = PluginRegistry()
        registry.register(self.valid_boinc)

        observations = _load_dual_source_observations()
        for record in observations:
            registry.validate_emission("boinc-passive-mock", record, target_collection="user_data")

        # Cannot emit directly to hardware_catalog or software_catalog
        for forbidden_collection in ("hardware_catalog", "software_catalog"):
            with self.subTest(collection=forbidden_collection):
                with self.assertRaises(OutputValidationError) as ctx_col:
                    registry.validate_emission(
                        "boinc-passive-mock", observations[0], target_collection=forbidden_collection
                    )
                self.assertEqual(ctx_col.exception.code, "COLLECTION_BOUNDARY_VIOLATION")

        # Reject stripped raw_value
        stripped = deepcopy(observations[0])
        stripped["raw_value"] = None
        with self.assertRaises(OutputValidationError) as ctx_raw:
            registry.validate_emission("boinc-passive-mock", stripped)
        self.assertEqual(ctx_raw.exception.code, "MISSING_RAW_EVIDENCE")

        # Reject non-null match_confidence when catalog_id is null
        bad_confidence = deepcopy(observations[0])
        bad_confidence["catalog_id"] = None
        bad_confidence["match_confidence"] = 0.85
        with self.assertRaises(OutputValidationError) as ctx_conf:
            registry.validate_emission("boinc-passive-mock", bad_confidence)
        self.assertEqual(ctx_conf.exception.code, "UNMATCHED_CONFIDENCE_NON_NULL")

    def test_documents_python_312_floor_and_open_m2_daemon_language(self) -> None:
        """The fixture records the declared Python floor and the open M2 daemon language gate."""
        runtime = self.bundle["runtime"]
        self.assertEqual(runtime["language"], "python")
        self.assertEqual(runtime["minimum_version"], "3.12")
        self.assertEqual(runtime["implementation"], "stdlib-only")
        self.assertEqual(runtime["runtime_dependencies"], [])

        open_decisions = self.bundle["open_decisions"]
        self.assertEqual(open_decisions["m2_daemon_language"]["status"], "open")

        # The package's own declared floor matches the fixture and pyproject.toml.
        self.assertEqual(PYTHON_FLOOR, (3, 12))
        self.assertEqual(PYTHON_FLOOR_STR, "3.12")


if __name__ == "__main__":
    unittest.main()
