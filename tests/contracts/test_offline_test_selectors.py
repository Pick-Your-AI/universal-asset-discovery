"""Contract tests for scripts/test-all (UAD-E17-WP04-T01, #1281).

Fast and fully offline: each case builds a tiny synthetic pytest suite under
tmp_path and runs scripts/test-all against it — pytest never recurses into
the real repository from these tests. Seeds one failure and one
unsupported-platform skip and asserts the JUnit XML, the named-skip summary
and the exact exit semantics (0 pass, 1 failure, 2 unavailable suite,
3 usage).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "scripts" / "test-all"


def _run_cli(work_dir: Path, *args: str) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env.pop("UAD_TEST_PG_CONTAINER", None)
    env.pop("UAD_TEST_PG_DSN", None)
    return subprocess.run(
        [sys.executable, str(CLI), "--work-dir", str(work_dir), *args],
        capture_output=True,
        text=True,
        env=env,
    )


def _write_unit_suite(work_dir: Path, *, with_failure: bool = True) -> None:
    unit = work_dir / "tests" / "unit"
    unit.mkdir(parents=True)
    (unit / "test_synthetic_ok.py").write_text(
        "def test_pass():\n    assert True\n"
        "import pytest\n"
        "def test_unsupported_platform():\n"
        "    pytest.skip('unsupported platform: windows')\n",
        encoding="utf-8",
    )
    if with_failure:
        (unit / "test_synthetic_bad.py").write_text(
            "def test_fail():\n    assert False, 'seeded failure'\n",
            encoding="utf-8",
        )


def _parse_junit(path: Path) -> ET.Element:
    return ET.parse(path).getroot()


def _machine_result(result: subprocess.CompletedProcess) -> dict:
    for line in result.stdout.splitlines():
        if line.startswith("TEST_ALL_RESULT "):
            return json.loads(line[len("TEST_ALL_RESULT "):])
    raise AssertionError(f"no TEST_ALL_RESULT line in: {result.stdout}")


def test_passing_suite_exits_zero_with_junit(tmp_path: Path) -> None:
    _write_unit_suite(tmp_path, with_failure=False)
    junit = tmp_path / "out.xml"
    result = _run_cli(tmp_path, "--suite", "unit", "--junit-xml", str(junit), "--platform", "linux")
    assert result.returncode == 0, result.stderr
    summary = _machine_result(result)
    assert summary["exit_code"] == 0
    assert summary["platform"] == "linux"
    assert summary["suites"]["unit"]["status"] == "passed"

    root = _parse_junit(junit)
    suite = next(e for e in root.iter("testsuite") if e.attrib["name"] == "unit")
    assert int(suite.attrib["tests"]) == 2
    assert int(suite.attrib["failures"]) == 0
    assert int(suite.attrib["skipped"]) == 1
    skipped = list(suite.iter("skipped"))
    assert any("unsupported platform: windows" in s.attrib["message"] for s in skipped)
    assert "unsupported platform: windows" in result.stdout  # named skip visible in summary output


def test_failing_suite_exits_one_and_records_failure(tmp_path: Path) -> None:
    _write_unit_suite(tmp_path, with_failure=True)
    junit = tmp_path / "out.xml"
    result = _run_cli(tmp_path, "--suite", "unit", "--junit-xml", str(junit))
    assert result.returncode == 1
    summary = _machine_result(result)
    assert summary["exit_code"] == 1
    assert summary["suites"]["unit"]["status"] == "failed"
    assert summary["suites"]["unit"]["failures"] >= 1
    assert summary["suites"]["unit"]["skipped"] >= 1

    root = _parse_junit(junit)
    suite = next(e for e in root.iter("testsuite") if e.attrib["name"] == "unit")
    assert int(suite.attrib["failures"]) >= 1
    failures = list(suite.iter("failure"))
    assert any("seeded failure" in f.attrib.get("message", "") for f in failures)
    assert "failed" in result.stdout


def test_unavailable_required_suite_exits_two(tmp_path: Path) -> None:
    result = _run_cli(tmp_path, "--suite", "contracts")
    assert result.returncode == 2
    summary = _machine_result(result)
    assert summary["exit_code"] == 2
    assert summary["suites"]["contracts"]["status"] == "unavailable"
    assert "unavailable" in result.stdout


def test_missing_suite_via_all_is_a_named_skip_not_a_failure(tmp_path: Path) -> None:
    _write_unit_suite(tmp_path, with_failure=False)
    result = _run_cli(tmp_path, "--suite", "all")
    assert result.returncode == 0
    summary = _machine_result(result)
    assert summary["suites"]["unit"]["status"] == "passed"
    assert summary["suites"]["contracts"]["status"] == "skipped_unsupported"
    assert summary["suites"]["integration"]["status"] == "skipped_unsupported"
    assert "skipped_unsupported" in result.stdout


def test_postgres_lane_without_env_is_a_named_skip(tmp_path: Path) -> None:
    _write_unit_suite(tmp_path, with_failure=False)
    junit = tmp_path / "out.xml"
    result = _run_cli(tmp_path, "--suite", "unit", "--with-postgres", "--junit-xml", str(junit))
    assert result.returncode == 0
    summary = _machine_result(result)
    assert summary["suites"]["postgres"]["status"] == "skipped_unsupported"
    root = _parse_junit(junit)
    postgres_suite = next(e for e in root.iter("testsuite") if e.attrib["name"] == "postgres")
    assert int(postgres_suite.attrib["skipped"]) == 1
    skipped = list(postgres_suite.iter("skipped"))
    assert any("UAD_TEST_PG_CONTAINER" in s.attrib["message"] for s in skipped)


def test_usage_error_exits_three(tmp_path: Path) -> None:
    result = _run_cli(tmp_path, "--suite", "bogus")
    assert result.returncode == 3
    assert "error" in result.stderr.lower()


def test_cli_never_targets_the_repository_suites(tmp_path: Path) -> None:
    # The synthetic work dir contains only its own tiny suite; the runner must
    # never discover or run repository tests from it.
    _write_unit_suite(tmp_path, with_failure=False)
    junit = tmp_path / "out.xml"
    result = _run_cli(tmp_path, "--suite", "unit", "--junit-xml", str(junit))
    assert result.returncode == 0
    root = _parse_junit(junit)
    for case in root.iter("testcase"):
        assert "test_synthetic_" in case.attrib["classname"], case.attrib
        assert str(ROOT) not in case.attrib["classname"]
    assert str(ROOT) not in result.stdout.replace(str(tmp_path), "<work>")
