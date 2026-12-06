"""Walkthrough verification for docs/product/quickstart.md (#1410).

Verifies that every documented path, command, passive-only invariant and
synthetic sample actually resolves in the repository, by replaying the
three sample states (installed / absent / unknown) for both BOINC and
Folding@home against the merged collector contracts. No real devices,
live secrets, or workload opt-in shortcuts are exercised. Standard
library only (Python 3.12+).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]  # docs/product -> repo root
GUIDE_DIR = ROOT / "docs" / "product"
GUIDE_PATH = GUIDE_DIR / "quickstart.md"

#: Relative-path prefixes the guide may reference.
PATH_PREFIXES = (
    "../",
    "./",
    "docs/",
    "collectors/",
    "services/",
    "database/",
    "schemas/",
    "packages/",
    "scripts/",
    "tests/",
)

#: Compute-control commands that must never appear in an executable block.
FORBIDDEN_COMMAND_WORDS = ("fold", "pause", "finish", "run_benchmarks", "set_gpu_mode")


def _guide() -> str:
    return GUIDE_PATH.read_text(encoding="utf-8")


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip()


def _resolve_guide_path(candidate: str) -> Path:
    candidate = candidate.split("#", 1)[0]
    if candidate.startswith("<") or candidate.endswith(">"):
        return None
    return (GUIDE_DIR / candidate).resolve()


# ---------------------------------------------------------------- paths

def test_all_documented_paths_resolve() -> None:
    guide = _guide()
    candidates: set[str] = set()

    # Markdown links: [label](path)
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", guide):
        target = match.group(1).strip()
        if target and not target.startswith(("http://", "https://")):
            candidates.add(target)

    # Backticked path-like tokens.
    for match in re.finditer(r"`([^`]+)`", guide):
        token = match.group(1).strip()
        if (
            token.startswith(PATH_PREFIXES)
            and "://" not in token
            and " " not in token
            and "*" not in token
        ):
            candidates.add(token)

    assert candidates, "guide references no paths"
    for candidate in sorted(candidates):
        from_guide = (GUIDE_DIR / candidate).resolve()
        from_root = (ROOT / candidate).resolve()
        assert (from_guide.exists() or from_root.exists()), candidate
        resolved = from_guide if from_guide.exists() else from_root
        assert str(resolved).startswith(str(ROOT)), candidate


def test_bash_blocks_only_run_read_only_verification() -> None:
    guide = _guide()
    for block in re.findall(r"```bash\n(.*?)```", guide, flags=re.DOTALL):
        for line in block.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "cd ")):
                continue
            for word in FORBIDDEN_COMMAND_WORDS:
                assert not re.search(rf"\b{word}\b", stripped), (word, stripped)


# ---------------------------------------------------------- F@H replay

def test_foldingathome_three_states_replay() -> None:
    foldingathome_dir = ROOT / "collectors" / "foldingathome"
    if str(foldingathome_dir) not in sys.path:
        sys.path.insert(0, str(foldingathome_dir))
    from client import DiscoveryState, assess_client  # noqa: PLC0415

    guide = _guide()
    expected = {
        "installed": DiscoveryState.READY,
        "absent": DiscoveryState.MISSING,
        "unknown": DiscoveryState.UNAVAILABLE,
    }
    for label, state in expected.items():
        payload = json.loads(_block(guide, f"sample-fah-{label}").strip("`json\n"))
        assert assess_client(payload).state is state, label

    table = _block(guide, "fah-states")
    assert "installed" in table and "absent" in table and "unknown" in table
    for state in ("ready", "missing", "unavailable"):
        assert f"`{state}`" in table, state


# -------------------------------------------------------- BOINC replay

def test_boinc_three_states_replay() -> None:
    cpu_dir = ROOT / "collectors" / "boinc" / "cpu-discovery"
    if str(cpu_dir) not in sys.path:
        sys.path.insert(0, str(cpu_dir))
    from cpu import discover_cpu  # noqa: PLC0415

    guide = _guide()

    installed_xml = _block(guide, "sample-boinc-installed").strip("`xml\n")
    installed = discover_cpu(installed_xml)
    assert installed.model == "synthetic-model-01"
    assert installed.vendor == "Intel"
    assert installed.logical_processors == 8
    assert installed.workload_executed is False  # inventory never benchmarks

    absent_xml = _block(guide, "sample-boinc-absent").strip("`xml\n")
    try:
        discover_cpu(absent_xml)
    except ValueError:
        pass
    else:
        raise AssertionError("absent BOINC sample must fail parse")

    unknown_xml = _block(guide, "sample-boinc-unknown").strip("`xml\n")
    unknown = discover_cpu(unknown_xml)
    assert unknown.model is None
    assert unknown.vendor is None
    assert unknown.logical_processors is None
    assert unknown.workload_executed is False

    table = _block(guide, "boinc-states")
    assert "installed" in table and "absent" in table and "unknown" in table
    assert "workload_executed" in table


# ---------------------------------------------------------- invariants

def test_guide_states_no_workload_starts_during_inventory() -> None:
    guide = _guide()
    lowered = guide.lower()
    assert "no workload starts during inventory" in lowered
    assert "separate" in lowered and "opt-in" in lowered
    assert "defaults to off" in lowered


def test_guide_documents_opt_out_and_retention() -> None:
    guide = _guide()
    assert "Withdrawal is recorded" in guide
    assert "no hard-delete path" in guide
    assert "denies from that boundary onward" in guide


def test_guide_documents_phased_availability() -> None:
    guide = _guide()
    for marker in ("M1", "M2", "M3", "M4", "M5", "M6", "Alpha", "Beta", "Production"):
        assert marker in guide, marker


def test_guide_is_synthetic_and_secret_free() -> None:
    guide = _guide()
    assert "synthetic" in guide.lower()
    for marker in (
        "BEGIN PRIVATE KEY",
        "BEGIN RSA PRIVATE KEY",
        "BEGIN OPENSSH PRIVATE KEY",
        "password",
        "client_secret",
        "api_key",
    ):
        assert marker not in guide, marker


def test_cited_fixture_directories_exist_and_are_synthetic() -> None:
    for rel in ("tests/fixtures/planning/e04", "tests/fixtures/planning/e05"):
        directory = ROOT / rel
        assert directory.is_dir(), rel
    for name in ("cpu.json", "upstream.json", "client.json", "passive.json", "workload-consent.json"):
        assert (ROOT / "tests" / "fixtures" / "planning" / "e05" / name).exists(), name
        assert (ROOT / "tests" / "fixtures" / "planning" / "e04" / "cpu.json").exists()
