"""Verify the local project inventory, role coverage and sanitized envelope fixtures."""
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/github"))
from issue_plan import load_plan, prompt_path


def read(path):
    return json.loads((ROOT / path).read_text())


def main():
    nodes, children = load_plan(ROOT)
    inventory = read("project/work-package-inventory.yaml")["minimum_packages"]
    for epic, scopes in inventory.items():
        for ordinal, title in enumerate(scopes, 1):
            key = f"UAD-{epic}-WP{ordinal:02}"
            assert nodes[key]["title"] == title, key
            assert children[key], f"No execution task under {key}"
    for node in nodes.values():
        assert (ROOT / f"prompts/roles/{node['role']}.md").is_file(), node["role"]
    manifest_path = ROOT / "project/manifest.yaml"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.is_file() else {}
    if "issues" in manifest:
        assert set(manifest["issues"]) <= set(nodes), "Manifest contains an unknown stable key"
        if manifest.get("provisioning_state") == "verified":
            assert set(manifest["issues"]) == set(nodes), "Verified manifest and plan differ"
        for key, metadata in manifest["issues"].items():
            path = ROOT / prompt_path(key)
            assert metadata["url"] in path.read_text(), key
    schema = read("schemas/observations/v1.json")
    observations = read("tests/fixtures/observations/dual-source.json")
    for record in observations:
        assert set(schema["required"]) <= record.keys()
        for field in ("device_id", "observation_id", "source_id"):
            assert re.fullmatch(r"[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}", record[field]), field
        assert record["catalog_id"] is None and record["match_confidence"] is None
    assert len({record["device_id"] for record in observations}) == 1
    assert len({record["source_id"] for record in observations}) == len(observations)
    print(f"Verified {len(nodes)} planned issues, {sum(map(len, inventory.values()))} work packages "
          f"and {len(observations)} independent synthetic observations")


if __name__ == "__main__":
    main()
