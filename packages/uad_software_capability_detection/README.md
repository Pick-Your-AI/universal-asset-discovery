# uad_software_capability_detection

Passive software capability detection for the UAD agent runtime (E03-WP06, issue #302): a source adapter fixture for package, platform and installation occurrences. Reads only authorized inventory sources; duplicate entries collapse; side-by-side versions are reported with their public install roots; private user paths are redacted and never listed; the absent API returns an empty result instead of an error; inaccessible sources and aliases are never confused with removal.

## Usage

```python
from uad_software_capability_detection import Occurrence, SoftwareCapabilityDetector

detector = SoftwareCapabilityDetector()
detector.ingest(Occurrence("synthetic-viewer", "1.0.0", "darwin", "synthetic-package-query", "/opt/synthetic"))
detector.ingest(Occurrence("synthetic-viewer", "2.0.0", "darwin", "synthetic-package-query", "/opt/synthetic-2"))
result = detector.detect("synthetic-viewer", "darwin")
print(result.installed_versions)   # ("1.0.0", "2.0.0")
print(result.side_by_side)         # (("1.0.0", "/opt/synthetic"), ("2.0.0", "/opt/synthetic-2"))
```

## Contract

- `AUTHORIZED_SOURCES` — published read-only inventory allowlist; unauthorized namespaces are refused (`unauthorized_source:<ns>`).
- `is_private_user_path` — published prefixes (`/Users/`, `/home/`, `~/`, `/private/`, `C:\Users\`, `\Users\`); matching roots are redacted to `None` on ingest and never listed in results or documents.
- `detect(package, platform)` — sorted unique `installed_versions`, `side_by_side` pairs only when multiple distinct (version, root) pairs exist, raw `occurrence_count` including duplicates, contributing `source_namespaces` and `sources_inaccessible`.
- `mark_source_inaccessible` / `source_status` — an inaccessible source keeps its occurrences; absence from it never implies removal.
- `add_alias(alias, canonical)` — aliases resolve to a canonical authorized source; alias sightings are never treated as removal.
- The absent API (`detect` on an unknown package) returns an empty result — not an error, and no removal is inferred.

Tests: `PYTHONPATH=packages pytest -p no:cacheprovider -q packages/uad_software_capability_detection/`.
