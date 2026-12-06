# uad_offline_operation

Importable runtime package for the E03 offline operation contract
(`UAD-E03-WP10-T01`, #310).

```python
from uad_offline_operation import OfflineController
```

Passive collection continues offline with stale metadata shown; reconnect
replays oldest eligible envelopes first with per-envelope consent,
compatibility, revocation, and dedup checks. The hyphenated pointer
directory lives at `packages/agent-runtime/offline-operation/README.md`.
