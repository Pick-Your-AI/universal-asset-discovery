# uad_collector_scheduling

Importable runtime package for the E03 collector scheduling contract
(`UAD-E03-WP07-T01`, #304).

```python
from uad_collector_scheduling import CollectorConfig, CollectorScheduler
```

Fake-clock, passive-only scheduling with opt-out precedence, quiet hours,
no-overlap locks, bounded cadence/jitter, and bounded retry backoff. The
hyphenated pointer directory lives at
`packages/agent-runtime/collector-scheduling/README.md`.
