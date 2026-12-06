# uad_hardware_capability_detection

Importable runtime package for the E03 hardware capability detection contract
(`UAD-E03-WP05-T01`, #300).

```python
from uad_hardware_capability_detection import (
    MockCpuAdapter,
    MockGpuAdapter,
    MockMemoryAdapter,
    collect_capabilities,
)
```

Typed adapter output (`CapabilityClaim` / `CapabilityReport`) over read-only
platform surfaces; unknown fields (including unknown VRAM) stay `None` with
support `unknown` — never zero. The hyphenated pointer directory lives at
`packages/agent-runtime/hardware-capability-detection/README.md`.
