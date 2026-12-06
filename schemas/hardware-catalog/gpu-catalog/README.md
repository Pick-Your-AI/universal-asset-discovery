# GPU Catalog (`UAD-E08-WP09-T01`)

Hardware-catalog contract for GPU product/revision variants, memory variants (dedicated vs. integrated shared memory), bus/PCI interfaces, marketed device capabilities with context, and separate uninferred runtime compatibility assertions. Zero unit serials, user/device observations, or unapproved source bytes.

- **Contract implementation**: [e08_wp09_gpu_catalog.py](e08_wp09_gpu_catalog.py)
- **JSON Schema**: [gpu-catalog.schema.json](gpu-catalog.schema.json)
- **Tests**: [test_e08_wp09_gpu_catalog.py](test_e08_wp09_gpu_catalog.py)
- **Fixture**: [tests/fixtures/uad/hardware-catalog/gpu-catalog.json](../../../tests/fixtures/uad/hardware-catalog/gpu-catalog.json)
- **Planning spec**: [docs/planning/hardware-catalog/gpu-catalog.md](../../../docs/planning/hardware-catalog/gpu-catalog.md)

Key rules:

- `gpu_variant_id` is deterministic `uuid5` over manufacturer, family, model slug, form factor, revision, memory variant, and interface: same marketing name with differing VRAM or laptop vs. desktop stays distinct.
- Integrated shared memory (`integrated_shared`) models host system RAM pools; unknown dedicated VRAM stays `null`, never `0`.
- Marketed hardware capabilities never infer unavailable or unrecorded runtime APIs.
- Contradictory source specs survive side-by-side (`spec_consensus.status = "contradictory"`) and block curated publication until resolved.
- Unapproved license states block publication; unit serials, tenant/device/workload keys, and unapproved source bytes are refused at any depth.
