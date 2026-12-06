# Milestones and Delivery Phases (UAD-E00-WP08-T01, #164)

Scope mapping, milestone keys and entry/exit evidence for the four delivery phases. Dates stay unset until owner agreement; no fictitious dates and no issue assignments appear here. This document is machine-checked by `test_e00_milestones.py`.

<!-- milestones-manifest
P1|m1-passive-baseline|BOINC/FAH passive collection and health telemetry|three-collections isolation accepted; passive collector schema accepted|passive-baseline-accepted|unset
P2|m2-fleet-osquery-adapters|Fleet and osquery inventory adapters|P1 exit evidence accepted|fleet-osquery-adapters-accepted|unset
P3|m3-unified-model|Unified model across user_data, hardware_catalog, software_catalog|P2 exit evidence accepted|unified-model-accepted|unset
P4|m4-extended-collectors|Extended collectors beyond the P1-P3 baseline|P3 exit evidence accepted|extended-collectors-accepted|unset
-->

## Phases

| Phase | Milestone key | Scope | Entry evidence | Exit evidence | Dates |
| --- | --- | --- | --- | --- | --- |
| P1 | `m1-passive-baseline` | BOINC/FAH passive collection and health telemetry | three-collections isolation accepted; passive collector schema accepted | `passive-baseline-accepted` | unset |
| P2 | `m2-fleet-osquery-adapters` | Fleet and osquery inventory adapters | P1 exit evidence accepted | `fleet-osquery-adapters-accepted` | unset |
| P3 | `m3-unified-model` | Unified model across the three collections | P2 exit evidence accepted | `unified-model-accepted` | unset |
| P4 | `m4-extended-collectors` | Extended collectors beyond the P1-P3 baseline | P3 exit evidence accepted | `extended-collectors-accepted` | unset |

## Gates

1. A phase opens only when every earlier phase's exit evidence is accepted.
2. P2 specifically requires accepted passive P1 evidence (BOINC/FAH passive baseline). Missing accepted P1 exit evidence rejects P2 with `gate_passive_p1_evidence_missing`.
3. A milestone registry missing any phase key or evidence field rejects with `missing_phase_key`.
4. Milestone keys are unique and stable; scope text records the phase mapping (BOINC/FAH to P1, Fleet/osquery to P2, unified model to P3, extended collectors to P4).
5. Dates are `unset` in every row until owners agree; this document carries no date or issue assignments.
