# Agent Instructions

## Mission
Build the Universal Asset & Computational Discovery Platform in this canonical monorepository.

## Mandatory architecture
Keep three logically independent PostgreSQL schemas: `user_data`, `hardware_catalog`, and `software_catalog`. User/device observations and installations belong only in `user_data`; catalog records describe products, never individual physical units. Preserve raw observations, source attribution, observation/ingestion timestamps, collector/schema versions, normalized values, and confidence.

## Execution discipline
1. Read the assigned issue, parent, children, dependencies, and relevant architecture documents before changing code.
2. Work only within the assigned scope. Do not silently expand it.
3. Do not fabricate hardware revisions, specifications, platform support, or test results.
4. Keep discovery passive. BOINC/Folding@home workload execution requires explicit opt-in and resource controls.
5. Preserve privacy, consent, tenant isolation, and data lifecycle requirements.
6. Add tests and documentation with implementation.
7. Report files changed, tests run/results, acceptance evidence, remaining work, and discovered dependencies.
8. Do not mark work complete without verifiable evidence.

## Upstream integration
Prefer maintained adapters and documented dependencies. Audit licenses and transitive dependencies before copying upstream code. Do not vendor upstream repositories wholesale.

## Security
Never commit credentials, personal inventory, telemetry, or real device records. Use sanitized fixtures. Apply least privilege and secure transport.

## Brand and styling

Pick Your AI's look is defined once, in the [brand kit](https://github.com/Pick-Your-AI/pick-your-ai-brand-kit). Follow it instead of inventing styles:

- **Colours:** use the kit's design tokens (`--color-*` from a vendored `tokens/tokens.css` that keeps its version header). Never add a colour that is not in the [palette](https://github.com/Pick-Your-AI/pick-your-ai-brand-kit/blob/main/colours.md); for a tint, `color-mix()` a token.
- **Type:** Space Grotesk, DM Sans and IBM Plex Mono through `--font-display`, `--font-body` and `--font-mono`, self-hosted. No Google Fonts or other font CDNs.
- **Logo and name:** copy logo files from the kit's [`logo/`](https://github.com/Pick-Your-AI/pick-your-ai-brand-kit/tree/main/logo) unchanged; never redraw, recolour or regenerate them. Write the name **Pick Your AI**, not "PickYour.AI" or "PickYourAI".
- **Accessibility:** light and dark themes, WCAG 2.2 AA contrast in both, a visible focus ring, and never colour alone for status.
- **Images:** follow the kit's [imagery rules](https://github.com/Pick-Your-AI/pick-your-ai-brand-kit/blob/main/imagery.md) and record provenance for every generated image.
- **Changes:** a new colour, font or logo variant starts as a Decision issue in the brand kit repository, not as a local edit. The `brand-check` CI job reports drift.
