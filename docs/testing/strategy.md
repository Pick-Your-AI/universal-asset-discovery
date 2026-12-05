# Testing strategy

Use unit tests for parsing, normalization, identity and confidence. Use schema and contract tests for versions, API and adapter boundaries. Use integration tests to prove storage isolation, multiple source evidence, stale or offline replay, duplicate handling and data quality. End-to-end tests exercise enrollment, scoped display, consent, export, correction and deletion.

Cover unknown and conflicting device data, separate hardware revisions, software editions and versions, shared and anonymous devices, stale/upgraded agents, private identifiers, passive-only discovery and denied tenant access. Maintain performance, load, compatibility, accessibility, security and regression reports against exact test variants. Keep fixtures synthetic and test-only credentials out of Git.
