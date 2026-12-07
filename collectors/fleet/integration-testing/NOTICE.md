# Notice and license separation

This Fleet and osquery end-to-end integration testing module is independently
authored in this repository and is covered by the repository's own license (see
`LICENSE` at the repository root).

Upstream Fleet is pinned at **`fleet-v4.62.0`**
(commit `0105dc68e6d702a911db54f99206d0dfff8f0d3f`) and recorded osquery
evidence is pinned to **`5.14.1`**. As recorded in
`third-party/notices/upstream-review.md`, Fleet's top-level terms distinguish
MIT portions, CC BY-SA 4.0 documentation, and separate `ee/` proprietary
terms, while osquery is `Apache-2.0 OR GPL-2.0-only`.

No upstream Fleet or osquery source code, binary, Go package, or documentation
text is vendored or copied into this directory. This harness composes only
local offline mock REST and recorded osquery contract adapters
(`SELECTED_LICENSE_ROUTE = None`, `VENDORS_UPSTREAM_SOURCE = False`), performs
zero live network calls and zero host/device actions, enforces three-collection
separation (`user_data`, `hardware_catalog`, `software_catalog`), and reports
offline test tiers separately from unverified OS, edition, and managed-fleet
runtime acceptance claims (see `docs/adrs/0003-open-decisions.md`).
