# Notice and license separation

This process discovery adapter is independently authored in this repository
and is covered by the repository's own license (see `LICENSE` at the repository
root).

Upstream references pinned at:
- **osquery 5.14.1** (`Apache-2.0 OR GPL-2.0-only` at the repository level; see
  `third-party/notices/upstream-review.md`).
- **Fleet `fleet-v4.62.0`** (MIT portions, CC BY-SA 4.0 documentation, and
  separate `ee/` terms; see `third-party/notices/upstream-review.md`).

No upstream osquery or Fleet source, binary, documentation text, or schema file
is vendored or copied into this directory. `specs/...` and `/api/v1/fleet/...`
references in the policy are contract references, not copied code. The
Apache-2.0 and GPL-2.0-only notice families remain separate, and no license
route is selected (`SELECTED_LICENSE_ROUTE = None`). Select a route and satisfy
release notice obligations before importing, linking, modifying, or
redistributing any upstream component (`docs/adrs/0003-open-decisions.md`).
