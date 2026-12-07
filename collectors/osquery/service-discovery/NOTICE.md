# Notice and license separation

This adapter is independently authored in this repository and is covered by
the repository's own license (see `LICENSE` at the repository root).

Upstream references pinned by this deliverable:
- **osquery 5.14.1** — `Apache-2.0 OR GPL-2.0-only` at the repository level
  (`third-party/notices/upstream-review.md`).
- **Fleet fleet-v4.62.0** — MIT portions, CC BY-SA 4.0 documentation, and
  separate `ee/` terms (`third-party/notices/upstream-review.md`).

No upstream osquery or Fleet source, binary, documentation text, or schema file
is vendored or copied into this directory. `specs/...` and `docs/REST API/...`
paths in the policy are references only. The upstream license families remain
separate and no license route is selected (`SELECTED_LICENSE_ROUTE = None` in
`e09_service_discovery.py`). Select and document a route before importing,
linking, modifying, or redistributing any upstream component. See
`docs/adrs/0003-open-decisions.md`.
