# Notice and license separation

This adapter is independently authored in this repository and is covered by
the repository's own license (see `LICENSE` at the repository root).

Upstream osquery is pinned at **5.14.1**. At the repository level it is
distributed under `Apache-2.0 OR GPL-2.0-only`; the repository's
`third-party/notices/upstream-review.md` records the observed terms and the
release review still required.

No upstream osquery source, binary, documentation text or schema file is
vendored or copied into this directory. `specs/...` paths in the policy are
references, not copied content. The two license families therefore stay
separate:

- **Apache-2.0 route** - if upstream code is later imported under this route,
  keep the Apache-2.0 text, NOTICE file and modification notices.
- **GPL-2.0-only route** - if imported under this route, keep the GPLv2 text and
  corresponding-source obligations, and do not combine it with incompatible
  GPLv3 code without an approved alternative.

No route is selected (`SELECTED_LICENSE_ROUTE = None` in `osquery_policy.py`).
Select one route, and record the notices and source obligations, before
importing, linking, modifying or redistributing any upstream osquery
component. See `docs/adrs/0003-open-decisions.md`.
