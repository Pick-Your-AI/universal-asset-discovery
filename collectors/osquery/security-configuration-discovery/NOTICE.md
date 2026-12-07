# Third-Party Notice Separation

This deliverable (`collectors/osquery/security-configuration-discovery`) is
independently authored under the repository's `MIT` license (`LICENSE`). It
vendors **no** upstream source code from `osquery` or `Fleet`.

## Upstream Pinned References

- **osquery** (`5.14.1`, `https://github.com/osquery/osquery/tree/5.14.1`):
  repository-level license expression `Apache-2.0 OR GPL-2.0-only`. No route is
  selected (`selected_route: null`), and Apache-2.0 and GPL-2.0-only notice
  obligations remain separate until a release decision selects an integration
  route (`third-party/notices/upstream-review.md`, `docs/adrs/0003-open-decisions.md`).
- **Fleet** (`fleet-v4.62.0`, `https://github.com/fleetdm/fleet/tree/fleet-v4.62.0`):
  repository-level license terms distinguish `MIT` portions, `CC-BY-SA-4.0`
  documentation, and separate `ee/` Enterprise Edition terms. This deliverable
  interacts only at the documented read-only Observer REST API contract using
  synthetic mock responses (`selected_route: null`).
