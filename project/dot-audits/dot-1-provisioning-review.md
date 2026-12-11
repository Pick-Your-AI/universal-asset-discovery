# Dot 1 provisioning audit

**Scope:** Project #17, `Pick-Your-AI/universal-asset-discovery`. **Pinned base:** `bab5df8ad0b24d3b3986735a61bacbe7f2662504`. **Recorded:** 2026-12-05T06:38:07Z.

Checked stable-key resume across REST pages, mixed GraphQL create responses, and verification/export after an interrupted update. On dot-1, ran a synthetic Python fixture against the pinned modules: replaced transport with mocks, wrote export files only to a temporary directory, and never invoked apply. The orchestrator’s local null-issue patch was not available in the pinned base and was neither tested nor reimplemented here.

### 1. High: A partial GraphQL error discards confirmed creates

`scripts/github/github_client.py:84–89` (`graphql`), `scripts/github/bootstrap_project.py:124–134, 152–167` (`bulk_mutations`, create recovery).

- **Repro:** Return `data.i0.issue={id:"I_7",number:7,url:"https://example.invalid/issues/7"}`, `data.i1.issue=null` and `errors=[{path:["i1","issue"],message:"synthetic failure"}]`. Give recovery a REST snapshot that has not yet caught up.
- **Observed:** The fixture raises a GraphQL error with no returned data; no caller can retain confirmed issue #7. Transport replay is disabled, but the create handler treats every key missing from one REST sweep as a candidate for a fresh singleton mutation. That duplicate-create risk follows from the code; no mutation or duplicate was executed.
- **Expected / smallest fix:** Carry partial data and error paths through the GraphQL error, record successful aliases against their input keys, and reconcile only unresolved aliases. If the outcome is still ambiguous after bounded readback, stop rather than retrying from a single absence. Regression: two aliases, one confirmed, first REST snapshot stale; assert the confirmed key is never resubmitted. This is separate from handling a null issue in an errors-free response.

### 2. Medium: A renamed issue loses its stable key on resume

`scripts/github/bootstrap_project.py:50–69, 137–140` (`grouped_issues`, `canonical_issues`, pending keys); `scripts/github/issue_plan.py:26–28, 153–154`.

- **Repro:** Page 1 links to page 2 and contains a pull request and a closed-as-duplicate issue with the desired key. Page 2 contains #3, titled `UAD-E00-WP01 — Repository preflight`, with the generated body’s `Prompt ID` of `UAD-E00-WP01`. Then rename just #3 to `Repository preflight (renamed)`.
- **Observed:** The control fetched both pages, excluded both noncanonical rows and reused #3. The rename still fetched both pages, but returned an empty canonical map; pending-key logic then treats WP01 as missing.
- **Expected / smallest fix:** Prefer the title prefix when present, fall back to the exact structured prompt-ID field when it is absent, and refuse title/body disagreement or persistent duplicate claims rather than creating another issue. Add a two-page fixture for the rename and a disagreement control.

### 3. Medium: Export can publish a verified manifest before verification fails

`scripts/github/bootstrap_project.py:314–326, 338–365, 432–446` (`export`, `verify`, `run`).

- **Repro:** Supply a one-issue plan with correct hierarchy, dependencies, Project membership and Status, but simulate an interrupted issue update by supplying the old body and no required label or milestone. Include the correct local prompt link.
- **Observed:** With the same snapshot, `export` wrote `provisioning_state: verified`; `verify` reported three failures (labels, milestone, body). Apply writes the manifest before validating, and export-only skips those checks entirely.
- **Expected / smallest fix:** Derive the verified flag from a single complete readback and the full verification result, not the export subset. Pass that result into export, emit in-progress for partial or failed checks, and publish only after checks have finished. Add a regression asserting that the interrupted snapshot never produces a verified manifest.

**Evidence and limits:** The offline fixture exited 0: one pagination control and three reproductions. Pinned source SHA-256: `bootstrap_project.py` = `18103c48c0adf0c6f43c36de9658137d3f65deb711fe0d0ed58dc7ffd873a43a`; `github_client.py` = `0fc0163165eb399adef60b8ca98bfccfb9de16e8ab015322de014d2fce9e7b95`. No live Project verification, issue creation, apply, or change to main. The findings describe the pinned source, not the orchestrator’s unpublished patch or a live Project incident.
