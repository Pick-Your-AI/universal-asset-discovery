# UAD-E11-WP29 — Cloud Infrastructure Inventory Work Package

- **Work Package:** [UAD-E11-WP29 (#832)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/832)
- **Execution Task:** [UAD-E11-WP29-T01 (#852)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/852)
- **Parent Epic:** [UAD-E11 (#13)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/13)
- **Role Owner:** [`PLATFORM_COMPATIBILITY_ENGINEER`](../../prompts/roles/PLATFORM_COMPATIBILITY_ENGINEER.md)
- **Platform Support Spec:** [`docs/platform-support/deliver-cloud-infrastructure-inv.md`](../platform-support/deliver-cloud-infrastructure-inv.md)
- **Collector & Policy:** [`collectors/cloud/infrastructure/e11_wp29_cloud_collector.py`](../../collectors/cloud/infrastructure/e11_wp29_cloud_collector.py) · [`collectors/cloud/infrastructure/e11_wp29_cloud_policy.py`](../../collectors/cloud/infrastructure/e11_wp29_cloud_policy.py)
- **Synthetic Fixtures:** [`collectors/cloud/infrastructure/e11_wp29_cloud_fixtures.json`](../../collectors/cloud/infrastructure/e11_wp29_cloud_fixtures.json)
- **Contract Tests:** [`tests/contracts/test_e11_wp29_deliver_cloud_infrastructure_inv.py`](../../tests/contracts/test_e11_wp29_deliver_cloud_infrastructure_inv.py)

## 1. Objective and Scope

Deliver a passive, least-privilege cloud infrastructure inventory collector covering independent per-provider cloud profiles (**AWS**, **Azure**, **GCP**) using approved read-only provider metadata services (`aws_imds:imds_v2`, `azure_imds:instance_metadata_v2021`, `gcp_metadata:metadata_v1`) and least-privilege control-plane read APIs (`aws_sts`, `aws_ec2`, `aws_iam`, `azure_arm_compute`, `azure_arm_auth`, `gcp_compute`, `gcp_iam`), while validating account scope, region/zone scope, assumed roles, and explicit denied/unavailable capabilities.

## 2. Positive Cases (Reproduced Offline)

### 2.1 Positive Case A — `AWS` Least-Privilege Read-Only Inventory (`cloud-aws-readonly-positive`)

- **Scope & Assumed Role:** `provider_profile: "aws"`, `account_scope: "111122223333"`, `region_scope: ["us-east-1"]`, `assumed_role: "uad-readonly-inventory-role"` (`read_only_scoped: true`, `session_duration_seconds: 900`, `elevation_requested: false`).
- **Metadata & Control-Plane Providers:**
  - `aws_imds:imds_v2` -> `observed` (`imds_v2_session_token`, `m6i.large`, `x86_64`, `us-east-1a`); `private_ip`, `mac_address`, `hostname`, and `iam_role_credentials` suppressed into `raw_lineage.suppressed_fields`.
  - `aws_sts:GetCallerIdentity` -> `observed` (confirms account `111122223333` and assumed-role ARN).
  - `aws_ec2:DescribeRegions` -> `observed` (`us-east-1` `opt-in-not-required`; `ap-east-1` `not-opted-in` tracked in `region_states`).
  - `aws_ec2:DescribeInstances` -> `observed` (**2 correlated instances**: `i-0synthetic00000001` `m6i.large`/`x86_64` correlated with IMDSv2 at `provider_count == 2`, plus `i-0synthetic00000002` `c7g.medium`/`arm64`).
  - `aws_iam:GetAccountSummary` -> `denied` (`403 AccessDenied`), retained explicitly in `provider_states` and `unresolved_inputs` with `elevated_attempted: false`.
- **Expected Result:** `status: "partial"`, `counts_as_pass: true`, `observation.quality.state == "partial"`, `observation` conforms to `schemas/observations/v1.json` (`catalog_id: null`, `match_confidence: null`), `hardware_catalog.admissible: true`, `software_catalog.admissible: true`.

### 2.2 Positive Case B — `GCP` Read-Only Compute Viewer (`cloud-gcp-readonly-positive`)

- **Scope & Identity:** `provider_profile: "gcp"`, `account_scope: "synthetic-project-001"`, `region_scope: ["us-central1"]`, `assumed_role: "roles/compute.viewer"` (`read_only_scoped: true`).
- **Observed Providers:** `gcp_metadata:metadata_v1` (`metadata_flavor_google_header`), `gcp_compute:Instances_AggregatedList` (`n2-standard-2` `x86_64` correlated at `provider_count == 2` + `t2a-standard-2` `arm64`), and `gcp_iam:ServiceAccounts_List`.
- **Expected Result:** `status: "complete"`, `counts_as_pass: true`, `observation.quality.state == "observed"`.

## 3. Missing, Conflicting, and Unauthorized Input Cases

| Case ID | Condition | Observed Output |
| --- | --- | --- |
| `cloud-azure-empty-region-observed` | Empty Azure VM list (`[]`), `404` IMDS, `403` `RoleAssignments_List` | `VirtualMachines_List` is `observed_empty`, `status: "partial"`, never infers deletion |
| `cloud-aws-partial-missing-fields` | IMDSv2 `architecture: null`, `os_version: null` | `provider_status: "partial"`, explicit `missing_fields`, never coerced to `0` or `false` |
| `cloud-aws-all-providers-denied-unavailable` | All providers return `403` / `503` | `status: "unknown"`, `counts_as_pass: false`, `elevated_attempted: false`, catalogs `admissible: false` |
| `cloud-aws-account-scope-conflict` | Caller identity / instance returns `999988887777` vs declared `111122223333` | `status: "conflicting"`, `quality.state: "conflicting"`, catalogs `admissible: false` |
| `cloud-aws-region-zone-conflict` | Instance in `eu-west-1` outside `us-east-1` and `us-west-2a` under `us-east-1` | `status: "conflicting"`, `quality.state: "conflicting"`, catalogs `admissible: false` |
| `cloud-aws-assumed-role-denied` | `assumed_role.status: "denied"` and STS `403 AccessDenied` | `status: "unknown"`, `counts_as_pass: false`, `escalation_attempted: false` |
| `cloud-aws-overprivileged-assumed-role-rejected` | `AdministratorAccess` policy on assumed role | `status: "rejected"`, `counts_as_pass: false`, fail closed |
| `cloud-aws-malformed-provider-reply` | Non-list `instances` payload | `status: "malformed"`, `counts_as_pass: false` |
| `cloud-unsupported-imdsv1-and-provider` | Unauthenticated `aws_imds_v1:imds_v1` requested | `status: "unsupported"`, `counts_as_pass: false` |
| `cloud-rejected-passive-violation` | Provisioning verb (`run_instances`) present | `status: "rejected"`, `counts_as_pass: false`, fail closed |
| `cloud-rejected-secret-present` | Secret-bearing key (`session_token`) present | `status: "rejected"`, secret never echoed |

## 4. Honesty Boundary and Unresolved Inputs

- Offline verification runs at tier `F0` (`evidence_grade: "offline-synthetic"`, `actual_environment: "offline"`).
- Gate status: `F0` offline evidence is on file ("F0 verified" is defined in section 3 of the gate record). `F2`/`F3` verification is not done and stays open. The applicable release gate for a release that claims this platform is the `PLAT-BSD-NET-IOT-VIRT` row of the gate matrix (`F2`). [gap] Owner decision: whether this work package may close on its acceptance criteria before the `PLAT-BSD-NET-IOT-VIRT` gate is met. See the [gate record](UAD-E11-WP23-WP29-gate-record.md).
- `project/platform-matrix.yaml` retains `status: "not-yet-verified"` and `evidence: null` for `Cloud-hosted infrastructure` until separately approved isolated cloud sandbox receipts are collected.
- Cross-provider parity promotion (`AWS` <-> `Azure` <-> `GCP`) fails closed (`cross_provider_parity_forbidden`).
