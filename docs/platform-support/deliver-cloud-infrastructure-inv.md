# UAD-E11-WP29-T01 — Deliver Cloud Infrastructure Inventory

- **Work items:** [UAD-E11-WP29-T01 (#852)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/852) · parent [UAD-E11-WP29 (#832)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/832) · work package [`docs/work-packages/UAD-E11-WP29.md`](../work-packages/UAD-E11-WP29.md)
- **Collector & Policy:** [`collectors/cloud/infrastructure/e11_wp29_cloud_collector.py`](../../collectors/cloud/infrastructure/e11_wp29_cloud_collector.py) · [`collectors/cloud/infrastructure/e11_wp29_cloud_policy.py`](../../collectors/cloud/infrastructure/e11_wp29_cloud_policy.py)
- **Synthetic Fixtures:** [`collectors/cloud/infrastructure/e11_wp29_cloud_fixtures.json`](../../collectors/cloud/infrastructure/e11_wp29_cloud_fixtures.json)
- **Contract Tests:** [`tests/contracts/test_e11_wp29_deliver_cloud_infrastructure_inv.py`](../../tests/contracts/test_e11_wp29_deliver_cloud_infrastructure_inv.py)

This document defines the offline contract for the **cloud infrastructure inventory collector** covering independent per-provider read-only metadata and least-privilege control-plane APIs (**AWS**, **Azure**, **GCP**), validating account scope, region/zone scope, assumed roles, and explicit `denied`/`unavailable` capability states.

All execution in this contract is 100% offline with Python 3.12+ standard library only and synthetic fixtures only. Live cloud accounts, real credentials, IMDS token harvesting, and real instance/network identifiers are prohibited.

---

## 1. Pinned Upstream References

### 1.1 Repository Upstream Contracts

| Artifact Path | Purpose | SHA-256 Digest |
| --- | --- | --- |
| [`docs/architecture/three-collections.md`](../architecture/three-collections.md) | Independent `user_data`, `hardware_catalog`, and `software_catalog` schemas | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| [`docs/architecture/platform-support.md`](../architecture/platform-support.md) | Platform support vocabulary and non-parity rules | `sha256:7af3237b6866761b262e5b125421c34af01d3ddf58f9b868e967282a3660a5a6` |
| [`docs/platform-support/capabilities.md`](capabilities.md) | Platform discovery capability verification policy | `sha256:92f202d4f8667921b6f2be3d75a724292eca15f04fa30813e3c03042af4054a2` |
| [`docs/quality/strategy.md`](../quality/strategy.md) | Fixture tiers `F0`-`F3`, evidence grades, negative controls | `sha256:f4c434c540277cff89c563a13b9742772bade2d5316f93cc34dc493ac78aa9d6` |
| [`docs/adrs/0002-passive-source-contract.md`](../adrs/0002-passive-source-contract.md) | Passive discovery separation from compute participation | `sha256:4a761c043b7ae28189235445f1e8460b207437ac381b4aaf13c649677d24ea4c` |
| [`project/platform-matrix.yaml`](../../project/platform-matrix.yaml) | Authoritative `Cloud-hosted infrastructure` `not-yet-verified` baseline | `sha256:d5e86199e2d2234652c7e535f062c565ee944ead73a9c2b45bfb4e5e4061e4f8` |
| [`schemas/observations/v1.json`](../../schemas/observations/v1.json) | Canonical `user_data` observation envelope schema (`1.0.0`) | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |

### 1.2 Pinned Cloud Provider Documentation (Checked 2026-12-07 UTC)

- `aws_imds_v2`: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html
- `aws_sts_get_caller_identity`: https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html
- `aws_ec2_describe_instances`: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstances.html
- `aws_ec2_describe_regions`: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeRegions.html
- `aws_iam_least_privilege`: https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege
- `azure_imds`: https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service
- `azure_arm_vm_list`: https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/list-all
- `gcp_metadata_server`: https://cloud.google.com/compute/docs/metadata/overview
- `gcp_compute_instances_list`: https://cloud.google.com/compute/docs/reference/rest/v1/instances/aggregatedList

---

## 2. Independent Cloud Provider Profiles

`Cloud-hosted infrastructure` is tracked in `project/platform-matrix.yaml` (`status: "not-yet-verified"`, `evidence: null`). Each cloud provider profile (**AWS**, **Azure**, **GCP**) is validated independently; verification for one provider never grants parity to another.

Gate status: `F0` offline evidence is on file ("F0 verified" is defined in section 3 of the gate record). `F2`/`F3` verification is not done and stays open. The applicable release gate for a release that claims this platform is the `PLAT-BSD-NET-IOT-VIRT` row of the gate matrix (`F2`). [gap] Owner decision: whether this work package may close on its acceptance criteria before the `PLAT-BSD-NET-IOT-VIRT` gate is met. See the [gate record](../work-packages/UAD-E11-WP23-WP29-gate-record.md). This spec does not claim lab, emulator or native verification.

<!-- BEGIN CLOUD PROFILE TABLE -->
| Profile | Display Name | `os_arch` | Metadata Surface | Account ID Label | Matrix Status |
| --- | --- | --- | --- | --- | --- |
| `aws` | `AWS` | `cloud/aws-api` | `aws_imds:imds_v2` | `account_id` | `not-yet-verified` |
| `azure` | `Azure` | `cloud/azure-api` | `azure_imds:instance_metadata_v2021` | `subscription_id` | `not-yet-verified` |
| `gcp` | `GCP` | `cloud/gcp-api` | `gcp_metadata:metadata_v1` | `project_id` | `not-yet-verified` |
<!-- END CLOUD PROFILE TABLE -->

### Account Scope, Region Scope, and Assumed Role Validation Rules

1. **Account Scope Validation:** Declared `account_scope.account_id` is syntax-validated per provider and cross-checked against caller identity (`aws_sts:GetCallerIdentity`), metadata (`aws_imds:imds_v2` / `azure_imds` / `gcp_metadata`), `assumed_role.account_id` (and AWS ARN segment), and every compute instance record. Any mismatch fails closed as `conflicting` (`account_scope_conflict` / `assumed_role_account_mismatch`) and blocks catalog admission.
2. **Region & Zone Scope Validation:** Observed metadata and compute instances must fall within declared `region_scope.allowed_regions`, and availability zones must match their parent region (e.g. `us-west-2a` under `us-east-1` flags `region_zone_conflict`). Regions reported as `not-opted-in` remain explicitly `unavailable` in `region_states` and `unresolved_inputs`.
3. **Assumed Role Least-Privilege Validation:** Assumed roles require `read_only_scoped: true`, `elevation_requested: false`, bounded STS duration (`1..3600` seconds), and zero over-privileged markers (`AdministratorAccess`, `PowerUserAccess`, `IAMFullAccess`, `Owner`, `Contributor`, `roles/owner`, `roles/editor`, `*:*`, or `:root`). Over-privileged roles fail closed as `rejected`; denied/expired role assumptions stay `unknown` without escalation or role chaining.

---

## 3. Approved Metadata and Least-Privilege Cloud Providers

<!-- BEGIN PROVIDER POLICY TABLE -->
| Cloud | Provider | Target | Category | Least Privilege | Standard Expectation |
| --- | --- | --- | --- | --- | --- |
| `aws` | `aws_imds` | `imds_v2` | `metadata` | `imds_v2_session_token_readonly` | `observed_or_unavailable` |
| `aws` | `aws_sts` | `GetCallerIdentity` | `identity` | `sts:GetCallerIdentity` | `observed` |
| `aws` | `aws_ec2` | `DescribeRegions` | `scope` | `ec2:DescribeRegions` | `observed` |
| `aws` | `aws_ec2` | `DescribeInstances` | `compute` | `ec2:DescribeInstances` | `observed` |
| `aws` | `aws_iam` | `GetAccountSummary` | `capability_probe` | `iam:GetAccountSummary` | `denied_or_observed` |
| `azure` | `azure_imds` | `instance_metadata_v2021` | `metadata` | `imds_metadata_true_header` | `observed_or_unavailable` |
| `azure` | `azure_arm_compute` | `VirtualMachines_List` | `compute` | `Microsoft.Compute/virtualMachines/read` | `observed` |
| `azure` | `azure_arm_auth` | `RoleAssignments_List` | `capability_probe` | `Microsoft.Authorization/roleAssignments/read` | `denied_or_observed` |
| `gcp` | `gcp_metadata` | `metadata_v1` | `metadata` | `metadata_flavor_google_header` | `observed_or_unavailable` |
| `gcp` | `gcp_compute` | `Instances_AggregatedList` | `compute` | `compute.instances.list` | `observed` |
| `gcp` | `gcp_iam` | `ServiceAccounts_List` | `capability_probe` | `iam.serviceAccounts.list` | `denied_or_observed` |
<!-- END PROVIDER POLICY TABLE -->

### Denied, Unavailable, and Unresolved Inputs

- **Denied (`provider_status: "denied"`, `capability_state: "unknown"`):** HTTP `401`/`403`, `AccessDenied`, `UnauthorizedOperation`, `AuthorizationFailed`, `PERMISSION_DENIED`, or `ExpiredToken` are retained explicitly in `provider_states` and `unresolved_inputs` with `elevated_attempted: false` and never coerced to `false`, `0`, or zero instances.
- **Unavailable (`provider_status: "unavailable"`, `capability_state: "unknown"`):** HTTP `404`/`429`/`503`, `MetadataUnavailable`, `ServiceUnavailable`, or `OptInRequired` (`not-opted-in`) are retained in `provider_states`, `region_states`, and `unresolved_inputs` without inferring resource removal.
- **Unresolved Inputs Tracked Offline:**
  1. Denied IAM/authorization capability probes (`aws_iam:GetAccountSummary`, `azure_arm_auth:RoleAssignments_List`, `gcp_iam:ServiceAccounts_List`) under least-privilege read roles.
  2. Non-opted-in regions (`ap-east-1` `not-opted-in`) and absent IMDS endpoints outside cloud VM runners (`404 MetadataUnavailable`).
  3. Live sandbox API receipts (`project/platform-matrix.yaml` `Cloud-hosted infrastructure` remains `not-yet-verified` in offline CI).

---

## 4. Three-Collection Separation & Passive Discovery Boundary

- **`user_data`:** Emits observations conforming strictly to [`schemas/observations/v1.json`](../../schemas/observations/v1.json) (`schema_version: "1.0.0"`, `catalog_id: null`, `match_confidence: null`) preserving `raw_payload_sha256` and explicit `quality` (`state`, `reasons`). Network/unit fields (`private_ip`, `public_ip`, `mac_address`, `hostname`, `vpc_id`, `subnet_id`, `iam_role_credentials`) are suppressed into `raw_lineage.suppressed_fields`.
- **`hardware_catalog` & `software_catalog`:** Admit only unit-free, account-free, tenant-free cloud instance hardware specs (`instance_type`, `architecture`, `hypervisor`) and guest OS image specs (`os_family`, `os_name`, `os_version`, `architecture`). Conflicting, unsupported, or malformed runs mark `admissible: false`. Injecting unit/account keys (`device_id`, `tenant_id`, `account_id`, `subscription_id`, `project_id`, `instance_id`, `private_ip`, `role_arn`) raises `CloudCatalogBoundaryError`.
- **Passive Discovery Only (`ADR 0002`):** `passive_only: true`, `compute_opt_in_granted: false`, `elevated_attempted: false`, `zero_device_control_commands: true`, `zero_cloud_mutations: true`. Forbidden surfaces (`aws_imds_v1`, `imds_v1`, `imds_credential_extract`, `aws_ec2_run_instances`, `terraform_apply`, `cloud_shell_exec`, `ssh_probe`) fail closed as `unsupported`; compute/provisioning/escalation/secret keys fail closed as `rejected`.

---

## 5. Fixture Case Matrix

<!-- BEGIN CASE MATRIX TABLE -->
| Case ID | Cloud Profile | Expected Status | Quality State | Correlated Instances | Retained Denied/Unavailable |
| --- | --- | --- | --- | --- | --- |
| `cloud-aws-readonly-positive` | `aws` | `partial` | `partial` | `2` | `aws_iam:GetAccountSummary=denied` |
| `cloud-gcp-readonly-positive` | `gcp` | `complete` | `observed` | `2` | none |
| `cloud-azure-empty-region-observed` | `azure` | `partial` | `partial` | `0` | `azure_imds:instance_metadata_v2021=unavailable`, `azure_arm_auth:RoleAssignments_List=denied` |
| `cloud-aws-partial-missing-fields` | `aws` | `partial` | `partial` | `1` | none |
| `cloud-aws-all-providers-denied-unavailable` | `aws` | `unknown` | `unknown` | `0` | `aws_imds:imds_v2=unavailable`, `aws_sts:GetCallerIdentity=denied`, `aws_ec2:DescribeInstances=denied`, `aws_iam:GetAccountSummary=denied` |
| `cloud-aws-account-scope-conflict` | `aws` | `conflicting` | `conflicting` | `1` | none |
| `cloud-aws-region-zone-conflict` | `aws` | `conflicting` | `conflicting` | `2` | none |
| `cloud-aws-assumed-role-denied` | `aws` | `unknown` | `unknown` | `0` | `aws_sts:GetCallerIdentity=denied` |
| `cloud-aws-overprivileged-assumed-role-rejected` | `aws` | `rejected` | `rejected` | `0` | none |
| `cloud-aws-malformed-provider-reply` | `aws` | `malformed` | `unknown` | `0` | none |
| `cloud-unsupported-imdsv1-and-provider` | `aws` | `unsupported` | `unknown` | `0` | none |
| `cloud-rejected-passive-violation` | `aws` | `rejected` | `rejected` | `0` | none |
| `cloud-rejected-secret-present` | `aws` | `rejected` | `rejected` | `0` | none |
<!-- END CASE MATRIX TABLE -->

---

## 6. Offline Verification

```bash
cd <worktree>
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e11_wp29_deliver_cloud_infrastructure_inv.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
