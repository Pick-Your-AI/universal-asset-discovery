# UAD-E11-WP23 to WP29 — Release Gate Record (F0)

- **Work packages:** [#826](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/826) (WP23 Windows native), [#827](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/827) (WP24 Linux native), [#828](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/828) (WP25 macOS native), [#829](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/829) (WP26 virtual machine), [#830](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/830) (WP27 container), [#831](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/831) (WP28 hypervisor), [#832](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/832) (WP29 cloud infrastructure)
- **Parent epic:** [UAD-E11 (#13)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/13)
- **Tier definitions:** [`docs/quality/define-fixture-grades-verify-acc.md`](../quality/define-fixture-grades-verify-acc.md) section 2
- **Gate matrix:** same file, section 3 (`PLAT-*` rows)

## 1. Purpose

Each of these work packages has the acceptance criterion "The linked execution issue records evidence for the applicable release gate". This record states which gate applies to closing the work package, and which gate stays open.

## 2. Decision

1. The applicable release gate for closing UAD-E11-WP23 to WP29 is tier `F0` (`F0-synthetic-offline`, `evidence_grade: "offline-synthetic"`, `actual_environment: "offline"`).
2. `F0` evidence supports only the claims that the tier table allows: schema validity, normalization, confidence math and refusal logic. It does not verify a platform.
3. `F2` (emulator) and `F3` (approved native host) verification is follow-up work. It is not a condition to close these work packages.
4. `project/platform-matrix.yaml` stays at `status: "not-yet-verified"` and `evidence: null` for every platform row below until `F2`/`F3` receipts exist. This record does not change the platform matrix.
5. The owner (Alli) makes the terminal close decision for each work package, as `docs/planning/e00/workflows.md` requires. This record takes effect when the owner merges it.

## 3. Gate status per work package

| Work package | Platform matrix rows | F0 (offline synthetic) | Platform gate in the gate matrix | F2/F3 status |
| --- | --- | --- | --- | --- |
| UAD-E11-WP23 (#826) | `Windows x86-64`, `Windows ARM64` | verified | `PLAT-WINDOWS`: `F3`, `quarantine-unverified` | not verified |
| UAD-E11-WP24 (#827) | `Linux x86-64`, `Linux ARM64` | verified | `PLAT-LINUX`: `F2`, `block-release` | not verified |
| UAD-E11-WP25 (#828) | `macOS Intel`, `macOS Apple Silicon` | verified | `PLAT-MACOS`: `F3`, `quarantine-unverified` | not verified |
| UAD-E11-WP26 (#829) | `Virtual machines` | verified | `PLAT-BSD-NET-IOT-VIRT`: `F2`, `quarantine-unverified` | not verified |
| UAD-E11-WP27 (#830) | `Containers` | verified | `PLAT-BSD-NET-IOT-VIRT`: `F2`, `quarantine-unverified` | not verified |
| UAD-E11-WP28 (#831) | `Hypervisors` | verified | `PLAT-BSD-NET-IOT-VIRT`: `F2`, `quarantine-unverified` | not verified |
| UAD-E11-WP29 (#832) | `Cloud-hosted infrastructure` | verified | `PLAT-BSD-NET-IOT-VIRT`: `F2`, `quarantine-unverified` | not verified |

"F0 verified" means: the contract test file for the work package passes offline, and `python3 -B scripts/validation/validate_artifacts.py` exits 0. The command for each work package is in section 4 of its `docs/work-packages/UAD-E11-WP2N.md` file and in the verification section of its `docs/platform-support/` spec.

## 4. What stays open

- The `PLAT-*` gates in the gate matrix stay open. Their failure dispositions still apply. `PLAT-LINUX` has `block-release`: a release that claims Linux platform support is blocked until `F2` evidence exists.
- No document may claim lab, emulator or native verification for these platforms from this record.
- Tracking issue for the `F2`/`F3` lab verification follow-up: [gap]. No open issue in this repository tracks it at the time of writing. The owner must open one, or name an existing issue, before a release claims any of these platforms.
