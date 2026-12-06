# Folding@home Research (UAD-E01-WP09-T01, #192)

Comparison of FAH client families without assuming legacy endpoint compatibility. Current reference: https://foldingathome.org/guides/ and the linked Bastet source (https://github.com/FoldingAtHome/fah-client-bastet). This review is fixture-only: no live endpoints were contacted, no key material exists, and no route is claimed compatible across families. This document is machine-checked by `test_e01_fah_research.py`.

<!-- fah-manifest
fah-client-bastet|v8.x|local websocket read: status, health, history|authorized|proven|client installed; no work assignment required|release channel names and platform packaging drift unverified
fah-client-legacy|v7.6.x|local telnet/HTTP status query (legacy only)|authorized|unproven|client installed; no work assignment required|legacy endpoint semantics are not assumed on v8; platform matrix partial
fah-web-control|v7 era web control UI|browser-side read of local client state|authorized|unproven|client installed; no work assignment required|deprecated in v8; release schedule unverified
-->

## Client families

| Family | Version range | Read surface | Authorization | Nonmutating route | No-work prerequisites | Release/platform unknowns |
| --- | --- | --- | --- | --- | --- | --- |
| fah-client-bastet | v8.x | local websocket read: status, health, history | authorized | proven | client installed; no work assignment required | release channel names and platform packaging drift unverified |
| fah-client-legacy | v7.6.x | local telnet/HTTP status query (legacy only) | authorized | unproven | client installed; no work assignment required | legacy endpoint semantics are not assumed on v8; platform matrix partial |
| fah-web-control | v7 era web control UI | browser-side read of local client state | authorized | unproven | client installed; no work assignment required | deprecated in v8; release schedule unverified |

## Gates

1. Every family carries its own authorized read surface. No read surface is shared across families; legacy endpoint compatibility is never assumed.
2. Read surfaces contain read-only verbs (status, health, history, read, query) only. Control verbs (pause, unpause, start, stop, control, config) never appear in an authorized read surface.
3. No-work prerequisites are explicit per family: a client install with no work assignment, no compute participation.
4. Versions lacking a provable nonmutating route are recorded explicitly with `nonmutating route: unproven`; they are never upgraded to proven by inference.
5. The review is fixture-only: no live network access, no credentials, no tokens.
