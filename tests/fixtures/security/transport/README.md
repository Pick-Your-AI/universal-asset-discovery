# Secure-transport contract fixture metadata

This directory holds policy and case metadata only (`fixtures.json`).
No certificate or private-key material is committed here or anywhere in
the repository.

All trust material for the E03 secure-transport contract (#312) is
generated ephemerally inside pytest's `tmp_path` (session scope) by
`packages/uad_transport/test_secure_transport.py`, using the openssl CLI,
which is standard on macOS and Ubuntu runners. The generated set is:

- throwaway test CA (key never leaves `tmp_path`)
- server certificate `collector.synthetic.uad.invalid` (valid)
- server certificate `wrong-host.synthetic.uad.invalid` (valid, wrong hostname)
- server certificate issued with past dates (expired)
- mTLS client credential

See `docs/planning/e03/transport.md` for the profile and error
classification contract.
