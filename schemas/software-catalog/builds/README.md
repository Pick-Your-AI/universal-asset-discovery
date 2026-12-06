# Software Builds Catalog (UAD-E10-WP06-T01, #715)

Distribution builds under software versions. A build binds a product version
to a distribution architecture and a set of immutable artifact references.

- A version may have many builds; build identity is derived from
  `version_id + architecture + artifact digests`, never from the display
  version.
- A missing artifact digest is stored as `null` and reported explicitly
  (`verification_state: "missing_digest"`).
- An `upstream_source_commit` relation is optional.
- Device, installation, tenant, user and serial keys are refused at any depth.

## Verification

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/software-catalog/builds/
```
