# uad_software_aliases — Qualified software aliases contract

Qualified alternate names for software products (UAD-E10-WP15-T01, #724). Python 3.12+, standard library only.

Rules:

- Alias matching normalizes whitespace and case only; raw alias strings are preserved.
- Alias-only matches that resolve to several products (conflicting publishers, forks with identical package display names) return candidates with `conflict: true` — never an automatic link.
- Scope (product/release/package) and ecosystem qualify matches.
- Every alias carries a claim origin, source and recorded time.
- Installation, device, tenant and user keys are refused at any depth.

The work-item path `packages/software-matching/software-aliases/` holds a pointer README only; this underscored package is the importable implementation.
