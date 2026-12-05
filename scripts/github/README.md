# Provisioning the GitHub project

The script uses the existing authenticated GitHub CLI session for official REST and GraphQL. The destination repository and org-owned Projects V2 board are discovered by title/name. Plan files are JSON documents in YAML-compatible form managed by the orchestrator. Run without credentials to validate stable keys, parent ordering and acyclic dependencies:

```sh
python3 scripts/github/bootstrap_project.py --mode dry-run
```

Use `--mode apply` only with explicit repository/project write authorization. Start from the existing named project and apply only the managed plan. Each run rediscovers stable keys, items and relationships from GitHub. If a create call has an ambiguous result, rerun after discovery. Keep one writer during provisioning. Output prompts and the readback manifest locally before publishing to the branch named in `--prompt-branch`.

Run `verify_project.py` for native relationship, field, membership and metadata verification, and `export_project.py` to refresh the canonical live identifier map. The source project is read-only. Workflow action rules and date settings that GitHub leaves out of public readback require a separate settings review.
