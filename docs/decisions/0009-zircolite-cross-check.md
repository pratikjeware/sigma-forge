# 0009. Zircolite as an out-of-tree cross-check for the executor

- Status: Accepted
- Date: 2026-12-07

## Context

The README asks for the executor to be cross-validated against
[Zircolite](https://github.com/wagga40/Zircolite) on 20 SigmaHQ rules. Zircolite is an
independent Sigma-over-SQLite engine with its own log parsing and flattening, so agreement
is evidence that both the loader and the query layer are right.

## Decision

- **Not a project dependency.** Zircolite is LGPL-3.0, is not published on PyPI and has no
  console entry point. It is cloned at v4.10.2 (commit `c392a005c786`) into the
  git-ignored `vendor/zircolite` with its own environment
  (`uv sync --project vendor/zircolite`) and run as a subprocess by
  `scripts/zircolite_crosscheck.py`, a developer tool outside the package.
- **Same inputs for both engines:** the same downloaded file and the same pinned SigmaHQ
  rule, with Zircolite's `sysmon` pipeline for Sysmon rules (the same pySigma pipeline the
  executor applies).
- **Full-path field names for nested JSON.** By default Zircolite stores a nested value
  under its leaf name (`userIdentity.arn` becomes `arn`). For rules that read dotted fields
  the script writes a Zircolite config whose `mappings` section maps each such path to
  itself. Without this, the CloudTrail backdoor-key rule disagreed (64 vs 67) only because
  of Zircolite's flattening.
- **Pairs live in `datasets/crosscheck.yaml`** (20 datasets: 12 Sysmon, 4 Security,
  2 CloudTrail, 2 Okta); the comparison is the per-rule match count. CI runs it in the
  `executor-crosscheck` job.

## Consequences

- The LGPL code is never distributed with Sigma Forge.
- Zircolite's own dependencies are resolved at install time from its `pyproject.toml`
  (it ships a PDM lock file, not a uv one), so the cross-check environment is pinned at
  the Zircolite commit but not to exact transitive versions. Acceptable for a
  verification tool that never handles secrets.
