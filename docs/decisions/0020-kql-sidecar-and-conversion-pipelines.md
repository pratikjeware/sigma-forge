# 0020. Convert to KQL in an isolated pySigma 1.x sidecar; choose pipelines by log source

- Status: Accepted (resolves the KQL part of [ADR 0004](0004-pysigma-2-defer-kusto-backend.md))
- Date: 2026-12-20

## Context

M5 converts every emitted rule to Splunk SPL, Elastic Lucene (and ES|QL) and Microsoft
KQL. ADR 0004 deferred KQL because `pysigma-backend-kusto` did not support pySigma 2.x,
and said the options would be decided in a new ADR if that had not changed by M5.

Checked on PyPI and GitHub on 2026-12-20:

| Package | Latest | pySigma requirement |
|---|---|---|
| pySigma | 2.5.0 | |
| pySigma-backend-splunk | 3.3.0 | `>=2.0.1,<3` |
| pySigma-backend-elasticsearch | 2.3.0 | `>=2.4.0,<3` |
| pySigma-backend-opensearch | 2.2.0 | `>=2.4.0,<3` |
| pySigma-backend-kusto | 1.0.1 (2025-11-28) | `>=1.0.0,<2` |

The Kusto backend's `main` branch still declares `pysigma = "^1.0.0"`. The rest of the
project needs pySigma 2.x (the SQLite executor, sigma-cli 4). The options were:

1. Downgrade the whole project to pySigma 1.x: loses the SQLite backend 2.x the
   executor and the Zircolite cross-check depend on.
2. Patch or vendor the Kusto backend for pySigma 2.x: forbidden by AGENTS.md A.1.
3. Contribute 2.x support upstream and wait: right in the long run, but blocks M5 on
   another project's review cycle.
4. Run the released backend, unmodified, in a separate locked environment and call it
   as a subprocess.

## Decision

Option 4, with option 3 left open (backlog):

- `toolchains/kusto/` is its own `uv` project (`package = false`) depending on
  `pysigma-backend-kusto==1.0.1`, locked in `toolchains/kusto/uv.lock` (pySigma 1.5.1).
  It is set up with `uv sync --project toolchains/kusto --locked`; CI does the same, and
  Dependabot and pip-audit cover its lock file.
- `toolchains/kusto/kql_convert.py` (40 lines) reads one rule from stdin, takes the
  pipeline name as its only argument and prints `{"queries": [...]}` or `{"error": ...}`.
- `forge.convert.kusto.KustoSidecar` runs it through `forge.proc.run_command` with a
  fixed argument list, no shell, a 60-second timeout and bounded output. A missing
  sidecar is an error naming the setup command whenever KQL is requested (the default);
  `--target` can leave KQL out. There is no silent fallback.
- Pipelines are chosen from the rule's log source in code:

  | Target | Windows | Other log sources (CloudTrail, Okta, Azure, GCP, auditd) |
  |---|---|---|
  | `splunk` | `splunk_windows` | none: Sigma field names, which are the logs' own JSON names |
  | `lucene`, `esql` | `ecs_windows` (ECS, Winlogbeat 7+) | none, as above |
  | `kql` | `microsoft_xdr` for categories (`DeviceProcessEvents`, `DeviceRegistryEvents`); `azure_monitor` for `windows/security` (`SecurityEvent`) | unsupported: the backend has no pipeline |

- Every conversion records its status (`ok`, `unsupported`, `failed`), pipeline and
  field mapping, and the per-rule report shows them. A backend's rejection, including
  `NotImplementedError` for a language feature the target lacks (field references in
  SPL, keyword search in ES|QL), is a `failed` conversion with the backend's message.

## Consequences

- KQL works today with the released backend, unmodified, at the cost of a second small
  environment (18 packages) and a subprocess per KQL conversion (about 0.4 s).
- The two pySigma versions can drift in how they read a rule. The sidecar only parses
  rules that already passed pySigma 2.x validation, and the integration test
  `tests/integration/test_kql_sidecar.py` pins the expected KQL of two rules.
- Non-Windows rules converted without a pipeline fit an index of raw events (as in the
  optional OpenSearch cross-check), not Elastic's or Splunk's integration field names.
  The report says so for each conversion.
- The `azure_monitor` pipeline picks the Sentinel table from `EventID`; a
  `windows/security` rule without one fails KQL conversion with the backend's message.
- When a Kusto release supports pySigma 2.x, it moves into the main dependencies, the
  sidecar is removed and this ADR is superseded.
