# 0004. Target pySigma 2.x and defer the Kusto backend

- Status: Accepted; its KQL part is resolved by [ADR 0020](0020-kql-sidecar-and-conversion-pipelines.md)
- Date: 2026-12-05

## Context

The plan uses pySigma with the Splunk, Elasticsearch, SQLite and Kusto backends. On
2026-12-05 the latest releases on PyPI were:

| Package | Latest | pySigma requirement |
|---|---|---|
| pysigma | 2.4.0 | |
| sigma-cli | 4.1.2 | `>=2.3.0,<3` |
| pysigma-backend-splunk | 3.0.1 | `>=2.0.1,<3` |
| pysigma-backend-elasticsearch | 2.2.0 | `>=2.2.0,<3` |
| pysigma-backend-sqlite | 2.3.0 | `>=2.1.2,<3` |
| pysigma-backend-kusto | 1.0.1 | `>=1.0.0,<2` |

The newest Kusto backend requires pySigma 1.x. The resolver therefore picked the older
`pysigma-backend-kusto` 0.4.5, which declares no upper bound but is broken on pySigma
2.x: it imports `SigmaTransformationError` from `sigma.processing.transformations`,
which no longer exists. Because sigma-cli auto-discovers every installed plugin at
start-up, that broken import crashed **every** `sigma` command, including Splunk
conversion.

Downgrading everything to pySigma 1.x would lose the current SQLite backend (2.x),
which the M1 executor depends on, and current sigma-cli.

## Decision

- Target pySigma 2.x: `pysigma>=2.3,<3` with the matching backend ranges in
  `pyproject.toml`, locked in `uv.lock`.
- Do not install `pysigma-backend-kusto` until a release supports pySigma 2.x.
  KQL conversion is first needed in M5; the backlog tracks re-adding it.
- Do not patch or vendor the Kusto backend.

## Consequences

- `sigma convert` works for `splunk`, `splunk_spl2`, `lucene`, `eql`, `esql`,
  `elastalert` and `sqlite` targets.
- M5 is blocked on KQL until upstream ships a compatible release. If that has not
  happened by M5, the options (pin a pySigma 1.x side environment for KQL only, or
  contribute the fix upstream) will be decided in a new ADR.
