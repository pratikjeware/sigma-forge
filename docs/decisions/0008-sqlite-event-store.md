# 0008. SQLite event store and the pySigma SQLite executor

- Status: Accepted
- Date: 2026-12-07

## Context

M1 needs to run Sigma rules over the labelled datasets and return matched event ids.
pySigma 2.4 ships an SQLite backend (`pysigma-backend-sqlite` 2.3.0) that emits plain
`SELECT` statements, so a local SQLite file can act as the SIEM.

## Decision

- **One table per log source** (`windows_sysmon`, `windows_security`, `aws_cloudtrail`,
  `okta_okta`, ...), named `<product>_<service>`. Bookkeeping columns `_row` (primary
  key, the id rules return), `_dataset`, `_malicious` (label) and `_raw` (the flat event
  as JSON). Field names starting with `_` are rejected, so data can never overwrite them.
- **Columns are the Sigma field names.** Events are flattened to the names SigmaHQ rules
  use: `EventData/Data[@Name]` becomes the column of that name, `System` children become
  `EventID`, `Channel`, `Provider_Name` and so on, and nested JSON becomes dotted paths
  (`userIdentity.arn`). Because the names already match, the processing pipeline needs no
  field-renaming step; the README's "mapping Sigma fields to column names" is the
  identity mapping for the supported log sources. Columns are added as new fields appear.
- **`TEXT COLLATE NOCASE`** on every field column, so `=` comparisons are case-insensitive
  as Sigma requires (the same choice Zircolite makes). Values are stored as text.
- **Pipelines:** `sysmon_pipeline()` from `pysigma-pipeline-sysmon` 3.0.0 turns generic
  Windows categories (`process_creation`, `registry_set`, ...) into the Sysmon service
  plus an `EventID` condition, then Sigma Forge's `table_pipeline()` routes each log
  source to its table. Rules for other log sources fail with an actionable error.
- **Missing fields:** before running a rule the executor adds any column it reads as an
  all-NULL column, so a field no event has behaves as "absent" instead of raising an SQL
  error.
- **Untrusted input bounds:** XML is parsed with `defusedxml` (DTDs forbidden), lines and
  events are capped at 4 MiB, JSON nesting at 32 levels, record files at 256 MiB, events
  per file at 2,000,000 and columns per table at 1,900 (SQLite's limit is 2,000).
- **Idempotent loading:** a `_datasets` table records each dataset's checksum, labels and
  table; reloading an unchanged dataset is skipped, and a changed one is replaced in one
  transaction.

## Consequences

- Queries need SQL built from identifiers (table and column names), which SQLite cannot
  bind as parameters. Every identifier goes through `quote_identifier()` and every value
  is bound; the bandit/ruff suppressions this needs are tracked in issue #9.
- Fields that differ only in case share one column (SQLite column names are
  case-insensitive); the first spelling in an event wins.
- Typed comparisons (`|gt`, `|lt`) compare text; no M1 reference rule uses them.
