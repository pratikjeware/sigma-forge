# 0011. Read ATT&CK from the pinned STIX bundle; map revoked IDs and legacy tactics

- Status: Accepted
- Date: 2026-12-19

## Context

TTP extraction needs the ATT&CK Enterprise catalogue: technique IDs, names, tactics,
descriptions, detection notes and data sources, plus the lifecycle flags the validators
check (exists, not deprecated, tactic matches). The README suggests `mitreattack-python`
and the STIX bundle from `mitre-attack/attack-stix-data`.

Checked on 2026-12-19 against `enterprise-attack-19.2.json` (the latest release):

- `mitreattack-python` pulls in pandas, openpyxl and other packages for features Sigma
  Forge does not use. The fields needed are a few keys of a few object types.
- Since ATT&CK v18, techniques no longer carry `x_mitre_detection` or
  `x_mitre_data_sources`. Detection guidance lives in `x-mitre-detection-strategy`
  objects, linked to techniques by `detects` relationships, whose
  `x_mitre_analytic_refs` point to `x-mitre-analytic` objects with a description and
  `x_mitre_log_source_references` (for example `WinEventLog:Security` / `EventCode=4688`).
- v19 renamed *Defense Evasion* (TA0005) to **Stealth**, added **Defense Impairment**
  (TA0112), and revoked many techniques in favour of new IDs (for example `T1562.001` ->
  `T1685`, `T1070.001` -> `T1685.005`). `revoked-by` chains exist
  (`T1073` -> `T1574.002` -> `T1574.001`).
- Threat reports and the 7-8B models were written against older releases, so they use
  the old IDs and the old tactic name.

## Decision

- Parse the bundle directly with pydantic (`forge/attack/catalog.py`), reading only the
  needed fields; `extra="ignore"` keeps it tolerant to new fields.
- Pin the release: version, URL and SHA-256 in `forge/attack/download.py`
  (`forge attack download`), so validator decisions and benchmark numbers are
  reproducible. Bumping ATT&CK is a deliberate change with re-run benchmarks.
- Detection notes for a technique are the descriptions of the analytics of its detection
  strategies; data sources are their log-source references.
- **Revoked IDs are mapped, not rejected:** the validator follows `revoked-by` to the
  current technique and records the replacement. Deprecated techniques (no replacement)
  are rejected.
- **Legacy tactic alias:** `defense-evasion` is accepted as either `stealth` or
  `defense-impairment`. For a replaced ID, the original technique's tactics also count
  as a match, and the reported tactic is the replacement's.
- Gold labels go through the same mapping, so a report that says `T1562.001` and a model
  that says `T1685` agree.

## Consequences

- No `mitreattack-python` dependency; the bundle (54 MB) is downloaded on demand into
  `.forge-cache/attack/` and never committed.
- The alias table is small and explicit (`LEGACY_TACTIC_ALIASES`); a future rename needs
  a new entry there and a test.
