# 0007. Dataset manifest, pinned sources and the ground-truth label language

- Status: Accepted
- Date: 2026-12-07

## Context

M1 needs at least 40 labelled attack datasets across Windows Sysmon, Windows Security,
AWS CloudTrail and identity log sources. The data must be reproducible and must never be
committed, and every file needs ground-truth labels: which of its events are malicious.
The README suggests splunk/attack_data and OTRF Security-Datasets.

## Decision

- **One source for M1: [splunk/attack_data](https://github.com/splunk/attack_data)**
  (Apache-2.0), pinned at commit `282ddc739c551822584515f10fc7849d1f736bba`. It covers
  all four log sources, stores one event per line, and its Git LFS pointers give each
  file's SHA-256 and size without downloading it. Files are fetched from
  `media.githubusercontent.com/media/splunk/attack_data/<commit>/<path>`. The manifest's
  `sources` map allows more sources later. Security-Datasets is deferred: its zipped
  JSON exports would need an archive reader and their licence is per dataset.
- **Manifest (`datasets/manifest.yaml`)**, validated by pydantic (`forge.datasets.manifest`):
  id, description, source, path (no `.`/`..` segments), SHA-256, size, format
  (`xml_wineventlog`, `json_lines`, `json_records`), `logsource` (product and service),
  ATT&CK technique ids, licence (only `Apache-2.0` accepted for now), an optional SigmaHQ
  `reference_rule`, and the `malicious_filter`. Download hosts are an allow-list and the
  base URL must be HTTPS without a query string.
- **Labels use a small filter language, not Sigma.** `malicious_filter` is an OR of
  clauses; each clause is an AND of conditions `{field, op, values}` with `op` one of
  `equals`, `contains`, `startswith`, `endswith` (case-insensitive, any value matches).
  Writing labels in Sigma would make the label and the rule under test the same
  artefact, so a rule could never disagree with its own ground truth. The filters were
  written by reading each file's events, not by running SigmaHQ rules.
- **Benign events** are every event of a file that the filter does not select. The
  "unrelated benign set" for a dataset is the benign events of all other datasets in the
  same table: they come from different techniques and hosts.

## Consequences

- `forge datasets download` is idempotent and verifiable; a changed upstream file fails
  its checksum instead of silently changing results.
- Labels are reviewable data in one file. Changing a filter changes the stored labels on
  the next `forge datasets load` (the loader compares the label JSON).
- The non-Windows benign sets are small (0 to 9 events per dataset), so "zero matches on
  unrelated benign events" is weak evidence for CloudTrail, Okta and Security rules. M4
  adds dedicated benign corpora.
- No Azure or GCP datasets in M1: splunk/attack_data has none in a format the loader
  reads. The executor already routes `azure/auditlogs` and `azure/signinlogs`.
