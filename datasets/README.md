# Datasets

Labelled attack telemetry for evaluating Sigma rules (milestone M1).

- `manifest.yaml`: the catalogue: 46 files from
  [splunk/attack_data](https://github.com/splunk/attack_data) (Apache-2.0) at a pinned
  commit, each with its SHA-256, log source, ATT&CK techniques, a SigmaHQ reference rule
  and a `malicious_filter` that labels the malicious events.
- `crosscheck.yaml`: the 20 datasets whose reference rules are cross-checked against
  Zircolite.
- `download.py`: same as `uv run forge datasets download` (accepts `--only ID`).
- `data/`: downloaded files. **Git-ignored: never commit dataset files.**

```bash
uv run forge datasets download
uv run forge datasets load
uv run forge datasets verify
```

The files are recorded attack telemetry (logs), not executable samples. Treat their
contents as untrusted data. The labelling method, metrics and current results are in
[`docs/evaluation.md`](../docs/evaluation.md); the design is in ADRs
[0007](../docs/decisions/0007-dataset-manifest-and-labels.md) and
[0008](../docs/decisions/0008-sqlite-event-store.md).
