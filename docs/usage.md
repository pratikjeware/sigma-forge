# Usage

All commands accept `--help`. Results go to stdout; diagnostics go to stderr through
logging (set `FORGE_LOG_FORMAT=json` for machine-readable logs).

| Exit code | Meaning |
|---|---|
| 0 | Success |
| 1 | A check failed (toolchain, Ollama, schema validation, dataset download/load, rule execution) |
| 2 | Invalid usage or configuration |

## `forge version`

Print the installed version.

```console
$ uv run forge version
0.2.0
```

## `forge doctor`

Check the Sigma toolchain and the Ollama server: converts a built-in Sigma rule to
Splunk SPL with pySigma, lists the installed models and confirms that `FORGE_MODEL`
and `FORGE_EMBED_MODEL` are among them (an untagged name such as `nomic-embed-text`
matches `nomic-embed-text:latest`).

```console
$ uv run forge doctor
[ok] pySigma Splunk conversion: Image="*\\powershell.exe" CommandLine="* -enc *"
[ok] Ollama at http://127.0.0.1:11434/: 4 model(s) installed
[ok] generation model 'qwen2.5:7b-instruct' is installed
[ok] embedding model 'nomic-embed-text' is installed
```

When Ollama is not running:

```console
$ uv run forge doctor
[ok] pySigma Splunk conversion: Image="*\\powershell.exe" CommandLine="* -enc *"
error: Cannot reach Ollama at http://127.0.0.1:11434/: [Errno 111] Connection refused. Is `ollama serve` running?
```

## `forge llm check`

Prove that a model returns JSON that matches a schema and measure its generation
throughput. The prompt asks for the ATT&CK technique behind a one-sentence behaviour;
the answer must validate against this schema:

| Field | Type | Constraint |
|---|---|---|
| `technique_id` | string | `T1234` or `T1234.001` |
| `tactic` | string | 1–64 characters |
| `confidence` | number | 0.0–1.0 |

| Option | Default | Effect |
|---|---|---|
| `--model TEXT` | `FORGE_MODEL` | Model tag to test |
| `--runs INTEGER` | 3 | Repetitions (1–20) averaged for tokens/sec |
| `--cached / --no-cached` | `--no-cached` | Allow answers from the response cache (timings are then not measured) |

```console
$ uv run forge llm check --model qwen2.5:7b-instruct --runs 3
[ok] qwen2.5:7b-instruct returned schema-valid JSON in 3 run(s): {"technique_id":"T1059.001","tactic":"execution","confidence":0.9}
tokens/sec (mean): <your machine's number>
```

Tokens/sec is `eval_count / eval_duration × 10⁹` as reported by Ollama, averaged over
runs that were not served from the cache.

## `forge datasets download`

Fetch every dataset in `datasets/manifest.yaml` (or only those named with `--only`,
repeatable) into `FORGE_DATASETS_DIR`. Each file is streamed to a temporary file,
capped at its declared size, checked against its SHA-256 and only then moved into
place. Files already present with the right checksum are skipped, so re-running is
cheap. A wrapper with the same options exists at `datasets/download.py`.

| Option | Default | Effect |
|---|---|---|
| `--only ID` | all datasets | Restrict to this dataset id (repeatable) |

```console
$ uv run forge datasets download --only t1033_whoami_priv_whoami_priv_sysmon
[ok] t1033_whoami_priv_whoami_priv_sysmon: downloaded
1 dataset(s) ready in datasets/data
```

A second run prints `present` instead of `downloaded`. A checksum mismatch, an
unknown id or a network error stops with exit code 1 and leaves no partial file.

## `forge datasets load`

Parse downloaded files into the SQLite event store (`FORGE_EVENTS_DB`): one table per
log source, one row per event, each event labelled malicious or benign by the
dataset's `malicious_filter`. Datasets already loaded with the same checksum and labels
are skipped; changed ones are replaced in one transaction.

```console
$ uv run forge datasets load --only t1033_whoami_priv_whoami_priv_sysmon
[ok] t1033_whoami_priv_whoami_priv_sysmon: 2 events, 2 malicious -> windows_sysmon (loaded)
```

## `forge datasets verify`

Score each dataset's `reference_rule` (a SigmaHQ rule under `FORGE_SIGMA_RULES_DIR`)
against the labels. A line is `[ok]` when recall reaches `--min-recall` and the rule
matches no benign event of any other dataset in the same table (the unrelated benign
set). It reports and exits 0 even when some rules fall short; errors (missing rule
file, dataset not loaded) exit 1. See [Evaluation](evaluation.md) for the definitions
and the current results.

| Option | Default | Effect |
|---|---|---|
| `--only ID` | all datasets | Restrict to this dataset id (repeatable) |
| `--min-recall FLOAT` | 0.9 | Recall a reference rule must reach (0.0–1.0) |

```console
$ uv run forge datasets verify
[ok] t1003_001_atomic_red_team_createdump_windows_sysmon: recall 1.00 (5/5), fp in file 0, benign matches elsewhere 0/3994  [windows/process_creation/proc_creation_win_createdump_lolbin_execution.yml]
[ok] t1033_whoami_priv_whoami_priv_sysmon: recall 1.00 (2/2), fp in file 0, benign matches elsewhere 0/3994  [windows/process_creation/proc_creation_win_whoami_priv_discovery.yml]
...
38/46 reference rules reach recall >= 0.9 with zero matches on unrelated benign events
```

## `forge execute`

Run any Sigma rule file against the loaded datasets. Without `--dataset` it prints
the number of matching events per dataset; with `--dataset` it scores the rule
against that dataset's labels, in the same format as `verify`.

Supported log sources: Windows Sysmon (including generic categories such as
`process_creation`, mapped by pySigma's Sysmon pipeline), Windows Security, AWS
CloudTrail, Azure audit and sign-in logs, and Okta. Other log sources, keyword-only
rules and correlation rules stop with exit code 1 and an explanation.

| Argument / option | Effect |
|---|---|
| `RULE` | Sigma rule file (YAML, at most 1 MiB) |
| `--dataset ID` | Score against this dataset's labels |

```console
$ uv run forge execute vendor/sigma/rules/windows/process_creation/proc_creation_win_whoami_priv_discovery.yml
Security Privileges Enumeration Via Whoami.EXE: 2 match(es) in windows_sysmon
  t1033_whoami_priv_whoami_priv_sysmon: 2

$ uv run forge execute vendor/sigma/rules/windows/process_creation/proc_creation_win_whoami_priv_discovery.yml --dataset t1033_whoami_priv_whoami_priv_sysmon
[ok] t1033_whoami_priv_whoami_priv_sysmon: recall 1.00 (2/2), fp in file 0, benign matches elsewhere 0/3994
```

## Executor cross-check (developer script)

`scripts/zircolite_crosscheck.py` runs the 20 pairs in `datasets/crosscheck.yaml`
through both the executor and Zircolite and exits 1 on any disagreement. Setup and
rationale: [ADR 0009](decisions/0009-zircolite-cross-check.md) and
[Evaluation](evaluation.md#reproducing-the-m1-numbers).

```console
$ uv run python scripts/zircolite_crosscheck.py
[ok] t1003_001_atomic_red_team_createdump_windows_sysmon: forge 5, zircolite 5  [windows/process_creation/proc_creation_win_createdump_lolbin_execution.yml]
...
20/20 rules agree
```

## Sigma toolchain directly

`sigma-cli` is installed in the project environment:

```bash
uv run sigma list targets
uv run sigma convert -t splunk -p splunk_windows path/to/rule.yml
uv run sigma convert -t lucene -p ecs_windows path/to/rule.yml
uv run sigma convert -t sqlite --without-pipeline path/to/rule.yml
scripts/toolchain_smoke.sh      # converts a pinned sample of SigmaHQ rules
```
