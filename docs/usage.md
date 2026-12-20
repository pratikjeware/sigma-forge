# Usage

All commands accept `--help`. Results go to stdout; diagnostics go to stderr through
logging (set `FORGE_LOG_FORMAT=json` for machine-readable logs).

| Exit code | Meaning |
|---|---|
| 0 | Success |
| 1 | A check failed (toolchain, Ollama, schema validation, dataset download/load, rule execution, report ingestion, ATT&CK data, a `--cached` benchmark that does not reproduce) |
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

## `forge attack download`

Downloads the pinned ATT&CK Enterprise 19.2 STIX bundle to `FORGE_ATTACK_BUNDLE` and
verifies its size and SHA-256 ([ADR 0011](decisions/0011-attack-stix-data.md)). A file
already present with the right checksum is kept.

```console
$ uv run forge attack download
[ok] ATT&CK 19.2 downloaded at .forge-cache/attack/enterprise-attack-19.2.json: 697 active techniques, 15 tactics
```

## `forge attack index`

Embeds every active technique (name, tactics, platforms, description, detection
analytics and log sources) with `FORGE_EMBED_MODEL` and saves the exact vector index
to `FORGE_ATTACK_INDEX` ([ADR 0012](decisions/0012-vector-index-and-chunking.md)). Run
it again after changing the embedding model, its prefixes or the ATT&CK release; the
extractor refuses a stale index.

```console
$ uv run forge attack index
[ok] indexed 697 techniques into .forge-cache/attack/attack-index.npz
```

## `forge extract`

Extracts validated ATT&CK TTPs from one report: a URL (`http`/`https`) or a local
HTML, PDF, Markdown or text file. Indicator lists, defender guidance and boilerplate
sections are skipped, the rest is cut into chunks, and each chunk goes through the
two-step extractor ([ADR 0013](decisions/0013-two-step-ttp-extraction.md)). Needs
`forge attack download`, `forge attack index` and a running Ollama.

| Argument / option | Effect |
|---|---|
| `SOURCE` | Report URL or file path (at most `FORGE_INGEST_MAX_BYTES`, PDFs at most `FORGE_INGEST_MAX_PDF_PAGES` pages) |
| `--model TAG` | Chat model; defaults to `FORGE_MODEL` |
| `--json` | Print the TTPs as JSON (the `TTP` model plus `chunks` and `replaced_ids`) |

Each line shows the technique, the tactic chosen for it, its name, the model's
confidence and the chunks it was found in. The summary counts behaviours and the
answers rejected by the validators (quote not grounded in the chunk, technique not
among the candidates, unknown, deprecated or pre-compromise technique, wrong tactic),
including model answers that were unusable (not matching the schema, or a generation
Ollama aborted because the model kept repeating itself).

```console
$ uv run forge extract report.pdf
T1078      initial-access       Valid Accounts  (confidence 0.90, chunks [0, 3])
T1059.001  execution            PowerShell  (confidence 0.95, chunks [2])
...
14 TTPs from 31 behaviours in 9 chunks; 6 rejected by validation (0 unusable model answers)
```

Report text is untrusted input: it is only ever placed inside a delimited block of the
prompt, and the model's answers are validated before they are shown (see the
[threat model](threat-model.md)).

## `forge bench extraction`

Scores extraction against the gold set `FORGE_GOLD_TTPS` (15 CISA advisories with
the authors' ATT&CK mappings). For each report it downloads the pinned Internet Archive
snapshot (verified by SHA-256, cached in `FORGE_REPORTS_CACHE_DIR`), removes the answer
key (the ATT&CK tables and every technique ID in the text), extracts, and compares at
technique level and exact-ID level. The protocol is in [Evaluation](evaluation.md#ttp-extraction-m2).

| Option | Effect |
|---|---|
| `--model TAG` | Chat model; defaults to `FORGE_MODEL` |
| `--only ID` | Evaluate only this report (repeatable) |
| `--split dev\|test` | Evaluate only one split |
| `--out PATH` | Result file; defaults to `bench/results/m2-extraction-<model>.json` |
| `--cached` | Answer only from the LLM cache (a miss is an error, Ollama is never called) and compare the result with the `--out` file instead of writing it; exit 1 if they differ |

```console
$ FORGE_MIN_CONFIDENCE=0.85 uv run forge bench extraction --model llama3.1:8b
aa23-320a  test chunks=8   P=0.68 R=0.46 F1=0.55 (gold 33, predicted 22)
...
all   reports=15  technique P=0.643 R=0.603 F1=0.622 (macro 0.594) | exact F1=0.512 (macro 0.488)
dev   reports=5   technique P=0.598 R=0.584 F1=0.591 (macro 0.577) | exact F1=0.457 (macro 0.446)
test  reports=10  technique P=0.658 R=0.609 F1=0.632 (macro 0.602) | exact F1=0.529 (macro 0.509)
results written to bench/results/m2-extraction-llama3.1-8b.json

$ FORGE_MIN_CONFIDENCE=0.85 uv run forge bench extraction --model llama3.1:8b --cached
...
[ok] reproduced bench/results/m2-extraction-llama3.1-8b.json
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
