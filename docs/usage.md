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
Splunk SPL with pySigma, lists the installed models and confirms that `FORGE_MODEL`,
`FORGE_EXTRACT_MODEL` and `FORGE_EMBED_MODEL` are among them (an untagged name such as `nomic-embed-text`
matches `nomic-embed-text:latest`).

```console
$ uv run forge doctor
[ok] pySigma Splunk conversion: Image="*\\powershell.exe" CommandLine="* -enc *"
[ok] Ollama at http://127.0.0.1:11434/: 4 model(s) installed
[ok] generation model 'qwen2.5-coder:7b' is installed
[ok] extraction model 'llama3.1:8b' is installed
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
| `--model TAG` | Chat model; defaults to `FORGE_EXTRACT_MODEL` |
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
| `--model TAG` | Chat model; defaults to `FORGE_EXTRACT_MODEL` |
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

## `forge sigma index`

Embeds the SigmaHQ rules in `FORGE_SIGMA_RULES_DIR` (title, description, log source
and detection block of each active rule) with `FORGE_EMBED_MODEL` and saves the exact
vector index to `FORGE_SIGMA_INDEX`. The generator retrieves its few-shot examples from
it, filtered to the target log source at query time
([ADR 0017](decisions/0017-sigmahq-examples-and-repair-loop.md)). Deprecated and
unsupported rules, duplicate rule IDs and files over 256 KiB are skipped. Run it again
after updating `vendor/sigma` or changing the embedding model; the generator refuses a
stale index. Needs a running Ollama with the embedding model pulled.

```console
$ uv run forge sigma index
[ok] indexed 3163 SigmaHQ rules into .forge-cache/sigma/sigma-index.npz
```

## `forge fields list`

Lists the field dictionaries in `FORGE_FIELD_DICTIONARIES_DIR`: one per Sigma log
source the generator can write rules for ([ADR 0014](decisions/0014-field-dictionaries.md)).
Every field, with its source, is on the
[field dictionary reference](reference/field-dictionaries.md).

```console
$ uv run forge fields list
aws_cloudtrail             aws/cloudtrail               59 fields, 4 sources
azure_signinlogs           azure/signinlogs            109 fields, 2 sources
gcp_audit                  gcp/gcp.audit                57 fields, 3 sources
linux_auditd               linux/auditd                241 fields, 2 sources
okta                       okta/okta                    66 fields, 3 sources
windows_process_creation   windows/process_creation     28 fields, 2 sources
windows_registry_set       windows/registry_set         12 fields, 2 sources
windows_security           windows/security            127 fields, 2 sources
```

## `forge fields reference`

Prints the field dictionary reference page (Markdown) to stdout. The committed page
`docs/reference/field-dictionaries.md` is this output; a unit test fails when the two
differ, so regenerate it after editing a dictionary:

```bash
uv run forge fields reference > docs/reference/field-dictionaries.md
```

## `forge fields suggest`

Helps curate a dictionary: lists the fields that SigmaHQ rules for the dictionary's log
source use (with the number of rules) and, with `--table`, the event store columns of
that table, when they are not in the dictionary. Review each name against the
documentation before adding it; nothing is added automatically. No output means
nothing is missing.

| Argument / option | Effect |
|---|---|
| `NAME` | Dictionary name, e.g. `aws_cloudtrail` |
| `--table TABLE` | Also compare with the columns of this event store table (needs `forge datasets load`) |

```console
$ uv run forge fields suggest windows_security --table windows_security
observed Correlation_ActivityID
observed EventRecordID
observed Execution_ProcessID
...
```

These three are EVTX record metadata the loader keeps as columns; they are left out
of the dictionary on purpose, because a detection should not match on them.

## `forge validate`

Runs the static validator chain on Sigma rule files: `sigma check` (pySigma parsing
and its validators, offline, against the pinned ATT&CK release,
[ADR 0015](decisions/0015-sigma-check-offline.md)), the field dictionary of the rule's
log source, the ATT&CK tag checks and the IOC-only lint. Exits 1 if any rule has an
error; warnings are printed but do not fail. Every finding code is listed on the
[validator reference](reference/validators.md).

| Argument / option | Effect |
|---|---|
| `RULES...` | Rule files (each at most 64 KiB) |
| `--technique ID` | Require this technique tag (with `--tactic`) |
| `--tactic NAME` | Require this tactic tag, ATT&CK short name (with `--technique`) |

The tag checks are deliberately stricter than SigmaHQ's own conventions, because they
judge generated rules: a SigmaHQ rule with a `car.` tag or a tactic that is not one of
its technique's tactics fails them.

```console
$ uv run forge validate vendor/sigma/rules/windows/process_creation/proc_creation_win_whoami_priv_discovery.yml --technique T1033 --tactic discovery
[--] vendor/sigma/rules/windows/process_creation/proc_creation_win_whoami_priv_discovery.yml
     error: tags.tactic-mismatch: Tag attack.privilege-escalation is not a tactic of the tagged techniques (T1033); their tactics are discovery.
```

## `forge generate`

Generates one Sigma rule per TTP in a JSON file written by `forge extract --json`.
For each TTP the model gets the target log source's field dictionary, the
`FORGE_EXAMPLES_K` most similar SigmaHQ rules for that log source and the TTP's
description, and answers with a `RuleDraft` JSON object
([ADR 0016](decisions/0016-rule-draft-schema.md)). The code renders it to YAML, filling
in `id` (UUID4), `date`, `author` (`FORGE_RULE_AUTHOR`) and `status: experimental`,
then runs the validator chain. If any error remains, the errors go back to the model,
up to `FORGE_MAX_REPAIRS` times. Only rules that pass are written, as
`<out>/<technique>_<title>.yml`. TTPs whose suggested log source has no dictionary are
skipped. Exits 1 if any rule failed. Needs `forge attack download`, `forge sigma index`
and a running Ollama.

| Argument / option | Effect |
|---|---|
| `TTPS_FILE` | TTP JSON (one object or a list, at most 1 MiB) |
| `--out DIR` | Output directory; default `generated` |
| `--model TAG` | Chat model; defaults to `FORGE_MODEL` |

```console
$ uv run forge extract report.pdf --json > ttps.json
$ uv run forge generate ttps.json --out rules/
[ok] T1059.001  windows/process_creation   repairs=0 first draft passed
[ok] T1033      windows/process_creation   repairs=1 first draft failed
[skip] T1566.001: no field dictionary for log source {'category': 'email'}
2 of 2 rules passed validation; written to rules
```

## `forge bench generation`

Scores generation against `FORGE_GENERATION_TASKS`: 46 tasks, one per labelled dataset,
each naming the technique, tactic, log source and a hand-written description of
the behaviour. Each dataset's reference SigmaHQ rule is excluded from the retrieved
examples, so the model cannot copy the answer. The protocol and metrics are in
[Evaluation](evaluation.md#rule-generation-m3).

| Option | Effect |
|---|---|
| `--model TAG` | Chat model; defaults to `FORGE_MODEL` |
| `--only ID` | Run only this task (repeatable) |
| `--out PATH` | Result file; defaults to `bench/results/m3-generation-<model>.json` |
| `--rules-out DIR` | Also write each passing rule to this directory |
| `--cached` | Answer only from the LLM cache (a miss is an error) and compare the result with the `--out` file instead of writing it; exit 1 if they differ |

```console
$ uv run forge bench generation --model qwen2.5-coder:7b --rules-out bench/rules/m3
[ok] t1033_whoami_priv_whoami_priv_sysmon               windows/process_creation   first=pass repairs=0 errors=-
...
static pass rate 0.913 (42/46); single-shot 0.652; field hallucination 0.022; mean repairs 0.54; unusable answers 0
M3 acceptance (static pass rate >= 0.85): meets the bar
results written to bench/results/m3-generation-qwen2.5-coder-7b.json
```

The numbers above only show the output format; the measured results are in the
[README](https://github.com/pratikjeware/sigma-forge#results) and
[Evaluation](evaluation.md#rule-generation-m3).

## `forge score`

Scores one rule on the dev and held-out splits of a labelled dataset, with the M4
scorer: TP and FN among the dataset's malicious events, FP among the benign events of
the dataset and of every other dataset in its table, precision, recall, F1, noise
(FP per 10,000 benign events) and the zero-hit flag. The split is by event time
([ADR 0018](decisions/0018-dev-held-out-split-and-dynamic-repair.md)). Exits 1 if the
rule cannot run on the event store.

| Argument / option | Effect |
|---|---|
| `RULE` | Sigma rule file (YAML, at most 1 MiB) |
| `--dataset ID` | The dataset whose labels the rule is scored on (required) |
| `--split dev` / `--split held-out` | Score on this split only (repeatable); default both |

```console
$ uv run forge score vendor/sigma/rules/windows/process_creation/proc_creation_win_whoami_priv_discovery.yml --dataset t1033_whoami_priv_whoami_priv_sysmon
dev: TP 1/1, FP 0/1989, precision 1.000, recall 1.000, F1 1.000, noise/10k 0.000
held-out: TP 1/1, FP 0/2005, precision 1.000, recall 1.000, F1 1.000, noise/10k 0.000
```

## `forge bench reference`

Scores every dataset's SigmaHQ reference rule on both splits: the baseline a generated
rule is compared with. No model is needed. Writes `bench/results/m4-reference.json`.

| Option | Effect |
|---|---|
| `--out PATH` | Result file; defaults to `bench/results/m4-reference.json` |
| `--check` | Compare the result with the `--out` file instead of writing it; exit 1 if they differ |

```console
$ uv run forge bench reference --check
46 reference rules: held-out median F1 1.000, mean 0.919, zero-hit rate 0.043, mean noise/10k 0.98
[ok] reproduced bench/results/m4-reference.json
```

## `forge bench detection`

The M4 benchmark. For each generation task the rule is generated and statically
repaired as in `forge bench generation`, then tested on the **dev** half of its
dataset and sent back with up to five missed and five falsely matched dev events while
dev recall is below `FORGE_MIN_RECALL` or it matches more than
`FORGE_MAX_FALSE_POSITIVES` benign events, at most `FORGE_MAX_DYNAMIC_REPAIRS` times.
If no attempt met the bar, conditions that match no malicious dev event are left out and
the shorter rule is tested as one more attempt
([ADR 0031](decisions/0031-prune-blocking-conditions.md)).
The final rule is the valid attempt with the best dev F1. The single-shot rule, the
static-repair rule and the final rule are then scored on the **held-out** half, which
the loop never sees. Every attempt is recorded in `FORGE_RUNS_DB`.

The first draft and static repairs send the same requests as `forge bench generation`,
so with the same settings they are answered from the cache; only the dynamic repairs
are new calls.

| Option | Effect |
|---|---|
| `--model TAG` | Chat model; defaults to `FORGE_MODEL` |
| `--only ID` | Run only this task (repeatable) |
| `--out PATH` | Result file; defaults to `bench/results/m4-detection-<model>.json` |
| `--rules-out DIR` | Also write each final rule to this directory |
| `--cached` | Answer only from the LLM cache and compare the result with the `--out` file instead of writing it; exit 1 if they differ |

```console
$ uv run forge bench detection --model qwen2.5-coder:7b --rules-out bench/rules/m4
[ok] t1033_whoami_priv_whoami_priv_sysmon               held-out F1 single_shot=1.00 static=1.00 final=1.00 dynamic repairs=0
...
held-out median F1: single_shot 0.667, static 0.800, final 0.857; mean gain over single-shot +0.121 (14 improved, 3 worsened, 29 unchanged); zero-hit rate 0.174; mean noise/10k 1.20
M4 acceptance (repair improves held-out F1 over single-shot): meets it
results written to bench/results/m4-detection-qwen2.5-coder-7b.json
```

The numbers above only show the output format; measured results are in
[Evaluation](evaluation.md#dynamic-testing-and-repair-m4).

## `forge bench ablation`

Sigma-Bench (M6). Runs the experiment grid of `FORGE_EXPERIMENTS`
(`bench/experiments.yaml`): every model with every context variant. Each cell is one
`forge bench detection` run over all generation tasks with the variant's SigmaHQ
examples (`examples_k`) and field list (`show_fields`), and records, besides the M4
held-out scores of the single-shot, static-repair and final rules, the static pass
rate per stage, the field-hallucination rate of first drafts, model calls, generated
tokens and generation seconds per rule
([ADR 0022](decisions/0022-sigma-bench-ablation-grid.md)). Each cell is written to
`FORGE_RESULTS_DIR/m6-<model>-<variant>.json`; every attempt goes to `FORGE_RUNS_DB`.

| Option | Effect |
|---|---|
| `--model TAG` | Only this model of the file (repeatable) |
| `--variant ID` | Only this variant of the file (repeatable) |
| `--only ID` | Only this task (repeatable); use with `--out-dir`, so a partial run does not replace committed results |
| `--out-dir DIR` | Where the cell files go; defaults to `FORGE_RESULTS_DIR` |
| `--cached` | Answer only from the LLM cache and compare each cell with its file instead of writing it; exit 1 if any differs |

```console
$ uv run forge bench ablation --model llama3.1:8b --variant no-rag
[ok] llama3.1:8b no-rag t1033_whoami_priv_whoami_priv_sysmon             held-out F1 1.00 / 1.00 / 1.00
...
llama3.1:8b no-rag: static pass 0.870, field hallucination 0.304, held-out mean F1 0.512
results written to bench/results/m6-llama3.1-8b-no-rag.json
```

The numbers above only show the output format.

## `forge bench report`

Builds the Sigma-Bench summary from the cell files of every model and variant of
`FORGE_EXPERIMENTS` (all must exist, run with the variants the file describes and over
the same tasks), adding each model's M2 extraction F1 and the M4 reference baseline when
their result files exist. Writes `m6-summary.json`, `m6-results.md`,
`m6-f1-by-stage.svg` and `m6-static-validity.svg` to `FORGE_RESULTS_DIR`, and the table
into the README between the `sigma-bench` markers.

| Option | Effect |
|---|---|
| `--readme PATH` | README that holds the markers; default `README.md` |
| `--check` | Compare with the existing files instead of writing; exit 1 if any is out of date |

```console
$ uv run forge bench report --check
[ok] the summary, table, charts and README.md match the results
```

## `forge bench --cached`

Reproduces Sigma-Bench: reruns every cell of `FORGE_EXPERIMENTS` from cached model
answers only (as `forge bench ablation --cached`), then checks the summary, table,
charts and README block (as `forge bench report --check`). Exits 1 on any difference
or cache miss. `forge bench` without `--cached` or a subcommand prints help; `--cached`
before a subcommand is a usage error (exit 2).

## `forge bench prompts`

The gate for the promptfoo prompt suite ([ADR 0023](decisions/0023-promptfoo-prompt-regression-suite.md)).
`scripts/prompt_suite.sh` runs the suite (`bench/promptfoo/`) against local models,
one per stage as the suite's provider `config.models` names them, and records the run
as the new baseline unless a case that passed before now fails; CI checks that no
prompt changed since.

| Option | Effect |
|---|---|
| `--record PATH` | Read a promptfoo output file (`promptfoo eval --output`) that covers every case of the suite, with one model per stage and no errors; exit 1 if a case that passed in `bench/promptfoo/baseline.json` now fails, otherwise rewrite that baseline with the models, the passing cases, the known failures with their reasons and a SHA-256 of every prompt file and of the suite |
| `--check` | Exit 1 if a prompt file or the suite changed since the recorded run (CI runs this) |

```console
$ scripts/prompt_suite.sh
...
[ok] baseline recorded with behaviours=llama3.1:8b, generation=qwen2.5-coder:7b, mapping=llama3.1:8b: 8 passing, 2 known failures
[--] behaviours - Windows discovery and recovery inhibition: not covered: whoami; 1 quote(s) not in the excerpt
...
$ uv run forge bench prompts --check
[ok] prompts unchanged since the recorded run with behaviours=llama3.1:8b, generation=qwen2.5-coder:7b, mapping=llama3.1:8b (8 passing, 2 known failures)
```

## `forge convert`

Converts Sigma rules to Splunk SPL, Elastic Lucene, Elastic ES|QL and Microsoft KQL.
The processing pipeline follows each rule's log source
([ADR 0020](decisions/0020-kql-sidecar-and-conversion-pipelines.md)): Windows rules get
`splunk_windows`, `ecs_windows` (ECS, Winlogbeat 7+) and, for KQL, `microsoft_xdr`
(categories such as `process_creation`) or `azure_monitor` (`windows/security`). Other
log sources keep their own field names for SPL, Lucene and ES|QL and have no KQL
pipeline (reported as `unsupported`). KQL runs in the isolated `toolchains/kusto`
environment; set it up once with `uv sync --project toolchains/kusto --locked`, or
leave KQL out with `--target`. ES|QL string matches compare lower-cased
values, because Sigma matches are case-insensitive; a `|cased` match is exact. Exits 1 if any conversion failed (the backend rejected
the rule or the language lacks a feature it uses).

| Argument / option | Effect |
|---|---|
| `RULES...` | Sigma rule files (YAML, at most 1 MiB each) |
| `--target splunk\|lucene\|esql\|kql` | Convert to this language only (repeatable); default all four |

```console
$ uv run forge convert vendor/sigma/rules/windows/process_creation/proc_creation_win_whoami_priv_discovery.yml --target splunk --target kql
== vendor/sigma/rules/windows/process_creation/proc_creation_win_whoami_priv_discovery.yml
[ok] Splunk SPL (pipeline splunk_windows; Windows Event Log source conditions added (pySigma splunk_windows))
    (Image="*\\whoami.exe" OR OriginalFileName="whoami.exe") (CommandLine IN ("* /priv*", "* -priv*"))
[ok] Microsoft KQL (pipeline microsoft_xdr; Microsoft Defender XDR advanced hunting tables (microsoft_xdr))
    DeviceProcessEvents
    | where (FolderPath endswith "\\whoami.exe" or ProcessVersionInfoOriginalFileName =~ "whoami.exe") and (ProcessCommandLine contains " /priv" or ProcessCommandLine contains " -priv")
```

## `forge run`

The whole pipeline for one report (M5): extract the TTPs (as `forge extract`), generate
one rule per TTP whose suggested log source maps to a field dictionary (as `forge generate`;
exactly, with the platform as product, through an alias such as `process` →
`process_creation`, or as the product's only dictionary, [ADR 0027](decisions/0027-map-suggested-log-sources.md)), and,
when a labelled dataset in that log source's table records the behaviour the TTP names,
repair it on the dev split and score it on the held-out split (as
`forge bench detection`). Each valid rule is then converted (as `forge convert`) and
written with its test events and report
([ADR 0021](decisions/0021-output-layout-and-pull-request-workflow.md)):

```text
<out>/rules/<tactic>/<title_slug>.yml    the rule (never overwrites an existing file)
<out>/tests/<id>/positive.json           ≤ 5 malicious dataset events the rule matches
<out>/tests/<id>/negative.json           ≤ 5 benign events it does not match
<out>/reports/<id>.md                    evidence quote, scores, validation, conversions
<out>/reports/run-<time>-<source>.md     the run summary with the score table
```

With `--pr`, the files are committed on a new branch `forge/<source>-<time>` of the git
repository that holds `--out`, pushed to `origin` and opened as a pull request with the
GitHub CLI (`gh pr create`) against the repository's default branch, with the run
summary as its body. Its checks (git and gh installed, `--out` inside a work tree,
nothing staged, `gh auth status`) run before any model call. The work tree is left on
the new branch. Needs Ollama, `forge attack index`, `forge sigma index` and
`forge datasets load`; every attempt is recorded in `FORGE_RUNS_DB`. Exits 1 if no
rule passed validation.

| Argument / option | Effect |
|---|---|
| `SOURCE` | Report URL (http/https) or local file (HTML, PDF, Markdown, text) |
| `--out DIR` | Output directory; default `detections` |
| `--model TAG` | Chat model for rule generation; defaults to `FORGE_MODEL`. Extraction uses `FORGE_EXTRACT_MODEL` |
| `--target ...` | Conversion targets, as for `forge convert`; default all four |
| `--pr` | Commit, push and open a pull request with `gh` |

```console
$ cd ~/src/my-detections && uv --project ~/src/sigma-forge run forge run https://web.archive.org/web/20261027063318id_/https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-136a --out detections --pr
7 TTP(s) extracted from https://web.archive.org/web/20261027063318id_/https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-136a
[ok] T1033      windows/process_creation   held-out F1 1.000; 4/4 conversions
[ok] T1059.001  windows/process_creation   not tested; 4/4 conversions
[--] T1566.001  no field dictionary for log source {'product': 'm365'}
...
5 rule(s) written to detections; summary detections/reports/run-20261220T090000Z-aa23-136a.md
[ok] pull request: https://github.com/you/my-detections/pull/1
```

The lines above only show the output format. A run's held-out scores are not
benchmark numbers: unlike `forge bench detection`, `forge run` lets the model see the
dataset's SigmaHQ reference rule as an example.

## `forge ui`

Serves the web UI (M7, [ADR 0025](decisions/0025-streamlit-web-ui.md)) at
`http://127.0.0.1:<port>` until you press Ctrl+C. It listens on the loopback address
only; the address is not an option, because the app can call the model, write files
and open pull requests with your `gh` sign-in and has no sign-in of its own. Needs the
`ui` extra (installed by `uv sync` with the dev group, or `uv sync --extra ui`) and the
same setup as `forge run`. Exits 2 when Streamlit is not installed and 1 when it
exits with an error.

| Option | Effect |
|---|---|
| `--port N` | Port on 127.0.0.1, 1024 to 65535; default 8501 |

```console
$ uv run forge ui
Sigma Forge UI on http://127.0.0.1:8501 (Ctrl+C to stop)
```

The sidebar switches between two pages:

- **New run.** Enter a report URL or a local path, the generation model (default `FORGE_MODEL`; extraction uses `FORGE_EXTRACT_MODEL`),
  the query languages and the output directory, then press **Run**. The steps appear
  live, the same lines `forge run` prints: the number of TTPs extracted, then one line
  per TTP. Each TTP then has a panel with its evidence quote, its dev and held-out
  scores and four tabs: **Rule** (the final YAML), **Iterations** (every attempt with
  its validation findings, its dev score and a unified diff against the previous
  attempt), **Conversions** (each query language, its pipeline and the query) and
  **Test events** (the positive and negative fixtures). **Write files to the output
  directory** writes exactly what `forge run --out` writes; then **Download the files
  (zip)** gives the same files as an archive and **Open a pull request** runs the
  `forge run --pr` workflow on the repository holding the output directory and shows
  the pull request URL (or the reason it could not be opened).
- **Past runs.** Pick any run recorded in `FORGE_RUNS_DB` (`forge run`, the UI itself,
  `forge bench detection` and `forge bench ablation`) and one of its tasks to see the
  held-out scores per stage and every attempt with its diff. The database is opened
  read-only.

Text from reports and models is shown as plain text or code, never rendered as
Markdown, so a report cannot make the page load remote images or links.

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
scripts/toolchain_smoke.sh      # converts a pinned sample of SigmaHQ rules, then runs forge convert
```
