# Evaluation

Sigma-Bench arrives in M6. This page defines the metrics, describes the labelled
datasets (M1) and the TTP-extraction gold set (M2), and records how to reproduce every
number quoted in the README and the milestone reports.

## Datasets (M1)

| | |
|---|---|
| Catalogue | [`datasets/manifest.yaml`](https://github.com/pratikjeware/sigma-forge/blob/main/datasets/manifest.yaml), 46 files |
| Source | [splunk/attack_data](https://github.com/splunk/attack_data) at commit `282ddc739c551822584515f10fc7849d1f736bba` |
| Licence | Apache-2.0 (the manifest rejects any other licence) |
| Storage | Downloaded to `datasets/data/` (git-ignored), checksummed with SHA-256 from the upstream Git LFS pointers |
| Decision record | [ADR 0007](decisions/0007-dataset-manifest-and-labels.md) |

| Log source (table) | Datasets | Events | Labelled malicious |
|---|---|---|---|
| Windows Sysmon (`windows_sysmon`) | 31 | 4,300 | 306 |
| Windows Security (`windows_security`) | 7 | 23 | 19 |
| AWS CloudTrail (`aws_cloudtrail`) | 4 | 88 | 79 |
| Okta (`okta_okta`) | 4 | 14 | 10 |
| **Total** | **46** | **4,425** | **414** |

### Labelling method

1. Candidate files were chosen from the pinned splunk/attack_data tree for the four log
   sources, keeping only files the loader parses and that have a SigmaHQ rule for the
   same behaviour.
2. For each file the events were read and a `malicious_filter` was written by hand:
   an OR of clauses, each an AND of case-insensitive `equals` / `contains` /
   `startswith` / `endswith` conditions on event fields. It selects the events that
   carry out the technique (for example the `createdump.exe` process creation), not
   the noise around it.
3. Every other event in the file is **benign background**.
4. The filter language is deliberately not Sigma, so a SigmaHQ rule can disagree with
   the labels. Labels were never derived by running the rule under test.
5. The **unrelated benign set** for a dataset is the benign events of every other
   dataset in the same table: different techniques, often different hosts.

Known limitations: the CloudTrail, Okta and Security benign sets are small (0 to 9
events per dataset), so zero benign matches there is weak evidence. Several Sysmon
files contain the technique more than once with variations, which is why some
reference rules miss events (see below).

## M1 acceptance check

The M1 criterion is: a known-good SigmaHQ rule run against its matching dataset reaches
recall ≥ 0.9 with zero matches on the unrelated benign set. Each dataset names one
`reference_rule` from SigmaHQ (pinned at commit `9688134317a2`, the one
`scripts/toolchain_smoke.sh` checks out), and `forge datasets verify` scores it:

- **recall** = matched malicious events / malicious events in the dataset;
- **fp in file** = matched benign events of the same dataset;
- **benign matches elsewhere** = matched events in the unrelated benign set.

Result on 2026-12-07: **38 of 46** reference rules reach recall ≥ 0.9 with zero
benign matches elsewhere. All 46 have zero benign matches elsewhere; the 8 others fall
short on recall because the rule does not cover every variant recorded in the file:

| Dataset | Recall | Why the reference rule misses events (checked event by event) |
|---|---|---|
| `t1055_001_rasautou_windows_sysmon` | 0.83 (5/6) | One run writes the `-d` flag with an en dash (`–d`), which the rule's `-d` does not match |
| `t1059_001_soaphound_sysmon_soaphound` | 0.80 (12/15) | Three runs use only `--user/--password/--domain` (and `--buildcache`), outside the rule's selections |
| `t1218_013_atomic_red_team_windows_sysmon` | 0.33 (1/3) | Two runs use `/HMODULE=`, which the rule (keyed on `/INJECTRUNNING`) does not cover |
| `t1490_atomic_red_team_windows_sysmon` | 0.29 (2/7) | The rule covers `bcdedit` only; the file also uses `vssadmin`, `wmic`, `wbadmin` and PowerShell to delete backups |
| `t1556_disable_lsa_protection_new_lsa_reg_deletion_modificati` | 0.50 (12/24) | The rule detects Credential Guard (`LsaCfgFlags`); half the events disable LSA protection through `RunAsPPL` |
| `t1558_003_atomic_red_team_windows_sysmon_setspn` | 0.89 (16/18) | Two runs are a bare `setspn -q`, without the SPN argument the rule expects |
| `t1562_002_auditpol_tampering_auditpol_tampering_sysmon` | 0.70 (7/10) | `/set /user ... /exclude`, `/set /sd:` and `/logon:none` are not in the rule's list |
| `t1098_dsrm_account_windows_security_xml` | 0.50 (1/2) | The rule matches event 4794; the second malicious event is a 4657 registry change |

These are genuine coverage gaps in the reference rules, not executor errors: Zircolite
returns the same counts for the four of them that are in the cross-check set. They are useful
targets for the repair loop in M4.

## Executor cross-check (M1)

`scripts/zircolite_crosscheck.py` runs the 20 dataset and rule pairs listed in
`datasets/crosscheck.yaml` (12 Sysmon, 4 Security, 2 CloudTrail, 2 Okta) through both
the Sigma Forge executor and Zircolite v4.10.2 and compares match counts. Result on
2026-12-07: **20/20 agree** ([ADR 0009](decisions/0009-zircolite-cross-check.md)). CI
repeats it on every push (`executor-crosscheck` job).

## Reproducing the M1 numbers

```bash
uv sync
scripts/toolchain_smoke.sh                 # pinned SigmaHQ checkout in vendor/sigma
uv run forge datasets download             # 46 files, about 6.6 MB, checksummed
uv run forge datasets load                 # SQLite store at .forge-cache/events.sqlite
uv run forge datasets verify               # the M1 acceptance table
git clone https://github.com/wagga40/Zircolite.git vendor/zircolite
git -C vendor/zircolite checkout c392a005c786950f7b1d4b2dffa396820c5df4c1   # v4.10.2
uv sync --project vendor/zircolite
uv run python scripts/zircolite_crosscheck.py   # 20/20 rules agree
```

## TTP extraction (M2)

### Gold set

| | |
|---|---|
| File | [`bench/gold/ttps.yaml`](https://github.com/pratikjeware/sigma-forge/blob/main/bench/gold/ttps.yaml) |
| Reports | 15 CISA joint cybersecurity advisories, 2022–2025 (12 HTML pages, 3 PDFs) |
| Labels | The technique IDs in each advisory's own ATT&CK tables, transcribed as published (458 in total) |
| Labelling method | Report authors' mappings, approved as labels by the maintainer on 2026-12-19 instead of new hand labels |
| Inputs | Internet Archive `id_` snapshots (original bytes), each pinned by SHA-256 and verified on every read |
| Split | 5 `dev` reports for tuning, 10 `test` reports held out |
| ATT&CK release | Enterprise 19.2 |
| Decision record | [ADR 0013](decisions/0013-two-step-ttp-extraction.md) |

The advisories are US government works published for reuse; only their URLs, hashes and
technique IDs are committed, and the text is fetched at evaluation time.

### Protocol

1. Fetch the snapshot and check its SHA-256; convert it to text (trafilatura or
   pypdfium2).
2. **Remove the answer key**: drop indicator, defender-guidance and boilerplate
   sections (as `forge extract` does), drop the advisory's ATT&CK tables, and redact every
   remaining technique or tactic ID (inline citations such as `[T1059.001]`).
3. Chunk (600 estimated tokens, 60 overlap) and run the extractor at temperature 0.
4. **Normalise the labels** with the same ATT&CK release: revoked IDs become their
   replacements; non-Enterprise IDs (for example Mobile `T1451`), deprecated techniques
   and techniques whose only tactics are Reconnaissance or Resource Development are
   excluded, and the result file lists each exclusion with its reason.
5. Compare the set of extracted IDs with the set of gold IDs per report:
   - **technique level** (acceptance metric): sub-techniques compared as their parent;
   - **exact level**: IDs compared as written.
6. Report micro-averaged precision, recall and F1 (counts summed over reports) and the
   macro F1 (mean of per-report F1), for all reports and per split.

Known limitation: authors tabulate what they chose to, so some extracted techniques
that the text clearly describes count as false positives (for example Mimikatz
credential dumping and `vssadmin` shadow-copy deletion in `aa23-061a`, absent from its
table). Precision is a lower bound.

### Results

Model and threshold were chosen on the dev split (llama3.1:8b, confidence ≥ 0.85) before
the test reports were run. Technique-level micro scores:

| Model | Split | Reports | Precision | Recall | F1 | Macro F1 | Exact-ID F1 |
|---|---|---|---|---|---|---|---|
| llama3.1:8b | test | 10 | 0.658 | 0.609 | **0.632** | 0.602 | 0.529 |
| llama3.1:8b | dev | 5 | 0.598 | 0.584 | 0.591 | 0.577 | 0.457 |
| llama3.1:8b | all | 15 | 0.643 | 0.603 | 0.622 | 0.594 | 0.512 |

Per-report numbers and the dev-split model comparison are in the
[M2 report](milestones/M2.md#results).

### Reproducing the M2 numbers

```bash
uv run forge attack download && uv run forge attack index
FORGE_MIN_CONFIDENCE=0.85 uv run forge bench extraction --model llama3.1:8b
# later, from the LLM cache only (no Ollama calls), checked against bench/results/:
FORGE_MIN_CONFIDENCE=0.85 uv run forge bench extraction --model llama3.1:8b --cached
```

A full run takes several hours on a 16 GB Apple M5. The settings that shape a result
(model, threshold, chunking, candidates, seed, `num_ctx`, `think`) are recorded in the
result file itself.

## Rule generation (M3)

### Tasks

| | |
|---|---|
| File | [`bench/generation/tasks.yaml`](https://github.com/pratikjeware/sigma-forge/blob/main/bench/generation/tasks.yaml) |
| Tasks | 46, one per labelled dataset (same id), so M4 can score each rule on its dataset |
| Log sources | Windows process creation 28, Windows Security 7, Windows registry set 3, AWS CloudTrail 4, Okta 4 |
| Content | Current ATT&CK 19.2 technique and tactic, target log source, a one- or two-sentence behaviour statement, observables |
| Labelling method | Statements drafted from each upstream dataset's name and documentation (what was run, with which tool), with an AI coding assistant, for maintainer review. They never quote the dataset labels or the reference rule |
| Leak guard | Each dataset's SigmaHQ reference rule is excluded from the retrieved examples for its task |
| Decision record | [ADR 0017](decisions/0017-sigmahq-examples-and-repair-loop.md) |

Azure sign-in, GCP audit and Linux auditd have dictionaries but no labelled datasets yet,
so no tasks.

### Protocol

1. Retrieve `FORGE_EXAMPLES_K` (3) SigmaHQ rules with the task's log source, ranked by
   similarity to the task statement, excluding the reference rule.
2. Ask the model (temperature 0, fixed seed) for a `RuleDraft`; render it to YAML.
3. Run the validator chain ([reference](reference/validators.md)). If any error remains,
   send the errors back and ask for a corrected draft, at most `FORGE_MAX_REPAIRS` (3)
   times.
4. A task passes when its final rule has no error. Warnings do not count.

### Metrics

- **Static pass rate** (acceptance metric, bar 0.85): share of tasks whose final rule
  passes. **Single-shot pass rate**: the same for the first draft, so the repair gain is
  the difference.
- **Field hallucination rate**: share of tasks whose first draft uses at least one field
  outside the log source's dictionary (`fields.unknown`).
- **Mean repairs**, **unusable answers** (model output not matching the schema, or a
  generation Ollama aborted) and the count of each error code, first and final.

The tag checks require the task's technique and tactic, so a rule that detects the
behaviour but is tagged with another technique fails. Static validation says the rule
is well formed and uses real fields; whether it fires on the attack data is M4's
dynamic score.

### Results

The run needs a local model and the SigmaHQ index, so it is made on the maintainer's
machine. Until its result file is committed under `bench/results/`, M3's acceptance is
pending; see the [M3 report](milestones/M3.md).

### Reproducing the M3 numbers

```bash
scripts/toolchain_smoke.sh                       # vendor/sigma at the pinned commit
uv run forge attack download
ollama pull nomic-embed-text && uv run forge sigma index
uv run forge bench generation --model qwen2.5:7b-instruct
# later, from the LLM cache only, checked against bench/results/:
uv run forge bench generation --model qwen2.5:7b-instruct --cached
```

The settings that shape the result (model, embedding model, ATT&CK release, a SHA-256 of
the SigmaHQ corpus, examples, repairs, temperature, seed, `num_ctx`, `think`) are
recorded in the result file.

## Metrics

| Metric | Definition |
|---|---|
| Extraction F1 | Micro-averaged F1 of extracted against gold technique IDs at technique level (sub-techniques as their parent), over the gold set; exact-ID F1 and macro F1 reported alongside (M2) |
| Static pass rate | Share of rules with no error from the validator chain (`sigma check`, field dictionary, ATT&CK tags) after repair; single-shot rate reported alongside (M3) |
| Field hallucination rate | Share of rules whose first draft (before repair) references at least one field not in the logsource's dictionary (M3) |
| Dynamic precision / recall | Event-level, measured on the held-out split only |
| Zero-hit rate | Share of rules with 0 true positives on matching attack data |
| Noise score | False positives per 10,000 benign events |
| Repair gain | ΔF1 between the final rule and the single-shot rule |
| Cost | Wall-clock seconds and tokens per rule |

## Reproducibility rules

- Evaluation LLM calls use temperature 0 and a fixed seed (`FORGE_SEED`).
- Responses are cached by (model, request hash); `forge bench extraction --cached` (M2)
  and `forge bench generation --cached` (M3) answer only from the cache and must reproduce the committed `bench/results/` file
  exactly (the full `forge bench --cached` arrives with M6).
- The held-out split is never shown to the repair loop, and a test asserts it (M4).

## M0 measurements

M0 records local model throughput with `forge llm check`. Those numbers depend on the
machine and are kept in the [M0 report](milestones/M0.md), not presented as benchmark
results.
