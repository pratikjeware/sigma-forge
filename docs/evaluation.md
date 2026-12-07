# Evaluation

No benchmark numbers exist yet: Sigma-Bench arrives in M6. This page defines the
metrics, describes the labelled datasets (M1) and records how to reproduce every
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

## Metrics

| Metric | Definition |
|---|---|
| Extraction F1 | Technique-level match of extracted TTPs against gold TTPs, per report |
| Static pass rate | Share of rules passing `sigma check`, the field validator and the tag validator |
| Field hallucination rate | Share of rules (before repair) referencing at least one field not in the logsource's dictionary |
| Dynamic precision / recall | Event-level, measured on the held-out split only |
| Zero-hit rate | Share of rules with 0 true positives on matching attack data |
| Noise score | False positives per 10,000 benign events |
| Repair gain | ΔF1 between the final rule and the single-shot rule |
| Cost | Wall-clock seconds and tokens per rule |

## Reproducibility rules

- Evaluation LLM calls use temperature 0 and a fixed seed (`FORGE_SEED`).
- Responses are cached by (model, request hash); `forge bench --cached` (M6) must
  reproduce the committed `bench/results/` exactly.
- The held-out split is never shown to the repair loop, and a test asserts it (M4).

## M0 measurements

M0 records local model throughput with `forge llm check`. Those numbers depend on the
machine and are kept in the [M0 report](milestones/M0.md), not presented as benchmark
results.
