# 0030. `forge run` tests a rule only on data of the same behaviour

- Status: Accepted
- Date: 2026-12-22

## Context

`forge run` picked a rule's labelled dataset by technique ID and log source alone. In the
live run of 2026-12-22 (AA23-136A) five rules were tested that way, and all scored
held-out F1 0.000. None of the five datasets records what the report describes:

| Technique | The report's behaviour | What the dataset records |
|---|---|---|
| T1003.001 | Harvested credentials from LSASS memory (no tool named) | `createdump.exe` |
| T1033 | Queried the logged-in users | `whoami /priv` |
| T1059.001 | Disabled Windows Defender with PowerShell | SOAPHound |
| T1068 | Exploited CVE-2022-37969 | `sc.exe` registering a kernel driver |
| T1112 | Disabled Sophos tamper protection in the registry | `reg.exe` adding SafeBoot keys |

Those scores say nothing about the rules. Worse, dynamic repair showed the model events
of the other behaviour and asked for a rule that matches them. The per-condition feedback
of [ADR 0028](0028-condition-feedback-and-logic-checks.md) would make that pull stronger.

Seven datasets also could not be picked at all: they carried only technique IDs that
ATT&CK has since revoked (T1562.001, T1562.002, T1070.001), while extraction returns the
current ones.

## Decision

- Every manifest entry has `behaviour_terms`: the words by which a report names what was
  run (program, API call, nickname of the technique). `find_dataset` requires the
  technique, the table **and** one of the terms in the TTP's description, evidence or
  observables (whole word, any case).
- Otherwise the rule gets static repair only and is reported as **not tested**.
- The seven entries also list the current technique ID.

The terms are written by hand and are not derived from the labels at run time, so
labels never decide anything the model sees. An embedding similarity threshold was not
used: it would need a model and a cut-off that the 46 datasets are too few to tune.

## Consequences

- Fewer rules of a live run get a score, and the scores that remain are about the
  behaviour in the report. For AA23-136A, the
  behaviour and evidence of all five tested rules name none of the terms, so they become
  untested.
- The benchmarks do not change: their tasks name their dataset directly. A test checks
  that each of the 46 task statements selects exactly its own dataset.
- A report that describes the same activity in other words is left untested. Add the
  wording to `behaviour_terms` when that is seen.
