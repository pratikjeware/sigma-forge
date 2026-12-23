# 0028. Logic checks, and why telling the model what blocks its rule was dropped

- Status: Accepted
- Date: 2026-12-22

## Context

In the M4 benchmark 98% of generated rules pass static validation, but 56.5% match no
held-out event. In the first live run (AA23-136A) none of the 5 testable rules matched
one either. The final M4 rules were taken apart condition by condition, on the **dev**
half only:

- **Guessed extra conditions.** In 11 of the 15 rules with dev recall 0, one condition
  matches every malicious dev event (usually the program's image name, or the API call)
  and another matches none: command lines searched for the words "collect BloodHound
  data", dump flags the attack did not use, an assumed-role ARN.
- **Repair cannot see the cause.** The repair turn said how many events were missed and
  showed some, but not which condition blocked them. The model often returned the same
  rule, which ends the loop (ADR 0024).
- **Rules that can never match**: one event required to be both Security event 5145 and
  4768, or both `ModifySnapshotAttribute` and `CopySnapshot`.
- **Report text as evidence**: command lines searched for a sentence of the report.

## Decision

**Logic checks** (`forge.validate.logic`), all errors that go to static repair, so they
also help the many rules without a labelled dataset: `logic.contradiction`,
`logic.event-id` and `logic.report-text` ([reference](../reference/validators.md#logic)).
The first two report nothing on the 3,164 SigmaHQ rules at the pinned commit. The third
needs four words or more, because SigmaHQ command-line values include three-word names
(`Remote Desktop Users`).

## Tried and dropped

Two prompt changes were written, measured on the dev half and removed again:

1. **Per-condition feedback**: the dynamic repair turn listed how many malicious and
   benign dev events each condition matches alone, and said that a required condition with
   0 malicious matches blocks the rule.
2. **Generation prompt**: a rule sees one event; require only what the behaviour states;
   never search for words of the description; match the program with `Image` and its
   arguments with `CommandLine`.

Mean dev F1 (qwen2.5-coder:7b, the 38 tasks whose dev half has attack events) over the
five versions compared:

| Version | Mean dev F1 | Better / worse than before |
|---|---|---|
| Before (M4 result of 2026-12-22) | 0.495 | |
| Both prompt changes, logic checks, event catalogues | 0.493 | 6 / 7 |
| The same with pruning ([ADR 0031](0031-prune-blocking-conditions.md)) | 0.756 | 13 / 4 |
| Without the generation prompt change | 0.720 | 11 / 3 |
| **Without either prompt change (kept)** | **0.778** | **11 / 0** |

The model mostly keeps its guessed condition when told about it, or replaces it with
another guess. The per-condition counts are still computed; pruning uses them in code.

## Guard against overfitting

The analysis and the choice between versions used dev events only. Held-out scores were
not looked at until one version was chosen. The held-out scorer is still created after
the loop ends (ADR 0018). No task statement, label, dataset or threshold changed.

## Consequences

- `logic.contradiction` compares exact values only, so partial matches of two event
  names are not reported.
- Each new error code can change static repairs, so the benchmarks must be re-run before
  their results describe this code.
