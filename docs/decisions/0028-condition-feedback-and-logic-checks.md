# 0028. Per-condition test feedback, logic checks and a prompt that requires only what is known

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

1. **Per-condition feedback.** When a tested rule misses or falsely matches dev events,
   `DatasetScorer` also runs each field condition on its own, and the dynamic repair
   turn lists how many malicious and benign dev events each one matches. The turn says
   that a required condition with 0 malicious matches blocks the rule. Code does not
   edit the rule here; [ADR 0031](0031-prune-blocking-conditions.md) later added that step.
2. **Logic checks** (`forge.validate.logic`), all errors that go to static repair, so
   they also help the many rules without a labelled dataset: `logic.contradiction`,
   `logic.event-id` and `logic.report-text`
   ([reference](../reference/validators.md#logic)). The first two report nothing on the
   3,164 SigmaHQ rules at the pinned commit. The third needs four words or more, because
   SigmaHQ command-line values include three-word names (`Remote Desktop Users`).
3. **Prompt.** Both generation system prompts now say: a rule sees one event; require
   only what the behaviour states; never search for words of the description; match the
   program with `Image` and its arguments separately with `CommandLine`. The worked
   example (`nltest /domain_trusts`) is not one of the benchmark tasks.

## Guard against overfitting

The analysis and the feedback use dev events only. The held-out scorer is still created
after the loop ends (ADR 0018), and the canary tests still cover every message sent to
the model. No task statement, label, dataset or threshold changes.

## Consequences

- Every generation request changes, so the prompt suite and the M3, M4 and M6 runs must
  be re-run before their results describe this code.
- Rules lean broader: a program name alone can be the whole rule. False positives count
  against F1 and trigger repair where there is a dataset; elsewhere the reviewer decides.
- `logic.contradiction` compares exact values only, so partial matches of two event
  names are left to the per-condition feedback.
