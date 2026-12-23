# 0031. Leave out the conditions that dev tests show block a rule

- Status: Accepted
- Date: 2026-12-22

## Context

In most M4 rules that find nothing, one condition matches the attack and a guessed one
blocks it. [ADR 0028](0028-condition-feedback-and-logic-checks.md) tried to tell the model
which condition that is. On the **dev** half this did not help: mean dev F1 stayed at 0.49
(qwen2.5-coder:7b), because the model kept the guess or replaced it with another one.

The information needed to fix such a rule is already in the test result, and applying it
needs no judgement: while a condition that matches no attack event is required, the rule
cannot find the attack.

## Decision

1. After the repair loop, if no tested draft met the bar, code makes a **pruned** version
   of each tested draft (`forge.generate.prune`): conditions that match no malicious dev
   event alone are left out. Nothing is added or changed. The pruned draft goes through
   the same validators and the same dev test, and is recorded as an attempt of kind
   `pruned`. The final rule is still the valid attempt with the best dev F1.
2. **Limits**, so that pruning cannot turn a rule into a different or an empty one:
    - only rules that require every selection (`and`, `all of`) are pruned;
    - `EventID`, `eventName` and `eventType` are never dropped;
    - fields many unrelated events share (`Details`, `User`, `IntegrityLevel` and similar)
      never remain alone;
    - at least half of what the pruned rule matches on dev must be malicious.
3. **Visible.** The per-rule report of `forge run` says when conditions were removed, and
   benchmark results have a `pruned` flag per task. Pruned attempts do not count as model
   answers or repairs.

This changes the position of [ADR 0024](0024-actionable-repair-feedback.md), which kept all
edits with the model so that the benchmark measures the model. The
single-shot and static stages still do that. The final stage measures what Sigma Forge
produces, which now includes this step.

## Alternatives considered

- **Also drop conditions that match some attack events, while dev F1 rises** (greedy
  pruning). Tried on the dev half: it scores higher, but it reduced a rule about LSA
  protection to "any registry value set to 0". That is fitting to a small dataset, so it
  was rejected although it raises the score.
- **Add values taken from missed events.** Rejected: it would copy the test data into the
  rule.

## Guard against overfitting

Pruning sees the dev half only, through the same tester as the repair loop. The held-out
scorer is created afterwards (ADR 0018). The limits above were chosen on dev results.

## Result

Held-out, qwen2.5-coder:7b, 46 tasks, together with ADR 0028 and 0029: mean F1
0.398 → 0.636, rules that match no attack event 26 → 15, no task worse. The seven pruned
rules went from 0.000 to 1.000 ([M4 report](../milestones/M4.md)).

## Consequences

- Pruned rules are broader, sometimes only a program name. For a rarely used tool that is
  a reasonable rule; for a common one (`node.exe`) it can be noisy in an environment with
  other software than the benchmark's. The report therefore asks the reviewer to check.
- Rules without a labelled dataset, or whose dev half has no attack event, are not pruned.
- The title and description stay the model's and may still mention a removed condition.
