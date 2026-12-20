# 0018. Dev/held-out split by event time, dynamic repair criteria and final-rule selection

- Status: Accepted
- Date: 2026-12-20

## Context

M4 scores generated rules on the labelled datasets and feeds test failures back to the
model. The README asks to "hold out part of each dataset (e.g. 50/50 split by host or
time); repair only sees the dev split, final score on held-out split", to repair when
"recall < 0.8 or FP > threshold", and to show at most five FN and FP samples.

The 46 datasets are small: 8 hold one malicious event, 10 hold two or three, and the
largest holds 67. Every event comes from one host per file, so a split by host is not
possible. Files are not in time order: 29 are newest first, 6 oldest first and 11
mixed (checked on the loaded event store, 2026-12-20).

## Decision

- **Split by event time, per dataset and per label.** Within each dataset, malicious
  and benign events are each sorted by event time (`TimeCreated_SystemTime` for Windows,
  `eventTime` for CloudTrail, `published` for Okta; ties by file order). The earlier
  `floor(n/2)` go to **dev**, the later `ceil(n/2)` to **held-out**. Time keeps a burst
  of near-identical events (one tool run twice within a second) mostly on one side, so
  a rule repaired on dev is tested on later activity, as in real use. Splitting each label
  separately guarantees malicious events on both sides whenever there are two or more.
  A dataset with one malicious event keeps it in held-out, so all 46 tasks get a
  held-out score; on dev those 8 datasets have no positives and only false positives
  can trigger a repair. A table without a known time field, or an event without a
  parseable time, is an error, never a silent fallback to file order.
- **Benign set.** False positives count benign events of the dataset itself and of
  every other dataset in the same table, within the same split. Other datasets'
  malicious events are neither TP nor FP (they are other techniques), as in M1.
- **Dynamic repair trigger.** A statically valid rule goes back to the model when it
  cannot run on the event store, its dev recall is below `FORGE_MIN_RECALL` (0.8), or it
  matches more than `FORGE_MAX_FALSE_POSITIVES` (0) benign dev events, for at most
  `FORGE_MAX_DYNAMIC_REPAIRS` (3) rounds. The default of zero false positives: the
  benign pools are 2 to 2,000 events, so even one match is 5 per 10,000 events or worse,
  and the SigmaHQ reference rules match no benign dev event on 43 of 46 datasets.
- **Feedback.** The repair turn lists the problems, the TP/FP/FN counts and up to five
  missed and five falsely matched dev events (lowest row ids), each rendered as compact
  JSON of the log source's dictionary fields, 200 characters per value and 1,500 per
  event. The prompt says the events are data and asks not to match values unique to
  them (host and user names, IDs, timestamps).
- **Final rule.** The final rule is the statically valid attempt with the best dev F1,
  the earliest on ties. A repair that makes the rule worse on dev is therefore never
  kept, and the choice uses dev data only.
- **Stages scored on held-out.** The benchmark scores three rules per task: the first
  draft (single-shot), where static repair alone ended (the M3 rule) and the final
  rule. A stage without a valid rule scores F1 0. The repair gain is the per-task
  held-out F1 of the final rule minus single-shot.
- **Leak guard.** The repair loop receives a scorer bound to the dev split when it is
  built; the held-out scorer is created after the loop ends. A unit test and a CLI test
  put a canary string only in held-out events and assert it never appears in any
  request sent to the model.

## Consequences

- Held-out numbers rest on 219 malicious events (195 on dev), many datasets
  contributing one or two. Per-task F1 is coarse (0, 0.5, 0.67, 1), so the benchmark
  reports the median and mean over tasks and the count of tasks improved and worsened,
  not one pooled F1.
- Selection by dev F1 means a dynamic repair can only change the final rule when it
  scores better on dev; it cannot lower dev F1, but it can still lower held-out F1,
  which is what the repair gain measures.
- The SigmaHQ reference rules, scored the same way (`forge bench reference`), give the
  baseline: held-out median F1 1.000, mean 0.919, zero-hit rate 0.043.
