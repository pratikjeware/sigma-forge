# Can local LLMs write detections that actually fire? An evaluation

!!! note "Draft"
    Status: complete, not yet published. Every number here must match
    [`bench/results/`](https://github.com/pratikjeware/sigma-forge/tree/main/bench/results)
    (runs of 2026-12-23).

Ask a language model for a Sigma rule and you get YAML that looks right. Whether it is
right is a different question, and most demos stop before asking it. The rule may name
a field the log source does not have (`CommandLine` in CloudTrail), use the wrong
log source, match nothing at all, or match half your benign traffic. None of that shows
up until the rule meets real events.

Sigma Forge is an open-source pipeline that takes a threat report to a pull request
of tested Sigma rules using small models that run on a laptop, and, more to the point,
measures every step on its way there. This post describes how it is evaluated and what
the evaluation says.

## The pipeline

1. **Extract** the report's behaviours with evidence quotes, then map each to an
   ATT&CK technique chosen from retrieved candidates; IDs are validated against the
   pinned ATT&CK release.
2. **Generate** a rule per technique: the model fills a typed draft (selections,
   modifiers, condition) with SigmaHQ rules of the same log source as examples and the
   log source's field dictionary; code writes the YAML.
3. **Validate statically** with pySigma's `sigma check`, the field dictionary, ATT&CK
   tag checks and an indicator-only lint, and feed the errors back (up to three times).
4. **Test dynamically** on the dev half of a labelled attack dataset plus the benign
   events of the same log source, and feed missed and wrongly matched events back (up
   to three times). If no draft passes, conditions that match no malicious dev event are
   left out and the shorter rule is tested once more. The final rule is the valid attempt
   with the best dev F1.
5. **Score** the final rule on the held-out half, which the repair loop never sees (a
   canary test asserts it), then convert it to Splunk SPL, Elastic Lucene and ES|QL and
   Microsoft KQL, and open a pull request with the rule, test events and a score table.

Everything runs locally with Ollama at temperature 0, and every model answer is cached
by request hash, so each number below is reproduced by `forge bench --cached`.

## What is measured

| Metric | Definition |
|---|---|
| Extraction F1 | Technique-level match against the report authors' own ATT&CK tables |
| Static pass rate | Rules passing `sigma check`, field and tag validators |
| Field hallucination | First drafts that name at least one field the log source lacks |
| Held-out precision, recall, F1 | Event level, on the half of each dataset repair never saw |
| Zero-hit rate | Rules that match no malicious event |
| Repair gain | Held-out F1 of the final rule minus the single-shot rule |

The data: 46 labelled datasets from splunk/attack_data (Sysmon, Windows Security,
CloudTrail, Okta), split by event time into dev and held-out halves, and 15 CISA
advisories with the authors' ATT&CK tables for extraction. The executor (pySigma's
SQLite backend) agrees with Zircolite on 20 of 20 SigmaHQ rules.

## The bar, and extraction

- **The bar.** The SigmaHQ reference rules for the 46 datasets reach a held-out median
  F1 of 1.000 (mean 0.919) on the same split; 38 of 46 reach recall ≥ 0.9 with no
  match on unrelated benign events. This is what a human-written rule achieves here.
- **Extraction.** llama3.1:8b reaches technique-level F1 0.632 (precision 0.658,
  recall 0.609) on 10 held-out advisories, 0.622 on all 15. Misses cluster in
  sentences that list several actions at once.

## What the ablations show

The grid crosses three models (qwen2.5:7b-instruct, llama3.1:8b, qwen2.5-coder:7b)
with three generation contexts (no examples, SigmaHQ examples, examples plus the field
dictionary) and reads three stages from every run (single shot, after static repair,
after dynamic repair and pruning). Held-out F1 below is the mean over 46 tasks.

| Model | Context | Invented fields | Single shot | Static repair | Final | Final rules matching nothing |
|---|---|---|---|---|---|---|
| qwen2.5:7b-instruct | No examples | 0.96 | 0.000 | 0.214 | 0.258 | 0.70 |
| qwen2.5:7b-instruct | Examples | 0.07 | 0.215 | 0.259 | 0.510 | 0.43 |
| qwen2.5:7b-instruct | Examples + fields | 0.00 | 0.173 | 0.260 | 0.595 | 0.37 |
| llama3.1:8b | No examples | 0.74 | 0.021 | 0.072 | 0.206 | 0.76 |
| llama3.1:8b | Examples | 0.02 | 0.175 | 0.274 | 0.491 | 0.48 |
| llama3.1:8b | Examples + fields | 0.00 | 0.279 | 0.301 | 0.564 | 0.37 |
| qwen2.5-coder:7b | No examples | 0.85 | 0.000 | 0.287 | 0.511 | 0.46 |
| qwen2.5-coder:7b | Examples | 0.02 | 0.285 | 0.405 | 0.608 | 0.35 |
| qwen2.5-coder:7b | Examples + fields | 0.00 | 0.298 | 0.396 | **0.635** | 0.33 |

1. **Left alone, small models invent fields.** Without examples, 74–96% of first drafts
   name a field the log source does not have. Three SigmaHQ examples cut that to 2–7%,
   and showing the field dictionary as well cuts it to zero.
2. **Examples help more than the field list.** Examples add 0.10 to 0.29 to the final F1;
   the field list adds another 0.03 to 0.09.
3. **Testing against real events is what makes rules fire.** Static repair makes rules
   valid, which is not the same as useful: with examples and fields it adds 0.02 to 0.10
   to F1, while dynamic repair and pruning add another 0.24 to 0.33. For the best cell,
   rules with a held-out F1 of zero fall from 31 of 46 (single shot) to 26 (static
   repair) to 15 (final).
4. **The model matters less than the examples**, but qwen2.5-coder:7b leads in every
   context. With examples and fields it is also the cheapest: 402 generated tokens and
   24.5 seconds of generation per rule on an Apple M5 with 16 GB, against 552 tokens and
   35.2 seconds for llama3.1:8b.

The honest summary: the best cell's median rule scores 1.000 on held-out events, but its
mean is 0.635 against 0.919 for the human-written rules, and a third of its rules catch
nothing. Results are close to all or nothing, so the median flatters them. A local model
can draft detections that fire, if something else checks every one of them.

## Limitations

Held-out events are later events of the same attack recordings, so these scores do not
show how a rule does on other variants or networks. Pruning can leave a broad rule, such
as a program name alone, and the benign data holds little normal use of such programs.
Small quantised models only; tests only where a labelled dataset exists; small benign
pools for Windows Security, CloudTrail and Okta; some techniques have one or two
malicious events, so a single event moves F1; converted queries are not run in the
target SIEMs. The [README](https://github.com/pratikjeware/sigma-forge#limitations)
keeps the full list.

## Try it

```bash
git clone https://github.com/pratikjeware/sigma-forge.git && cd sigma-forge && uv sync
uv run forge ui        # paste a report URL and watch each rule get tested and repaired
```
