# Can local LLMs write detections that actually fire? An evaluation

!!! note "Draft"
    Status: draft for review. The method and the numbers already measured are final;
    the section "What the ablations show" is written once `forge bench ablation` and
    `forge bench report` have run (see the [M6 report](../milestones/M6.md)). Every
    number here must match [`bench/results/`](https://github.com/pratikjeware/sigma-forge/tree/main/bench/results).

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
   to three times). The final rule is the valid attempt with the best dev F1.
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

## What is known so far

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
after dynamic repair). Questions this section answers from `bench/results/m6-*`:

1. How often does a 7–8B model invent fields, and how much does showing the field
   dictionary cut that?
2. Do SigmaHQ examples help more than the field list, or the other way round?
3. How much held-out F1 does each repair stage add, and how often does dynamic repair
   rescue a zero-hit rule?
4. Which model is best per stage, and at what cost in tokens and seconds?

## Limitations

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
