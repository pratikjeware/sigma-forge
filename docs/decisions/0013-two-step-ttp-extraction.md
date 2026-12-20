# 0013. Two-step TTP extraction and the extraction evaluation protocol

- Status: Accepted
- Date: 2026-12-19

## Context

The README sketches a single extraction prompt per ~1,500-token chunk: retrieve candidate
techniques for the chunk, then ask the model for TTP objects that use only those IDs. M2
must reach technique-level F1 ≥ 0.6 on a hand-labelled gold set "with the best model",
recording the baseline honestly.

What was measured on the dev split of the gold set (see below) with qwen2.5:7b-instruct:

| Design | Report `aa23-263a` F1 | Report `aa25-050a` F1 |
|---|---|---|
| Single prompt per 1,500-token chunk, 15 chunk-level candidates (README sketch) | 0.15 | not run |
| Two steps, 1,500-token chunks, one mapping call per chunk | | 0.26 |
| Two steps, 600-token chunks, one mapping call per chunk | | 0.51 |
| Two steps, 600-token chunks, one mapping call per behaviour (adopted) | see M2 report | 0.65 |

Two findings drove the redesign:

- **Chunk-level retrieval misses most techniques.** Embedding a whole 1,500-token chunk
  and taking the top 15 techniques found only 28% of the dev split's gold techniques
  (parent level). Retrieving per sentence found 85% with the top 3 and 92% with the top 5,
  because one chunk describes ten or more different behaviours.
- **A 7-8B model lists few behaviours per long excerpt** and, when asked to map many
  behaviours in one answer, drops the later ones and picks one technique per behaviour.

## Decision

Extraction runs in two steps (`forge/extract/extractor.py`):

1. **Behaviours** (one call per chunk): the model lists what the attacker did, with an
   evidence quote, platform, log source, observables and an optional technique guess.
   A behaviour whose quote is not grounded in the chunk is rejected. Grounding works
   on words, ignoring case and punctuation: every quote word must occur in the chunk in
   order, skipping at most two chunk words per quote word (an ellipsis separates parts
   with any distance between them). A quote may drop words but never add one. A strict
   substring test rejected 6 to 10 genuine behaviours per dev report, because models
   shorten lists ("moved laterally through methods including PsExec").
2. **Mapping** (one short call per behaviour): the behaviour plus its quote is embedded
   and gets its own top-10 techniques from the ATT&CK index; the model's guess is added
   when it is a valid, active ID. The model picks zero to three candidates with a tactic
   and confidence. Picks outside the candidates, failing the ATT&CK validators
   ([ADR 0011](0011-attack-stix-data.md)) or with a confidence outside [0, 1] are
   rejected with a recorded reason.
3. **Validation details** (`forge/attack/validate.py`), refining the README's "tactic
   matches":
   - A *pre-compromise* technique (only Reconnaissance or Resource Development
     tactics) is rejected: it happens outside the victim's environment, so no rule
     over the victim's logs can detect it. The gold labels exclude the same techniques.
   - When the tactic is wrong but the technique has **a single tactic**, the technique
     is kept with that tactic and the correction is counted (`tactics_corrected` in the
     benchmark result). The tactic follows from the technique there, and on the dev
     split a 7B model labelled correct techniques with a wrong tactic often (for
     example T1486 Data Encrypted for Impact as `defense-evasion`), which threw the
     technique away. A wrong tactic for a technique with several tactics is still
     rejected, because the intended use is ambiguous.

An **unusable model answer** (it does not match the schema, or Ollama aborts the
generation with "token repeat limit reached" because the model loops) loses only that
call's behaviours or mappings: it is recorded as a rejection, counted as
`failed_calls` in the benchmark result and logged as a warning. llama3.1:8b looped on
one dev chunk, and failing the whole 15-report run for it would hide every other
result. Aborted generations are cached like answers, so `--cached` replays them.
Connection and other HTTP errors still stop the run, because they say nothing about the
model.

Chunks default to 600 estimated tokens with a 60-token overlap (`FORGE_CHUNK_TOKENS`),
replacing the README's ~1,500: the README number was a guess, and smaller chunks make
the model list more of what the text describes. Report sections that describe no
attacker behaviour (indicators of compromise, detection and mitigation advice,
boilerplate) are skipped before chunking (`forge/ingest/sections.py`); mitigation text
otherwise produced false positives such as "enforce MFA" mapped to an MFA technique.

Prompt placeholders are filled in a single pass (`fill`), so report text containing
`{{...}}` cannot expand into another placeholder, and both system prompts say the report
is untrusted data.

### Evaluation protocol

- **Gold set** (`bench/gold/ttps.yaml`): 15 CISA joint advisories (2022-2025; 12 HTML,
  3 PDF) whose authors published ATT&CK tables. Labels are the IDs in those tables,
  transcribed as published. Patrick (maintainer) approved author mappings as labels on
  2026-12-19 instead of labelling by hand.
- **Pinned inputs:** each report is an Internet Archive `id_` snapshot with a SHA-256;
  a changed snapshot fails loudly.
- **Answer key removed:** before extraction the advisory's ATT&CK tables are cut out
  and every remaining technique or tactic ID (inline `[T1059.001]` citations, Sigma tags)
  is redacted.
- **Label normalisation:** revoked IDs map to their v19.2 replacements; IDs that are not
  Enterprise techniques (for example Mobile `T1451`), deprecated techniques and
  techniques whose only tactics are Reconnaissance or Resource Development (invisible in
  the victim's logs, and the prompt tells the model to skip them) are excluded and
  listed per report in the result file.
- **Metric:** micro-averaged precision, recall and F1 at **technique level** (sub-
  techniques compared as their parent) is the acceptance metric; exact-ID scores and
  macro F1 are reported alongside.
- **Dev/test split:** five reports are `dev`; prompts, chunk size and k were tuned on
  those only. The ten `test` reports were not looked at during tuning, and their scores
  are reported separately.

## Consequences

- About 2 + (number of behaviours) model calls per chunk: roughly 25 to 60 calls and
  3 to 6 minutes per advisory with a 7B model on an Apple M5. All are cached, so
  re-running the benchmark with the same settings costs nothing.
- Every behaviour carries a verified evidence quote, which M3's rule generator and the
  per-rule reports can show.
- The labels are the authors' mappings, which are incomplete in places (authors list
  what they chose to tabulate), so some "false positives" are real behaviours the table
  omits. The numbers are a lower bound in that sense.
