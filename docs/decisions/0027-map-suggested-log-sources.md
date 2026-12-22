# 0027. Map loosely suggested log sources to field dictionaries

- Status: Accepted
- Date: 2026-12-22

## Context

Generation needs a field dictionary for each TTP's suggested log source: the
dictionary lists the fields a rule may use and picks the dataset, the KQL pipeline and
the output path. Until now `forge generate` and `forge run` looked it up by exact match
on product, category and service, and skipped every TTP without one.

The extractor asks the model for a Sigma log source, but the field is free text. The
first live `forge run` for the M5 acceptance criterion (CISA AA23-136A, archived copy,
`llama3.1:8b`, 2026-12-22) extracted 61 TTPs and wrote **no** rule: no TTP named a
product, and the categories were `process`, `registry`, `security`, `network` or
`firewall_rules`. Even TTPs with category `process_creation` were skipped, because the
product was missing although the TTP's platform said `windows`.

Fixing this in extraction (a stricter prompt or schema) would change the extraction
benchmark that is already published, and models would still answer loosely.

## Decision

`forge.fields.resolve.resolve_dictionary` maps a suggestion to a dictionary in fixed
steps, and the first step that matches wins:

1. **exact**: the suggestion equals a dictionary's log source;
2. **platform**: a missing product is taken from the TTP's `platform`, and names are
   normalised (lower case, dashes and spaces as underscores);
3. **alias**: the category or service is looked up in a reviewed table per product
   (`process`, `process_execution`, `command_line`, `execution` → `process_creation`;
   `registry`, `registry_event`, `registry_add`, `registry_modification` →
   `registry_set`; `security`, `authentication`, `logon`, `account_management` → the
   `security` service). If an alias names a log source without a dictionary, the
   search stops;
4. **only**: the product has exactly one dictionary (`aws` → CloudTrail, `okta` →
   Okta), whatever category was suggested.

Everything else (Windows network, file or firewall events, for which there is no
dictionary) stays unmapped and is reported as not emitted, as before. When the match
is not exact, the per-rule report says what the model suggested and which step mapped
it, so a reviewer can disagree.

## Consequences

- Rules are generated for TTPs whose log source is clearly one of the supported ones,
  and the mapping is visible in the report.
- Extraction, the TTP records and every published benchmark number are unchanged: the
  benchmarks use gold or exact log sources.
- A wrong alias would put a rule on the wrong telemetry. The table is small and
  explicit, covered by unit tests, and an alias never falls back to another
  dictionary. New entries need a test.
- A model that names a log source we cannot detect on still gets no rule; adding
  dictionaries (network, file) remains backlog work.
