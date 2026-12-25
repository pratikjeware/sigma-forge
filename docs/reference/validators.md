# Validator findings

`forge validate`, `forge generate` and `forge bench generation` run the same static
validator chain on every rule (`forge/validate/chain.py`). Each problem is a finding
with a code, a severity and a message written for the model in the repair loop
([ADR 0017](../decisions/0017-sigmahq-examples-and-repair-loop.md)). An **error** blocks
the rule: it is not emitted and, during generation, goes back to the model. A
**warning** is shown but does not block.

The chain stops after `sigma.size` or `sigma.parse` errors, because the later checks
need a parsed rule. A unit test (`tests/unit/test_validator_reference.py`) fails if a
code in the source is missing from this page.

## Parsing and `sigma check`

[ADR 0015](../decisions/0015-sigma-check-offline.md): pySigma 2.5.0 parsing and
validators, run in process and offline against the pinned ATT&CK release.

| Code | Severity | Meaning | How to fix |
|---|---|---|---|
| `sigma.size` | error | The rule is larger than 64 KiB | Write a smaller rule |
| `sigma.parse` | error | Not valid YAML, not exactly one Sigma detection rule, or pySigma reported parsing errors (unknown modifier, missing detection, bad field types) | Fix the reported structure |
| `sigma.condition` | error | The condition does not parse or names a missing selection; the message lists the rule's selections | Reference only defined selection names |
| `draft.structure` | error | The model's `RuleDraft` could not be rendered (duplicate selection name or duplicate field condition) | Merge the duplicates ([ADR 0016](../decisions/0016-rule-draft-schema.md)) |
| `sigma.<validator>` | error | An issue from one pySigma rule validator, named after it | See the validator list below |

Issue details are written as in a rule, e.g. `(detection_item='Image|all: a.exe')`
([ADR 0024](../decisions/0024-actionable-repair-feedback.md)).

Every issue a pySigma validator reports is an error, as with SigmaHQ's
`sigma check --fail-on-issues`. The validators that run are every installed one except
`tlptag`, `tlpv1_tag` (excluded by SigmaHQ's own CI configuration) and `d3_fendtag`
(generated rules carry only ATT&CK tags, so it could never fire):

`all_of_them_condition`, `attacktag`, `cartag`, `control_character`,
`custom_attributes`, `cvetag`, `dangling_condition`, `dangling_detection`,
`detection_tag`, `double_wildcard`, `duplicate_filename`, `duplicate_name`,
`duplicate_references`, `duplicate_tag`, `duplicate_title`, `escaped_wildcard`,
`fieldname_logsource`, `filename_length`, `identifier_existence`,
`identifier_uniqueness`, `invalid_modifier_combinations`, `namespace_tag`,
`number_as_string`, `specific_instead_of_generic_logsource`, `stptag`, `tag_format`,
`them_condition_with_single_detection`, `tlpv2_tag`, `wildcards_instead_of_modifiers`.

Each one is documented by its class docstring in pySigma's `sigma/validators/core/`
package (pySigma 2.5.0); the finding message carries the validator's own description.

## Field dictionary

[ADR 0014](../decisions/0014-field-dictionaries.md). The dictionaries are listed on the
[field dictionary reference](field-dictionaries.md).

| Code | Severity | Meaning | How to fix |
|---|---|---|---|
| `fields.logsource` | error | No dictionary covers the rule's log source | Use one of the listed log sources |
| `fields.keyword` | error | The rule has a keyword (full-text) search | Match a named field |
| `fields.unknown` | error | A field is not in the log source's dictionary; a case-only mismatch names the right spelling | Use a dictionary field |
| `fields.event` | error | An event that does not exist, for a log source whose event catalogue is complete (Okta `eventType`, [ADR 0029](../decisions/0029-event-catalogues.md)); the message names similar real events | Use a real event |
| `fields.value` | warning | A plain (no modifier) value is not among the field's known values, such as an unknown CloudTrail `eventSource` | Check the value; it may be a typo |

False positives: a field that a real log source emits but the dictionary lacks. Add it
to the dictionary with its source (see [Development](../development.md#adding-or-curating-a-field-dictionary)).

## Logic

[ADR 0028](../decisions/0028-condition-feedback-and-logic-checks.md). A rule can be valid
and still never fire; these checks find that without test data. None of them reports
anything on the 3,164 SigmaHQ rules at the pinned commit (`logic.report-text` needs a
report, so it was not part of that check).

| Code | Severity | Meaning | How to fix |
|---|---|---|---|
| `logic.contradiction` | error | The condition requires two different exact values of `EventID`, `eventName` or `eventType` in one event | Join the selections with `or`, or keep one event |
| `logic.event-id` | error | `EventID` is matched in part (`contains`, a wildcard), which also hits unrelated events | Write the whole number, no modifier |
| `logic.report-text` | error | `CommandLine` or `ParentCommandLine` is searched for a phrase of four or more words copied from the report's prose (not from an observable). Checked only when a rule is generated for a TTP | Use the program name and arguments the attacker typed |

False positives: a report that names a product or group of four or more words which also
appears in command lines, such as a security product's service name. List it as an
observable.

## ATT&CK tags

Stricter than SigmaHQ's conventions on purpose: these checks judge generated rules
against the pinned ATT&CK release (19.2).

| Code | Severity | Meaning | How to fix |
|---|---|---|---|
| `tags.namespace` | error | A tag outside `attack.*` (for example `car.`, `cve.`, `tlp.`) | Remove it |
| `tags.unknown-technique` | error | A `attack.tNNNN` tag names no technique | Use a real technique ID |
| `tags.revoked` | error | The technique was revoked; the message names its replacement | Use the replacement |
| `tags.deprecated` | error | The technique is deprecated | Remove the tag |
| `tags.tactic-format` | error | A tactic with an old or misspelled name (`attack.defense_evasion`); the message gives the current short name | Use the short name |
| `tags.unknown` | error | An `attack.*` tag that is neither a technique nor a tactic | Remove or correct it |
| `tags.tactic-mismatch` | error | A tactic tag is not a tactic of any tagged technique | Tag only the techniques' tactics |
| `tags.missing-technique` | error | Generated for a TTP, but its technique tag is missing | Add the tag |
| `tags.missing-tactic` | error | Generated for a TTP, but its tactic tag is missing | Add the tag |
| `tags.no-technique` | warning | No technique tag at all (only when no TTP is given) | Add a technique tag |

## Indicator-only lint

| Code | Severity | Meaning | How to fix |
|---|---|---|---|
| `ioc.only` | warning | Every value is a hash or an IP address: the rule detects one campaign's indicators, not the behaviour | Detect the behaviour unless the TTP is indicator-only |
