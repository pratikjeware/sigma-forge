# 0014. Field dictionaries: sources, matching and an eighth log source

- Status: Accepted
- Date: 2026-12-20

## Context

README section 7 asks for one YAML field dictionary per supported log source, "from
official docs + observed dataset keys", built semi-automatically and then curated, and
lists seven: Windows process creation, Windows Security, AWS CloudTrail, Azure sign-in
logs, GCP audit, Okta and Linux auditd. The validator rejects any detection field not in
the dictionary, and the generator prompt lists the allowed fields.

Three questions had to be settled: where the names come from, how a field is matched,
and whether seven log sources cover the M3/M4 tasks.

## Decision

**Sources, per dictionary, recorded in its `sources:` list with the date checked:**

- Windows process creation, Windows registry set and Linux auditd: SigmaHQ's own field
  list, `tests/logsource.json` (version 20251205, at the pinned SigmaHQ commit), with the
  same composition its `test_logsource.py` uses (category or service fields, plus addon
  and common fields).
- Windows Security (SigmaHQ's list is empty for it): the EventData fields observed in the
  seven Windows Security datasets, with the System header limited to SigmaHQ's common
  Windows fields (`EventID`, `Provider_Name`, `Channel`, `Computer`, `Security_UserID`).
- AWS CloudTrail: the CloudTrail User Guide's record contents and `userIdentity` pages,
  plus the fields seen in the four CloudTrail datasets.
- Okta: the System Log `LogEvent` object (Okta Java SDK 19.0.0 model), plus the fields
  seen in the four Okta datasets.
- Azure sign-in logs: the Azure Monitor `SigninLogs` table reference (updated 2026-08-27).
- GCP audit: the Cloud Logging `LogEntry` and Cloud Audit Logs `AuditLog` references.
- Every dictionary also includes the field names SigmaHQ rules use for that log source
  (listed separately at the end of the file), because reviewed SigmaHQ rules are the
  community convention backends map, and the generator's examples come from them. For
  Azure and GCP this adds SigmaHQ's own spellings (`ResultType`, `gcp.audit.method_name`,
  `data.protoPayload.*`), which differ from the vendor names; both are accepted.

`forge fields suggest <name> [--table <table>]` lists SigmaHQ fields and event-store
columns missing from a dictionary, which is the semi-automatic part. It replaces the
`scripts/extract_fields.py` that README section 7 sketched: a CLI command shares the
settings, the event store and the tests, and it reports SigmaHQ usage as well as dataset
keys.

**Matching.** Field names match exactly (case-sensitive, as Sigma field names are). An
entry ending in `.*` allows every nested key below it, for JSON objects whose keys depend
on the API call (`requestParameters.*`). A field that differs only in case gets the right
spelling as a suggestion in the error, which is fed back to the model. Optional
`known_values` produce warnings, never errors, since such lists are not exhaustive.

**An eighth log source, Windows `registry_set`.** Three of the 46 labelled datasets are
detected by registry rules (SIP provider, Credential Guard and HVCI changes), so a
`windows_registry_set` dictionary is added; without it those tasks could not be
generated or scored in M4.

## Consequences

- All 1,712 SigmaHQ rules for the eight log sources pass the field validator. That is by
  construction (their fields are included), so it shows the dictionaries do not reject
  real rules, not that they are complete for every event type.
- The Windows Security dictionary covers the events in our datasets and in SigmaHQ
  rules, not every Security event Microsoft documents; a rule for another event can be
  rejected and the dictionary extended with `forge fields suggest`.
- The reference page `docs/reference/field-dictionaries.md` is generated with
  `forge fields reference`; a unit test fails when it is stale.
