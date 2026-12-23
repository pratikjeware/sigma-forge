"""Field validator: every field a rule reads must exist in its log source's dictionary.

This is the check that catches the most common LLM mistake, a plausible field that the
log source does not have (``CommandLine`` in CloudTrail). Each message names the field,
the log source and the closest real fields, so it can be fed back to the model as is.
Keyword (full-text) items are rejected: they cannot be checked against a dictionary and
the event store cannot run them. Values outside a dictionary's ``known_values`` are only
warnings, since those lists are not exhaustive; an event outside a *complete* event
catalogue (Okta's event types) is an error, because the rule can never match (ADR 0029).
"""

from sigma.rule import SigmaRule

from forge.fields.dictionary import FieldDictionaries, FieldDictionary
from forge.validate.findings import Finding, error, warning
from forge.validate.rule_items import detection_items


def check_fields(rule: SigmaRule, dictionaries: FieldDictionaries) -> list[Finding]:
    """Check the rule's log source and fields against the dictionaries.

    Args:
        rule: A parsed rule.
        dictionaries: All field dictionaries.

    Returns:
        ``fields.logsource`` if no dictionary covers the log source (nothing else is
        checked then), ``fields.keyword`` per keyword item, ``fields.unknown`` per
        unknown field, ``fields.event`` per event that does not exist and
        ``fields.value`` warnings for unknown values.
    """
    logsource = {
        "product": rule.logsource.product,
        "category": rule.logsource.category,
        "service": rule.logsource.service,
    }
    dictionary = dictionaries.for_logsource(logsource)
    if dictionary is None:
        shown = "/".join(v for v in logsource.values() if v) or "(empty)"
        msg = (
            f"No field dictionary covers the log source {shown}; supported log sources: "
            f"{', '.join(dictionaries.labels)}."
        )
        return [error("fields.logsource", msg)]
    findings: list[Finding] = []
    unknown: set[str] = set()
    for item in detection_items(rule):
        if item.field is None:
            msg = "Keyword (full-text) searches are not allowed; match a named field instead."
            findings.append(error("fields.keyword", msg))
            continue
        if not dictionary.allows(item.field):
            unknown.add(item.field)
            continue
        findings.extend(_unknown_events(dictionary, item.field, [str(v) for v in item.value]))
        if not item.modifiers:
            findings.extend(_value_warnings(dictionary, item.field, [str(v) for v in item.value]))
    findings.extend(_unknown_field(dictionary, name) for name in sorted(unknown))
    return list(dict.fromkeys(findings))


def _unknown_field(dictionary: FieldDictionary, name: str) -> Finding:
    suggestions = dictionary.suggest(name)
    hint = f" Did you mean {', '.join(f'`{s}`' for s in suggestions)}?" if suggestions else ""
    msg = (
        f"Field `{name}` does not exist in {dictionary.logsource.label}.{hint} "
        "Use only fields from the allowed field list."
    )
    return error("fields.unknown", msg)


def _unknown_events(
    dictionary: FieldDictionary, field: str | None, values: list[str]
) -> list[Finding]:
    catalog = dictionary.events
    if catalog is None or field != catalog.field:
        return []
    return [
        error(
            "fields.event",
            f"`{field}` {value.strip('*')!r} is not a {dictionary.logsource.label} event, so the "
            f"rule cannot match. Real events with a similar name: "
            f"{', '.join(catalog.closest(value)) or 'none; use one from the event list'}.",
        )
        for value in values
        if catalog.unknown(value)
    ]


def _value_warnings(dictionary: FieldDictionary, field: str, values: list[str]) -> list[Finding]:
    known = dictionary.known_values.get(field)
    if known is None:
        return []
    lowered = {k.lower() for k in known}
    return [
        warning(
            "fields.value",
            f"Value {value!r} of `{field}` is not a known {dictionary.logsource.label} value.",
        )
        for value in values
        if value.lower() not in lowered
    ]
