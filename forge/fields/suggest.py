"""Find field names a dictionary may be missing, to help curate it (README section 7).

Dictionaries are built semi-automatically: these helpers list the fields SigmaHQ rules
use for a log source and the columns the event store holds for a dataset table, so a
maintainer can review each name not yet in the dictionary and add it with its source.
"""

from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Final

import yaml

from forge.execute.loader import RESERVED_COLUMNS, EventStore
from forge.fields.dictionary import FieldDictionary
from forge.rag.sigma_index import MAX_RULE_FILE_BYTES, logsource_key


def detection_fields(detection: Mapping[str, object]) -> Iterable[str]:
    """Field names (modifiers removed) used by a raw Sigma ``detection`` mapping.

    Example:
        >>> sorted(detection_fields({"sel": {"Image|endswith": "x"}, "condition": "sel"}))
        ['Image']
    """
    for name, value in detection.items():
        if name == "condition":
            continue
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, dict):
                for key in item:
                    field = str(key).split("|", 1)[0]
                    if field:
                        yield field


_KEYS: Final = ("product", "category", "service")


def sigmahq_field_usage(rules_dir: Path, dictionary: FieldDictionary) -> Counter[str]:
    """How many rules under ``rules_dir`` use each field, for the dictionary's log source."""
    wanted = logsource_key(dictionary.logsource.as_sigma())
    usage: Counter[str] = Counter()
    for path in sorted(rules_dir.rglob("*.yml")):
        rule = _read_rule(path)
        if rule is None:
            continue
        logsource, detection = rule.get("logsource"), rule.get("detection")
        if not isinstance(logsource, dict) or not isinstance(detection, dict):
            continue
        if logsource_key({k: logsource.get(k) for k in _KEYS}) == wanted:
            usage.update(set(detection_fields(detection)))
    return usage


def _read_rule(path: Path) -> dict[str, object] | None:
    if path.stat().st_size > MAX_RULE_FILE_BYTES:
        return None
    try:
        rule = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.CSafeLoader)
    except (UnicodeDecodeError, yaml.YAMLError):
        return None
    return rule if isinstance(rule, dict) else None


def observed_columns(store: EventStore, table: str) -> list[str]:
    """The field columns of an event store table (bookkeeping columns left out)."""
    return sorted(c for c in store.columns(table).values() if c not in RESERVED_COLUMNS)


def missing(dictionary: FieldDictionary, names: Iterable[str]) -> list[str]:
    """The names the dictionary does not allow, sorted.

    Example:
        >>> from forge.fields.dictionary import DictionaryLogSource
        >>> d = FieldDictionary(
        ...     name="x",
        ...     logsource=DictionaryLogSource(product="okta", service="okta"),
        ...     description="Okta",
        ...     fields=("eventType",),
        ... )
        >>> missing(d, ["eventType", "displayMessage"])
        ['displayMessage']
    """
    return sorted({n for n in names if not dictionary.allows(n)})
