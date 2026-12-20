"""Pick positive and negative test events for an emitted rule from the event store.

Each emitted rule ships with ``tests/<id>/positive.json`` (events it must match) and
``negative.json`` (events it must not match), so a reviewer can see what the rule
fires on and a detection repository can replay them as regression tests. Both files
are fixtures of the rule *as emitted*, so they only hold events whose outcome agrees
with the rule:

* **positive**: up to :data:`MAX_TEST_EVENTS` malicious events of the rule's labelled
  dataset that the rule matches, in file order. Missed malicious events are counted
  in the report's scores, not written as failing tests;
* **negative**: up to :data:`MAX_TEST_EVENTS` benign events the rule does not match,
  first from the same dataset (background events recorded alongside the attack, the
  hardest negatives), then from the other datasets of the same table.

A rule without a labelled dataset gets negative events only; a log source without an
event-store table gets none. Every event is the stored ``_raw`` JSON, and events
larger than :data:`MAX_EVENT_BYTES` are skipped (among the first :data:`MAX_CANDIDATES`
candidates) so a test file stays reviewable.
"""

import json
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from forge.execute.loader import EventStore, quote_identifier
from forge.execute.sqlite_exec import ExecutorError, SigmaExecutor

MAX_TEST_EVENTS: Final = 5
MAX_EVENT_BYTES: Final = 32 * 1024
MAX_CANDIDATES: Final = 50
"""Rows read per list: enough to replace a few oversized events, bounded for big tables."""


@dataclass(frozen=True, slots=True)
class TestEvents:
    """The test events of one rule.

    Attributes:
        positive: Events the rule matches (malicious, from its labelled dataset).
        negative: Events the rule does not match (benign).
        note: Why a list is empty or short, for the report; ``None`` if nothing to say.
    """

    __test__ = False  # Not a pytest test class, despite the name.

    positive: tuple[dict[str, object], ...]
    negative: tuple[dict[str, object], ...]
    note: str | None = None


def sample_tests(
    store: EventStore, rule_yaml: str, table: str | None, dataset_id: str | None
) -> TestEvents:
    """Choose the positive and negative test events of a rule.

    Args:
        store: The event store.
        rule_yaml: The emitted rule.
        table: The table of the rule's log source, or ``None`` if it has none.
        dataset_id: The labelled dataset of the rule's technique, if there is one.

    Returns:
        The events, with a note when one of the lists could not be filled.
    """
    if table is None or not store.columns(table):
        return TestEvents((), (), "no events of this log source are loaded, so no test events")
    try:
        matched = SigmaExecutor(store).run(rule_yaml).row_ids
    except ExecutorError as exc:
        return TestEvents((), (), f"the rule cannot run on the event store: {exc}")
    positive_rows: list[int] = []
    own_benign: frozenset[int] = frozenset()
    if dataset_id is not None:
        malicious = store.row_ids(table, dataset_id=dataset_id, malicious=True)
        positive_rows = sorted(malicious & matched)
        own_benign = store.row_ids(table, dataset_id=dataset_id, malicious=False) - matched
    other_benign = store.row_ids(table, malicious=False) - matched - own_benign
    negative_rows = [*sorted(own_benign), *sorted(other_benign)]
    positive = _events(store, table, positive_rows)
    negative = _events(store, table, negative_rows)
    return TestEvents(positive, negative, _note(dataset_id, positive, negative))


def _note(
    dataset_id: str | None,
    positive: tuple[dict[str, object], ...],
    negative: tuple[dict[str, object], ...],
) -> str | None:
    notes = []
    if dataset_id is None:
        notes.append("no labelled dataset for this technique, so no positive events")
    elif not positive:
        notes.append(f"the rule matches no malicious event of {dataset_id}")
    if not negative:
        notes.append("every benign event of this log source matches the rule")
    return "; ".join(notes) or None


def _events(store: EventStore, table: str, rows: Iterable[int]) -> tuple[dict[str, object], ...]:
    chosen: list[dict[str, object]] = []
    for raw in _raw_events(store, table, rows):
        if len(raw.encode()) > MAX_EVENT_BYTES:
            continue
        event = json.loads(raw)
        if isinstance(event, dict):
            chosen.append(event)
        if len(chosen) == MAX_TEST_EVENTS:
            break
    return tuple(chosen)


def _raw_events(store: EventStore, table: str, rows: Iterable[int]) -> list[str]:
    ordered = list(rows)[:MAX_CANDIDATES]
    if not ordered:
        return []
    # Identifier is quote_identifier() output; row ids are bound. See issue #9.
    query = (
        f"SELECT _row, _raw FROM {quote_identifier(table)} "  # nosec B608
        "WHERE _row IN (SELECT value FROM json_each(?))"
    )
    found = dict(store.connection.execute(query, (json.dumps(ordered),)).fetchall())
    return [str(found[row]) for row in ordered if row in found]
