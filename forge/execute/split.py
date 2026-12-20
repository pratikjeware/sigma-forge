"""Split every loaded dataset into a dev half and a held-out half by event time (M4).

The repair loop may look at test results and sample events, so a rule repaired against
the same events it is finally scored on would overfit them. Each event is therefore
assigned to one of two splits, and the repair loop only ever sees :attr:`Split.DEV`.

The split is made per dataset and per label, in event-time order: the earlier
``floor(n / 2)`` malicious events of a dataset go to dev and the later ``ceil(n / 2)`` to
held-out, and the same for its benign events. Splitting by time rather than at random
keeps near-identical events of one burst (a tool run twice within a second) out of
both halves at once, and splitting each label separately keeps malicious events on
both sides of the boundary. A dataset with one malicious event keeps it for the
held-out score, so every task can be scored; its dev half has no positives and the
repair loop can only act on false positives there (ADR 0018).

Event time comes from one field per table (:data:`TIME_FIELDS`); ties keep file order
(``_row``). A dataset whose events lack a parseable time cannot be split and raises
:class:`SplitError`, so nothing is ever split silently by another rule.
"""

import datetime
from collections import defaultdict
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from forge.errors import ForgeError
from forge.execute.loader import EventStore, quote_identifier

TIME_FIELDS: Final[dict[str, str]] = {
    "windows_sysmon": "TimeCreated_SystemTime",
    "windows_security": "TimeCreated_SystemTime",
    "aws_cloudtrail": "eventTime",
    "okta_okta": "published",
}
"""The event-time column of each table that holds labelled datasets.

Windows events carry ``System/TimeCreated/@SystemTime`` (flattened by the loader),
CloudTrail records ``eventTime`` and Okta System Log events ``published``; all are
ISO 8601 UTC timestamps."""


class SplitError(ForgeError):
    """A table or dataset cannot be split (no known time field, or unparseable times)."""


class Split(StrEnum):
    """The two halves of every dataset."""

    DEV = "dev"
    HELD_OUT = "held-out"


@dataclass(frozen=True, slots=True)
class TableSplit:
    """The split of one table's rows.

    Attributes:
        table: Table name.
        dev: ``_row`` ids in the dev half.
        held_out: ``_row`` ids in the held-out half.
    """

    table: str
    dev: frozenset[int]
    held_out: frozenset[int]

    def rows(self, split: Split) -> frozenset[int]:
        """The row ids of one split.

        Example:
            >>> TableSplit("t", frozenset({1}), frozenset({2})).rows(Split.HELD_OUT)
            frozenset({2})
        """
        return self.dev if split is Split.DEV else self.held_out


def parse_time(value: str) -> datetime.datetime:
    """Parse an ISO 8601 event timestamp (``Z`` suffix, any fractional precision).

    Raises:
        SplitError: If the value is not an ISO 8601 timestamp.

    Example:
        >>> parse_time("2021-03-02T21:18:24.1234567Z").isoformat()
        '2021-03-02T21:18:24.123456+00:00'
    """
    try:
        parsed = datetime.datetime.fromisoformat(value)
    except ValueError as exc:
        msg = f"Event time {value!r} is not an ISO 8601 timestamp"
        raise SplitError(msg) from exc
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=datetime.UTC)


def halves(rows: list[tuple[datetime.datetime, int]]) -> tuple[list[int], list[int]]:
    """Split ``(time, row)`` pairs into the earlier ``floor(n/2)`` and the later rest.

    Example:
        >>> t = datetime.datetime(2026, 1, 1)
        >>> halves([(t, 3), (t, 1), (t, 2)])
        ([1], [2, 3])
    """
    ordered = [row for _, row in sorted(rows)]
    cut = len(ordered) // 2
    return ordered[:cut], ordered[cut:]


def split_table(store: EventStore, table: str) -> TableSplit:
    """Assign every row of ``table`` to the dev or held-out split.

    Args:
        store: The event store.
        table: A table with labelled datasets.

    Returns:
        The split (empty if the table does not exist).

    Raises:
        SplitError: If the table has no known time field or an event has no parseable time.
    """
    if not store.columns(table):
        return TableSplit(table, frozenset(), frozenset())
    time_field = TIME_FIELDS.get(table)
    if time_field is None or time_field.lower() not in store.columns(table):
        msg = f"No event-time field is known for table {table}; add it to TIME_FIELDS."
        raise SplitError(msg)
    groups: dict[tuple[str, int], list[tuple[datetime.datetime, int]]] = defaultdict(list)
    # Identifiers are quote_identifier() output. See issue #9.
    query = (
        f"SELECT _row, _dataset, _malicious, {quote_identifier(time_field)} "  # nosec B608
        f"FROM {quote_identifier(table)}"
    )
    for row, dataset, label, value in store.connection.execute(query):
        if value is None:
            msg = f"Event {row} of dataset {dataset} has no {time_field}; it cannot be split."
            raise SplitError(msg)
        groups[(str(dataset), int(label))].append((parse_time(str(value)), int(row)))
    dev: set[int] = set()
    held_out: set[int] = set()
    for rows in groups.values():
        first, second = halves(rows)
        dev.update(first)
        held_out.update(second)
    return TableSplit(table, frozenset(dev), frozenset(held_out))
