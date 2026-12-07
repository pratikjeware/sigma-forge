"""Load dataset files into SQLite: one table per log source, one row per event.

Each table has four bookkeeping columns plus one ``TEXT COLLATE NOCASE`` column per
flattened field seen so far (columns are added as new fields appear):

``_row``
    Integer primary key; the executor returns these ids.
``_dataset``
    Manifest id of the file the event came from.
``_malicious``
    Ground-truth label from the manifest's ``malicious_filter`` (1 or 0).
``_raw``
    The flat event as JSON, so nothing is lost even for fields no rule uses.

``NOCASE`` collation matches Sigma's case-insensitive string semantics for ``=``
comparisons (the same choice Zircolite makes). Loading is idempotent: a dataset already
loaded with the same checksum and labels is skipped; otherwise its old rows are replaced
in one transaction.
"""

import json
import logging
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from forge.datasets.manifest import DatasetEntry
from forge.errors import ForgeError
from forge.execute.parse import iter_events

logger = logging.getLogger(__name__)

RESERVED_COLUMNS: Final = ("_row", "_dataset", "_malicious", "_raw")
MAX_FIELD_COLUMNS: Final = 1900  # SQLite's default SQLITE_MAX_COLUMN is 2000.
DEFAULT_MAX_EVENTS: Final = 2_000_000


class LoaderError(ForgeError):
    """Raised when a dataset cannot be loaded into the event store."""


@dataclass(frozen=True)
class LoadResult:
    """Outcome of loading one dataset.

    Attributes:
        dataset_id: Manifest id.
        table: Table the events went into.
        events: Number of events stored.
        malicious: How many of them the filter labelled malicious.
        skipped: True if the dataset was already loaded unchanged.
    """

    dataset_id: str
    table: str
    events: int
    malicious: int
    skipped: bool


def quote_identifier(name: str) -> str:
    """Quote an SQL identifier for SQLite.

    Example:
        >>> quote_identifier("userIdentity.arn"), quote_identifier('a"b')
        ('"userIdentity.arn"', '"a""b"')
    """
    if not name or "\x00" in name:
        msg = f"Invalid column name {name!r}"
        raise LoaderError(msg)
    return '"' + name.replace('"', '""') + '"'


class EventStore:
    """SQLite-backed store of labelled events (see the module docstring for the schema)."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        """Wrap an open connection and create the bookkeeping table if needed.

        Args:
            connection: A connection the store owns from now on.
        """
        self._conn = connection
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS _datasets ("
            "id TEXT PRIMARY KEY, sha256 TEXT NOT NULL, table_name TEXT NOT NULL, "
            "labels TEXT NOT NULL, events INTEGER NOT NULL, malicious INTEGER NOT NULL)"
        )
        self._columns: dict[str, dict[str, str]] = {}

    @classmethod
    def open(cls, path: Path) -> "EventStore":
        """Open (creating if needed) an event store file.

        Raises:
            LoaderError: If the database cannot be opened.
        """
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            return cls(sqlite3.connect(path))
        except (OSError, sqlite3.Error) as exc:
            msg = f"Cannot open event store {path}: {exc}"
            raise LoaderError(msg) from exc

    @property
    def connection(self) -> sqlite3.Connection:
        """The underlying connection (the executor runs queries on it)."""
        return self._conn

    def close(self) -> None:
        """Close the connection."""
        self._conn.close()

    def columns(self, table: str) -> dict[str, str]:
        """Return the table's columns as ``{lowercased name: name}`` (empty if absent)."""
        cached = self._columns.get(table)
        if cached is None:
            rows = self._conn.execute(f"PRAGMA table_info({quote_identifier(table)})")
            cached = {str(row[1]).lower(): str(row[1]) for row in rows}
            self._columns[table] = cached
        return cached

    def ensure_columns(self, table: str, names: Iterable[str]) -> None:
        """Add any missing field columns (as NULL for existing rows) to ``table``.

        Raises:
            LoaderError: If a name is reserved, invalid, or the column limit is reached.
        """
        existing = self.columns(table)
        for name in names:
            # Checked first: a field named like a bookkeeping column (``_row``) already
            # "exists" and would otherwise overwrite it.
            if name.startswith("_"):
                msg = f"Field {name!r} clashes with the store's reserved '_' column prefix"
                raise LoaderError(msg)
            if name.lower() in existing:
                continue
            if len(existing) - len(RESERVED_COLUMNS) >= MAX_FIELD_COLUMNS:
                msg = f"Table {table} would exceed {MAX_FIELD_COLUMNS} field columns"
                raise LoaderError(msg)
            self._conn.execute(
                f"ALTER TABLE {quote_identifier(table)} "
                f"ADD COLUMN {quote_identifier(name)} TEXT COLLATE NOCASE"
            )
            existing[name.lower()] = name

    def _create_table(self, table: str) -> None:
        self._conn.execute(
            f"CREATE TABLE IF NOT EXISTS {quote_identifier(table)} ("
            "_row INTEGER PRIMARY KEY, _dataset TEXT NOT NULL, "
            "_malicious INTEGER NOT NULL, _raw TEXT NOT NULL)"
        )
        self._conn.execute(
            f"CREATE INDEX IF NOT EXISTS {quote_identifier(table + '_by_dataset')} "
            f"ON {quote_identifier(table)} (_dataset, _malicious)"
        )
        self._columns.pop(table, None)

    def load(
        self, entry: DatasetEntry, path: Path, max_events: int = DEFAULT_MAX_EVENTS
    ) -> LoadResult:
        """Load one dataset file, labelling each event with the manifest filter.

        Args:
            entry: The dataset's manifest entry.
            path: The downloaded file.
            max_events: Safety bound on the number of events read from one file.

        Returns:
            What was stored.

        Raises:
            LoaderError: If the file cannot be parsed or stored. The previous contents
                for this dataset are kept in that case (the transaction rolls back).
        """
        labels = entry.malicious_filter.model_dump_json()
        table = entry.logsource.table
        previous = self._conn.execute(
            "SELECT sha256, labels, table_name, events, malicious FROM _datasets WHERE id = ?",
            (entry.id,),
        ).fetchone()
        if previous is not None and tuple(previous[:3]) == (entry.sha256, labels, table):
            return LoadResult(entry.id, table, int(previous[3]), int(previous[4]), skipped=True)
        try:
            with self._conn:
                events, malicious = self._replace(entry, path, table, labels, max_events)
        except (sqlite3.Error, ForgeError, OSError) as exc:
            self._columns.clear()  # ALTERs inside the failed transaction were rolled back.
            msg = f"Cannot load dataset {entry.id} from {path}: {exc}"
            raise LoaderError(msg) from exc
        logger.info("loaded dataset", extra={"dataset": entry.id, "events": events})
        return LoadResult(entry.id, table, events, malicious, skipped=False)

    def _replace(
        self, entry: DatasetEntry, path: Path, table: str, labels: str, max_events: int
    ) -> tuple[int, int]:
        self._create_table(table)
        for old_table in self._conn.execute(
            "SELECT table_name FROM _datasets WHERE id = ?", (entry.id,)
        ).fetchall():
            # Identifier is quote_identifier() output; values are bound. See issue #9.
            self._conn.execute(
                f"DELETE FROM {quote_identifier(old_table[0])} WHERE _dataset = ?",  # nosec B608
                (entry.id,),
            )
        events = malicious = 0
        for event in iter_events(path, entry.format):
            events += 1
            if events > max_events:
                msg = f"more than {max_events} events; raise the limit if this is expected"
                raise LoaderError(msg)
            label = entry.malicious_filter.matches(event)
            malicious += label
            self._insert(table, entry.id, event, label=label)
        self._conn.execute(
            "INSERT OR REPLACE INTO _datasets VALUES (?, ?, ?, ?, ?, ?)",
            (entry.id, entry.sha256, table, labels, events, malicious),
        )
        return events, malicious

    def _insert(self, table: str, dataset_id: str, event: dict[str, str], *, label: bool) -> None:
        # SQLite column names are case-insensitive, so fields differing only in case share
        # one column; the first spelling (and its value) in the event wins.
        unique: dict[str, tuple[str, str]] = {}
        for name, value in event.items():
            unique.setdefault(name.lower(), (name, value))
        self.ensure_columns(table, (name for name, _ in unique.values()))
        existing = self.columns(table)
        columns = ["_dataset", "_malicious", "_raw", *(existing[key] for key in unique)]
        values = [
            dataset_id,
            int(label),
            json.dumps(event, ensure_ascii=False),
            *(value for _, value in unique.values()),
        ]
        placeholders = ", ".join("?" * len(columns))
        # Identifier is quote_identifier() output; values are bound. See issue #9.
        self._conn.execute(
            f"INSERT INTO {quote_identifier(table)} "  # nosec B608
            f"({', '.join(quote_identifier(c) for c in columns)}) VALUES ({placeholders})",
            values,
        )

    def row_ids(
        self, table: str, *, dataset_id: str | None = None, malicious: bool | None = None
    ) -> frozenset[int]:
        """Return the ``_row`` ids of a table, optionally filtered by dataset and label.

        Args:
            table: Table name.
            dataset_id: Only rows from this dataset.
            malicious: Only rows with this ground-truth label.

        Returns:
            The matching row ids (empty if the table does not exist).
        """
        if not self.columns(table):
            return frozenset()
        clauses, params = [], []
        if dataset_id is not None:
            clauses.append("_dataset = ?")
            params.append(dataset_id)
        if malicious is not None:
            clauses.append("_malicious = ?")
            params.append(str(int(malicious)))
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        # Identifier is quote_identifier() output; values are bound. See issue #9.
        query = f"SELECT _row FROM {quote_identifier(table)}{where}"  # nosec B608
        rows = self._conn.execute(query, params)
        return frozenset(int(row[0]) for row in rows)

    def count_by_dataset(self, table: str, row_ids: Iterable[int]) -> dict[str, int]:
        """Count the given rows of ``table`` per dataset.

        Args:
            table: Table name.
            row_ids: ``_row`` ids, for example a rule's matches.

        Returns:
            ``{dataset id: number of those rows}``; datasets with none are omitted.
        """
        ids = json.dumps(sorted(row_ids))
        # Identifier is quote_identifier() output; values are bound. See issue #9.
        rows = self._conn.execute(
            f"SELECT _dataset, count(*) FROM {quote_identifier(table)} "  # nosec B608
            "WHERE _row IN (SELECT value FROM json_each(?)) GROUP BY _dataset",
            (ids,),
        )
        return {str(row[0]): int(row[1]) for row in rows}

    def loaded(self) -> dict[str, str]:
        """Return ``{dataset id: table}`` for every loaded dataset."""
        rows = self._conn.execute("SELECT id, table_name FROM _datasets ORDER BY id")
        return {str(row[0]): str(row[1]) for row in rows}
