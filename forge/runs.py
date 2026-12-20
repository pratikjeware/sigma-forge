"""Persist every generation attempt and score to SQLite for analysis (README M4).

A *run* is one benchmark invocation. For each task it records every attempt (first
draft, static repairs, dynamic repairs) with the model's answer, the rendered rule, the
validation findings and the dev-split test, which attempt was selected, and the
held-out scores of each stage. Nothing is overwritten: each invocation adds a run, so
iterations of different runs can be compared with plain SQL, for example::

    SELECT kind, avg(json_extract(dev_score, '$.f1')) FROM attempts GROUP BY kind;

The file is separate from the event store, so reloading datasets never touches it.
"""

import datetime
import json
import sqlite3
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Final

from forge.bench.detection import Stage
from forge.errors import ForgeError
from forge.generate.generator import GenerationResult
from forge.score import Score

SCHEMA: Final = (
    "CREATE TABLE IF NOT EXISTS runs ("
    "id INTEGER PRIMARY KEY, started_at TEXT NOT NULL, command TEXT NOT NULL, "
    "config TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS attempts ("
    "run_id INTEGER NOT NULL REFERENCES runs(id), task_id TEXT NOT NULL, "
    "idx INTEGER NOT NULL, kind TEXT NOT NULL, selected INTEGER NOT NULL, "
    "cached INTEGER NOT NULL, eval_count INTEGER NOT NULL, failure TEXT, draft TEXT, "
    "rule_yaml TEXT, findings TEXT NOT NULL, dev_score TEXT, dev_error TEXT, "
    "PRIMARY KEY (run_id, task_id, idx))",
    "CREATE TABLE IF NOT EXISTS held_out_scores ("
    "run_id INTEGER NOT NULL REFERENCES runs(id), task_id TEXT NOT NULL, "
    "stage TEXT NOT NULL, score TEXT, PRIMARY KEY (run_id, task_id, stage))",
)


class RunStoreError(ForgeError):
    """The run database cannot be opened or written."""


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


class RunStore:
    """Append-only store of benchmark runs, attempts and scores."""

    def __init__(
        self,
        connection: sqlite3.Connection,
        clock: Callable[[], datetime.datetime] = _now,
    ) -> None:
        """Wrap an open connection and create the tables if needed.

        Args:
            connection: A connection the store owns from now on.
            clock: Source of run start times (injectable for tests).
        """
        self._conn = connection
        self._clock = clock
        with self._conn:
            for statement in SCHEMA:
                self._conn.execute(statement)

    @classmethod
    def open(cls, path: Path) -> "RunStore":
        """Open (creating if needed) a run database file.

        Raises:
            RunStoreError: If the database cannot be opened.
        """
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            return cls(sqlite3.connect(path))
        except (OSError, sqlite3.Error) as exc:
            msg = f"Cannot open run database {path}: {exc}"
            raise RunStoreError(msg) from exc

    @property
    def connection(self) -> sqlite3.Connection:
        """The underlying connection, for analysis queries."""
        return self._conn

    def close(self) -> None:
        """Close the connection."""
        self._conn.close()

    def start(self, command: str, config: Mapping[str, object]) -> int:
        """Record the start of a run and return its id.

        Args:
            command: What was run, e.g. ``bench detection``.
            config: The run's settings (JSON-serialisable).
        """
        with self._conn:
            cursor = self._conn.execute(
                "INSERT INTO runs (started_at, command, config) VALUES (?, ?, ?)",
                (self._clock().isoformat(), command, json.dumps(config, sort_keys=True)),
            )
        return int(cursor.lastrowid or 0)

    def record(
        self,
        run_id: int,
        task_id: str,
        result: GenerationResult,
        held_out: Mapping[Stage, Score | None],
    ) -> None:
        """Store every attempt of one task and its held-out score per stage.

        Raises:
            RunStoreError: If the task was already recorded for this run.
        """
        selected = result.selected % len(result.attempts)
        rows = [
            (
                run_id,
                task_id,
                i,
                str(a.kind),
                int(i == selected),
                int(a.cached),
                a.eval_count,
                a.failure,
                a.draft.model_dump_json() if a.draft is not None else None,
                a.rule_yaml,
                json.dumps([f.model_dump(mode="json") for f in a.findings]),
                a.test.score.model_dump_json() if a.test and a.test.score else None,
                a.test.error if a.test else None,
            )
            for i, a in enumerate(result.attempts)
        ]
        scores = [
            (run_id, task_id, stage, score.model_dump_json() if score else None)
            for stage, score in held_out.items()
        ]
        try:
            with self._conn:
                self._conn.executemany(
                    "INSERT INTO attempts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows
                )
                self._conn.executemany("INSERT INTO held_out_scores VALUES (?, ?, ?, ?)", scores)
        except sqlite3.Error as exc:
            msg = f"Cannot record task {task_id} of run {run_id}: {exc}"
            raise RunStoreError(msg) from exc
