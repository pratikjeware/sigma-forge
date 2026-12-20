"""Persist every generation attempt and score to SQLite for analysis (README M4).

A *run* is one benchmark invocation. For each task it records every attempt (first
draft, static repairs, dynamic repairs) with the model's answer, the rendered rule, the
validation findings and the dev-split test, which attempt was selected, and the
held-out scores of each stage. Nothing is overwritten: each invocation adds a run, so
iterations of different runs can be compared with plain SQL, for example::

    SELECT kind, avg(json_extract(dev_score, '$.f1')) FROM attempts GROUP BY kind;

The file is separate from the event store, so reloading datasets never touches it.
:meth:`RunStore.open` with ``read_only=True`` gives the web UI's run browser (M7) a
connection that cannot change it, and :meth:`RunStore.runs`,
:meth:`RunStore.attempts` and :meth:`RunStore.held_out` read the records back.
"""

import datetime
import json
import sqlite3
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from forge.bench.detection import Stage
from forge.errors import ForgeError
from forge.generate.generator import GenerationResult
from forge.score import Score
from forge.validate.findings import Finding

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


MAX_LISTED_RUNS: Final = 500


class RunStoreError(ForgeError):
    """The run database cannot be opened, read or written."""


@dataclass(frozen=True, slots=True)
class StoredRun:
    """One recorded run.

    Attributes:
        run_id: The run's id.
        started_at: When it started (ISO 8601, UTC).
        command: What was run, e.g. ``run`` or ``bench detection``.
        config: The run's settings as recorded.
        tasks: Tasks (TTPs) recorded for it.
    """

    run_id: int
    started_at: str
    command: str
    config: dict[str, object]
    tasks: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class StoredAttempt:
    """One recorded attempt, as :meth:`RunStore.record` wrote it.

    Attributes:
        idx: Position in the task's attempts (0 is the first draft).
        kind: ``first``, ``static-repair`` or ``dynamic-repair``.
        selected: Whether it is the task's final attempt.
        cached: Whether the answer came from the LLM cache.
        eval_count: Tokens generated.
        failure: Why the model call failed, if it did.
        rule_yaml: The rendered rule, if the draft could be rendered.
        findings: Validation findings.
        dev_score: Its dev-split score, if it was tested and could run.
        dev_error: Why the dev test could not run, if it could not.
    """

    idx: int
    kind: str
    selected: bool
    cached: bool
    eval_count: int
    failure: str | None
    rule_yaml: str | None
    findings: tuple[Finding, ...]
    dev_score: Score | None
    dev_error: str | None


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


class RunStore:
    """Append-only store of benchmark runs, attempts and scores."""

    def __init__(
        self,
        connection: sqlite3.Connection,
        clock: Callable[[], datetime.datetime] = _now,
        *,
        create: bool = True,
    ) -> None:
        """Wrap an open connection and create the tables if needed.

        Args:
            connection: A connection the store owns from now on.
            clock: Source of run start times (injectable for tests).
            create: Create missing tables (off for a read-only connection).
        """
        self._conn = connection
        self._clock = clock
        if create:
            with self._conn:
                for statement in SCHEMA:
                    self._conn.execute(statement)

    @classmethod
    def open(cls, path: Path, *, read_only: bool = False) -> "RunStore":
        """Open a run database file, creating it unless ``read_only``.

        Raises:
            RunStoreError: If the database cannot be opened, or does not exist yet when
                ``read_only``.
        """
        try:
            if read_only:
                if not path.is_file():
                    msg = f"No run database at {path} yet; `forge run` creates it"
                    raise RunStoreError(msg)
                return cls(
                    sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True), create=False
                )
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

    def runs(self, limit: int = MAX_LISTED_RUNS) -> list[StoredRun]:
        """The most recent runs first, with their task ids in order.

        Raises:
            RunStoreError: If the database cannot be read.
        """
        rows = self._read(
            "SELECT r.id, r.started_at, r.command, r.config, "
            "(SELECT json_group_array(task_id) FROM (SELECT DISTINCT task_id FROM attempts "
            "WHERE run_id = r.id ORDER BY task_id)) "
            "FROM runs r ORDER BY r.id DESC LIMIT ?",
            (limit,),
        )
        return [
            StoredRun(int(i), str(at), str(cmd), json.loads(cfg), tuple(json.loads(tasks)))
            for i, at, cmd, cfg, tasks in rows
        ]

    def attempts(self, run_id: int, task_id: str) -> list[StoredAttempt]:
        """Every attempt of one task of one run, in order.

        Raises:
            RunStoreError: If the database cannot be read.
        """
        rows = self._read(
            "SELECT idx, kind, selected, cached, eval_count, failure, rule_yaml, findings, "
            "dev_score, dev_error FROM attempts WHERE run_id = ? AND task_id = ? ORDER BY idx",
            (run_id, task_id),
        )
        return [
            StoredAttempt(
                idx=int(idx),
                kind=str(kind),
                selected=bool(selected),
                cached=bool(cached),
                eval_count=int(tokens),
                failure=failure,
                rule_yaml=rule,
                findings=tuple(Finding.model_validate(f) for f in json.loads(findings)),
                dev_score=Score.model_validate_json(dev) if dev is not None else None,
                dev_error=dev_error,
            )
            for idx, kind, selected, cached, tokens, failure, rule, findings, dev, dev_error in rows
        ]

    def held_out(self, run_id: int, task_id: str) -> dict[str, Score | None]:
        """One task's held-out score per recorded stage.

        Raises:
            RunStoreError: If the database cannot be read.
        """
        rows = self._read(
            "SELECT stage, score FROM held_out_scores WHERE run_id = ? AND task_id = ? "
            "ORDER BY rowid",
            (run_id, task_id),
        )
        return {
            str(stage): Score.model_validate_json(score) if score is not None else None
            for stage, score in rows
        }

    def _read(self, query: str, params: tuple[object, ...]) -> list[tuple[Any, ...]]:
        try:
            return self._conn.execute(query, params).fetchall()
        except sqlite3.Error as exc:
            msg = f"Cannot read the run database: {exc}"
            raise RunStoreError(msg) from exc
