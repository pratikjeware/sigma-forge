"""Score a Sigma rule on one split of its labelled dataset (README M4, section 10).

The executor node runs a rule over its table; this module turns the matches into the
README's event-level metrics for one dataset and one split (:mod:`forge.execute.split`):

* **TP / FN**: the dataset's malicious events in the split that the rule matches / misses;
* **FP**: benign events in the split that the rule matches, both the dataset's own
  background events and the benign events of every other dataset in the same table
  (the per-log-source benign set). Other datasets' *malicious* events are ignored: they
  are attacks of other techniques, neither a hit nor a false alarm for this one;
* **precision, recall, F1**, the **zero-hit** flag (no TP) and the **noise score**
  (FP per 10,000 benign events);
* up to five **FN and FP samples**, rendered for the repair prompt;
* for a rule that misses or falsely matches events, how many events **each condition
  matches on its own**, which shows the condition that blocks a match (ADR 0028).

:class:`DatasetScorer` is bound to one dataset *and one split* when it is built, so the
dynamic repair loop, which only receives the dev scorer, has no way to read held-out
events or counts.
"""

import json
import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Final

import yaml
from pydantic import BaseModel, ConfigDict

from forge.errors import ForgeError
from forge.execute.loader import EventStore, quote_identifier
from forge.execute.split import Split, TableSplit, split_table
from forge.execute.sqlite_exec import ExecutorError, SigmaExecutor

logger = logging.getLogger(__name__)

MAX_SAMPLES: Final = 5
MAX_VALUE_CHARS: Final = 200
MAX_SAMPLE_CHARS: Final = 1500
NOISE_PER: Final = 10_000


class ScoringError(ForgeError):
    """A dataset cannot be scored (not loaded, or the split belongs to another table)."""


class Score(BaseModel):
    """Event-level counts and metrics of one rule on one dataset split.

    Build it with :meth:`from_counts`, which derives the metrics.

    Attributes:
        malicious: Malicious events of the dataset in the split.
        benign: Benign events in the split (the dataset's own and its table's others).
        tp: Malicious events matched.
        fp: Benign events matched.
        fn: Malicious events missed.
        precision: ``tp / (tp + fp)``; ``None`` when the rule matched nothing.
        recall: ``tp / malicious``; ``None`` when the split has no malicious event.
        f1: ``2tp / (2tp + fp + fn)``; ``None`` when that is ``0/0`` (nothing to find,
            nothing matched).
        zero_hit: The rule matched no malicious event.
        noise_per_10k: False positives per 10,000 benign events (``None`` without any).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    malicious: int
    benign: int
    tp: int
    fp: int
    fn: int
    precision: float | None
    recall: float | None
    f1: float | None
    zero_hit: bool
    noise_per_10k: float | None

    @classmethod
    def from_counts(cls, malicious: int, benign: int, tp: int, fp: int) -> "Score":
        """Derive the metrics from the four counts.

        Example:
            >>> s = Score.from_counts(malicious=4, benign=1000, tp=3, fp=1)
            >>> s.precision, s.recall, s.f1, s.noise_per_10k
            (0.75, 0.75, 0.75, 10.0)
        """
        fn = malicious - tp
        return cls(
            malicious=malicious,
            benign=benign,
            tp=tp,
            fp=fp,
            fn=fn,
            precision=_ratio(tp, tp + fp),
            recall=_ratio(tp, malicious),
            f1=_ratio(2 * tp, 2 * tp + fp + fn),
            zero_hit=tp == 0,
            noise_per_10k=_ratio(fp * NOISE_PER, benign),
        )


def _ratio(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


@dataclass(frozen=True, slots=True)
class ConditionHits:
    """How many events of the split one field condition matches on its own.

    Attributes:
        selection: The selection the condition belongs to.
        condition: The condition as written in the rule, ``field|modifiers: values``.
        tp: Malicious events of the dataset it matches.
        fp: Benign events it matches.
    """

    selection: str
    condition: str
    tp: int
    fp: int


@dataclass(frozen=True, slots=True)
class RuleTest:
    """What testing a rule on one split produced.

    Attributes:
        score: The metrics, or ``None`` if the rule could not run.
        fn_samples: Up to five missed malicious events, rendered for the model.
        fp_samples: Up to five matched benign events, rendered for the model.
        error: Why the rule could not run on the event store, if it could not.
        conditions: Each condition's own matches, for a rule that missed or falsely
            matched events (empty otherwise).
    """

    score: Score | None
    fn_samples: tuple[str, ...] = ()
    fp_samples: tuple[str, ...] = ()
    error: str | None = None
    conditions: tuple[ConditionHits, ...] = ()


def render_event(raw: str, keep: Callable[[str], bool]) -> str:
    r"""Render one stored event for a prompt: kept fields only, values and size bounded.

    Args:
        raw: The event's ``_raw`` JSON (a flat object).
        keep: Which field names to show (the log source's dictionary fields).

    Returns:
        Compact JSON of the kept, non-empty fields, at most ``MAX_SAMPLE_CHARS`` long.

    Example:
        >>> render_event(
        ...     '{"Image": "C:\\\\w.exe", "Hashes": "x", "User": ""}', lambda f: f != "Hashes"
        ... )
        '{"Image": "C:\\\\w.exe"}'
    """
    event = json.loads(raw)
    shown = {
        name: str(value)[:MAX_VALUE_CHARS]
        for name, value in sorted(event.items())
        if keep(name) and value not in (None, "")
    }
    return json.dumps(shown, ensure_ascii=False)[:MAX_SAMPLE_CHARS]


class DatasetScorer:
    """Scores rules on one dataset, restricted to one split of its table."""

    def __init__(
        self,
        store: EventStore,
        dataset_id: str,
        split: TableSplit,
        which: Split,
        keep_field: Callable[[str], bool],
    ) -> None:
        """Bind a scorer to a dataset and one split.

        Args:
            store: Event store with the dataset loaded.
            dataset_id: The attack dataset the rules should detect.
            split: The split of the dataset's table.
            which: The half this scorer may see.
            keep_field: Fields shown in rendered samples.

        Raises:
            ScoringError: If the dataset is not loaded or ``split`` is of another table.
        """
        table = store.loaded().get(dataset_id)
        if table is None:
            msg = f"Dataset {dataset_id!r} is not loaded; run `forge datasets load` first."
            raise ScoringError(msg)
        if split.table != table:
            msg = f"Dataset {dataset_id!r} is in table {table}, not {split.table}"
            raise ScoringError(msg)
        rows = split.rows(which)
        self._store = store
        self._executor = SigmaExecutor(store)
        self._table = table
        self._keep = keep_field
        self.dataset_id = dataset_id
        self.split = which
        self._malicious = store.row_ids(table, dataset_id=dataset_id, malicious=True) & rows
        self._benign = store.row_ids(table, malicious=False) & rows

    def test(self, rule_yaml: str) -> RuleTest:
        """Run a rule and score it on this scorer's split.

        A rule that pySigma cannot compile for the event store (for example one using a
        feature the SQLite backend lacks) is not an exception here: it is a test
        failure the repair loop can act on, returned with ``error`` set.

        Args:
            rule_yaml: One statically valid Sigma rule.

        Returns:
            The score and samples, or the execution error.
        """
        try:
            matches = self._executor.run(rule_yaml)
        except ExecutorError as exc:
            logger.info("rule cannot run", extra={"dataset": self.dataset_id, "error": str(exc)})
            return RuleTest(score=None, error=str(exc))
        if matches.rule.table != self._table:
            return RuleTest(
                score=None,
                error=f"The rule queries table {matches.rule.table}, but the dataset is in "
                f"{self._table}; keep the given log source.",
            )
        tp = matches.row_ids & self._malicious
        fp = matches.row_ids & self._benign
        score = Score.from_counts(len(self._malicious), len(self._benign), len(tp), len(fp))
        return RuleTest(
            score=score,
            fn_samples=self._samples(self._malicious - tp),
            fp_samples=self._samples(fp),
            conditions=self._condition_hits(rule_yaml) if score.fn or score.fp else (),
        )

    def _condition_hits(self, rule_yaml: str) -> tuple[ConditionHits, ...]:
        """Run every field condition of a rule that already ran as a rule of its own.

        Selections that are not a plain mapping (keyword lists, lists of mappings) are
        left out; the generator never writes them.
        """
        rule = yaml.safe_load(rule_yaml)
        hits = []
        for name, selection in rule["detection"].items():
            if not isinstance(selection, dict):
                continue
            for key, value in selection.items():
                detection = {"selection": {key: value}, "condition": "selection"}
                alone = yaml.safe_dump({**rule, "detection": detection}, allow_unicode=True)
                rows = self._executor.run(alone).row_ids
                shown = json.dumps(value, ensure_ascii=False)[:MAX_VALUE_CHARS]
                hits.append(
                    ConditionHits(
                        selection=str(name),
                        condition=f"{key}: {shown}",
                        tp=len(rows & self._malicious),
                        fp=len(rows & self._benign),
                    )
                )
        return tuple(hits)

    def _samples(self, rows: Iterable[int]) -> tuple[str, ...]:
        chosen = sorted(rows)[:MAX_SAMPLES]
        if not chosen:
            return ()
        # Identifier is quote_identifier() output; row ids are bound. See issue #9.
        query = (
            f"SELECT _raw FROM {quote_identifier(self._table)} "  # nosec B608
            "WHERE _row IN (SELECT value FROM json_each(?)) ORDER BY _row"
        )
        result = self._store.connection.execute(query, (json.dumps(chosen),))
        return tuple(render_event(str(raw), self._keep) for (raw,) in result)


class SplitScorers:
    """Builds :class:`DatasetScorer` objects, splitting each table once.

    Splitting a table reads every row, so commands that score many rules share one
    instance.
    """

    def __init__(self, store: EventStore) -> None:
        """Bind to an event store."""
        self._store = store
        self._tables: dict[str, TableSplit] = {}

    def scorer(self, dataset_id: str, which: Split, keep: Callable[[str], bool]) -> DatasetScorer:
        """A scorer for one dataset and split.

        Raises:
            ScoringError: If the dataset is not loaded.
            SplitError: If its table cannot be split.
        """
        table = self._store.loaded().get(dataset_id)
        if table is None:
            msg = f"Dataset {dataset_id!r} is not loaded; run `forge datasets load` first."
            raise ScoringError(msg)
        if table not in self._tables:
            self._tables[table] = split_table(self._store, table)
        return DatasetScorer(self._store, dataset_id, self._tables[table], which, keep)
