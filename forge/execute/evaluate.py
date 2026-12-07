"""Measure one Sigma rule against a labelled dataset (M1's acceptance check).

For a rule and its matching attack dataset this reports:

* **recall**: share of the dataset's malicious (ground-truth) events the rule matches;
* **false positives in the dataset**: benign background events of that file it matches;
* **benign matches elsewhere**: matches among benign events of every *other* loaded
  dataset in the same table. These files exercise unrelated techniques, so their benign
  events form the "unrelated benign set" the M1 acceptance criterion refers to.

The full scorer (precision, F1, zero-hit, noise per 10k events) arrives with M4.
"""

from dataclasses import dataclass

from forge.errors import ForgeError
from forge.execute.loader import EventStore
from forge.execute.sqlite_exec import SigmaExecutor


class EvaluationError(ForgeError):
    """Raised when a rule cannot be evaluated against the requested dataset."""


@dataclass(frozen=True)
class RuleEvaluation:
    """Result of :func:`evaluate_rule`.

    Attributes:
        rule_title: Title of the evaluated rule.
        dataset_id: The attack dataset.
        table: Table both live in.
        malicious_events: Ground-truth malicious events in the dataset.
        true_positives: Malicious events the rule matched.
        false_positives: Benign events of the same dataset the rule matched.
        benign_events_elsewhere: Benign events in other datasets of the table.
        benign_matches_elsewhere: How many of those the rule matched.
    """

    rule_title: str
    dataset_id: str
    table: str
    malicious_events: int
    true_positives: int
    false_positives: int
    benign_events_elsewhere: int
    benign_matches_elsewhere: int

    @property
    def false_negatives(self) -> int:
        """Malicious events the rule missed."""
        return self.malicious_events - self.true_positives

    @property
    def recall(self) -> float | None:
        """True positives over malicious events (``None`` if there are none).

        Example:
            >>> RuleEvaluation("r", "d", "t", 4, 3, 0, 10, 0).recall
            0.75
        """
        if self.malicious_events == 0:
            return None
        return self.true_positives / self.malicious_events


def evaluate_rule(store: EventStore, rule_yaml: str, dataset_id: str) -> RuleEvaluation:
    """Run a rule over its table and score it against one dataset's labels.

    Args:
        store: Event store with the dataset (and, ideally, unrelated datasets) loaded.
        rule_yaml: One Sigma rule as YAML.
        dataset_id: Id of the attack dataset the rule should detect.

    Returns:
        Counts for recall and false-positive checks.

    Raises:
        EvaluationError: If the dataset is not loaded or lives in a different table from
            the one the rule queries.
        forge.execute.sqlite_exec.ExecutorError: If the rule cannot be run.
    """
    table = store.loaded().get(dataset_id)
    if table is None:
        msg = f"Dataset {dataset_id!r} is not loaded; run `forge datasets load` first."
        raise EvaluationError(msg)
    matches = SigmaExecutor(store).run(rule_yaml)
    if matches.rule.table != table:
        msg = (
            f"Rule {matches.rule.title!r} queries table {matches.rule.table}, but dataset "
            f"{dataset_id!r} is in {table}."
        )
        raise EvaluationError(msg)
    malicious = store.row_ids(table, dataset_id=dataset_id, malicious=True)
    benign_here = store.row_ids(table, dataset_id=dataset_id, malicious=False)
    benign_elsewhere = store.row_ids(table, malicious=False) - benign_here
    return RuleEvaluation(
        rule_title=matches.rule.title,
        dataset_id=dataset_id,
        table=table,
        malicious_events=len(malicious),
        true_positives=len(matches.row_ids & malicious),
        false_positives=len(matches.row_ids & benign_here),
        benign_events_elsewhere=len(benign_elsewhere),
        benign_matches_elsewhere=len(matches.row_ids & benign_elsewhere),
    )
