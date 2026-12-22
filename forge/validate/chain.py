"""The validator chain: ``sigma check``, fields, logic, ATT&CK tags, IOC-only lint.

A rule passes when no validator reports an error. The checks after ``sigma check`` need a
parsed rule, so a rule ``sigma check`` cannot parse gets only the parse findings (the
model fixes those first).
"""

from dataclasses import dataclass

from forge.attack.catalog import AttackCatalog
from forge.fields.dictionary import FieldDictionaries
from forge.validate.attack_tags import ExpectedAttack, check_tags
from forge.validate.fields import check_fields
from forge.validate.findings import Finding
from forge.validate.ioc import check_ioc_only
from forge.validate.logic import ReportText, check_logic
from forge.validate.schema import SigmaChecker


@dataclass(frozen=True)
class ValidationReport:
    """Everything the chain found for one rule.

    Attributes:
        findings: All findings, in chain order.
    """

    findings: tuple[Finding, ...]

    @property
    def passed(self) -> bool:
        """Whether no finding is an error."""
        return not self.errors

    @property
    def errors(self) -> tuple[Finding, ...]:
        """The blocking findings."""
        return tuple(f for f in self.findings if f.blocking)

    @property
    def warnings(self) -> tuple[Finding, ...]:
        """The non-blocking findings."""
        return tuple(f for f in self.findings if not f.blocking)


class RuleValidator:
    """Runs every static validator on a rule."""

    def __init__(
        self, checker: SigmaChecker, dictionaries: FieldDictionaries, catalog: AttackCatalog
    ) -> None:
        """Create the chain.

        Args:
            checker: The ``sigma check`` runner.
            dictionaries: Field dictionaries.
            catalog: The ATT&CK release for tag checks.
        """
        self._checker = checker
        self._dictionaries = dictionaries
        self._catalog = catalog

    @property
    def dictionaries(self) -> FieldDictionaries:
        """The field dictionaries the chain checks against."""
        return self._dictionaries

    def validate(
        self,
        rule_yaml: str,
        expected: ExpectedAttack | None = None,
        report: ReportText | None = None,
    ) -> ValidationReport:
        """Validate one rule.

        Args:
            rule_yaml: The rule as YAML.
            expected: The TTP the rule was generated for; its technique and tactic tags
                are then required.
            report: The TTP's text; command lines must not be searched for its prose.

        Returns:
            The findings of every validator.
        """
        checked = self._checker.check(rule_yaml)
        if checked.rule is None:
            return ValidationReport(checked.findings)
        rule = checked.rule
        # An invalid condition has no logic to check; the model fixes the condition first.
        bad_condition = any(f.code == "sigma.condition" for f in checked.findings)
        findings = [
            *checked.findings,
            *check_fields(rule, self._dictionaries),
            *([] if bad_condition else check_logic(rule, report)),
            *check_tags((str(t) for t in rule.tags), self._catalog, expected),
            *check_ioc_only(rule),
        ]
        return ValidationReport(tuple(dict.fromkeys(findings)))
