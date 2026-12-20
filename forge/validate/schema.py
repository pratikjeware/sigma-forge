"""``sigma check`` in process: parse a rule with pySigma and run its rule validators.

``sigma check`` (sigma-cli) loads rules with pySigma, reports parsing and condition
errors, then runs every installed pySigma validator. SigmaHQ's CI runs it with
``--fail-on-issues`` and ``tests/sigma_cli_conf.yml``, which enables all validators
except the TLP tag checks. :class:`SigmaChecker` does the same in process and turns
every error and issue into a blocking :class:`~forge.validate.findings.Finding`.

Two deliberate differences, recorded in ADR 0015:

* ATT&CK data comes from the pinned bundle ``forge attack download`` fetches (via
  pySigma's documented ``mitre_attack.set_url``), not from GitHub at run time, so the
  check works offline and uses the same release as the tag validator.
* The D3FEND tag validator is off: it downloads D3FEND data on the first tag it sees,
  and generated rules may only carry ATT&CK tags (:mod:`forge.validate.attack_tags`),
  so it could never report anything.

Versions checked: pySigma 2.4.0 and sigma-cli 4.1.2 (``sigma/cli/check.py``).
"""

import dataclasses
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import yaml
from sigma.collection import SigmaCollection
from sigma.data import mitre_attack
from sigma.exceptions import SigmaError
from sigma.modifiers import reverse_modifier_mapping
from sigma.plugins import InstalledSigmaPlugins
from sigma.rule import SigmaDetectionItem, SigmaRule
from sigma.validators.base import SigmaRuleValidator, SigmaValidationIssue

from forge.errors import ForgeError
from forge.validate.findings import Finding, error

EXCLUDED_VALIDATORS: Final = frozenset({"tlptag", "tlpv1_tag", "d3_fendtag"})
"""SigmaHQ's exclusions (TLP tags) plus D3FEND (see the module docstring)."""

MAX_RULE_BYTES: Final = 64 * 1024

MAX_DETAIL_CHARS: Final = 300
"""Longest rendering of one issue detail; pySigma's reprs of detection items run to pages."""

FIX_HINTS: Final[Mapping[str, str]] = {
    "AllWithoutContainsModifierIssue": (
        "Fix: 'all' does not mean exact match; it means every value of the list must appear, "
        "so it only works together with 'contains' and two or more values. For an exact "
        "match use no modifier; for alternatives list the values without 'all'."
    ),
    "EscapedWildcardIssue": (
        "Fix: a backslash right before * or ? makes the wildcard a literal character. Never "
        "write \\* or \\?: with contains, startswith or endswith drop the trailing *, and "
        "instead of a * between path parts match the distinctive part (for example endswith "
        "\\tool.exe)."
    ),
    "NumberAsStringIssue": (
        "Fix: a number needs no modifier; give the plain number as the value (for example "
        "4688, not contains 4688)."
    ),
}
"""Repair guidance added to the pySigma issues models get wrong, keyed by issue class.

pySigma's descriptions say what is wrong but not how to fix it; these hints were written
from the failures in the first M3 benchmark run (ADR 0018).
"""


class SigmaCheckError(ForgeError):
    """The checker cannot be set up (for example the ATT&CK bundle is missing)."""


@dataclass(frozen=True)
class CheckResult:
    """The parsed rule (when it parsed) and everything ``sigma check`` reported.

    Attributes:
        rule: The pySigma rule, or ``None`` if the YAML is not one parsable rule.
        findings: Parse, condition and validator errors.
    """

    rule: SigmaRule | None
    findings: tuple[Finding, ...]


class SigmaChecker:
    """Runs the ``sigma check`` validations on one rule at a time."""

    def __init__(
        self, attack_bundle: Path, cache_dir: Path, validators: Iterable[str] | None = None
    ) -> None:
        """Point pySigma at the local ATT&CK bundle and select the validators.

        pySigma keeps its ATT&CK source in module state, so this affects every pySigma
        user in the process; Sigma Forge only ever uses the pinned bundle.

        Args:
            attack_bundle: The ATT&CK STIX bundle (``FORGE_ATTACK_BUNDLE``).
            cache_dir: Where pySigma may cache the parsed ATT&CK data.
            validators: Validator identifiers to run; default all installed ones except
                :data:`EXCLUDED_VALIDATORS`.

        Raises:
            SigmaCheckError: If the bundle does not exist or a validator is unknown.
        """
        if not attack_bundle.is_file():
            msg = f"ATT&CK bundle {attack_bundle} not found; run `forge attack download`."
            raise SigmaCheckError(msg)
        mitre_attack.set_cache_dir(str(cache_dir))
        mitre_attack.set_url(str(attack_bundle))
        installed = _installed_validators()
        names = sorted(set(installed) - EXCLUDED_VALIDATORS) if validators is None else validators
        unknown = sorted(set(names) - set(installed))
        if unknown:
            msg = f"Unknown pySigma validators: {', '.join(unknown)}"
            raise SigmaCheckError(msg)
        self._validators: dict[str, type[SigmaRuleValidator]] = {n: installed[n] for n in names}

    @property
    def validator_names(self) -> list[str]:
        """Identifiers of the validators that run."""
        return sorted(self._validators)

    def check(self, rule_yaml: str) -> CheckResult:
        """Parse ``rule_yaml`` and validate it.

        Args:
            rule_yaml: One Sigma detection rule as YAML.

        Returns:
            The parsed rule (``None`` when it is not valid Sigma) and the findings; no
            findings means the rule passes ``sigma check --fail-on-issues``.
        """
        rule, findings = _parse(rule_yaml)
        if rule is None or findings:
            # Validators assume a rule whose condition parses.
            return CheckResult(rule, tuple(findings))
        issues = [
            (name, issue)
            for name, validator_class in self._validators.items()
            for issue in _run(validator_class(), rule)
        ]
        return CheckResult(rule, tuple(_issue_finding(n, i) for n, i in issues))


def _installed_validators() -> dict[str, type[SigmaRuleValidator]]:
    """Validator classes found by plugin discovery, as ``sigma check`` uses them.

    pySigma annotates the discovered mapping as holding instances but stores classes;
    checking each value keeps the types honest without a cast.
    """
    found: dict[str, type[SigmaRuleValidator]] = {}
    for name, value in InstalledSigmaPlugins.autodiscover().validators.items():
        candidate: object = value
        if not (isinstance(candidate, type) and issubclass(candidate, SigmaRuleValidator)):
            msg = f"pySigma plugin discovery returned {value!r} for validator {name!r}"
            raise SigmaCheckError(msg)
        found[name] = candidate
    return found


def _run(validator: SigmaRuleValidator, rule: SigmaRule) -> list[SigmaValidationIssue]:
    """One fresh validator per rule, so state from other rules cannot leak in."""
    return [*validator.validate(rule), *validator.finalize()]


def _parse(rule_yaml: str) -> tuple[SigmaRule | None, list[Finding]]:
    if len(rule_yaml.encode()) > MAX_RULE_BYTES:
        return None, [error("sigma.size", f"The rule is larger than {MAX_RULE_BYTES} bytes.")]
    try:
        collection = SigmaCollection.from_yaml(rule_yaml, collect_errors=True)
    except (SigmaError, yaml.YAMLError) as exc:
        return None, [error("sigma.parse", f"The rule is not valid Sigma YAML: {exc}")]
    rules = [r for r in collection.rules if isinstance(r, SigmaRule)]
    if len(collection.rules) != 1 or len(rules) != 1:
        msg = f"Expected exactly one Sigma detection rule, found {len(collection.rules)} documents."
        return None, [error("sigma.parse", msg)]
    rule = rules[0]
    errors = [*collection.errors, *rule.errors]
    if errors:
        messages = dict.fromkeys(str(e) for e in errors)
        return None, [error("sigma.parse", m) for m in messages]
    return rule, _condition_errors(rule)


def _condition_errors(rule: SigmaRule) -> list[Finding]:
    names = list(rule.detection.detections)
    findings = []
    for condition in rule.detection.parsed_condition:
        try:
            condition.parse()
        except SigmaError as exc:
            msg = (
                f"Condition {condition.condition!r}: {exc}. The selections are named "
                f"{', '.join(names)}; a condition uses these exact names (for example "
                f"{' and '.join(names)}), or a pattern that matches them (all of selection_* "
                "matches only names that start with selection_)."
            )
            findings.append(error("sigma.condition", msg))
    return findings


def _issue_finding(validator_name: str, issue: SigmaValidationIssue) -> Finding:
    details = ", ".join(
        f"{f.name}={_describe(getattr(issue, f.name))}"
        for f in dataclasses.fields(issue)
        if f.name not in {"rules", "severity", "description"}
    )
    message = issue.description + (f" ({details})" if details else "")
    hint = FIX_HINTS.get(type(issue).__name__)
    return error(f"sigma.{validator_name}", f"{message} {hint}" if hint else message)


def _describe(value: object) -> str:
    """A short, model-readable rendering of an issue detail."""
    if isinstance(value, SigmaDetectionItem):
        modifiers = "".join(
            f"|{reverse_modifier_mapping.get(m.__name__, m.__name__)}" for m in value.modifiers
        )
        text = f"{value.field}{modifiers}: {[str(v) for v in value.value]}"
    elif isinstance(value, set | frozenset):
        text = str(sorted(getattr(v, "__name__", str(v)) for v in value))
    else:
        text = str(value)
    return text if len(text) <= MAX_DETAIL_CHARS else text[: MAX_DETAIL_CHARS - 3] + "..."
