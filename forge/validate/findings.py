"""The common result type of every static validator.

Each validator returns :class:`Finding` items. An ``error`` blocks the rule (it goes back
to the repair loop and is never emitted); a ``warning`` is reported but does not fail
validation. Codes are stable strings (``fields.unknown``, ``sigma.attacktag``, ...) so the
benchmark can count failures by kind.
"""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict


class Severity(StrEnum):
    """How serious a finding is."""

    ERROR = "error"
    WARNING = "warning"


class Finding(BaseModel):
    """One problem a validator found.

    Attributes:
        code: Stable identifier, ``<validator>.<kind>``.
        severity: ``error`` fails validation; ``warning`` does not.
        message: Actionable text, written so it can be fed back to the model as is.

    Example:
        >>> Finding(code="fields.unknown", severity=Severity.ERROR, message="x").blocking
        True
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    code: str
    severity: Severity
    message: str

    @property
    def blocking(self) -> bool:
        """Whether the finding fails validation."""
        return self.severity is Severity.ERROR


def error(code: str, message: str) -> Finding:
    """Shorthand for an error finding."""
    return Finding(code=code, severity=Severity.ERROR, message=message)


def warning(code: str, message: str) -> Finding:
    """Shorthand for a warning finding."""
    return Finding(code=code, severity=Severity.WARNING, message=message)
