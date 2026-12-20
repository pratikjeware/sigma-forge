"""KQL conversion through the isolated pySigma 1.x sidecar (ADR 0020).

pySigma-backend-kusto 1.0.1, the newest release on 2026-12-20, requires pySigma 1.x,
and Sigma Forge runs on pySigma 2.x (ADR 0004). Instead of patching the backend or
downgrading the whole project, the backend lives in its own locked environment,
``toolchains/kusto`` (``uv sync --project toolchains/kusto --locked``), and
:class:`KustoSidecar` runs its ``kql_convert.py`` as a subprocess: the pipeline name is
the only argument, the rule goes to stdin and one JSON object comes back on stdout.

Which pipeline a rule gets is decided here (:func:`kql_pipeline`): Windows rules with a
category (``process_creation``, ``registry_set``) use ``microsoft_xdr`` (Defender XDR
advanced hunting tables such as ``DeviceProcessEvents``); Windows ``security`` rules
use ``azure_monitor`` (the Sentinel ``SecurityEvent`` table). The backend has no
pipeline for the other log sources Sigma Forge supports, so they are not converted.
"""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from forge.errors import ForgeError
from forge.proc import CommandError, CommandRunner, run_command

SCRIPT: Final = "kql_convert.py"
PYTHON: Final = Path(".venv/bin/python")
TIMEOUT_S: Final = 60.0
SETUP_HINT: Final = "uv sync --project toolchains/kusto --locked"


class KustoToolchainError(ForgeError):
    """The KQL sidecar is not set up, crashed or answered something unexpected."""


class KqlRejectedError(ForgeError):
    """The Kusto backend rejected the rule (an answer about the rule, not the toolchain)."""


def kql_pipeline(logsource: dict[str, str]) -> str | None:
    """The Kusto pipeline for a rule's log source, or ``None`` if there is none.

    Example:
        >>> kql_pipeline({"product": "windows", "category": "process_creation"})
        'microsoft_xdr'
        >>> kql_pipeline({"product": "windows", "service": "security"})
        'azure_monitor'
        >>> kql_pipeline({"product": "aws", "service": "cloudtrail"}) is None
        True
    """
    if logsource.get("product") != "windows":
        return None
    if logsource.get("service") == "security":
        return "azure_monitor"
    if logsource.get("category") is not None:
        return "microsoft_xdr"
    return None


@dataclass(frozen=True)
class KustoSidecar:
    """Runs ``kql_convert.py`` in the ``toolchains/kusto`` environment.

    Attributes:
        directory: The ``toolchains/kusto`` directory (FORGE_KUSTO_TOOLCHAIN_DIR).
        runner: How to run the subprocess (injectable for tests).
    """

    directory: Path
    runner: CommandRunner = run_command

    @classmethod
    def locate(cls, directory: Path, runner: CommandRunner = run_command) -> "KustoSidecar":
        """Return the sidecar in ``directory`` after checking it is set up.

        Raises:
            KustoToolchainError: If the script or the environment's Python is missing.
        """
        sidecar = cls(directory, runner)
        for path in (sidecar.script, sidecar.python):
            if not path.is_file():
                msg = (
                    f"The KQL toolchain is not set up ({path} is missing); run "
                    f"`{SETUP_HINT}`, or leave out --target kql"
                )
                raise KustoToolchainError(msg)
        return sidecar

    @property
    def script(self) -> Path:
        """The conversion script."""
        return self.directory / SCRIPT

    @property
    def python(self) -> Path:
        """The sidecar environment's interpreter."""
        return self.directory / PYTHON

    def convert(self, rule_yaml: str, pipeline: str) -> list[str]:
        """Convert one rule to KQL with ``pipeline``.

        Returns:
            The KQL queries.

        Raises:
            KqlRejectedError: If the backend rejected the rule.
            KustoToolchainError: If the sidecar failed to run or answered nonsense.
        """
        try:
            done = self.runner(
                [str(self.python.absolute()), str(self.script.absolute()), pipeline],
                stdin=rule_yaml,
                timeout_s=TIMEOUT_S,
            )
        except CommandError as exc:
            msg = f"The KQL sidecar failed: {exc}"
            raise KustoToolchainError(msg) from exc
        answer = _answer(done.stdout, done.stderr)
        if done.returncode == 1 and isinstance(answer.get("error"), str):
            raise KqlRejectedError(str(answer["error"]))
        queries = answer.get("queries")
        if done.returncode != 0 or not isinstance(queries, list):
            msg = f"The KQL sidecar exited with {done.returncode}: {done.stderr.strip()[-500:]}"
            raise KustoToolchainError(msg)
        return [str(q) for q in queries]


def _answer(stdout: str, stderr: str) -> dict[str, object]:
    try:
        answer = json.loads(stdout)
    except json.JSONDecodeError as exc:
        msg = f"The KQL sidecar did not answer JSON: {stderr.strip()[-500:] or stdout[:200]}"
        raise KustoToolchainError(msg) from exc
    if not isinstance(answer, dict):
        msg = "The KQL sidecar answered JSON that is not an object"
        raise KustoToolchainError(msg)
    return answer
