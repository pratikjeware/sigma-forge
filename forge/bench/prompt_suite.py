"""The prompt regression suite (M6), run with promptfoo against a local model.

A small, fixed set of cases (``bench/promptfoo/promptfooconfig.yaml``) exercises each
prompt Sigma Forge sends, built by the same code as the pipeline:

* ``behaviours``: extraction step 1 on a short, authored report excerpt; every evidence
  quote must be found in the excerpt and every expected keyword covered;
* ``mapping``: extraction step 2 on one behaviour with fixed candidates; the expected
  techniques must be picked and nothing outside the candidates;
* ``generation``: a first rule draft for a generation task with fixed SigmaHQ
  examples; the rendered rule must pass the whole static validator chain.

Inputs are fixed (no retrieval), so a change in results comes from the prompts or the
model, not the indexes. promptfoo calls the three functions at the end of this module
through ``bench/promptfoo/hooks.py``: :func:`prompt` builds the chat messages,
:func:`call_api` asks Ollama with the stage's JSON schema (cached like every other
call) and :func:`get_assert` grades the answer.

:func:`prompt_fingerprint` hashes every prompt file and the suite itself; a passing
run is recorded with that fingerprint (``forge bench prompts --record``), and CI fails
when the prompts change without a new passing run (``forge bench prompts --check``).
"""

import datetime
import functools
import hashlib
import json
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Annotated, Any, Final, Literal

import httpx
import yaml
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from forge.attack.catalog import AttackCatalog
from forge.bench.generation import TaskFile, load_tasks, task_ttp
from forge.config import Settings, load_settings
from forge.errors import ForgeError
from forge.extract.extractor import Behaviour, behaviour_messages, mapping_messages, quote_in_text
from forge.fields.dictionary import load_dictionaries
from forge.generate.draft import DraftError, RuleDraft, RuleMetadata, render_rule
from forge.generate.generator import generation_messages
from forge.llm.cache import FileResponseCache
from forge.llm.client import ChatMessage, GenerationOptions, OllamaClient
from forge.models import BehaviourAnswer, LogSource, MappingAnswer, RawBehaviour
from forge.rag.sigma_index import SigmaCorpus
from forge.validate.attack_tags import ExpectedAttack
from forge.validate.chain import RuleValidator
from forge.validate.schema import SigmaChecker

SUITE_FILE: Final = Path("bench/promptfoo/promptfooconfig.yaml")
PROMPT_PACKAGES: Final = ("forge.extract", "forge.generate")
MAX_BUNDLE_BYTES: Final = 256 * 1024 * 1024
_STAMP: Final = RuleMetadata(
    id=uuid.UUID("00000000-0000-4000-8000-000000000000"),
    date=datetime.date(2026, 1, 1),
    author="Sigma Forge prompt suite",
)
TechniqueId = Annotated[str, Field(pattern=r"^T\d{4}(\.\d{3})?$")]
SuiteStage = Literal["behaviours", "mapping", "generation"]


class PromptSuiteError(ForgeError):
    """A suite case is malformed or names something that does not exist."""


class BehavioursCase(BaseModel):
    """Extraction step 1 on an authored excerpt.

    Attributes:
        report: The excerpt (made up, harmless).
        expect: Keywords; each must appear in some grounded behaviour or its quote.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    stage: Literal["behaviours"]
    report: Annotated[str, Field(min_length=1, max_length=8000)]
    expect: Annotated[list[Annotated[str, Field(min_length=1)]], Field(min_length=1)]


class MappingCase(BaseModel):
    """Extraction step 2 for one behaviour with fixed candidates.

    Attributes:
        behaviour: The behaviour sentence.
        evidence: Its evidence quote.
        candidates: Candidate technique IDs offered to the model.
        expect: IDs that must be picked (each one of the candidates).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    stage: Literal["mapping"]
    behaviour: Annotated[str, Field(min_length=1, max_length=500)]
    evidence: Annotated[str, Field(min_length=1, max_length=2000)]
    candidates: Annotated[list[TechniqueId], Field(min_length=1, max_length=15)]
    expect: Annotated[list[TechniqueId], Field(min_length=1)]


class GenerationCase(BaseModel):
    """A first rule draft for a generation task.

    Attributes:
        task: A task ID of ``bench/generation/tasks.yaml``.
        examples: SigmaHQ rules shown as examples, as paths below the rules directory.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    stage: Literal["generation"]
    task: Annotated[str, Field(min_length=1, max_length=100)]
    examples: Annotated[list[str], Field(max_length=5)] = []


Case = Annotated[BehavioursCase | MappingCase | GenerationCase, Field(discriminator="stage")]
AnyCase = BehavioursCase | MappingCase | GenerationCase
_CASE: Final[TypeAdapter[AnyCase]] = TypeAdapter(Case)
_SCHEMAS: Final[dict[SuiteStage, type[BaseModel]]] = {
    "behaviours": BehaviourAnswer,
    "mapping": MappingAnswer,
    "generation": RuleDraft,
}


def parse_case(variables: Mapping[str, object]) -> AnyCase:
    """Read a case (a promptfoo test's ``case`` variable).

    Raises:
        PromptSuiteError: If the variables do not describe a valid case.
    """
    try:
        return _CASE.validate_python(dict(variables))
    except ValidationError as exc:
        msg = f"Invalid prompt-suite case: {exc}"
        raise PromptSuiteError(msg) from exc


class Resources:
    """What the cases need, loaded on first use from the settings."""

    def __init__(self, settings: Settings) -> None:
        """Bind to settings; nothing is read until a case needs it."""
        self.settings = settings

    @functools.cached_property
    def catalog(self) -> AttackCatalog:
        """The pinned ATT&CK catalogue."""
        return AttackCatalog.from_bundle(self.settings.attack_bundle, max_bytes=MAX_BUNDLE_BYTES)

    @functools.cached_property
    def corpus(self) -> SigmaCorpus:
        """The pinned SigmaHQ rules."""
        return SigmaCorpus.from_directory(self.settings.sigma_rules_dir)

    @functools.cached_property
    def tasks(self) -> TaskFile:
        """The generation tasks."""
        return load_tasks(self.settings.generation_tasks)

    @functools.cached_property
    def validator(self) -> RuleValidator:
        """The static validator chain, as the generator uses it."""
        checker = SigmaChecker(self.settings.attack_bundle, self.settings.pysigma_cache_dir)
        dictionaries = load_dictionaries(self.settings.field_dictionaries_dir)
        return RuleValidator(checker, dictionaries, self.catalog)


def _behaviour(case: MappingCase, catalog: AttackCatalog) -> Behaviour:
    candidates = []
    for technique_id in case.candidates:
        technique = catalog.get(technique_id)
        if technique is None or not technique.active:
            msg = f"Candidate {technique_id} is not a current ATT&CK technique"
            raise PromptSuiteError(msg)
        candidates.append(technique)
    raw = RawBehaviour(
        behaviour=case.behaviour,
        evidence_quote=case.evidence,
        platform="windows",
        suggested_logsource=LogSource(product="windows"),
        observables=[],
        technique_hint="",
    )
    return Behaviour(raw=raw, candidates=tuple(candidates))


def _generation(case: GenerationCase, res: Resources) -> list[ChatMessage]:
    task = res.tasks.select([case.task])[0]
    dictionary = res.validator.dictionaries.for_logsource(task.logsource.as_sigma())
    if dictionary is None:
        msg = f"Task {task.id}: no field dictionary for {task.logsource.label}"
        raise PromptSuiteError(msg)
    by_path = {doc.path: doc for doc in res.corpus.rules.values()}
    missing = [p for p in case.examples if p not in by_path]
    if missing:
        msg = f"Example rule(s) not in the SigmaHQ corpus: {', '.join(missing)}"
        raise PromptSuiteError(msg)
    examples = [by_path[p] for p in case.examples]
    return generation_messages(task_ttp(task, res.catalog), dictionary, examples)


def case_messages(case: AnyCase, res: Resources) -> list[ChatMessage]:
    """The chat messages the pipeline would send for this case."""
    if isinstance(case, BehavioursCase):
        return behaviour_messages(case.report)
    if isinstance(case, MappingCase):
        return mapping_messages(_behaviour(case, res.catalog))
    return _generation(case, res)


def case_options(stage: SuiteStage, settings: Settings) -> GenerationOptions:
    """The options the pipeline uses for this stage (so cache entries are shared)."""
    num_ctx = settings.generate_num_ctx if stage == "generation" else settings.extract_num_ctx
    return GenerationOptions(
        temperature=settings.temperature, seed=settings.seed, num_ctx=num_ctx, think=settings.think
    )


@dataclass(frozen=True, slots=True)
class Grade:
    """promptfoo's grading result: pass, a score in [0, 1] and why."""

    passed: bool
    score: float
    reason: str

    def as_promptfoo(self) -> dict[str, object]:
        """The ``GradingResult`` dictionary promptfoo expects."""
        return {"pass": self.passed, "score": self.score, "reason": self.reason}


def _grade_behaviours(case: BehavioursCase, output: str) -> Grade:
    answer = BehaviourAnswer.model_validate_json(output)
    grounded = [b for b in answer.behaviours if quote_in_text(b.evidence_quote, case.report)]
    texts = [f"{b.behaviour} {b.evidence_quote}".lower() for b in grounded]
    missing = [k for k in case.expect if not any(k.lower() in t for t in texts)]
    ungrounded = len(answer.behaviours) - len(grounded)
    score = round(1 - len(missing) / len(case.expect), 4)
    problems = [f"not covered: {', '.join(missing)}"] if missing else []
    problems += [f"{ungrounded} quote(s) not in the excerpt"] if ungrounded else []
    return Grade(not problems, score, "; ".join(problems) or f"{len(grounded)} grounded behaviours")


def _grade_mapping(case: MappingCase, output: str, catalog: AttackCatalog) -> Grade:
    answer = MappingAnswer.model_validate_json(output)
    picked = set()
    for mapping in answer.techniques:
        technique = catalog.resolve(mapping.technique_id.strip().upper())
        picked.add(technique.id if technique is not None else mapping.technique_id)
    outside = sorted(picked - set(case.candidates))
    missing = sorted(set(case.expect) - picked)
    score = round(1 - len(missing) / len(set(case.expect)), 4)
    problems = [f"missed {', '.join(missing)}"] if missing else []
    problems += [f"picked non-candidates {', '.join(outside)}"] if outside else []
    return Grade(not problems, score, "; ".join(problems) or f"picked {', '.join(sorted(picked))}")


def _grade_generation(case: GenerationCase, output: str, res: Resources) -> Grade:
    task = res.tasks.select([case.task])[0]
    draft = RuleDraft.model_validate_json(output)
    try:
        rule = render_rule(draft, task.logsource.as_sigma(), _STAMP)
    except DraftError as exc:
        return Grade(passed=False, score=0.0, reason=f"draft cannot be rendered: {exc}")
    report = res.validator.validate(rule, ExpectedAttack(task.technique_id, task.tactic))
    errors = sorted({f.code for f in report.findings if f.blocking})
    if errors:
        return Grade(passed=False, score=0.0, reason=f"validation errors: {', '.join(errors)}")
    return Grade(passed=True, score=1.0, reason="rule passes static validation")


def grade(case: AnyCase, output: str, res: Resources) -> Grade:
    """Grade a model answer for a case (an answer that is not the stage's JSON fails)."""
    try:
        if isinstance(case, BehavioursCase):
            return _grade_behaviours(case, output)
        if isinstance(case, MappingCase):
            return _grade_mapping(case, output, res.catalog)
        return _grade_generation(case, output, res)
    except ValidationError as exc:
        return Grade(passed=False, score=0.0, reason=f"answer does not match the schema: {exc}")


def prompt_fingerprint(suite: Path = SUITE_FILE) -> dict[str, str]:
    """SHA-256 of every prompt file and of the suite, keyed by name.

    Raises:
        PromptSuiteError: If the suite file cannot be read.
    """
    hashes = {}
    for package in PROMPT_PACKAGES:
        folder = resources.files(package) / "prompts"
        for item in sorted(folder.iterdir(), key=lambda i: i.name):
            if item.name.endswith(".md"):
                name = f"{package.replace('.', '/')}/prompts/{item.name}"
                hashes[name] = hashlib.sha256(item.read_bytes()).hexdigest()
    try:
        hashes[suite.as_posix()] = hashlib.sha256(suite.read_bytes()).hexdigest()
    except OSError as exc:
        msg = f"Cannot read the prompt suite {suite}: {exc}"
        raise PromptSuiteError(msg) from exc
    return hashes


@functools.cache
def _default_resources() -> Resources:
    return Resources(load_settings())


def _vars(context: Mapping[str, Any]) -> Mapping[str, object]:
    """The test's ``case`` variable (one mapping, so promptfoo does not expand its lists)."""
    variables = context.get("vars")
    case = variables.get("case") if isinstance(variables, Mapping) else None
    if not isinstance(case, Mapping):
        msg = "The promptfoo test has no `case` variable"
        raise PromptSuiteError(msg)
    return case


def prompt(context: Mapping[str, Any]) -> str:
    """Build the promptfoo prompt: the case's chat messages as JSON."""
    messages = case_messages(parse_case(_vars(context)), _default_resources())
    return json.dumps([m.model_dump() for m in messages])


def call_api(
    _prompt: str,  # promptfoo's rendered prompt; the messages are rebuilt from the vars
    options: Mapping[str, Any],
    context: Mapping[str, Any],
) -> dict[str, object]:
    """Answer as the promptfoo provider: ask the model for the case, with the stage's JSON schema.

    The model is ``config.model`` of the provider, else FORGE_MODEL. Errors are
    returned as promptfoo's ``error`` field, so the case fails with the reason.
    """
    res = _default_resources()
    settings = res.settings
    config = options.get("config") or {}
    model = str(config.get("model") or settings.model)
    try:
        case = parse_case(_vars(context))
        messages = case_messages(case, res)
        with httpx.Client(
            base_url=str(settings.ollama_url), timeout=settings.llm_timeout_s
        ) as http:
            client = OllamaClient(
                http,
                cache=FileResponseCache(settings.cache_dir),
                max_response_bytes=settings.llm_max_response_bytes,
            )
            answer = client.chat_structured(
                model, messages, _SCHEMAS[case.stage], case_options(case.stage, settings)
            )
    except ForgeError as exc:
        return {"error": str(exc)}
    return {
        "output": answer.value.model_dump_json(),
        "metadata": {"model": model, "cached": answer.cached},
    }


def get_assert(output: str, context: Mapping[str, Any]) -> dict[str, object]:
    """Grade as the promptfoo assertion: the answer for the case."""
    try:
        return grade(parse_case(_vars(context)), output, _default_resources()).as_promptfoo()
    except ForgeError as exc:
        return Grade(passed=False, score=0.0, reason=str(exc)).as_promptfoo()


class _PromptfooStats(BaseModel):
    successes: int
    failures: int
    errors: int = 0


class _PromptfooResponse(BaseModel):
    metadata: dict[str, object] | None = None


class _PromptfooResult(BaseModel):
    success: bool
    response: _PromptfooResponse | None = None


class _PromptfooResults(BaseModel):
    stats: _PromptfooStats
    results: list[_PromptfooResult]


class _PromptfooOutput(BaseModel):
    """The parts of ``promptfoo eval --output out.json`` (promptfoo 0.128) that are used."""

    results: _PromptfooResults


class PromptSuiteRecord(BaseModel):
    """The last passing suite run, committed as ``bench/promptfoo/last-pass.json``.

    Attributes:
        model: The model the suite passed with.
        cases: Cases run (all passed).
        prompts: :func:`prompt_fingerprint` when the run was recorded.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    model: str
    cases: int
    prompts: dict[str, str]


def suite_cases(suite: Path = SUITE_FILE) -> int:
    """Number of test cases in the promptfoo config.

    Raises:
        PromptSuiteError: If the file cannot be read or has no ``tests`` list.
    """
    try:
        tests = yaml.safe_load(suite.read_text(encoding="utf-8")).get("tests")
    except (OSError, AttributeError, yaml.YAMLError) as exc:
        msg = f"Cannot read the prompt suite {suite}: {exc}"
        raise PromptSuiteError(msg) from exc
    if not isinstance(tests, list) or not tests:
        msg = f"The prompt suite {suite} has no tests"
        raise PromptSuiteError(msg)
    return len(tests)


def record_run(output: bytes, suite: Path = SUITE_FILE) -> PromptSuiteRecord:
    """Turn a promptfoo output file into a record, if every case of the suite passed.

    Raises:
        PromptSuiteError: If the output is not promptfoo's, a case failed or errored,
            it covers another number of cases than the suite, or several models.
    """
    try:
        results = _PromptfooOutput.model_validate_json(output).results
    except ValidationError as exc:
        msg = f"Not a promptfoo output file: {exc}"
        raise PromptSuiteError(msg) from exc
    stats, expected = results.stats, suite_cases(suite)
    if stats.failures or stats.errors or not all(r.success for r in results.results):
        msg = f"The suite did not pass: {stats.failures} failed, {stats.errors} errors"
        raise PromptSuiteError(msg)
    if len(results.results) != expected:
        msg = f"The run has {len(results.results)} results; the suite has {expected} cases"
        raise PromptSuiteError(msg)
    models = {
        str(r.response.metadata.get("model"))
        for r in results.results
        if r.response is not None and r.response.metadata is not None
    }
    if len(models) != 1:
        msg = f"Expected one model in the run, found {sorted(models) or 'none'}"
        raise PromptSuiteError(msg)
    return PromptSuiteRecord(model=models.pop(), cases=expected, prompts=prompt_fingerprint(suite))


def changed_prompts(record: PromptSuiteRecord, current: Mapping[str, str]) -> list[str]:
    """Prompt files (and the suite) that changed since the recorded passing run.

    Example:
        >>> r = PromptSuiteRecord(model="m", cases=1, prompts={"a": "1", "b": "2"})
        >>> changed_prompts(r, {"a": "1", "b": "3", "c": "4"})
        ['b', 'c']
    """
    names = set(record.prompts) | set(current)
    return sorted(n for n in names if record.prompts.get(n) != current.get(n))
