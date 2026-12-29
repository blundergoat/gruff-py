"""``security.github-actions-pull-request-target`` - risky pull_request_target + PR checkout.

Fires when a workflow triggered by ``pull_request_target`` also checks out the
pull request's code, with ``actions/checkout`` or with ``git`` and ``gh`` commands.
That combination runs untrusted fork code with a read/write token and the
repository's secrets in scope - a well-known privilege-escalation pattern.

Mentioning the pull request elsewhere is harmless, as in a step that only copies the head commit into a status check.
A job or step whose ``if:`` rules out this event or pull requests from forks never does the risky checkout.
"""

import re
from collections.abc import Iterator

import yaml

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.rule import SourceTextRule
from gruffpy.rule.security._github_actions_helper import declared_workflow_events, is_workflow_file, source_line
from gruffpy.rule.security._security_metadata import finding_security_metadata

_TRIGGER_LINE = re.compile(r"^[^#\n]*\bpull_request_target\b", re.MULTILINE)
_PULL_REQUEST_CODE = re.compile(
    r"github\.event\.pull_request\.(?:head\.(?:sha|ref|repo\.(?:full_name|\w+_url))\b|merge_commit_sha)|github\.head_ref|refs/pull/|\bpull/"
)
# ``git reset`` changes the files only with --hard, which may stand anywhere after it.
_GIT_CHECKOUT = re.compile(r"(?>.*?\bgit\b)(?:.*\s(?:checkout|switch|merge|pull|clone)\s|(?=.*\sreset\s).*\s--hard(?!\S))")
_GH_CHECKOUT = re.compile(r"\bgh\s+pr\s+checkout\b")
_ENV_USE = re.compile(r"\$\{\{\s*env\.(\w+)\s*\}\}|\$\{?(\w+)\}?")
_EVENT_TEST = re.compile(r"github\.event_name\s*(==|!=)\s*'(\w+)'")
_SAME_REPOSITORY = frozenset({"github.event.pull_request.head.repo.full_name", "github.repository"})


class GithubActionsPullRequestTargetRule(SourceTextRule):
    """Flag `pull_request_target` workflows that check out the untrusted PR head."""

    ID = "security.github-actions-pull-request-target"

    def definition(self) -> RuleDefinition:
        """Describe the pull-request-target rule as a high-confidence error.

        Error severity reflects the risk of executing untrusted PR-head code with privileged credentials.

        Returns:
            Definition for the github-actions-pull-request-target rule under the
            security pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Risky pull_request_target workflow",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.ERROR,
            confidence=Confidence.HIGH,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag a workflow that pairs ``pull_request_target`` with a checkout of the pull request's code.

        Reports once per workflow, at the ``pull_request_target`` trigger line.

        Args:
            unit: Source file whose raw text is scanned.
            context: Rule execution context (unused - no thresholds).

        Returns:
            A single finding when the dangerous combination is present, else none.
        """
        if not is_workflow_file(unit.file.display_path):
            return []
        trigger = _TRIGGER_LINE.search(unit.source)
        if trigger is None or "pull_request_target" not in declared_workflow_events(unit.source) or not _checks_out_pull_request(unit.source):
            return []
        definition = self.definition()
        return [
            Finding(
                rule_id=definition.id,
                message=(
                    "`pull_request_target` workflow checks out the PR head ref - it runs "
                    "untrusted fork code with a write token and repository secrets in scope."
                ),
                file_path=unit.file.display_path,
                line=source_line(unit.source, trigger.start()),
                severity=definition.default_severity,
                pillar=definition.pillar,
                tier=definition.tier,
                confidence=definition.confidence,
                remediation=(
                    "Use `pull_request` for untrusted PRs, or split into a privileged "
                    "workflow that never checks out PR code; never execute fork code under "
                    "`pull_request_target`."
                ),
                secondary_pillars=definition.secondary_pillars,
                metadata=finding_security_metadata(
                    definition.id,
                    source_label="pull-request-head",
                    sink_label="privileged-workflow",
                ),
            )
        ]


def _checks_out_pull_request(source: str) -> bool:
    """Tell whether a run for a fork's pull request puts that pull request's code into the workspace.

    Args:
        source: Full workflow text.

    Returns:
        True when a step that can run for this event checks the code out, or when a workflow that PyYAML cannot read names it.
    """
    try:
        workflow = yaml.load(source, Loader=yaml.BaseLoader)
    except (yaml.YAMLError, RecursionError):
        return _PULL_REQUEST_CODE.search(source) is not None
    return any(_step_checks_out(step, env) for step, env in _reachable_steps(_mapping(workflow)))


def _reachable_steps(workflow: dict[str, object]) -> Iterator[tuple[dict[str, object], dict[str, object]]]:
    """List what can run when a fork opens a pull request. A job that calls another workflow counts as a step of its own.

    Args:
        workflow: The parsed workflow.

    Yields:
        Each step with the environment variables set for it.
    """
    for job in map(_mapping, _mapping(workflow.get("jobs")).values()):
        if _rules_out_forks(job.get("if")):
            continue
        steps = job.get("steps")
        for step in map(_mapping, [job, *steps] if isinstance(steps, list) else [job]):
            if not _rules_out_forks(step.get("if")):
                yield step, {**_mapping(workflow.get("env")), **_mapping(job.get("env")), **_mapping(step.get("env"))}


def _step_checks_out(step: dict[str, object], env: dict[str, object]) -> bool:
    """Tell whether one step checks out the pull request's code.

    Args:
        step: The step to read.
        env: Environment variables set for the step, whose values may name the pull request.

    Returns:
        True for an ``actions/checkout`` of the pull request, for ``gh pr checkout`` or ``git`` commands that do the same,
        and for a called workflow that is handed the pull request's commit or branch, which it can only want to check out.
    """

    def names_pull_request(text: object) -> bool:
        """Tell whether text names the pull request's code, directly or through an environment variable.

        Args:
            text: A checkout setting or one line of a script.

        Returns:
            True when it names the head commit, branch, repository or merge ref.
        """
        written = _ENV_USE.sub(lambda use: _text(env.get(use[1] or use[2], use[0])), _text(text))
        return _PULL_REQUEST_CODE.search(written) is not None

    uses, settings = _text(step.get("uses")).lower(), _mapping(step.get("with"))
    if uses.startswith("actions/checkout@"):
        return names_pull_request(settings.get("ref")) or names_pull_request(settings.get("repository"))
    if "/.github/workflows/" in uses:
        return any(map(names_pull_request, settings.values()))
    fetched = False
    for line in _text(step.get("run")).split("\n"):
        # A fetch alone leaves the workspace as it was; a later checkout of FETCH_HEAD brings the fetched code in.
        if _GH_CHECKOUT.search(line) or _GIT_CHECKOUT.match(line) and (names_pull_request(line) or fetched and "FETCH_HEAD" in line):
            return True
        fetched = fetched or "git fetch" in line and names_pull_request(line)
    return False


def _rules_out_forks(condition: object) -> bool:
    """Tell whether an ``if:`` always skips this event, or always skips pull requests from forks.

    Args:
        condition: The job's or step's condition, or None when it has none.

    Returns:
        True when one part of a plain ``&&`` chain proves it; any ``||`` leaves the answer open.
    """
    text = _text(condition).strip().removeprefix("${{").removesuffix("}}")
    if "||" in text:
        return False
    for part in map(str.strip, text.split("&&")):
        event = _EVENT_TEST.fullmatch(part)
        if event and (event[1] == "==") != (event[2].lower() == "pull_request_target"):
            return True
        if frozenset(map(str.strip, part.split("=="))) == _SAME_REPOSITORY:
            return True
    return False


def _text(value: object) -> str:
    """Read a workflow value as text.

    Printing a list or mapping can take forever, because YAML aliases let a few lines stand for millions of entries.

    Args:
        value: Any value from the parsed workflow.

    Returns:
        The value itself when it is text, else an empty string.
    """
    return value if isinstance(value, str) else ""


def _mapping(value: object) -> dict[str, object]:
    """Read a workflow value as a mapping.

    Args:
        value: Any value from the parsed workflow.

    Returns:
        The value itself when it is a mapping, else an empty one.
    """
    return value if isinstance(value, dict) else {}
