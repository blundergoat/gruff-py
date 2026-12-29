"""Check the reasons developers leave beside suppression directives.

A finding points to a directive the reviewer cannot yet assess. A tracker reference can supply that reason.
The rule keeps `noqa` codes separate from neighbouring directives such as `isort:skip`.
Ignore comments that directly follow another one on the same line are not its reason.
A comment block directly above the line can give the reason when it talks about the check being ignored.
A line-length ignore needs none, because its code already says that the line is too long.
"""

import re
from dataclasses import dataclass

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.rule import Rule
from gruffpy.source.comment_scanner import SourceComment, is_tool_comment, scan_comments

_DIRECTIVE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Codes stay uppercase even under IGNORECASE, and a comma may lead into another tool's directive.
    re.compile(
        r"(?P<directive>noqa(?:\s*:\s*(?-i:[A-Z]+[0-9]*)(?:[,\s]+(?-i:[A-Z]+[0-9]*))*)?)"
        r"(?=\s*(?:#|--|-|:|,|$))",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?P<directive>type:\s*ignore(?:\[[^\]]+\])?)(?=\s*(?:#|--|-|:|$))",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?P<directive>pyright:\s*ignore(?:\[[^\]]+\])?)(?=\s*(?:#|--|-|:|$))",
        re.IGNORECASE,
    ),
    re.compile(r"(?P<directive>pragma:\s*no\s+cover)(?=\s*(?:#|--|-|:|$))", re.IGNORECASE),
    re.compile(
        r"(?P<directive>gruff:\s*disable(?:-next|-file)?\s*=\s*[A-Za-z0-9_.-]+"
        r"(?:\s*,\s*[A-Za-z0-9_.-]+)*)(?=\s*(?:#|--|-|:|$))",
        re.IGNORECASE,
    ),
    # Kept last on purpose: when an earlier pattern also matches the comment, that pattern decides the outcome.
    # ty reads its comment only directly after a ``#`` and in lower case, so the pattern does too.
    # A sentence that names the comment, or a word ending in "ty", therefore stays quiet.
    re.compile(r"(?:^|#)\s*(?P<directive>ty:\s*ignore(?:\[[^\]]+\])?)(?=\s*(?:#|--|-|:|$))"),
)
_GENERIC_REASONS = frozenset(
    {
        "because",
        "fix",
        "ignore",
        "needed",
        "silence",
        "temporary",
        "todo",
        "works",
    }
)
_WORD_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9_-]*")
# ``urllib3#3072``, ``GH-1234`` and ``#1234`` each name the issue that explains the suppression.
_TRACKER_REFERENCE = re.compile(r"\b[A-Za-z][\w.-]*#\d+\b|\b[A-Z]{2,}-\d+\b|(?<![\w#])#\d{2,}\b")
# A second comment starts at a ``#`` that opens the tail or follows whitespace, not one inside ``urllib3#3072``.
_SECOND_COMMENT = re.compile(r"(?:^|\s)#")
# Another tool's directive after a comma, such as ``isort:skip``, is not a rationale.
_FOREIGN_DIRECTIVE = re.compile(r"[A-Za-z][\w.-]*\s*:\s*[\w.,=\[\]-]+")
_LINE_LENGTH_IGNORE = re.compile(r"noqa\s*:\s*E501", re.IGNORECASE)
# A comment above explains the code more often than the ignore, so it must name the checker, the ignore, typing or old callers.
_ABOUT_THE_CHECK = re.compile(
    r"\b(?:mypy|pyright|pylance|flake8|pylint|ruff|linters?|noqa|typing|type[- ](?:check\w*|errors?|ignored?))\b"
    r"|(?<![-\w])ignor(?:e[ds]?|ing)\b|\bbackwards?[- ]compatib",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class _DirectiveMatch:
    """Record a suppression comment and the reason text found beside it.

    The rule uses this record to decide whether the comment needs a finding.
    The location points a reviewer back to the directive they can amend.
    """

    comment: SourceComment
    directive: str
    reason: str
    has_reason: bool


class IgnoreDirectiveReasonRule(Rule):
    """Report suppression comments that lack a substantive reason.

    A code reviewer can use the finding to ask why a warning was suppressed at this location.
    The rule reads actual comment tokens so directive examples inside strings stay quiet.
    """

    ID = "docs.ignore-directive-reason"

    def definition(self) -> RuleDefinition:
        """Return the rule metadata used by the registry and reporters.

        Returns:
            Definition for the ignore directive rationale rule.
        """
        return RuleDefinition(
            id=self.ID,
            name="Ignore directive reason",
            pillar=Pillar.DOCUMENTATION,
            tier=RuleTier.V01,
            default_severity=Severity.WARNING,
            confidence=Confidence.HIGH,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Analyze source comments for unexplained suppression directives.

        Args:
            unit: Source unit whose comments should be scanned.
            context: Rule execution context. Unused; present for the rule API.

        Returns:
            Findings for suppression comments without substantive reasons.
        """
        del context
        definition = self.definition()
        lines = unit.source.split("\n")
        return [
            _directive_finding(unit, definition, match)
            for comment in scan_comments(unit.source)
            if (match := _unexplained_directive(comment)) is not None and not _is_explained_above(lines, comment.line)
        ]


def _is_explained_above(lines: list[str], directive_line: int) -> bool:
    """Check whether the comment block directly above a line of code explains the directive on that line.

    Args:
        lines: Source lines of the file.
        directive_line: One-based line that holds the directive.

    Returns:
        True when that block gives a substantive reason about the check. False for a directive on a line of its own.
    """
    block: list[str] = []
    index = directive_line - 1
    if lines[index].lstrip().startswith("#"):
        return False
    while index > 0 and lines[index - 1].lstrip().startswith("#"):
        index -= 1
        block.append(lines[index].strip().lstrip("#: "))
    # A line above can end in a directive of its own, which explains nothing.
    text = " ".join(part for line in reversed(block) for part in line.split("  #") if not is_tool_comment(part))
    return _ABOUT_THE_CHECK.search(text) is not None and _is_substantive_reason(text)


def _unexplained_directive(comment: SourceComment) -> _DirectiveMatch | None:
    """Return the first suppression directive in a comment when the text beside it lacks a substantive rationale.

    Patterns run in `_DIRECTIVE_PATTERNS` order so a substantive reason on the first matched directive ends the check cleanly.

    Args:
        comment: Scanned Python comment token whose body text is checked for suppression directives.

    Returns:
        `_DirectiveMatch` carrying the comment, directive, and extracted reason when unexplained; None when no directive needs a reason or the
        reason is substantive.
    """
    body = comment.body
    # Check each supported linter, type-checker, coverage, and gruff suppression pattern in priority order.
    for pattern in _DIRECTIVE_PATTERNS:
        match = pattern.search(body)
        # Move on to the next directive family when this pattern does not appear in the comment.
        if match is None:
            continue
        directive = match.group("directive").strip()
        # Keep looking, because another tool's ignore on the same line still needs a reason.
        if _LINE_LENGTH_IGNORE.fullmatch(directive):
            continue
        reason = _extract_reason(body, match.end()).strip()
        # A substantive explanation or issue tracker reference satisfies reviewers, so suppress the finding.
        if _is_substantive_reason(reason):
            return None
        return _DirectiveMatch(
            comment=comment,
            directive=directive,
            reason=reason,
            has_reason=bool(reason),
        )
    return None


def _extract_reason(body: str, directive_end: int) -> str:
    """Extract the developer's rationale after a matched directive, stripping leading separators or foreign directives.

    Handles second inline comments (`# ...`) and common separators (`,`, `--`, `-`, `:`), while refusing to treat a neighbouring tool directive
    such as `, isort:skip` as an explanation. Further ignore comments that directly follow the directive explain nothing about it.

    Args:
        body: Full comment body containing the matched suppression directive.
        directive_end: Character offset immediately after the matched directive token.

    Returns:
        Stripped rationale text; an empty string when nothing follows, when only another tool directive follows after a comma, or when a second
        `#` directly follows and leads to nothing but further ignore comments. Text after such further ignore comments is the rationale.
    """
    tail = body[directive_end:].strip()
    # Nothing after the directive means the developer left a bare suppression with no rationale.
    if not tail:
        return ""
    second_comment = _SECOND_COMMENT.search(tail)
    # A trailing `# ...` (for example `# type: ignore[arg-type]  # urllib3#3072`) carries the rationale after `#`.
    if second_comment is not None:
        rationale = tail[second_comment.end() :].strip()
        # With no text between the directive and that `#`, ignore comments at the start of the second comment explain nothing.
        return _reason_after_ignore_comments(rationale) if second_comment.start() == 0 else rationale
    return _without_separator(tail)


def _without_separator(tail: str) -> str:
    """Drop the separator developers place between a directive and its explanation.

    Args:
        tail: Stripped, non-empty text that follows a directive in the same comment.

    Returns:
        The text after a leading `,`, `--`, `-` or `:`; empty when a comma leads only to another tool's directive.
    """
    # A comma may introduce another tool directive (`# noqa:F401, isort:skip`), which must not count as a reason.
    if tail.startswith(","):
        remainder = tail[1:].strip()
        return "" if _FOREIGN_DIRECTIVE.fullmatch(remainder) else remainder
    # Strip `--`, `-`, or `:` separators developers commonly place between a directive and its explanation.
    if tail.startswith("--"):
        return tail[2:].strip()
    if tail.startswith("-"):
        return tail[1:].strip()
    if tail.startswith(":"):
        return tail[1:].strip()
    return tail


def _reason_after_ignore_comments(second_comment_text: str) -> str:
    """Return what a second comment says once the ignore comments it starts with are set aside.

    Two ignore comments on one line, such as a mypy comment followed by a ty comment, explain nothing about each other. Only the text after
    them can be a reason, so `# ty: ignore[invalid-assignment] -- fix` leaves `fix`.

    Args:
        second_comment_text: Stripped text that follows the second `#` of a comment.

    Returns:
        The text unchanged when it does not start with an ignore comment matched by `_DIRECTIVE_PATTERNS`. Otherwise the text after the
        leading ignore comments and any separator, which is empty when nothing else follows.
    """
    remaining = second_comment_text
    # Each pass consumes one ignore comment and the `#` after it, so a long run of them costs no call depth.
    while remaining:
        matches = (pattern.match(remaining) for pattern in _DIRECTIVE_PATTERNS)
        match = next((found for found in matches if found is not None), None)
        if match is None:
            break
        remaining = remaining[match.end() :].strip()
        # Text that follows an ignore comment without a new `#` is the reason given for the whole run.
        if remaining and not remaining.startswith("#"):
            return _without_separator(remaining)
        remaining = remaining.removeprefix("#").strip()
    return remaining


def _is_substantive_reason(reason: str) -> bool:
    """Accept a suppression rationale that cites an issue tracker reference or at least two non-generic words.

    Prevents single-word filler like `# noqa -- temporary` or `# type: ignore  # fix` from silencing reviewer visibility.

    Args:
        reason: Stripped rationale text extracted after the directive; empty string when omitted.

    Returns:
        True when the text includes a tracker key (such as `GH-1234`) or two meaningful words; False for empty or filler text.
    """
    # A tracker reference (for example `urllib3#3072` or `GH-1234`) points reviewers to the full context elsewhere.
    if _TRACKER_REFERENCE.search(reason):
        return True
    words = [word.lower() for word in _WORD_PATTERN.findall(reason)]
    # Empty or punctuation-only text gives the reviewer no explanation.
    if not words:
        return False
    # Reject lone generic filler words like `ignore`, `temporary`, or `todo`.
    if len(words) == 1 and words[0] in _GENERIC_REASONS:
        return False
    meaningful = [word for word in words if word not in _GENERIC_REASONS]
    return len(meaningful) >= 2


def _directive_finding(
    unit: AnalysisUnit,
    definition: RuleDefinition,
    match: _DirectiveMatch,
) -> Finding:
    """Build the finding reported on the comment line of a directive that lacks a substantive reason.

    The message says the directive is used without a reason when the extracted reason is empty and with a generic reason otherwise; the remediation
    text is fixed.

    Args:
        unit: Analysis unit whose display path names the finding's file.
        definition: Rule definition that supplies the rule id, default severity, pillar, tier, confidence and secondary pillars.
        match: Unexplained directive whose comment line, directive text and reason fill the finding.

    Returns:
        A Finding that starts and ends on the directive comment's line, with the directive, reasonPresent and reason recorded in its metadata.
    """
    reason_message = "without a reason" if not match.has_reason else "with a generic reason"
    return Finding(
        rule_id=definition.id,
        message=f"Suppression directive {match.directive!r} is used {reason_message}.",
        file_path=unit.file.display_path,
        line=match.comment.line,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=match.comment.line,
        remediation=("Add a short rationale that names the compatibility, framework, or testing reason for the suppression."),
        secondary_pillars=definition.secondary_pillars,
        metadata={
            "directive": match.directive,
            "reasonPresent": match.has_reason,
            "reason": match.reason,
        },
    )
