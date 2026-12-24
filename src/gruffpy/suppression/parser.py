"""Tokenizer-backed parser for explicit ``# gruff: ...`` rule suppression comments.

Reads ``disable=``, ``disable-next=`` and ``disable-file=`` directives from the comment tokens of each Python file a run scans.
The run uses the parsed directives to silence the named rules' findings.

A malformed directive or an unknown rule ID becomes a ``SuppressionDiagnostic`` that the run lists in its diagnostics.
"""

import io
import re
import tokenize
from dataclasses import dataclass, field
from typing import Literal

from gruffpy.rule_ids import canonical_rule_id

_DIRECTIVE_RE = re.compile(
    r"^\s*(?P<directive>[a-z-]+)\s*=\s*(?P<rule_ids>.*?)\s*$",
    re.IGNORECASE,
)
_GRUFF_COMMENT_RE = re.compile(r"\bgruff\s*:\s*(?P<body>.*)", re.IGNORECASE)
_RULE_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$")
_REASON_SUFFIX_RE = re.compile(r"\s+(?:--?|#).*$")

SuppressionDirective = Literal["disable", "disable-next", "disable-file"]
_VALID_DIRECTIVES: frozenset[str] = frozenset({"disable", "disable-next", "disable-file"})

# The 0.5 IDs removed in 0.6.0, listed in UPGRADING.md. A typo should get different advice from a retired rule.
_RETIRED_0_5_RULE_IDS = frozenset(
    {
        "complexity.halstead-volume",
        "complexity.maintainability-index",
        "dead-code.unused-private-function",
        "docs.complex-branch-rationale",
        "docs.useless-docstring",
        "modernisation.f-string-candidate",
        "naming.boolean-prefix",
        "naming.confusing-name",
        "naming.hungarian-notation",
        "naming.module-name-mismatch",
        "security.django-mark-safe",
        "security.sql-concatenation",
        "security.unsanitized-markdown-interpolation",
        "sensitive-data.high-entropy-string",
        "sensitive-data.pii-test-fixture",
        "test-quality.conditional-logic",
        "test-quality.eager-test",
        "test-quality.exception-type-only",
        "test-quality.extends-production-class",
        "test-quality.loop-in-test",
        "test-quality.magic-number-assertion",
        "test-quality.mock-without-expectation",
        "test-quality.multiple-aaa-cycles",
        "test-quality.mystery-guest",
        "test-quality.parametrize-annotation",
        "test-quality.private-reflection",
        "test-quality.skipped-without-reason",
        "test-quality.sleep-in-test",
        "test-quality.tautological-type-assertion",
        "test-quality.trivial-snapshot",
        "waste.commented-out-code",
        "waste.empty-class",
        "waste.one-line-function",
        "waste.redundant-variable",
        "waste.unused-import",
        "waste.unused-parameter",
    }
)
# The 0.6 IDs removed in 0.7.0, also listed in UPGRADING.md.
_RETIRED_0_6_RULE_IDS = frozenset(
    {
        "security.dangerous-function-call",
        "security.django-raw-sql",
        "security.github-actions-secrets-in-pr",
        "security.header-injection",
        "security.variable-import",
    }
)


def retired_rule_release(rule_id: str) -> str | None:
    """Return the release that retired a rule, so feedback can say to remove the ID instead of treating it as a typo.

    Args:
        rule_id: Rule ID that is not in the current catalogue.

    Returns:
        The version that removed the rule, such as ``0.7.0``; None for an ID no release retired.
    """
    if rule_id in _RETIRED_0_5_RULE_IDS:
        return "0.6.0"
    if rule_id in _RETIRED_0_6_RULE_IDS:
        return "0.7.0"
    return None


@dataclass(frozen=True, slots=True)
class SuppressionDiagnostic:
    """A non-finding problem found while parsing suppression comments.

    Attributes:
        type: Diagnostic category.
        message: Human-readable diagnostic text.
        line: One-based source line for the directive.
        directive: Parsed directive name, if available.
        rule_id: Parsed rule id, if available.
    """

    type: str
    message: str
    line: int
    directive: str | None = None
    rule_id: str | None = None


@dataclass(frozen=True, slots=True)
class ParsedSuppressions:
    """Suppression rules parsed for one source file.

    Attributes:
        file_disabled_rule_ids: Rule ids disabled for the whole file.
        line_disabled_rule_ids: Rule ids disabled on specific source lines.
        next_line_disabled_rule_ids: Rule ids disabled by previous-line directives.
        diagnostics: Non-finding suppression parser diagnostics.
    """

    file_disabled_rule_ids: frozenset[str] = frozenset()
    line_disabled_rule_ids: dict[int, frozenset[str]] = field(default_factory=dict)
    next_line_disabled_rule_ids: dict[int, frozenset[str]] = field(default_factory=dict)
    diagnostics: tuple[SuppressionDiagnostic, ...] = ()

    def disabled_on_line(self, line: int) -> frozenset[str]:
        """Return rule ids disabled for a physical source line.

        Args:
            line: One-based physical source line.

        Returns:
            Rule ids disabled directly on the line or by disable-next. The set is empty when neither supplies any rule ids.
        """
        same_line = self.line_disabled_rule_ids.get(line, frozenset())
        next_line = self.next_line_disabled_rule_ids.get(line, frozenset())
        return same_line | next_line


def parse_suppressions(
    source: str,
    *,
    known_rule_ids: frozenset[str] | None = None,
) -> ParsedSuppressions:
    """Parse gruff suppression comments from source text.

    Args:
        source: Source text to scan.
        known_rule_ids: Accepted rule ids; None skips registry checking. With a set, unknown ids are reported and suppress nothing.

    Returns:
        File, same-line and next-line suppression ids with diagnostics. Rejected directives can produce diagnostics even when no ids are accepted.
        If tokenization fails, only comments collected before the failure contribute to the result.
    """
    # Text without the gruff marker cannot contain a directive, so large non-Python inputs need no tokenization for suppressions.
    if "gruff" not in source.casefold():
        return ParsedSuppressions()

    file_rule_ids: set[str] = set()
    line_rule_ids: dict[int, set[str]] = {}
    next_line_rule_ids: dict[int, set[str]] = {}
    diagnostics: list[SuppressionDiagnostic] = []

    for comment in _comment_tokens(source):
        parsed = _parse_comment(comment.text, comment.line, known_rule_ids)
        diagnostics.extend(parsed.diagnostics)
        if not parsed.rule_ids:
            continue
        if parsed.directive == "disable-file":
            file_rule_ids.update(parsed.rule_ids)
        elif parsed.directive == "disable-next":
            _add_line_rule_ids(next_line_rule_ids, comment.line + 1, parsed.rule_ids)
        elif parsed.directive == "disable":
            _add_line_rule_ids(line_rule_ids, comment.line, parsed.rule_ids)

    return ParsedSuppressions(
        file_disabled_rule_ids=frozenset(file_rule_ids),
        line_disabled_rule_ids=_freeze_line_map(line_rule_ids),
        next_line_disabled_rule_ids=_freeze_line_map(next_line_rule_ids),
        diagnostics=tuple(diagnostics),
    )


@dataclass(frozen=True, slots=True)
class _CommentToken:
    """Source comment token with its physical line number."""

    text: str
    line: int


@dataclass(frozen=True, slots=True)
class _ParsedComment:
    """Parsed suppression directive plus diagnostics for one comment."""

    directive: SuppressionDirective | None
    rule_ids: frozenset[str]
    diagnostics: tuple[SuppressionDiagnostic, ...] = ()


@dataclass(frozen=True, slots=True)
class _DirectiveParts:
    """Validated suppression directive name plus its raw rule-id tokens."""

    directive: SuppressionDirective
    raw_rule_ids: tuple[str, ...]


def _comment_tokens(source: str) -> list[_CommentToken]:
    """Collect every comment with its physical line number, using the tokenizer so string contents are never read as comments.

    A TokenError or SyntaxError from the tokenizer, including IndentationError on a bad dedent, does not propagate. The comments collected before the
    failure are returned instead, because suppressions are also parsed for files that do not parse.

    Args:
        source: Full source text of the file being scanned.

    Returns:
        Comment tokens in source order. The list is partial when tokenization stopped early, and empty when the source has no comments.
    """
    tokens: list[_CommentToken] = []
    try:
        stream = io.StringIO(source).readline
        for token in tokenize.generate_tokens(stream):
            if token.type == tokenize.COMMENT:
                tokens.append(_CommentToken(text=token.string, line=token.start[0]))
    except (tokenize.TokenError, SyntaxError):
        # If a bad dedent or unfinished input stops tokenization, keep earlier comments and let the AST parser report syntax errors.
        return tokens
    return tokens


def _parse_comment(
    comment_text: str,
    line: int,
    known_rule_ids: frozenset[str] | None,
) -> _ParsedComment:
    """Turn one source comment into its suppression directive, the rule ids that may suppress findings, and any parser diagnostics.

    The gruff: marker is matched case-insensitively wherever gruff starts a word in the comment, with optional whitespace around the colon. A comment
    without the marker is ignored silently, without diagnostics.

    Args:
        comment_text: Raw comment token text, including the leading hash.
        line: One-based physical line of the comment, recorded on every diagnostic.
        known_rule_ids: Rule ids that a suppression may name. When None, the unknown-rule check is skipped and every well-formed id is accepted.

    Returns:
        A parsed comment whose directive is None and whose rule ids are empty when the comment has no gruff marker (no diagnostics) or a malformed
        directive (one parse-error diagnostic). Otherwise it holds the directive, the accepted ids, and one diagnostic per rejected item.
        If every id is rejected, the directive is still present but suppresses no findings.
    """
    marker = _GRUFF_COMMENT_RE.search(comment_text)
    if marker is None:
        return _ParsedComment(directive=None, rule_ids=frozenset())

    parts, diagnostics = _parse_directive_parts(marker.group("body"), line)
    if parts is None:
        return _ParsedComment(directive=None, rule_ids=frozenset(), diagnostics=diagnostics)

    accepted, diagnostics = _accepted_rule_ids(
        parts.raw_rule_ids,
        directive=parts.directive,
        line=line,
        known_rule_ids=known_rule_ids,
    )
    return _ParsedComment(
        directive=parts.directive,
        rule_ids=frozenset(accepted),
        diagnostics=diagnostics,
    )


def _parse_directive_parts(
    body: str,
    line: int,
) -> tuple[_DirectiveParts | None, tuple[SuppressionDiagnostic, ...]]:
    """Check that the text after a gruff: marker names a supported directive and at least one rule id, and split out the raw ids.

    A trailing reason starts with whitespace followed by -, -- or #, and it is removed before matching. Directive names are matched case-insensitively
    and then lowercased.

    Args:
        body: Comment text that follows the gruff: marker.
        line: One-based comment line, recorded on any diagnostic.

    Returns:
        A pair of directive parts and diagnostics. The parts are None, with one suppression-parse-error diagnostic, when the body is malformed, names
        an unknown directive, or has an empty or blank rule-id item. Otherwise the parts hold the directive and raw ids, and the diagnostics tuple is
        empty.
    """
    match = _DIRECTIVE_RE.match(_REASON_SUFFIX_RE.sub("", body))
    if match is None:
        return None, _invalid_comment(line, "Malformed gruff suppression comment.").diagnostics

    directive = match.group("directive").lower()
    if directive not in _VALID_DIRECTIVES:
        return None, _invalid_comment(
            line,
            f'Unknown gruff suppression directive "{directive}".',
        ).diagnostics

    raw_rule_ids = _split_rule_ids(match.group("rule_ids"))
    if not raw_rule_ids:
        return None, _invalid_comment(
            line,
            "Suppression must name at least one explicit rule id.",
        ).diagnostics

    return _DirectiveParts(_as_directive(directive), raw_rule_ids), ()


def _split_rule_ids(rule_ids_text: str) -> tuple[str, ...]:
    """Split a comma-separated rule-id list into trimmed ids, and reject the whole list if any item is blank.

    Args:
        rule_ids_text: The text after the equals sign of a directive, with any reason suffix already removed.

    Returns:
        Trimmed ids in their written order. The tuple is empty when the text is empty or has a blank item, such as a trailing or doubled comma, and
        the caller reports that as a missing rule id.
    """
    raw_rule_ids = tuple(item.strip() for item in rule_ids_text.split(","))
    if not raw_rule_ids or any(not item for item in raw_rule_ids):
        return ()
    return raw_rule_ids


def _accepted_rule_ids(
    raw_rule_ids: tuple[str, ...],
    *,
    directive: SuppressionDirective,
    line: int,
    known_rule_ids: frozenset[str] | None,
) -> tuple[set[str], tuple[SuppressionDiagnostic, ...]]:
    """Split a directive's raw rule ids into the ids that may suppress findings and diagnostics for the ids that were rejected.

    Args:
        raw_rule_ids: Trimmed rule ids named by the directive, in their written order.
        directive: Validated directive name, attached to each diagnostic.
        line: One-based comment line, recorded on each diagnostic.
        known_rule_ids: Rule ids that a suppression may name. When None, any id that matches the rule-id grammar is accepted.

    Returns:
        The accepted ids as a set, with duplicates collapsed, and a tuple holding one diagnostic for each rejected item in written order, so a
        rejected id that is repeated is reported once per occurrence. A rejected id suppresses nothing.
    """
    accepted: set[str] = set()
    diagnostics: list[SuppressionDiagnostic] = []
    for raw_id in raw_rule_ids:
        rule_id = canonical_rule_id(raw_id)
        diagnostic = _rule_id_diagnostic(rule_id, directive, line, known_rule_ids)
        if diagnostic is not None:
            diagnostics.append(diagnostic)
            continue
        accepted.add(rule_id)
    return accepted, tuple(diagnostics)


def _rule_id_diagnostic(
    rule_id: str,
    directive: SuppressionDirective,
    line: int,
    known_rule_ids: frozenset[str] | None,
) -> SuppressionDiagnostic | None:
    """Check one suppression rule id against the lowercase id grammar and, when a known set is given, against registered rules.

    Args:
        rule_id: Trimmed rule id taken from the directive.
        directive: Validated directive name, attached to the diagnostic.
        line: One-based comment line, recorded on the diagnostic.
        known_rule_ids: Rule ids that a suppression may name. When None, only the grammar check runs.

    Returns:
        A suppression-parse-error diagnostic when the id breaks the grammar, which includes ids with uppercase letters. A suppression-unknown-rule
        diagnostic when a known set is given and does not contain the id. None when the id is accepted.
    """
    if not _RULE_ID_RE.match(rule_id):
        return SuppressionDiagnostic(
            type="suppression-parse-error",
            message=f'Invalid gruff rule id "{rule_id}".',
            line=line,
            directive=directive,
            rule_id=rule_id,
        )
    if known_rule_ids is not None and rule_id not in known_rule_ids:
        message = f'Unknown gruff rule id "{rule_id}".'
        # A retired ID keeps the suppression-unknown-rule type, so it gates like a typo; only the advice in the message changes.
        retired_in = retired_rule_release(rule_id)
        if retired_in is not None:
            message = f'Gruff rule "{rule_id}" was retired in {retired_in}. Remove it from this suppression.'
        return SuppressionDiagnostic(
            type="suppression-unknown-rule",
            message=message,
            line=line,
            directive=directive,
            rule_id=rule_id,
        )
    return None


def _invalid_comment(line: int, message: str) -> _ParsedComment:
    """Build a parse result that suppresses nothing and carries a single suppression-parse-error diagnostic for a malformed gruff comment.

    Args:
        line: One-based comment line, recorded on the diagnostic.
        message: Human-readable explanation of why the comment was rejected.

    Returns:
        A parsed comment with no directive, no rule ids, and one parse-error diagnostic that has no directive or rule id attached.
    """
    return _ParsedComment(
        directive=None,
        rule_ids=frozenset(),
        diagnostics=(
            SuppressionDiagnostic(
                type="suppression-parse-error",
                message=message,
                line=line,
            ),
        ),
    )


def _as_directive(value: str) -> SuppressionDirective:
    """Narrow a directive name that has already been validated to the SuppressionDirective literal type.

    Args:
        value: Lowercased directive name taken from the comment.

    Returns:
        The same string, typed as a SuppressionDirective.

    Raises:
        ValueError: Raised when the value is not disable, disable-next or disable-file. This acts as a guard, because the only caller has already
            rejected unsupported names.
    """
    if value not in _VALID_DIRECTIVES:
        raise ValueError(f"Unsupported suppression directive: {value}")
    return value  # type: ignore[return-value]  # directive literal validated


def _add_line_rule_ids(target: dict[int, set[str]], line: int, rule_ids: frozenset[str]) -> None:
    """Merge rule ids into the set for one line of a line-keyed suppression map, and create that set on first use.

    Args:
        target: Mutable map from line to rule ids, updated in place.
        line: One-based line that the ids apply to: the comment's own line for disable, or the following line for disable-next.
        rule_ids: Accepted rule ids to add for that line.

    Returns:
        None. Adds the rule ids to the target's set for that line, creating the set on first use.
    """
    target.setdefault(line, set()).update(rule_ids)


def _freeze_line_map(value: dict[int, set[str]]) -> dict[int, frozenset[str]]:
    """Convert a mutable map from line to rule-id sets into the frozenset-valued dict stored on ParsedSuppressions, ordered by line.

    Args:
        value: Mutable map from line to rule ids, built while scanning comments. It is not modified.

    Returns:
        A new dict keyed by line in ascending order, with frozenset values. The dict is empty when the input is empty.
    """
    return {line: frozenset(rule_ids) for line, rule_ids in sorted(value.items())}
