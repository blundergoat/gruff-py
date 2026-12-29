"""``security.silent-except`` - ``except:`` or ``except Exception:`` body is only ``pass`` or ``continue``.

Suppressed when the handler body contains any logging call (``logger.error``,
``logging.exception``, ``print``, etc.) - that's not silent, even if the
exception is then swallowed.

A comment inside the handler can also explain a deliberate fallback, as in
``# the stream might already be closed``. Tool directives, stock phrasing such as
``# ignore errors``, unfinished-handling markers and commented-out code explain nothing.
"""

import ast
import re
import tokenize
from io import StringIO

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.node_index import walk_nodes
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.rule import Rule
from gruffpy.rule.security._security_node_helper import (
    does_exception_handler_log,
    is_pass_or_ellipsis_body,
)
from gruffpy.source.comment_scanner import is_tool_comment

_WIDE_EXCEPTION_LEAVES: frozenset[str] = frozenset({"Exception", "BaseException"})
_UNFINISHED_MARKERS = ("".join(("TO", "DO")), "".join(("FIX", "ME")), "".join(("X", "XX")), "".join(("HA", "CK")))
_UNFINISHED_PATTERN = re.compile(r"\b(?:" + "|".join(_UNFINISHED_MARKERS) + r")\b", re.IGNORECASE)
# Words that restate the handler or only join other words. A comment made of these gives no reason.
_STOCK_TEXT = (
    "do does nothing no op noop nop ignore ignored ignores ignoring silent silently silence swallow swallowed swallows skip skipped "
    "catch catches caught except exception exceptions error errors bare broad handler handle handled handling try pass continue "
    "intentionally deliberately intentional deliberate best effort ok okay fine good bad safe weird needed required "
    "a an and any all are as at be been but by can cannot cant everything fall back for from here how if in is it its just may might "
    "must not now of on or otherwise should shouldnt since so still that the then there these this to unless was we when which will "
    "with because expected below"
)
_STOCK_WORDS = frozenset(_STOCK_TEXT.split())
_LIBRARY_NAME = re.compile(r"\b[A-Z][a-z]+(?:[A-Z][a-z]*)+\b")


class SilentExceptRule(Rule):
    """Detect wide pass-only handlers without logging or a comment explaining the silence."""

    ID = "security.silent-except"

    def definition(self) -> RuleDefinition:
        """Describe the silent-except rule as a high-confidence advisory.

        Advisory rather than warning because silent swallowing can be
        intentional (fire-and-forget cleanup, optional best-effort steps).
        High confidence because the matched shape is narrow: wide ``except``
        target, pass-only or continue-only body, and no logging call in the handler.

        Returns:
            Definition for the silent-except rule under the security pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Silent except",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.ADVISORY,
            confidence=Confidence.HIGH,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag ``except:`` / ``except Exception:`` whose body is just ``pass``, ``...`` or ``continue``.

        A logging call in the handler (``logger.error``,
        ``logging.exception``, ``print``, etc.) defuses the rule - the
        exception is observable even when swallowed. An explanatory comment
        inside that handler also makes a deliberate fallback reviewable.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            One finding per unexplained wide handler that does nothing with the exception.
        """
        if unit.tree is None or "except" not in unit.source:
            return []
        comments = {
            token.start[0]: token.string[1:].strip()
            for token in tokenize.generate_tokens(StringIO(unit.source).readline)
            if token.type == tokenize.COMMENT
        }
        definition = self.definition()
        findings: list[Finding] = []
        for node in walk_nodes(unit.tree):
            if not isinstance(node, ast.ExceptHandler):
                continue
            if not _is_wide_exception(node):
                continue
            is_continue = len(node.body) == 1 and isinstance(node.body[0], ast.Continue)
            if not is_continue and not is_pass_or_ellipsis_body(node.body):
                continue
            if does_exception_handler_log(node):
                continue
            if _has_explanatory_comment(node, comments):
                continue
            findings.append(
                Finding(
                    rule_id=definition.id,
                    message=f"Exception silently swallowed ({'continue' if is_continue else 'pass'}-only handler).",
                    file_path=unit.file.display_path,
                    line=node.lineno,
                    severity=definition.default_severity,
                    pillar=definition.pillar,
                    tier=definition.tier,
                    confidence=definition.confidence,
                    end_line=node.end_lineno,
                    remediation=("Log the exception, re-raise, or catch a specific exception type and handle it deliberately."),
                    secondary_pillars=definition.secondary_pillars,
                    metadata={},
                ),
            )
        return findings


def _has_explanatory_comment(handler: ast.ExceptHandler, comments: dict[int, str]) -> bool:
    """Check whether comments within a handler explain why it swallows the exception.

    Args:
        handler: Exception handler whose inclusive source-line range bounds the comment search.
        comments: Tokenized comment text keyed by one-based source line.

    Returns:
        True when the comments hold at least two words that say something beyond the handler itself.
        False for tool directives, unfinished text, text that parses as code, exception names and stock phrases.
    """
    texts = [comments[line] for line in range(handler.lineno, (handler.end_lineno or handler.lineno) + 1) if line in comments]
    # A directive can carry its reason after a dash, as in "noqa: BLE001 - the stream is gone".
    prose = " ".join(text.partition(" - ")[2] if is_tool_comment(text) else text for text in texts).strip()
    if not prose or _UNFINISHED_PATTERN.search(prose):
        return False
    # Complete trailing-colon headers to reject parseable disabled code.
    # Text that does not parse, including text nested too deeply for Python's parser, goes to the wording checks, so it needs no log.
    candidate = prose + "\n    pass" if prose.endswith(":") else prose
    try:
        ast.parse(candidate)
    except (SyntaxError, RecursionError, MemoryError):
        words = set(re.findall(r"[a-z]{2,}", _LIBRARY_NAME.sub(" ", prose).lower().replace("'", "").replace("’", "")))
        return len(words - _STOCK_WORDS) >= 2
    return False


def _is_wide_exception(handler: ast.ExceptHandler) -> bool:
    """Identify bare handlers and direct exception names that the rule treats as broad.

    Args:
        handler: Exception handler whose caught-type syntax is classified.

    Returns:
        True for a bare handler, ``Exception``, ``BaseException`` or either one read from ``builtins``. False for other shapes, including a
        library class such as ``pytest.fail.Exception``, which names one specific failure.
    """
    if handler.type is None:
        return True
    if isinstance(handler.type, ast.Name):
        return handler.type.id in _WIDE_EXCEPTION_LEAVES
    if isinstance(handler.type, ast.Attribute):
        return handler.type.attr in _WIDE_EXCEPTION_LEAVES and isinstance(handler.type.value, ast.Name) and handler.type.value.id == "builtins"
    return False
