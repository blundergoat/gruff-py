"""``test-quality.trivial-assertion`` - ``assert True``, ``assert 1``, etc.

Flags assertions that come out the same way every run:
literal truthy/falsy constants, ``assert not False``, ``self.assertTrue(True)`` and ``self.assertEqual(1, 1)``.

An assertion that can only fail, such as ``assert False`` in an ``else``, marks a path the test must not take. It is flagged only
when the test always runs into it or when a broad handler swallows its failure. A test that needs an exception to work with may also raise
one this way.
"""

import ast

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.node_index import walk_subtree
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.rule import Rule
from gruffpy.rule.size._lines import parent_chain, qualified_symbol
from gruffpy.rule.test_quality._test_quality_node_helper import (
    is_assertion_call,
    test_functions,
    walk_test_body,
)


class TrivialAssertionRule(Rule):
    """Detect always-true assertions like `assert True`, `assert 1`, or `self.assertTrue(True)`."""

    ID = "test-quality.trivial-assertion"

    def definition(self) -> RuleDefinition:
        """Describe the trivial-assertion rule as a high-confidence warning.

        High confidence is based on literal-only assertion shapes; markers for a path the test must not take are exempt.

        Returns:
            Definition tagging this rule under the test-quality pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Trivial assertion",
            pillar=Pillar.TEST_QUALITY,
            tier=RuleTier.V01,
            default_severity=Severity.WARNING,
            confidence=Confidence.HIGH,
            default_enabled=True,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag supported literal-only assertions in test bodies, excluding markers for a path the test must not take.

        Handles boolean, integer and float constants, non-empty tuples, comparisons between any constants, and recursive not expressions
        over those forms, in an assert statement or in the matching unittest call.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            One finding per supported assertion that is not such a marker; empty when the AST is absent or no assertion qualifies.
        """
        if unit.tree is None:
            return []
        definition = self.definition()
        findings: list[Finding] = []
        for fn, _scope in test_functions(unit):
            for node in walk_test_body(fn):
                if not isinstance(node, ast.Assert | ast.Call):
                    continue
                condition = _checked_condition(node)
                if condition is None or not _is_trivial(condition):
                    continue
                if _can_only_fail(condition) and (_marks_an_unwanted_path(node) or _fails_on_purpose(node)):
                    continue
                parents = parent_chain(fn)
                symbol = qualified_symbol(fn, parents)
                findings.append(
                    Finding(
                        rule_id=definition.id,
                        message=(f"Test {symbol!r} has a trivial assertion that is always true/false."),
                        file_path=unit.file.display_path,
                        line=node.lineno,
                        severity=definition.default_severity,
                        pillar=definition.pillar,
                        tier=definition.tier,
                        confidence=definition.confidence,
                        end_line=node.end_lineno,
                        symbol=symbol,
                        remediation=("Assert on the actual computed value or remove the line."),
                        secondary_pillars=definition.secondary_pillars,
                        metadata={},
                    ),
                )
        return findings


def _checked_condition(node: ast.Assert | ast.Call) -> ast.expr | None:
    """Read what an assert statement or a unittest call checks as one expression.

    Args:
        node: Assert statement or call from a test body.

    Returns:
        The asserted expression; for ``self.assertFalse``, ``self.assertEqual`` and ``self.assertNotEqual`` the condition they stand for.
        None for any other call.
    """
    if isinstance(node, ast.Assert):
        return node.test
    if not (isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id == "self"):
        return None
    match node.func.attr, node.args:
        case "assertTrue", [value, *_]:
            return value
        case "assertFalse", [value, *_]:
            return ast.UnaryOp(op=ast.Not(), operand=value)
        case "assertEqual" | "assertNotEqual", [left, right, *_]:
            return ast.Compare(left=left, ops=[ast.Eq()], comparators=[right])
    return None


def _can_only_fail(condition: ast.expr) -> bool:
    """Tell an assertion written to fail, such as ``assert False``, from one that says nothing.

    Args:
        condition: Asserted expression.

    Returns:
        True for a falsy constant and for ``not`` before a truthy one.
    """
    if isinstance(condition, ast.UnaryOp) and isinstance(condition.op, ast.Not):
        return isinstance(condition.operand, ast.Constant) and bool(condition.operand.value)
    return isinstance(condition, ast.Constant) and not condition.value


def _marks_an_unwanted_path(node: ast.AST) -> bool:
    """Recognize an assertion that fails on purpose when the test takes a path it must not take.

    A branch, a loop, a try or an earlier return decides whether the test gets there, so the test is weaker without the line.

    Args:
        node: Assertion with parser-attached parent links used to inspect the statements around it.

    Returns:
        True when something decides whether the assertion runs and no handler swallows its failure.
    """
    current = node
    may_be_skipped = False
    while (parent := getattr(current, "parent", None)) is not None:
        if isinstance(parent, ast.FunctionDef | ast.AsyncFunctionDef):
            earlier = parent.body[: parent.body.index(current)] if current in parent.body else []
            return may_be_skipped or any(isinstance(item, ast.Return) for statement in earlier for item in walk_subtree(statement))
        if isinstance(parent, ast.Try | ast.TryStar) and current in parent.body and any(_swallows_failure(handler) for handler in parent.handlers):
            return False
        if isinstance(parent, ast.If | ast.While):
            may_be_skipped = may_be_skipped or not isinstance(parent.test, ast.Constant)
        elif isinstance(parent, ast.For | ast.AsyncFor | ast.Match | ast.Try | ast.TryStar):
            may_be_skipped = True
        current = parent
    return False


def _fails_on_purpose(node: ast.AST) -> bool:
    """Recognize an assertion that is all a try does, so that its handler has an exception to work with.

    Nothing else can fail there, so the line hides no missing exception. pytest's own tests build their tracebacks this way.

    Args:
        node: Assertion with parser-attached parent links used to inspect the statements around it.

    Returns:
        True when the assertion stands alone in the try, also below branches that a constant decides, and the handler that catches it is not
        empty.
    """
    current = node
    while (parent := getattr(current, "parent", None)) is not None:
        if isinstance(parent, ast.Try) and [current] == parent.body:
            # Python runs the first handler that fits, so a later one does not matter.
            handler = next((item for item in parent.handlers if _can_catch_assertion_error(item.type)), None)
            return handler is not None and not all(_does_nothing(statement) for statement in handler.body)
        is_alone = isinstance(parent, ast.If) and isinstance(parent.test, ast.Constant) and [current] in (parent.body, parent.orelse)
        if not (is_alone or isinstance(parent, ast.Expr)):
            return False
        current = parent
    return False


def _does_nothing(statement: ast.stmt) -> bool:
    """Check for a statement that only fills an empty block.

    Args:
        statement: Statement of an except clause.

    Returns:
        True for `pass` and for a bare constant such as `...` or a string.
    """
    return isinstance(statement, ast.Pass) or (isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant))


def _swallows_failure(handler: ast.ExceptHandler) -> bool:
    """Check whether a handler takes an AssertionError and lets the test go on as if nothing failed.

    Args:
        handler: Except clause of a try whose body holds the assertion.

    Returns:
        True when the handler can catch AssertionError and neither raises nor asserts anything itself.
    """
    if not _can_catch_assertion_error(handler.type):
        return False
    return not any(
        isinstance(item, ast.Raise | ast.Assert) or (isinstance(item, ast.Call) and is_assertion_call(item)) for item in walk_subtree(handler)
    )


def _can_catch_assertion_error(exception: ast.expr | None) -> bool:
    """Check whether an except-clause spelling can catch AssertionError.

    Args:
        exception: Handler type expression, or None for a bare except clause.

    Returns:
        True for a bare handler, an AssertionError/Exception/BaseException name or attribute leaf, or a tuple containing one; false otherwise.
    """
    if exception is None:
        return True
    if isinstance(exception, ast.Tuple):
        return any(_can_catch_assertion_error(value) for value in exception.elts)
    name = exception.id if isinstance(exception, ast.Name) else exception.attr if isinstance(exception, ast.Attribute) else ""
    return name in {"AssertionError", "Exception", "BaseException"}


def _is_trivial(expr: ast.expr) -> bool:
    """Recognize literal-only assertion shapes handled by this rule.

    Args:
        expr: Assertion condition checked for supported constant and comparison forms.

    Returns:
        True for boolean, integer or float Constant nodes, tuples that cannot be empty, such as ``(value, "message")``, comparisons with only
        Constant operands, or nested not expressions over any of them. False for other forms.
    """
    if isinstance(expr, ast.Constant):
        return isinstance(expr.value, bool | int | float)
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        return _is_trivial(expr.operand)
    if isinstance(expr, ast.Compare):
        return all(isinstance(c, ast.Constant) for c in [expr.left, *expr.comparators])
    # Every ``*items`` can be empty, so a tuple of nothing else can be empty too.
    return isinstance(expr, ast.Tuple) and any(not isinstance(part, ast.Starred) for part in expr.elts)
