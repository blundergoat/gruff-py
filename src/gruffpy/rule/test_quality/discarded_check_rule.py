"""Find test comparisons whose boolean result cannot fail the test."""

import ast
from collections.abc import Iterator

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.node_index import child_nodes
from gruffpy.rule._python_dynamism import unambiguous_module_imports
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.rule import Rule
from gruffpy.rule.size._lines import parent_chain, qualified_symbol
from gruffpy.rule.test_quality.no_assertions_rule import _callee_name, collected_test_functions


def _imported_call(node: ast.expr, imports: dict[str, str]) -> str:
    """Identify a call through an unambiguous module import.

    Args:
        node: Context manager or decorator expression.
        imports: Local names mapped to imported paths.

    Returns:
        The qualified call target, or an empty string for an unknown binding.
    """
    if not isinstance(node, ast.Call):
        return ""
    root, dot, member = (_callee_name(node) or "").partition(".")
    return imports[root] + dot + member if root in imports else ""


def _pytest_exclusions(scope: ast.Module | ast.ClassDef) -> set[str]:
    """Collect pytest exclusions without scanning function bodies.

    Args:
        scope: Module or class that can disable itself or a named member.

    Returns:
        Names excluded by __test__ or a plain class constructor. An empty name excludes the whole scope.
    """
    # A subclass may use unittest discovery, which permits a custom constructor.
    if (
        isinstance(scope, ast.ClassDef)
        and not scope.bases
        and any(isinstance(fn, ast.FunctionDef) and fn.name in {"__init__", "__new__"} for fn in scope.body)
    ):
        return {""}
    excluded: set[str] = set()
    for statement in scope.body:
        if isinstance(statement, ast.ClassDef):
            excluded.update(f"{statement.name}.{name}" if name else statement.name for name in _pytest_exclusions(statement))
        if not isinstance(statement, ast.Assign | ast.AnnAssign):
            continue
        if not isinstance(statement.value, ast.Constant) or statement.value.value is not False:
            continue
        for target in statement.targets if isinstance(statement, ast.Assign) else [statement.target]:
            if isinstance(target, ast.Name) and target.id == "__test__":
                excluded.add("")
            elif isinstance(target, ast.Attribute) and target.attr == "__test__":
                excluded.add(ast.unparse(target.value))
    return excluded


def _expects_exception(fn: ast.FunctionDef | ast.AsyncFunctionDef, imports: dict[str, str]) -> bool:
    """Recognise strict pytest tests whose success depends on an exception.

    Args:
        fn: Collected test whose decorators apply unconditionally.
        imports: Unambiguous module imports for resolving pytest aliases.

    Returns:
        True when a strict xfail explicitly checks the exception type.
    """
    for marker in fn.decorator_list:
        if not isinstance(marker, ast.Call) or marker.args or _imported_call(marker, imports) != "pytest.mark.xfail":
            continue
        options = {kw.arg: kw.value for kw in marker.keywords}
        strict = options.get("strict")
        if "raises" in options and "condition" not in options and isinstance(strict, ast.Constant) and strict.value is True:
            return True
    return False


def _discarded_comparisons(node: ast.AST, imports: dict[str, str]) -> Iterator[ast.Expr]:
    """Find statement comparisons outside other definitions and exception-handling scopes.

    Args:
        node: Statement or child of a statement in a collected test.
        imports: Unambiguous module imports for resolving mock patches.

    Yields:
        Standalone equality or identity checks in source order.
    """
    if isinstance(node, ast.Expr) and isinstance(node.value, ast.Compare):
        if all(isinstance(op, ast.Eq | ast.NotEq | ast.Is | ast.IsNot) for op in node.value.ops):
            yield node
        return
    # In these scopes raising can itself be the outcome the test exercises.
    if isinstance(node, ast.AsyncWith | ast.Try | ast.TryStar | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
        return
    if isinstance(node, ast.With) and not all(
        _imported_call(item.context_expr, imports) in {"unittest.mock.patch", "unittest.mock.patch.object"} for item in node.items
    ):
        return
    for child in child_nodes(node):
        yield from _discarded_comparisons(child, imports)


class DiscardedCheckRule(Rule):
    """Report unused equality and identity results in collected test bodies."""

    ID = "test-quality.discarded-check"

    def definition(self) -> RuleDefinition:
        """Publish the expression kind the rule recognises.

        Returns:
            The test-quality definition for discarded comparisons.
        """
        return RuleDefinition(
            id=self.ID,
            name="Discarded test comparison",
            description="Flags standalone equality and identity comparisons in collected tests, including inside unittest.mock.patch blocks.",
            pillar=Pillar.TEST_QUALITY,
            tier=RuleTier.V01,
            default_severity=Severity.WARNING,
            confidence=Confidence.HIGH,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Report the comparison line so the author can check the expected value.

        Args:
            unit: Parsed source with locations and parent links.
            context: Project root and configuration for test collection.

        Returns:
            Findings for discarded comparisons in collected test functions.
        """
        tests = list(collected_test_functions(unit, context))
        if not tests or not isinstance(unit.tree, ast.Module):
            return []
        excluded = _pytest_exclusions(unit.tree)
        imports = unambiguous_module_imports(unit.tree)
        findings = []
        definition = self.definition()
        for fn in tests:
            symbol = qualified_symbol(fn, parent_chain(fn))
            if "" in excluded or symbol in excluded or symbol.partition(".")[0] in excluded or _expects_exception(fn, imports):
                continue
            for statement in fn.body:
                for check in _discarded_comparisons(statement, imports):
                    findings.append(
                        Finding(
                            rule_id=self.ID,
                            message="This test discards the result of its comparison.",
                            file_path=unit.file.display_path,
                            line=check.lineno,
                            end_line=check.end_lineno,
                            symbol=symbol,
                            severity=definition.default_severity,
                            pillar=definition.pillar,
                            tier=definition.tier,
                            confidence=definition.confidence,
                            remediation="Assert the comparison or use its result in a check that can fail.",
                        )
                    )
        return findings
