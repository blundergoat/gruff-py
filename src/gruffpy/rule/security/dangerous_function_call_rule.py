"""``security.dangerous-function-call`` - eval / exec / compile / dynamic __import__.

Matches bare ``eval`` and ``exec`` calls and ``compile`` calls embedded in another expression or statement.
Standalone ``compile`` calls can validate syntax without executing code.
``__import__`` accepts string literals and unchanged loop values drawn from a literal tuple.
"""

import ast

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
    call_target_name,
    is_literal_loop_string,
    is_string_literal,
)

_UNCONDITIONAL_DANGEROUS: frozenset[str] = frozenset({"eval", "exec", "compile"})
_SOURCE_NEEDLES: tuple[str, ...] = ("eval", "exec", "compile", "__import__")


class DangerousFunctionCallRule(Rule):
    """Find bare calls by target spelling so a reviewer can check how the code or import name is supplied."""

    ID = "security.dangerous-function-call"

    def definition(self) -> RuleDefinition:
        """Describe the opt-in dangerous-call rule as a high-confidence ERROR for code-execution risk.

        Confidence covers target spelling, not resolved built-in identity or input provenance.

        Returns:
            Definition for the dangerous-function-call rule under the
            security pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Dangerous function call",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.ERROR,
            confidence=Confidence.HIGH,
            default_enabled=False,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag bare eval and exec calls, non-standalone compile calls, and dynamic bare imports.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            One finding per matching call site; empty when syntax is unavailable or no call matches.
        """
        if unit.tree is None or not any(needle in unit.source for needle in _SOURCE_NEEDLES):
            return []
        definition = self.definition()
        return [_dangerous_call_finding(unit, definition, node, kind) for node, kind in _dangerous_calls(unit.tree)]


def _dangerous_calls(tree: ast.AST) -> list[tuple[ast.Call, str]]:
    """Collect call sites matching the dangerous-call syntax checks.

    Args:
        tree: Syntax subtree to search, including nested scopes.

    Returns:
        Call and target-label pairs in AST traversal order; an empty list when none match.
    """
    matched_calls: list[tuple[ast.Call, str]] = []
    for node in walk_nodes(tree):
        if not isinstance(node, ast.Call):
            continue
        kind = _dangerous_call_kind(node)
        if kind is not None:
            matched_calls.append((node, kind))
    return matched_calls


def _dangerous_call_kind(node: ast.Call) -> str | None:
    """Identify a dangerous target from its spelling and argument syntax.

    Compile calls that discard their result are skipped. Imports report when the first positional argument is not fixed.

    Args:
        node: Call to check for a listed target or a dynamic import argument.

    Returns:
        Matched target name, or None for unmatched calls.
        Imports with no first positional argument, a literal string or an unchanged literal-tuple loop value are unmatched.
    """
    target = call_target_name(node)
    if target == "compile" and isinstance(getattr(node, "parent", None), ast.Expr):
        return None
    if target in _UNCONDITIONAL_DANGEROUS:
        return target
    if target != "__import__":
        return None
    first = node.args[0] if node.args else None
    if first is not None and not (is_string_literal(first) or is_literal_loop_string(first)):
        return "__import__"
    return None


def _dangerous_call_finding(
    unit: AnalysisUnit,
    definition: RuleDefinition,
    node: ast.Call,
    kind: str,
) -> Finding:
    """Build the finding for a matched dangerous call.

    Args:
        unit: Analysis unit providing the displayed file path.
        definition: Rule identity, severity, and classification to copy into the finding.
        node: Matched call supplying the finding's source span.
        kind: Target label returned by the dangerous-call check.

    Returns:
        Finding with the call location and target label in its message and metadata.
    """
    return Finding(
        rule_id=definition.id,
        message=(f"Dangerous call to `{kind}()` - arbitrary code execution surface."),
        file_path=unit.file.display_path,
        line=node.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=node.end_lineno,
        remediation=(
            "Replace with structured deserialisation or an explicit dispatch "
            "table. If you genuinely need dynamic code, isolate it in a "
            "sandboxed subprocess."
        ),
        secondary_pillars=definition.secondary_pillars,
        metadata={"target": kind},
    )
