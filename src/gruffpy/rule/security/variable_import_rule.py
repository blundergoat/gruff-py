"""``security.variable-import`` - dynamic module name passed to importlib / ``__import__``.

Fires on ``importlib.import_module(<non-literal>)`` and ``__import__(<non-literal>)``.
Same-module ALL-CAPS string constants and unchanged loop values drawn from a literal tuple count as fixed import names.
``exec("import " + name)`` is caught by ``security.dangerous-function-call`` so
this rule deliberately does not duplicate that shape.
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
    is_fixed_string_expression,
    is_literal_loop_string,
    is_string_literal,
    module_string_constants,
)

_VARIABLE_IMPORT_TARGETS: frozenset[str] = frozenset({"importlib.import_module", "__import__", "import_module"})
_SOURCE_NEEDLES: tuple[str, ...] = ("import_module", "__import__")


class VariableImportRule(Rule):
    """Detect `importlib.import_module` or `__import__` calls receiving non-literal module names."""

    ID = "security.variable-import"

    def definition(self) -> RuleDefinition:
        """Describe the variable-import rule as a medium-confidence warning.

        Dynamic imports can be legitimate plugin or command dispatch; findings leave allowlist enforcement to the application.

        Returns:
            Definition for the variable-import rule under the security pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Variable import",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.WARNING,
            confidence=Confidence.MEDIUM,
            default_enabled=False,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Check module names passed to importlib.import_module, bare import_module, and __import__.

        String literals, fixed strings from same-module ALL-CAPS constants and unchanged literal tuple loop values are skipped.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            One finding per matched call whose first positional argument is neither a string literal nor a recognized fixed string.
            An empty list means no call qualifies or the file has no parsed tree.
        """
        if unit.tree is None or not any(needle in unit.source for needle in _SOURCE_NEEDLES):
            return []
        definition = self.definition()
        constants = module_string_constants(unit.tree)
        findings: list[Finding] = []
        for node in walk_nodes(unit.tree):
            if not isinstance(node, ast.Call):
                continue
            target = call_target_name(node)
            if target not in _VARIABLE_IMPORT_TARGETS:
                continue
            if not node.args:
                continue
            first = node.args[0]
            if is_string_literal(first) or is_fixed_string_expression(first, constants) or is_literal_loop_string(first):
                continue
            findings.append(
                Finding(
                    rule_id=definition.id,
                    message=f"`{target}(...)` with a non-literal module name.",
                    file_path=unit.file.display_path,
                    line=node.lineno,
                    severity=definition.default_severity,
                    pillar=definition.pillar,
                    tier=definition.tier,
                    confidence=definition.confidence,
                    end_line=node.end_lineno,
                    remediation=("Validate the module name against an explicit allowlist before passing it to ``importlib.import_module``."),
                    secondary_pillars=definition.secondary_pillars,
                    metadata={"target": target},
                ),
            )
        return findings
