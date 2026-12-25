"""Report files that mix test class prefixes and suffixes.

Pytest allows test functions alongside test classes. The separate naming.test-naming-consistency
rule checks how functions and methods are spelled.
"""

import ast

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.rule._python_dynamism import _decorator_name, defines_test_method
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.rule import Rule


class NamingConsistencyRule(Rule):
    """Detect top-level classes named both TestFoo and FooTest in one test file."""

    ID = "test-quality.naming-consistency"

    def definition(self) -> RuleDefinition:
        """Describe the naming-consistency rule as a medium-confidence advisory.

        Mixed pytest and unittest naming can be intentional during a migration, so findings do not infer intent.

        Returns:
            Definition tagging this rule under the test-quality pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Test-naming consistency",
            pillar=Pillar.TEST_QUALITY,
            tier=RuleTier.V01,
            default_severity=Severity.ADVISORY,
            confidence=Confidence.MEDIUM,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Report a mix of test class naming conventions once per file.

        Args:
            unit: Parsed source file to inspect. Without a module AST the rule returns no findings.
            context: Rule execution context (unused - no thresholds).

        Returns:
            A file-anchored finding listing the mix, or an empty list for ineligible files or fewer than two conventions.
        """
        if not isinstance(unit.tree, ast.Module):
            return []
        if not unit.file.display_path.endswith(".py") or "test" not in unit.file.display_path.lower():
            return []
        conventions: set[str] = set()
        for node in unit.tree.body:
            if not isinstance(node, ast.ClassDef) or not _holds_tests(node):
                continue
            if node.name.startswith("Test"):
                conventions.add("TestPrefix")
            elif node.name.endswith("Test"):
                conventions.add("SuffixTest")
        if len(conventions) < 2:
            return []
        definition = self.definition()
        return [
            Finding(
                rule_id=definition.id,
                message=(f"File mixes test-naming conventions: {sorted(conventions)}. Pick one."),
                file_path=unit.file.display_path,
                line=1,
                severity=definition.default_severity,
                pillar=definition.pillar,
                tier=definition.tier,
                confidence=definition.confidence,
                remediation="Use one test class naming convention that your test runner collects.",
                secondary_pillars=definition.secondary_pillars,
                metadata={"conventions": sorted(conventions)},
            ),
        ]


def _holds_tests(cls: ast.ClassDef) -> bool:
    """Tell a test class from a model or mixin that only has a test-like name, such as ``TestPoint``.

    Args:
        cls: Top-level class in a test file.

    Returns:
        True when the class defines a ``test*`` method or extends a base named like a test class.
    """
    return defines_test_method(cls) or any(_decorator_name(base).endswith(("Test", "Tests", "TestCase", "TestBase")) for base in cls.bases)
