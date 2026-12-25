"""``size.public-method-count`` - too many public methods widen the maintenance surface."""

import ast

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.node_index import walk_nodes
from gruffpy.rule._python_dynamism import (
    has_dataclass_decorator,
    has_framework_base,
    is_test_class,
)
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.docs._helpers import is_test_file
from gruffpy.rule.rule import Rule
from gruffpy.rule.size import _band
from gruffpy.rule.size._band import LIMIT_BAND_KEY, band_advice, banded_severity, limit_band, limit_in_force
from gruffpy.rule.size._lines import parent_chain, qualified_symbol


class PublicMethodCountRule(Rule):
    """Flag classes whose direct public method count exceeds the threshold (default 10)."""

    ID = "size.public-method-count"

    def definition(self) -> RuleDefinition:
        """Describe the public-method-count rule with a configurable threshold (default 10).

        Returns:
            Definition under the size pillar; names beginning with an underscore, including dunder methods, are excluded from the count.
        """
        return RuleDefinition(
            id=self.ID,
            name="Public method count",
            pillar=Pillar.SIZE,
            tier=RuleTier.V01,
            default_severity=Severity.ERROR,
            confidence=Confidence.HIGH,
            default_threshold=10,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Emit one finding per class whose public-method count exceeds the threshold.

        Counts distinct public method names defined directly in each class; nested classes are assessed separately.
        Test-class shapes, recognized framework bases and dataclass or attrs-style decorators exempt a class.

        Args:
            unit: Parsed source file to walk; a missing tree yields no findings.
            context: Rule execution context that supplies the threshold.

        Returns:
            One finding per eligible class over threshold; an empty list when none qualify.
        """
        if unit.tree is None:
            return []

        definition = self.definition()
        settings = context.settings_for(definition)
        in_test_file = is_test_file(unit.file.display_path)

        findings: list[Finding] = []
        for node in walk_nodes(unit.tree):
            if not isinstance(node, ast.ClassDef):
                continue
            if _is_exempt_from_method_count(node, in_test_file=in_test_file):
                continue

            count = _count_public_methods(node)
            threshold_match = settings.high_value_threshold_match(count)
            band = limit_band(count, limit_in_force(settings))
            if threshold_match is None:
                continue

            parents = parent_chain(node)
            symbol = qualified_symbol(node, parents)
            findings.append(
                Finding(
                    rule_id=definition.id,
                    message=f"Class {symbol!r} has {count} public methods, above the limit of {_format_number(threshold_match.threshold)}.",
                    file_path=unit.file.display_path,
                    line=node.lineno,
                    severity=banded_severity(band, threshold_match.severity),
                    pillar=definition.pillar,
                    tier=definition.tier,
                    confidence=definition.confidence,
                    end_line=node.end_lineno,
                    symbol=symbol,
                    remediation=band_advice(band, _band.LOWER_PUBLIC_METHOD, _band.SPLIT_CLASS),
                    secondary_pillars=definition.secondary_pillars,
                    metadata={
                        "publicMethods": count,
                        "measuredValue": count,
                        "threshold": threshold_match.threshold,
                        "thresholdDirection": "above",
                        "thresholdType": threshold_match.severity.value,
                        LIMIT_BAND_KEY: band,
                    },
                ),
            )

        return findings


def _is_exempt_from_method_count(cls: ast.ClassDef, *, in_test_file: bool) -> bool:
    """Decide whether a class is skipped by the public-method count before any method is counted.

    Args:
        cls: Class to judge.
        in_test_file: Whether the class sits in a test file, where any class with a ``test*`` method is a test class.

    Returns:
        True when the class is a test class, extends a known framework-style base, or carries a dataclass or attrs-style decorator, so analyse skips
        it; False when its methods should be counted.
    """
    # Test classes have one method per test case by design; counting them
    # against an API-surface threshold yields no useful signal. Schema bases
    # (TypedDict, BaseModel, NamedTuple, Enum-like) also do not represent
    # behavioural surface area.
    return is_test_class(cls, in_test_file=in_test_file) or has_framework_base(cls) or has_dataclass_decorator(cls)


def _count_public_methods(cls: ast.ClassDef) -> int:
    """Count the public methods a class defines directly in its own body, the measured value for this rule.

    Only sync and async function definitions that are direct statements of the class body are considered, so methods of nested classes are not
    included here.

    Returns:
        Number of distinct method names that do not start with an underscore; 0 when the class defines no public method.
    """
    # A property's getter and setter, and an overload's stubs and implementation, share one name: one public method.
    names: set[str] = set()
    for stmt in cls.body:
        if not isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        name = stmt.name
        if name.startswith("_"):
            # Includes single-underscore private and dunder methods.
            continue
        names.add(name)
    return len(names)


def _format_number(value: int | float) -> str:
    """Render the matched threshold for the finding message without a trailing .0 on whole numbers.

    Args:
        value: Threshold taken from the matched severity threshold, as an int or a float.

    Returns:
        Integer text for integers and finite whole-number floats, so 10.0 renders as 10. Other floats use their usual Python text.
    """
    if isinstance(value, float) and not value.is_integer():
        return str(value)
    return str(int(value))
