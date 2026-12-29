"""``size.parameter-count`` - too many parameters make calls error-prone."""

import ast

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.node_index import walk_nodes
from gruffpy.rule._python_dynamism import is_overload_stub
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.rule import Rule
from gruffpy.rule.size import _band
from gruffpy.rule.size._band import LIMIT_BAND_KEY, band_advice, banded_severity, limit_band, limit_in_force
from gruffpy.rule.size._lines import parent_chain, qualified_symbol


class ParameterCountRule(Rule):
    """Flag functions whose total arity (excluding ``self``/``cls``) exceeds the threshold."""

    ID = "size.parameter-count"

    def definition(self) -> RuleDefinition:
        """Describe the parameter-count rule with a configurable arity threshold (default 10).

        Returns:
            Definition under the size pillar; variable positional and keyword parameters each count once.
            Only a leading positional self or cls is excluded, and only when a class occurs in the ancestor chain.
        """
        return RuleDefinition(
            id=self.ID,
            name="Parameter count",
            pillar=Pillar.SIZE,
            tier=RuleTier.V01,
            default_severity=Severity.ERROR,
            confidence=Confidence.HIGH,
            default_threshold=10,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Emit one finding per function whose total parameter arity exceeds the threshold.

        Counts positional-only, positional and keyword-only parameters, plus one each for variable positional and keyword parameters.
        A leading positional self or cls is excluded when any ancestor is a class.
        A typing overload only declares one way to call the function, so the function itself is measured instead.

        Args:
            unit: Parsed source file to walk; a missing tree yields no findings.
            context: Rule execution context that supplies the threshold.

        Returns:
            One finding per function whose adjusted arity is over threshold.
        """
        if unit.tree is None:
            return []

        definition = self.definition()
        settings = context.settings_for(definition)

        findings: list[Finding] = []
        for node in walk_nodes(unit.tree):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) or is_overload_stub(node):
                continue

            parents = parent_chain(node)
            symbol = qualified_symbol(node, parents)
            count = _count_parameters(node, parents)
            threshold_match = settings.high_value_threshold_match(count)
            band = limit_band(count, limit_in_force(settings))
            if threshold_match is None:
                continue

            findings.append(
                Finding(
                    rule_id=definition.id,
                    message=f"Function {symbol!r} has {count} parameters, above the limit of {_format_number(threshold_match.threshold)}.",
                    file_path=unit.file.display_path,
                    line=node.lineno,
                    severity=banded_severity(band, threshold_match.severity),
                    pillar=definition.pillar,
                    tier=definition.tier,
                    confidence=definition.confidence,
                    end_line=node.end_lineno,
                    symbol=symbol,
                    remediation=band_advice(band, _band.LOWER_PARAMETER, _band.GROUP_PARAMETERS),
                    secondary_pillars=definition.secondary_pillars,
                    metadata={
                        "parameters": count,
                        "measuredValue": count,
                        "threshold": threshold_match.threshold,
                        "thresholdDirection": "above",
                        "thresholdType": threshold_match.severity.value,
                        LIMIT_BAND_KEY: band,
                    },
                ),
            )

        return findings


def _count_parameters(fn: ast.FunctionDef | ast.AsyncFunctionDef, parents: list[ast.AST]) -> int:
    """Count a function's parameters, dropping a leading self or cls receiver when the function sits inside a class.

    Positional-only, positional and keyword-only parameters each count once, and *args and **kwargs add one each when present. The receiver is dropped
    only when the first positional parameter is literally named self or cls.

    Args:
        fn: Function definition whose parameters are counted.
        parents: Ancestor chain of fn, from outermost to immediate parent, used to decide whether fn is a method.

    Returns:
        Number of parameters measured against the rule threshold, excluding any dropped receiver.
    """
    args = fn.args
    positional = list(args.posonlyargs) + list(args.args)
    if positional and _is_method(fn, parents):
        first_name = positional[0].arg
        if first_name in {"self", "cls"}:
            positional = positional[1:]
    count = len(positional) + len(args.kwonlyargs)
    if args.vararg is not None:
        count += 1
    if args.kwarg is not None:
        count += 1
    return count


def _is_method(_fn: ast.FunctionDef | ast.AsyncFunctionDef, parents: list[ast.AST]) -> bool:
    """Report whether any ancestor of the function is a class definition, so its receiver can be excluded.

    The check looks at the whole ancestor chain, not only the immediate parent, so a function nested inside a method also counts as a method.

    Args:
        _fn: Function definition being checked; it is not read, only the ancestor chain decides the result.
        parents: Ancestor chain of the function, from outermost to immediate parent.

    Returns:
        True when any ancestor is a class definition, otherwise False.
    """
    return any(isinstance(p, ast.ClassDef) for p in parents)


def _format_number(value: int | float) -> str:
    """Render a threshold for the finding message, dropping the decimal part when the value is a whole number.

    Args:
        value: Threshold value to render; an integer or a float.

    Returns:
        Integer text for integers and finite whole-number floats, so 10.0 renders as 10. Other floats use their usual Python text.
    """
    if isinstance(value, float) and not value.is_integer():
        return str(value)
    return str(int(value))
