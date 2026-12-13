"""``size.function-length`` - long functions are harder to test and safely modify.

Runs on each Python file the scan parses; a file left without a syntax tree gets no finding from this rule.

- Counts the code lines of every ``def``, ``async def`` and ``lambda``, nested ones included; a multiline call counts each line it spans.
- Blank lines, comments, docstrings and decorators stay out of the count.
- Lower-band findings are advisory; upper-band findings keep the matched severity and advise splitting.
"""

import ast

from gruffpy.config.rule_settings import RuleSettings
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
from gruffpy.rule.size import _band
from gruffpy.rule.size._band import LIMIT_BAND_KEY, band_advice, banded_severity, limit_band, limit_in_force
from gruffpy.rule.size._lines import code_line_numbers, lines_for_size, parent_chain, qualified_symbol

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda


class FunctionLengthRule(Rule):
    """Flag ``def``, ``async def``, or ``lambda`` whose line count exceeds the threshold."""

    ID = "size.function-length"

    def definition(self) -> RuleDefinition:
        """Describe the function-length rule with a configurable line threshold (default 100).

        Returns:
            Definition under the size pillar; covers functions, async functions and lambdas.
        """
        return RuleDefinition(
            id=self.ID,
            name="Function length",
            pillar=Pillar.SIZE,
            tier=RuleTier.V01,
            default_severity=Severity.ERROR,
            confidence=Confidence.HIGH,
            default_threshold=100,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Emit one finding per function whose code-line count exceeds the configured threshold.

        Count each code line in the definition, including continuations. Blank lines, comments, docstrings and decorators are excluded.
        Findings start at the first decorator when present.

        Args:
            unit: Source file to measure. Its AST can cache code lines.
            context: Rule execution context that supplies the threshold.

        Returns:
            One finding per function, async function or lambda over threshold; an empty list if the tree is missing or none qualify.
        """
        if unit.tree is None:
            return []

        definition = self.definition()
        settings = context.settings_for(definition)
        threshold = _active_high_threshold(settings)

        code_lines = code_line_numbers(unit.source, unit.tree)
        return [
            _function_length_finding(unit, definition, node, settings, line_count)
            for node, line_count in _long_functions(unit.tree, code_lines, threshold)
        ]


def _long_functions(tree: ast.AST, code_lines: frozenset[int], warning_threshold: int | float) -> list[tuple[FunctionNode, int]]:
    """Collect every function, async function and lambda in the tree whose code-line count exceeds the threshold.

    The whole tree is walked, so nested functions and lambdas are checked as well as top-level ones.

    Args:
        tree: Parsed module tree to walk, including nested definitions.
        code_lines: File line numbers carrying code, counted within each function's span.
        warning_threshold: The active threshold; a function is kept only when its code-line count is strictly greater.

    Returns:
        Over-threshold nodes paired with their counts, in ast.walk order; empty when none qualify.
        Each count is at least one, so a lambda on an excluded decorator line still measures one line.
    """
    callables = (node for node in walk_nodes(tree) if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda))
    counts = ((node, max(1, lines_for_size(node, code_lines))) for node in callables)
    return [(node, count) for node, count in counts if count > warning_threshold]


def _active_high_threshold(settings: RuleSettings) -> int | float:
    """Pick the active threshold that a function's code-line count must exceed before the rule reports it.

    Args:
        settings: Resolved settings for this rule.

    Returns:
        The configured severity threshold's value when one is set, otherwise the warning threshold.

    Raises:
        LookupError: If no single severity threshold is set and the warning threshold is missing or nonnumeric.
    """
    if settings.severity_threshold is not None:
        return settings.severity_threshold.threshold
    return settings.numeric_threshold("warning")


def _function_length_finding(
    unit: AnalysisUnit,
    definition: RuleDefinition,
    node: FunctionNode,
    settings: RuleSettings,
    line_count: int,
) -> Finding:
    """Build the finding for one over-threshold function, reporting its measured line count and the matched threshold.

    Lower-band findings are advisory with advice not to grow; upper-band findings keep the matched severity and advise splitting.
    The finding spans the earliest definition or decorator line through the node's end line; lambdas start on their own line.

    Args:
        unit: Source file supplying the display path.
        definition: This rule's definition, which supplies the rule id, pillar, tier, confidence and secondary pillars.
        node: The function, async function or lambda node that exceeded the active threshold.
        settings: Resolved settings for this rule, used to match the threshold and to find the limit in force.
        line_count: Measured length that exceeded the active threshold.

    Returns:
        The finding, naming the function's qualified symbol, with metadata recording the line count, the matched threshold and its severity, the
        threshold direction above, and the limit band.

    Raises:
        ValueError: When the settings match no threshold for the function's code-line count.
    """
    threshold_match = settings.high_value_threshold_match(line_count)
    band = limit_band(line_count, limit_in_force(settings))
    if threshold_match is None:
        raise ValueError("function length finding requires a threshold match")
    symbol = qualified_symbol(node, parent_chain(node))
    return Finding(
        rule_id=definition.id,
        message=f"Function {symbol!r} is {line_count} lines, above the limit of {_format_number(threshold_match.threshold)}.",
        file_path=unit.file.display_path,
        line=_start_line(node),
        severity=banded_severity(band, threshold_match.severity),
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=node.end_lineno,
        symbol=symbol,
        remediation=band_advice(band, _band.LOWER_FUNCTION, _band.SPLIT_FUNCTION),
        secondary_pillars=definition.secondary_pillars,
        metadata={
            "lines": line_count,
            "measuredValue": line_count,
            "threshold": threshold_match.threshold,
            "thresholdDirection": "above",
            "thresholdType": threshold_match.severity.value,
            LIMIT_BAND_KEY: band,
        },
    )


def _start_line(node: FunctionNode) -> int:
    """Return the line a function's finding starts on, so a decorated definition is reported from its first decorator.

    Args:
        node: The function, async function or lambda node being reported.

    Returns:
        The earliest of the def line and its decorator lines for a decorated definition, the def line for an undecorated one, and the lambda's own
        line for a lambda.
    """
    if isinstance(node, ast.Lambda):
        return node.lineno
    decorators = node.decorator_list
    if decorators:
        return min(node.lineno, *(decorator.lineno for decorator in decorators))
    return node.lineno


def _format_number(value: int | float) -> str:
    """Render a threshold for the finding message, dropping the decimal part of whole-number floats.

    Args:
        value: Threshold value to render.

    Returns:
        Integer text for integers and finite whole-number floats. Other floats use their usual Python text.
    """
    if isinstance(value, float) and not value.is_integer():
        return str(value)
    return str(int(value))
