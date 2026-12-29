"""``docs.todo-density`` - too many TODO/FIXME/HACK/XXX/BUG markers per 1000 lines.

Only Python comments count. A string or variable named TODO is not a reminder. Density is
``markers / max(1, line_count) * 1000`` and compared against the configured
threshold. Default threshold: 10 markers per 1000 lines at error severity. One or two
markers never report, because in a short file they would exceed any threshold.
"""

import re

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.rule import Rule
from gruffpy.source.comment_scanner import scan_comments

_MARKER_PATTERN = re.compile(r"\b(TODO|FIXME|HACK|XXX|BUG)\b")
_RULE_DEFINITION_FILE_SUFFIXES = ("gruffpy/rule/docs/todo_density_rule.py",)
_MINIMUM_MARKERS = 3


class TodoDensityRule(Rule):
    """Detect files whose TODO-style marker density exceeds configured limits."""

    ID = "docs.todo-density"

    def definition(self) -> RuleDefinition:
        """Return the rule metadata used by the registry and reporters.

        Returns:
            Definition for the TODO density rule.
        """
        return RuleDefinition(
            id=self.ID,
            name="TODO density",
            pillar=Pillar.DOCUMENTATION,
            tier=RuleTier.V01,
            default_severity=Severity.ERROR,
            confidence=Confidence.MEDIUM,
            default_threshold=10,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Report excessive TODO-style markers in Python comments.

        Args:
            unit: Source file whose comments supply the markers and whose full line count sets the density.
            context: Rule execution context with threshold settings.

        Returns:
            One finding when markers per 1000 lines exceed the configured threshold.
            Empty for absent source, exempt rule modules, fewer than three markers or no matching threshold.
        """
        # Most files have no marker at all. Tokenize only candidates to distinguish comments from strings and identifiers.
        if not _MARKER_PATTERN.search(unit.source):
            return []
        if _is_rule_definition_file(unit.file.display_path):
            return []
        definition = self.definition()
        settings = context.settings_for(definition)
        marker_count = sum(len(_MARKER_PATTERN.findall(comment.body)) for comment in scan_comments(unit.source))
        if marker_count < _MINIMUM_MARKERS:
            return []
        line_count = max(1, unit.line_count())
        density = marker_count * 1000 / line_count
        threshold_match = settings.high_value_threshold_match(density)
        if threshold_match is None:
            return []

        return [
            Finding(
                rule_id=definition.id,
                message=(
                    f"File has {marker_count} TODO/FIXME-style markers "
                    f"({density:.1f} per 1000 lines), above the threshold of "
                    f"{threshold_match.threshold}."
                ),
                file_path=unit.file.display_path,
                line=1,
                severity=threshold_match.severity,
                pillar=definition.pillar,
                tier=definition.tier,
                confidence=definition.confidence,
                end_line=line_count,
                remediation=("Triage outstanding TODOs into tracked issues, or fix and remove them inline."),
                secondary_pillars=definition.secondary_pillars,
                metadata={
                    "markers": marker_count,
                    "lines": line_count,
                    "densityPer1000": round(density, 2),
                    "measuredValue": round(density, 2),
                    "threshold": threshold_match.threshold,
                    "thresholdDirection": "above",
                    "thresholdType": threshold_match.severity.value,
                },
            ),
        ]


def _is_rule_definition_file(display_path: str) -> bool:
    """Report whether a display path ends with the TODO density rule module path.

    The match normalizes path separators and accepts any prefix, without requiring a directory boundary before the suffix.

    Args:
        display_path: Display path of the scanned file, taken from unit.file.display_path; Windows-style backslash separators are accepted.

    Returns:
        True when the normalized path ends with the rule-module suffix, in which case analyse returns no findings for the file; False
        otherwise.
    """
    normalized = display_path.replace("\\", "/").removeprefix("./")
    return any(normalized.endswith(suffix) for suffix in _RULE_DEFINITION_FILE_SUFFIXES)
