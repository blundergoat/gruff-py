"""``security.insecure-random`` - ``random.*`` used for security-sensitive values.

Fires on ``random.random / randint / choice / randbytes / getrandbits / uniform``
when the call's assignment target or enclosing function name suggests
security material. The standard library's ``random`` module is not
cryptographically secure; use ``secrets`` instead.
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
from gruffpy.rule.security._security_node_helper import calls_to, feeds_security_name, scopes_with_imports

# The module's name on its own, so that ``os.urandom`` does not make the rule read a file.
_RANDOM_MODULE = re.compile(r"\brandom\b")
_RANDOM_TARGETS: frozenset[str] = frozenset(
    f"random.{method}" for method in ("random", "randint", "choice", "choices", "sample", "randbytes", "getrandbits", "uniform", "randrange")
)


class InsecureRandomRule(Rule):
    """Detect `random.*` calls used for security-sensitive values like tokens or passwords."""

    ID = "security.insecure-random"

    def definition(self) -> RuleDefinition:
        """Describe the insecure-random rule as a medium-confidence warning.

        Medium confidence reflects legitimate uses in simulations, sampling and tests.

        Returns:
            Definition for the insecure-random rule under the security pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Insecure random source",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.WARNING,
            confidence=Confidence.MEDIUM,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag supported random calls whose nearest assignment or function has a security-related name.

        Names and attributes count as assignment targets; matched calls recommend the secrets module.

        Args:
            unit: Parsed source file to inspect (with parent links).
            context: Rule execution context (unused - no thresholds).

        Returns:
            One finding per matched call, or an empty list when parsing is unavailable or no supported call matches.
        """
        if unit.tree is None or not _RANDOM_MODULE.search(unit.source):
            return []
        definition = self.definition()
        findings: list[Finding] = []
        for _, nodes, aliases in scopes_with_imports(unit.tree):
            for call, target in calls_to(_RANDOM_TARGETS, nodes, aliases):
                if not feeds_security_name(call):
                    continue
                findings.append(
                    Finding(
                        rule_id=definition.id,
                        message=(f"`{target}` used for a security-smelling value - `random` is not cryptographically secure."),
                        file_path=unit.file.display_path,
                        line=call.lineno,
                        severity=definition.default_severity,
                        pillar=definition.pillar,
                        tier=definition.tier,
                        confidence=definition.confidence,
                        end_line=call.end_lineno,
                        remediation=("Use the ``secrets`` module: ``secrets.token_hex(32)``, ``secrets.choice(...)``, ``secrets.randbelow(...)``."),
                        secondary_pillars=definition.secondary_pillars,
                        metadata={"target": target},
                    ),
                )
        return findings
