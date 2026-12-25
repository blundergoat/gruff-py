"""``security.paramiko-no-host-key-check`` - SSH connections that accept any host key.

``paramiko.AutoAddPolicy()`` and ``paramiko.WarningPolicy()`` cause an SSH
client to accept (or merely log) unknown host keys. Both bypass the central
defence against man-in-the-middle attacks on SSH: pinned, verified host
keys. The safe alternative is ``paramiko.RejectPolicy()`` combined with an
explicit ``load_host_keys`` / ``load_system_host_keys`` populated trust
store.

Match shapes, under whatever name the policy was imported:

- ``paramiko.AutoAddPolicy()``, ``paramiko.WarningPolicy()``
- ``client.set_missing_host_key_policy(paramiko.AutoAddPolicy)``, because Paramiko
  creates the policy itself when it receives the class
"""

import ast

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.rule import Rule
from gruffpy.rule.security._security_metadata import finding_security_metadata
from gruffpy.rule.security._security_node_helper import qualified_name, scopes_with_imports

_UNSAFE_POLICIES: frozenset[str] = frozenset(
    {"paramiko.AutoAddPolicy", "paramiko.WarningPolicy", "paramiko.client.AutoAddPolicy", "paramiko.client.WarningPolicy"}
)
_SOURCE_NEEDLES: tuple[str, ...] = ("paramiko",)
_REMEDIATION = (
    "Use `paramiko.RejectPolicy()` and populate the client's host-key store "
    "explicitly (`client.load_host_keys(path)` or `load_system_host_keys()`). "
    "Auto-adding host keys defeats SSH's MITM protection."
)


class ParamikoNoHostKeyCheckRule(Rule):
    """Detect paramiko SSH clients that auto-add or only warn on unknown host keys."""

    ID = "security.paramiko-no-host-key-check"

    def definition(self) -> RuleDefinition:
        """Describe the paramiko host-key rule as a high-confidence ERROR.

        Accepting unknown SSH host keys weakens server authentication; recognized policy class names support high confidence.

        Returns:
            Definition for the Paramiko host-key rule under the security pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Paramiko accepts unknown host keys",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.ERROR,
            confidence=Confidence.HIGH,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag Paramiko's AutoAddPolicy and WarningPolicy where they are created or handed to a client.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            One finding per matched call, or an empty list when parsing, a Paramiko import or matching calls are absent.
        """
        if unit.tree is None or not any(needle in unit.source for needle in _SOURCE_NEEDLES):
            return []
        definition = self.definition()
        findings: list[Finding] = []
        for _, nodes, aliases in scopes_with_imports(unit.tree):
            for node in nodes:
                if not isinstance(node, ast.Call):
                    continue
                policy = qualified_name(_policy_expression(node), aliases)
                if policy in _UNSAFE_POLICIES:
                    findings.append(_build_finding(definition, unit, node, policy.rsplit(".", 1)[-1]))
        return findings


def _policy_expression(call: ast.Call) -> ast.expr:
    """Pick the part of a call that may name a policy class.

    Args:
        call: Call to inspect.

    Returns:
        The argument of ``set_missing_host_key_policy``, or the called expression for every other call.
    """
    if isinstance(call.func, ast.Attribute) and call.func.attr == "set_missing_host_key_policy" and call.args:
        return call.args[0]
    return call.func


def _build_finding(
    definition: RuleDefinition,
    unit: AnalysisUnit,
    call: ast.Call,
    leaf: str,
) -> Finding:
    """Build the finding for a matched unsafe host-key policy constructor.

    Args:
        definition: Rule metadata supplying identity and classification.
        unit: Source unit supplying the displayed file path.
        call: Matched constructor call supplying the source range.
        leaf: Recognized policy class name to include in the message and metadata.

    Returns:
        A finding with the host-key remediation and SSH policy metadata.
    """
    return Finding(
        rule_id=definition.id,
        message=f"`paramiko.{leaf}()` accepts unknown SSH host keys - MITM risk.",
        file_path=unit.file.display_path,
        line=call.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=call.end_lineno,
        remediation=_REMEDIATION,
        secondary_pillars=definition.secondary_pillars,
        metadata={
            "policy": leaf,
            **finding_security_metadata(
                definition.id,
                source_label="ssh-handshake",
                sink_label="ssh-host-key-policy",
            ),
        },
    )
