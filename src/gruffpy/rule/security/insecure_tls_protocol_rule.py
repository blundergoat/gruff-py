"""``security.insecure-tls-protocol`` - explicit downgrade to SSLv2/v3 or TLSv1/1.1.

Matches references to the deprecated protocol constants, under whatever name
they were imported:

- ``ssl.PROTOCOL_SSLv2``, ``PROTOCOL_SSLv3``, ``PROTOCOL_TLSv1``,
  ``PROTOCOL_TLSv1_1`` and ``PROTOCOL_SSLv23``
- ``ssl.TLSVersion.SSLv3``, ``TLSv1`` and ``TLSv1_1`` as a context's
  ``minimum_version`` or ``maximum_version``
- pyOpenSSL's ``SSL.SSLv2_METHOD``, ``SSLv3_METHOD``, ``TLSv1_METHOD`` and
  ``TLSv1_1_METHOD``

A constant in a comparison or a translation table, as in
``methods[ssl.PROTOCOL_TLSv1] = SSL.TLSv1_METHOD``, chooses no protocol and stays quiet.

``ssl._create_unverified_context()`` is covered by
``security.disabled-ssl-verification`` and intentionally not duplicated here.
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
from gruffpy.rule.security._security_node_helper import dotted_name, is_string_literal, qualified_name, scopes_with_imports

_INSECURE_PROTOCOLS: frozenset[str] = frozenset(
    {f"ssl.PROTOCOL_{version}" for version in ("SSLv2", "SSLv3", "SSLv23", "TLSv1", "TLSv1_1")}
    | {f"OpenSSL.SSL.{version}_METHOD" for version in ("SSLv2", "SSLv3", "TLSv1", "TLSv1_1")}
)
_INSECURE_VERSIONS: frozenset[str] = frozenset(f"ssl.TLSVersion.{version}" for version in ("SSLv3", "TLSv1", "TLSv1_1"))
_SOURCE_NEEDLES: tuple[str, ...] = ("SSLv2", "SSLv3", "TLSv1")
_REMEDIATION = (
    "Use `ssl.create_default_context()` or `ssl.PROTOCOL_TLS_CLIENT` / "
    "`ssl.PROTOCOL_TLS_SERVER`, and when a floor is required set "
    "`context.minimum_version = ssl.TLSVersion.TLSv1_2`. SSLv2, SSLv3, TLSv1 "
    "and TLSv1.1 have known weaknesses, and every version-pinned `PROTOCOL_*` "
    "constant is deprecated."
)


class InsecureTlsProtocolRule(Rule):
    """Detect references to deprecated SSL/TLS protocol constants on the `ssl` module."""

    ID = "security.insecure-tls-protocol"

    def definition(self) -> RuleDefinition:
        """Describe the insecure-TLS-protocol rule as a high-confidence ERROR.

        Explicit weak-protocol attribute names support high confidence in the matched syntactic shape.

        Returns:
            Definition for the insecure-TLS-protocol rule under the security
            pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Insecure TLS protocol",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.ERROR,
            confidence=Confidence.HIGH,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag code that chooses a deprecated SSL/TLS protocol constant.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            One finding per matched constant, or an empty list when parsing is unavailable or none match.
        """
        if unit.tree is None or not any(needle in unit.source for needle in _SOURCE_NEEDLES):
            return []
        definition = self.definition()
        findings: list[Finding] = []
        for _, nodes, aliases in scopes_with_imports(unit.tree):
            for node in nodes:
                if not isinstance(node, ast.Name | ast.Attribute):
                    continue
                # ``ssl.PROTOCOL_TLSv1`` names its module even in a file that gets it some other way.
                target = qualified_name(node, aliases) or dotted_name(node)
                if (target in _INSECURE_PROTOCOLS and not _chooses_nothing(node)) or (target in _INSECURE_VERSIONS and _sets_version_bound(node)):
                    findings.append(_build_finding(definition, unit, node, target))
        return findings


def _chooses_nothing(node: ast.expr) -> bool:
    """Decide whether a constant is only compared, or is a key or value of a translation table.

    Args:
        node: Reference to a protocol constant, with parent links.

    Returns:
        True for an operand of a comparison, a lookup key, and a value stored under a key other than a string such as ``"ssl_version"``.
    """
    parent = getattr(node, "parent", None)
    if isinstance(parent, ast.Tuple | ast.List | ast.Set):
        node, parent = parent, getattr(parent, "parent", None)
    keys: list[ast.expr | None] = []
    if isinstance(parent, ast.Dict):
        if node in parent.keys:
            return True
        keys = [key for key, value in zip(parent.keys, parent.values, strict=True) if value is node]
    elif isinstance(parent, ast.Assign):
        keys = [target.slice for target in parent.targets if isinstance(target, ast.Subscript)]
    if any(key is not None and not is_string_literal(key) for key in keys):
        return True
    return isinstance(parent, ast.Compare) or (isinstance(parent, ast.Subscript) and parent.slice is node)


def _sets_version_bound(node: ast.expr) -> bool:
    """Decide whether a version constant becomes a context's lowest or highest protocol.

    Args:
        node: Reference to a ``ssl.TLSVersion`` member, with parent links.

    Returns:
        True for ``context.minimum_version = member`` and the same assignment to ``maximum_version``.
    """
    parent = getattr(node, "parent", None)
    return isinstance(parent, ast.Assign) and any(
        isinstance(target, ast.Attribute) and target.attr in ("minimum_version", "maximum_version") for target in parent.targets
    )


def _build_finding(
    definition: RuleDefinition,
    unit: AnalysisUnit,
    node: ast.expr,
    target: str,
) -> Finding:
    """Build the finding for a matched deprecated protocol constant.

    Args:
        definition: Rule metadata supplying identity and classification.
        unit: Source unit supplying the displayed file path.
        node: Matched reference supplying the source range.
        target: Dotted name of the constant.

    Returns:
        A finding with the protocol target, TLS remediation and handshake metadata.
    """
    return Finding(
        rule_id=definition.id,
        message=f"`{target}` is a deprecated SSL/TLS protocol with known vulnerabilities.",
        file_path=unit.file.display_path,
        line=node.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=node.end_lineno,
        remediation=_REMEDIATION,
        secondary_pillars=definition.secondary_pillars,
        metadata={
            "target": target,
            **finding_security_metadata(
                definition.id,
                source_label="tls-protocol-constant",
                sink_label="tls-handshake",
            ),
        },
    )
