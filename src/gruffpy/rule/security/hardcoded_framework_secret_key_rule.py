"""``security.hardcoded-framework-secret-key`` - Flask/Django SECRET_KEY = '<literal>'.

A signing key written in the source is in version control, in every
developer's checkout, and unrotatable across environments.

Match shapes:

- module-scope ``SECRET_KEY = "..."`` in a file that imports Flask or Django, or
  in a Django settings module, which usually imports neither
- Flask's ``app.secret_key = "..."``, ``app.config["SECRET_KEY"] = "..."``,
  ``app.config.update(SECRET_KEY="...")`` and ``from_mapping(SECRET_KEY="...")``

The rule fires on the *shape* regardless of how innocuous the literal looks. A
development placeholder like ``SECRET_KEY = "dev-key"`` is also worth flagging
because it tends to slip into production. An empty string is no key: Django
refuses to start with it and Flask treats sessions as unavailable.

``SECRET_KEY`` used as a local variable inside a function is not the framework
setting and is skipped.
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
from gruffpy.rule.security._security_node_helper import (
    call_keyword,
    frameworks_in_use,
    literal_names,
    nodes_with_hidden_names,
    scope_assignments,
    scope_nodes,
)

_FRAMEWORK_GATE: frozenset[str] = frozenset({"flask", "django"})
# Settings that only a Django settings module assigns.
_DJANGO_SETTINGS: frozenset[str] = frozenset({"INSTALLED_APPS", "ROOT_URLCONF", "MIDDLEWARE"})
_SECRET_KEY_NAME: str = "SECRET_KEY"
_REMEDIATION = (
    "Read the secret from an environment variable or secret manager: "
    "`SECRET_KEY = os.environ['SECRET_KEY']`. A committed literal can't be "
    "rotated without a code change and is visible to anyone with repo access."
)


class HardcodedFrameworkSecretKeyRule(Rule):
    """Detect module-scope ``SECRET_KEY = '<literal>'`` in Flask/Django files."""

    ID = "security.hardcoded-framework-secret-key"

    def definition(self) -> RuleDefinition:
        """Describe the hardcoded-SECRET_KEY rule as a high-confidence ERROR.

        ERROR reflects the risk to framework signing when a key leaks; high confidence reflects the direct string-literal assignment.

        Returns:
            Definition for the hardcoded-SECRET_KEY rule under the
            security pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Hardcoded framework SECRET_KEY",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.ERROR,
            confidence=Confidence.HIGH,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag framework signing keys whose value is written in the source.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            One finding per matching assignment or config call. Empty without a parsed module, a Flask or Django file, or a match.
        """
        if not isinstance(unit.tree, ast.Module) or _SECRET_KEY_NAME not in unit.source.upper():
            return []
        frameworks = frameworks_in_use(unit.tree) & _FRAMEWORK_GATE
        module_nodes = scope_nodes(unit.tree)
        module_values = scope_assignments(module_nodes)
        if not frameworks and not _DJANGO_SETTINGS & module_values.keys():
            return []
        known = literal_names(module_nodes)
        constants = {name: values[-1] for name, values in module_values.items() if name in known}
        definition = self.definition()
        findings: list[Finding] = []
        for stmt in unit.tree.body:
            if isinstance(stmt, ast.Assign | ast.AnnAssign) and _is_written_key(stmt.value, constants):
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                if any(isinstance(target, ast.Name) and target.id == _SECRET_KEY_NAME for target in targets):
                    findings.append(_build_finding(definition, unit, stmt, "Module-scope `SECRET_KEY`"))
        if "flask" in frameworks:
            for node, hidden in nodes_with_hidden_names(unit.tree):
                if not isinstance(node, ast.Assign | ast.Call):
                    continue
                setting, value = _flask_setting(node) or ("", None)
                # A parameter or local name hides the module constant of the same name.
                if _is_written_key(value, constants) and not (isinstance(value, ast.Name) and value.id in hidden):
                    findings.append(_build_finding(definition, unit, node, setting))
        return findings


def _is_written_key(value: ast.expr | None, constants: dict[str, ast.expr]) -> bool:
    """Decide whether a setting's value is a key written in this file.

    Args:
        value: Value given to the setting, or None for a bare annotation.
        constants: Module names that only hold literals, with their value.

    Returns:
        True for a non-empty string or bytes literal, written in place or behind a constant's name.
    """
    if isinstance(value, ast.Name):
        value = constants.get(value.id)
    return isinstance(value, ast.Constant) and isinstance(value.value, str | bytes) and bool(value.value)


def _flask_setting(node: ast.Assign | ast.Call) -> tuple[str, ast.expr] | None:
    """Read a signing key that code sets on a Flask application.

    Args:
        node: Assignment or call in a file that imports Flask.

    Returns:
        The setting as the finding names it, with its value. None when the node sets no key.
    """
    if isinstance(node, ast.Assign):
        for target in node.targets:
            if isinstance(target, ast.Attribute) and target.attr == "secret_key" and not _is_self(target.value):
                return "`secret_key`", node.value
            if isinstance(target, ast.Subscript) and _is_config(target.value) and _is_key_name(target.slice):
                return "`config['SECRET_KEY']`", node.value
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in ("update", "from_mapping")
        and _is_config(node.func.value)
    ):
        value = call_keyword(node, _SECRET_KEY_NAME)
        if value is not None:
            return f"`config.{node.func.attr}(SECRET_KEY=...)`", value
    return None


def _is_config(node: ast.expr) -> bool:
    """Recognise ``app.config``.

    Args:
        node: Object that receives a setting.

    Returns:
        True for an attribute named config.
    """
    return isinstance(node, ast.Attribute) and node.attr == "config"


def _is_key_name(node: ast.expr) -> bool:
    """Recognise the subscript of ``config["SECRET_KEY"]``.

    Args:
        node: Subscript index.

    Returns:
        True for the literal setting name.
    """
    return isinstance(node, ast.Constant) and node.value == _SECRET_KEY_NAME


def _is_self(node: ast.expr) -> bool:
    """Recognise a class storing its own ``secret_key``, which need not be Flask's.

    Args:
        node: Object that receives the attribute.

    Returns:
        True for ``self`` and ``cls``.
    """
    return isinstance(node, ast.Name) and node.id in ("self", "cls")


def _build_finding(
    definition: RuleDefinition,
    unit: AnalysisUnit,
    node: ast.Assign | ast.AnnAssign | ast.Call,
    setting: str,
) -> Finding:
    """Build the finding for a matched framework secret-key assignment.

    Args:
        definition: Rule identity, severity, and classification to copy into the finding.
        unit: Analysis unit providing the displayed file path.
        node: Matched assignment or config call supplying the finding's source span.
        setting: The setting as the message names it.

    Returns:
        Finding with the setting name and security classification, without copying the assigned value.
    """
    return Finding(
        rule_id=definition.id,
        message=f"{setting} is assigned a string literal - read it from the environment instead.",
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
            "name": _SECRET_KEY_NAME,
            **finding_security_metadata(
                definition.id,
                source_label="framework-config",
                sink_label="signing-key",
            ),
        },
    )
