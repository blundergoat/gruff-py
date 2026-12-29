"""``security.cors-wildcard-with-credentials`` - CORS wildcard origin + credentials.

The combination of ``Access-Control-Allow-Origin: *`` and
``Access-Control-Allow-Credentials: true`` is forbidden by the CORS spec
and ignored by browsers - but more importantly, code that *tries* to set
both is almost always misconfigured: the developer wanted credentialed
requests from a specific origin and reached for ``*`` by mistake. When
a server *can* return credentials to any origin (some implementations
permit this combination), any malicious site can issue authenticated
requests on behalf of the user's browser session.

Match shapes:

- ``CORS(app, supports_credentials=True, origins="*")`` (Flask-CORS)
- ``CORS(app, supports_credentials=True, origins=["*"])`` (Flask-CORS)
- ``CORS(app, supports_credentials=True)`` with no ``origins`` (defaults
  to wildcard in Flask-CORS)
- ``app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)``
  (FastAPI and Starlette), and the same with ``allow_origin_regex=".*"``. Starlette
  answers such a request with the caller's own origin, so the browser accepts it
  from any site.

An origins list held in a module constant is read too. The raw header-assignment
shape (``response.headers["Access-Control-Allow-Origin"] = "*"`` co-located with
``Allow-Credentials: true``) is out of scope for v1 - it requires
intra-function correlation; the framework APIs cover the common case.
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
from gruffpy.rule.security._security_node_helper import call_keyword, nodes_with_hidden_names, scope_assignments, scope_nodes

_REMEDIATION = (
    "Either set `supports_credentials=False`, or replace `origins='*'` with "
    "an explicit allow-list (`origins=['https://app.example.com']`). The "
    "wildcard-plus-credentials combination is rejected by browsers and "
    "indicates a misconfigured cross-origin policy."
)
# Patterns that let every origin through, for allow_origin_regex.
_OPEN_PATTERNS: frozenset[str] = frozenset({".*", "^.*$", ".+", "^.+$", "https?://.*", "^https?://.*$", "https://.*", "http.*"})
_MIDDLEWARE_REMEDIATION = (
    "Either set `allow_credentials=False`, or replace the wildcard with an explicit allow-list (`allow_origins=['https://app.example.com']`)."
)


class CorsWildcardWithCredentialsRule(Rule):
    """Detect Flask-CORS and Starlette CORS settings that combine wildcard origins with credentials."""

    ID = "security.cors-wildcard-with-credentials"

    def definition(self) -> RuleDefinition:
        """Describe the wildcard CORS rule as a high-confidence security ERROR.

        The matcher assumes a wildcard whenever there is no explicit origins keyword.

        Returns:
            Definition for the CORS-wildcard-with-credentials rule under
            the security pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="CORS wildcard origin with credentials",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.ERROR,
            confidence=Confidence.HIGH,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag CORS settings that allow credentials from every origin.

        Names are matched by spelling without resolving imports.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            One finding per matched call; empty when no syntax tree is available or no call passes the checks.
        """
        if not isinstance(unit.tree, ast.Module) or "CORS" not in unit.source:
            return []
        definition = self.definition()
        module_values = scope_assignments(scope_nodes(unit.tree))
        findings: list[Finding] = []
        for node, hidden in nodes_with_hidden_names(unit.tree):
            if not isinstance(node, ast.Call):
                continue
            is_middleware = _is_named(node.func, "CORSMiddleware") or any(_is_named(arg, "CORSMiddleware") for arg in node.args[:1])
            if not is_middleware and not _is_named(node.func, "CORS"):
                continue
            if not _is_credentials_true(call_keyword(node, "allow_credentials" if is_middleware else "supports_credentials")):
                continue
            origins = call_keyword(node, "allow_origins" if is_middleware else "origins")
            # A parameter or local name hides the module constant of the same name.
            if isinstance(origins, ast.Name) and origins.id not in hidden and len(module_values.get(origins.id, ())) == 1:
                origins = module_values[origins.id][0]
            if is_middleware:
                pattern = call_keyword(node, "allow_origin_regex")
                is_open = isinstance(pattern, ast.Constant) and pattern.value in _OPEN_PATTERNS
                is_open = is_open or (origins is not None and _is_wildcard_origins(origins))
            else:
                is_open = _is_wildcard_origins(origins)
            if is_open:
                findings.append(_build_finding(definition, unit, node, is_middleware=is_middleware))
        return findings


def _is_named(node: ast.expr, name: str) -> bool:
    """Recognise a class or function by the last part of its name.

    Args:
        node: Expression to check.
        name: Expected last part.

    Returns:
        True for the bare name and for any dotted path that ends in it.
    """
    return (isinstance(node, ast.Name) and node.id == name) or (isinstance(node, ast.Attribute) and node.attr == name)


def _is_credentials_true(value: ast.expr | None) -> bool:
    """Recognize an explicit true credential setting.

    Args:
        value: Keyword value to inspect; None means the keyword was omitted.

    Returns:
        True only for the boolean True constant; false for absent or other values.
    """
    return isinstance(value, ast.Constant) and value.value is True


def _is_wildcard_origins(value: ast.expr | None) -> bool:
    """Recognize omitted origins or an explicit wildcard origin.

    Args:
        value: Origins keyword value; None is treated as the wildcard default of Flask-CORS.

    Returns:
        True for omission, a wildcard constant, or a list or tuple containing one; false otherwise.
    """
    if value is None:
        return True
    if isinstance(value, ast.Constant) and value.value == "*":
        return True
    if isinstance(value, ast.List | ast.Tuple):
        return any(isinstance(item, ast.Constant) and item.value == "*" for item in value.elts)
    return False


def _build_finding(
    definition: RuleDefinition,
    unit: AnalysisUnit,
    call: ast.Call,
    *,
    is_middleware: bool,
) -> Finding:
    """Build the finding for a CORS call that combines a wildcard origin with explicit credential support.

    Args:
        definition: Rule identity, severity, and classification to copy into the finding.
        unit: Analysis unit providing the displayed file path.
        call: Matched call supplying the finding's source span.
        is_middleware: True for Starlette's CORSMiddleware, False for Flask-CORS.

    Returns:
        Finding at the call's source span with the rule classification and CORS metadata.
    """
    message = (
        "CORS configured with `allow_credentials=True` and a wildcard origin - any website can send requests as the logged-in user."
        if is_middleware
        else "CORS configured with `supports_credentials=True` and a wildcard origin - browsers reject this combination and it signals a "
        "misconfigured cross-origin policy."
    )
    return Finding(
        rule_id=definition.id,
        message=message,
        file_path=unit.file.display_path,
        line=call.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=call.end_lineno,
        remediation=_MIDDLEWARE_REMEDIATION if is_middleware else _REMEDIATION,
        secondary_pillars=definition.secondary_pillars,
        metadata={
            "shape": "starlette" if is_middleware else "flask-cors",
            **finding_security_metadata(
                definition.id,
                source_label="cross-origin-request",
                sink_label="cors-policy",
            ),
        },
    )
