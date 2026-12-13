"""Vague function names that don't describe what the function does.

Flagged: ``process``, ``handle``, ``do``, ``run``, ``execute``, ``perform``,
``apply``, ``manage``, ``operate`` as standalone function/method names.
Configurable via ``genericFunctions`` per-rule option.

Allowed when used as a verb-prefix: ``process_payment``, ``handle_request``,
``execute_query`` are fine because they specify what is processed/handled.
Required methods on explicitly imported Django commands, docutils directives,
threads and logging handlers are also allowed when the import is unambiguous.
"""

import ast

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.node_index import walk_nodes
from gruffpy.rule._python_dynamism import unambiguous_module_imports
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.naming._identifier_tokenizer import lower_tokens
from gruffpy.rule.rule import Rule
from gruffpy.rule.size._lines import parent_chain, qualified_symbol

_DEFAULT_GENERIC: tuple[str, ...] = (
    "process",
    "handle",
    "do",
    "run",
    "execute",
    "perform",
    "apply",
    "manage",
    "operate",
)

_REQUIRED_METHODS: dict[str, frozenset[str]] = {
    "django.core.management.base.BaseCommand": frozenset({"handle", "execute"}),
    "docutils.parsers.rst.Directive": frozenset({"run"}),
    "threading.Thread": frozenset({"run"}),
    "logging.Handler": frozenset({"handle"}),
}


def _is_required_method(node: ast.FunctionDef | ast.AsyncFunctionDef, bindings: dict[str, str]) -> bool:
    """Check a direct method against the required names of imported bases.

    Args:
        node: Function whose immediate parent determines whether it is a method.
        bindings: Unambiguous absolute imports from the current source file.

    Returns:
        True only for a recognized base and its exact required method name.
        Local subclasses and transitive inheritance are not resolved.
    """
    parent = getattr(node, "parent", None)
    if not isinstance(parent, ast.ClassDef):
        return False
    for base in parent.bases:
        try:
            parts = ast.unparse(base).split(".")
        except RecursionError:
            # A base nested too deeply for ast.unparse is not one of the recognized bases, so it requires no method.
            continue
        imported = bindings.get(parts[0])
        if imported is not None:
            qualified = ".".join([imported, *parts[1:]])
            if node.name in _REQUIRED_METHODS.get(qualified, frozenset()):
                return True
    return False


class GenericFunctionRule(Rule):
    """Flag functions named with vague verbs like `process` or `handle` without an object."""

    ID = "naming.generic-function"

    def definition(self) -> RuleDefinition:
        """Describe the generic-function rule with a configurable verb blocklist.

        Returns:
            Definition under the naming pillar; the blocklist is exposed via the genericFunctions option.
        """
        return RuleDefinition(
            id=self.ID,
            name="Generic function name",
            pillar=Pillar.NAMING,
            tier=RuleTier.V01,
            default_severity=Severity.ADVISORY,
            confidence=Confidence.MEDIUM,
            default_enabled=False,
            default_options={"genericFunctions": list(_DEFAULT_GENERIC)},
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag configured generic verbs used as single-token names outside recognized required methods.

        Args:
            unit: Source file to inspect; a missing tree produces no findings.
            context: Rule context supplying genericFunctions; missing or invalid values use defaults, and an empty list disables matches.

        Returns:
            One finding per matching single-token function name without a recognized required-method contract; empty when none match.
        """
        if unit.tree is None:
            return []
        definition = self.definition()
        settings = context.settings_for(definition)
        configured = settings.options.get("genericFunctions", list(_DEFAULT_GENERIC))
        if not isinstance(configured, list) or not all(isinstance(s, str) for s in configured):
            configured = list(_DEFAULT_GENERIC)
        generic = frozenset(configured)
        bindings = unambiguous_module_imports(unit.tree)

        findings: list[Finding] = []
        for node in walk_nodes(unit.tree):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            tokens = lower_tokens(node.name)
            if len(tokens) != 1:
                continue
            if tokens[0] not in generic:
                continue
            if _is_required_method(node, bindings):
                continue
            parents = parent_chain(node)
            symbol = qualified_symbol(node, parents)
            findings.append(
                Finding(
                    rule_id=definition.id,
                    message=(f"Function {symbol!r} has a generic name; add a domain noun (e.g. ``process_payment``)."),
                    file_path=unit.file.display_path,
                    line=node.lineno,
                    severity=definition.default_severity,
                    pillar=definition.pillar,
                    tier=definition.tier,
                    confidence=definition.confidence,
                    end_line=node.end_lineno,
                    symbol=symbol,
                    remediation=f"Rename {node.name!r} to ``{node.name}_<noun>``.",
                    secondary_pillars=definition.secondary_pillars,
                    metadata={"identifier": node.name},
                ),
            )
        return findings
