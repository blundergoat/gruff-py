"""``security.xxe`` - stdlib / lxml XML parsers vulnerable to external entities.

Catches calls to ``xml.etree.ElementTree.parse/fromstring/iterparse``,
``xml.sax.parse/parseString``, ``xml.dom.minidom.parse/parseString``,
``xml.dom.pulldom.parse/parseString``, and ``lxml.etree.parse/fromstring``.

The standard library ignores external entities by default, so its parsers
report only in a file that turns ``feature_external_ges`` on. lxml 6.1.2 and
older read external DTDs by default, and 4.9 reads files too, so an lxml call
reports unless it is given a parser that sets ``resolve_entities=False``.

Suppresses the entire file when ``defusedxml`` is imported - assumes the
developer is migrating to defusedxml's hardened parsers and that any
remaining stdlib calls are part of a transitional state.

Resolves the common import-alias shapes (``import xml.etree.ElementTree as
ET``, ``from xml.etree import ElementTree as ET``, ``from lxml import
etree``, ``from xml.etree.ElementTree import parse``) so the rule fires
regardless of how the module was imported.
"""

import ast
from collections.abc import Mapping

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
from gruffpy.rule.security._security_metadata import finding_security_metadata
from gruffpy.rule.security._security_node_helper import (
    call_keyword,
    call_target_name,
    dotted_name,
    names_bound_without_value,
    qualified_call_name,
    scope_assignments,
    scope_bound_names,
    scopes_with_imports,
)

_UNSAFE_XML_TARGETS: frozenset[str] = frozenset(
    {
        "xml.etree.ElementTree.parse",
        "xml.etree.ElementTree.fromstring",
        "xml.etree.ElementTree.iterparse",
        "xml.etree.ElementTree.XMLParser",
        "xml.sax.parse",
        "xml.sax.parseString",
        "xml.sax.make_parser",
        "xml.dom.minidom.parse",
        "xml.dom.minidom.parseString",
        "xml.dom.pulldom.parse",
        "xml.dom.pulldom.parseString",
        "lxml.etree.parse",
        "lxml.etree.fromstring",
    }
)
_SOURCE_NEEDLES: tuple[str, ...] = ("xml", "lxml", "etree", "minidom", "pulldom", "sax")
_EXTERNAL_ENTITY_FEATURE = "feature_external_ges"
_EXTERNAL_ENTITY_FEATURE_URL = "http://xml.org/sax/features/external-general-entities"
_STANDARD_REMEDIATION = (
    "Leave `feature_external_ges` off, which is the default, so the parser reads no other file. "
    "To refuse entity declarations as well, use the matching `defusedxml` module "
    "(for example `from defusedxml.pulldom import parse`)."
)
_LXML_REMEDIATION = (
    "Pass `parser=etree.XMLParser(resolve_entities=False)` to the call. By default, lxml 6.1.2 and older read external DTDs, and 4.9 reads files too."
)
# The fields a class itself holds, then the fields each of its instances holds.
_ClassFields = tuple[dict[str, ast.expr], dict[str, ast.expr]]
# Any of these makes lxml read another file. ``None`` is the key of a ``**options`` argument, whose content is unknown.
_LXML_READING_OPTIONS: frozenset[str | None] = frozenset({"resolve_entities", "load_dtd", "dtd_validation", "attribute_defaults", None})


class XxeRule(Rule):
    """Detect calls to XML parsers vulnerable to external entity expansion."""

    ID = "security.xxe"

    def definition(self) -> RuleDefinition:
        """Describe the XXE rule as a high-confidence ERROR.

        Returns:
            Definition for the XXE rule under the security pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="XML external entity (XXE)",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.ERROR,
            confidence=Confidence.HIGH,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag calls to XML parsers that can read other files, after resolving aliases from direct module-body imports.

        A direct defusedxml import suppresses findings for the file.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            One finding per matched unsafe parser call, or an empty list when none qualify or syntax is absent.
        """
        if unit.tree is None or not any(needle in unit.source for needle in _SOURCE_NEEDLES):
            return []
        if _has_defusedxml_import(unit.tree):
            return []
        definition = self.definition()
        reads_other_files = _turns_external_entities_on(unit.tree)
        bindings: dict[ast.AST, dict[str, ast.expr]] = {}
        fields: dict[ast.AST, _ClassFields] = {}
        findings: list[Finding] = []
        scopes = scopes_with_imports(unit.tree)
        external_writes = _external_parser_writes(unit.tree, {scope: nodes for scope, nodes, _ in scopes})
        constructor_stores = {
            scope: _constructor_parsers(scope, nodes, aliases)
            for scope, nodes, aliases in scopes
            if isinstance(scope, ast.FunctionDef) and scope.name == "__init__" and not scope.decorator_list
        }
        for scope, nodes, aliases in scopes:
            visible = _visible_parser_bindings(scope, nodes, aliases, bindings)
            unstable = external_writes.get(scope, set())
            visible = {name: value for name, value in visible.items() if name not in unstable}
            bindings[scope] = visible
            parsers = visible | _parser_fields(scope, nodes, visible, fields, constructor_stores)
            for node in nodes:
                if not isinstance(node, ast.Call):
                    continue
                target = qualified_call_name(node, aliases) or call_target_name(node)
                if target not in _UNSAFE_XML_TARGETS:
                    continue
                safe = _uses_hardened_lxml_parser(node, scope, parsers, aliases) if target.startswith("lxml.") else not reads_other_files
                if not safe:
                    findings.append(_build_finding(definition, unit, node, target))
        return findings


def _turns_external_entities_on(tree: ast.AST) -> bool:
    """Check whether a file lets the standard XML parsers read other files, which they do not do by default.

    Args:
        tree: File whose ``setFeature(feature_external_ges, ...)`` calls are read, under an import alias or the feature's address too.

    Returns:
        True when any such call passes something other than a literal False. A value the rule cannot read counts as on.
    """
    names = {_EXTERNAL_ENTITY_FEATURE, _EXTERNAL_ENTITY_FEATURE_URL}
    names.update(node.asname for node in walk_nodes(tree) if isinstance(node, ast.alias) and node.name == _EXTERNAL_ENTITY_FEATURE and node.asname)
    for node in walk_nodes(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "setFeature":
            name = node.args[0] if node.args else call_keyword(node, "name")
            state = node.args[1] if len(node.args) > 1 else call_keyword(node, "state")
            if name is not None and _name_or_text(name) in names and (state is None or not _is_literal_false(state)):
                return True
    return False


def _external_parser_writes(module: ast.AST, scopes: dict[ast.AST, list[ast.AST]]) -> dict[ast.AST, set[str]]:
    """Return the names that another scope can reassign, keyed by the scope that actually owns them.

    Args:
        module: Owner of every global binding.
        scopes: Nodes grouped by their lexical scope.
    """
    writes: dict[ast.AST, set[str]] = {}
    for scope, nodes in scopes.items():
        for declaration in (node for node in nodes if isinstance(node, ast.Global | ast.Nonlocal)):
            for name in scope_bound_names(nodes).intersection(declaration.names):
                owner = module if isinstance(declaration, ast.Global) else _nonlocal_owner(scope, name, scopes)
                if owner is not None:
                    writes.setdefault(owner, set()).add(name)
    return writes


def _nonlocal_owner(scope: ast.AST, name: str, scopes: dict[ast.AST, list[ast.AST]]) -> ast.AST | None:
    """Find the enclosing function that binds a nonlocal name, including through a forwarding declaration.

    Args:
        scope: Function containing the write.
        name: Nonlocal variable being assigned.
        scopes: Nodes belonging to each potential owner.

    Returns:
        The declaring function, or None if the source does not establish one.
    """
    owner = getattr(scope, "parent", None)
    while owner is not None:
        if isinstance(owner, ast.FunctionDef | ast.AsyncFunctionDef):
            nodes = scopes[owner]
            forwarded = any(isinstance(node, ast.Global | ast.Nonlocal) and name in node.names for node in nodes)
            if not forwarded and name in scope_bound_names(nodes):
                return owner
        owner = getattr(owner, "parent", None)
    return None


def _constructor_parsers(method: ast.FunctionDef, nodes: list[ast.AST], aliases: Mapping[str, str]) -> dict[ast.Attribute, ast.expr | None]:
    """Find the hardened parsers a constructor assigns directly to its receiver.

    Args:
        method: Undecorated __init__ method.
        nodes: Its local nodes, used to reject a rebound receiver and to find an earlier return.
        aliases: Imports visible where the parser is created.

    Returns:
        Each assigned field with its parser. None stands in for the parser when a return before the assignment can leave the field unset.
    """
    receiver = _method_receiver(method, nodes)
    first_return = min(((node.lineno, node.col_offset) for node in nodes if isinstance(node, ast.Return)), default=None)
    stores: dict[ast.Attribute, ast.expr | None] = {}
    for statement in method.body:
        if not isinstance(statement, ast.Assign | ast.AnnAssign) or statement.value is None or not _is_hardened_parser(statement.value, aliases):
            continue
        targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
        for target in targets:
            if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == receiver:
                is_always_set = first_return is None or (statement.lineno, statement.col_offset) < first_return
                stores[target] = statement.value if is_always_set else None
    return stores


def _parser_fields(
    scope: ast.AST,
    nodes: list[ast.AST],
    visible: dict[str, ast.expr],
    fields: dict[ast.AST, _ClassFields],
    constructor_stores: dict[ast.FunctionDef, dict[ast.Attribute, ast.expr | None]],
) -> dict[str, ast.expr]:
    """Resolve a class parser through the receiver of a method declared on that class.

    Args:
        scope: Current class or method.
        nodes: Nodes in that scope.
        visible: Verified plain-name bindings, including class attributes.
        fields: Verified fields for each class visited so far.
        constructor_stores: Direct receiver assignments verified in their constructor's import scope.

    Returns:
        Receiver-qualified field names for methods. A class records its own unmodified fields and those of its instances.
        A method that receives the class sees only the first, because assigning ``self.parser`` leaves ``cls.parser`` as it was.
    """
    if isinstance(scope, ast.ClassDef):
        declared = scope_bound_names(nodes)
        known = {name: value for name, value in visible.items() if name in declared}
        constructors = [method for method in scope.body if isinstance(method, ast.FunctionDef) and method.name == "__init__"]
        stores = constructor_stores.get(constructors[0], {}) if len(constructors) == 1 else {}
        of_instances = dict(known)
        invalidated: set[str] = set()
        for node in walk_nodes(scope):
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store | ast.Del):
                if node not in stores:
                    invalidated.add(node.attr)
                elif (parser := stores[node]) is not None:
                    of_instances[node.attr] = parser
        for name in invalidated:
            known.pop(name, None)
            of_instances.pop(name, None)
        fields[scope] = (known, of_instances)
        return {}
    if not isinstance(scope, ast.FunctionDef | ast.AsyncFunctionDef):
        return {}
    receiver = _method_receiver(scope, nodes)
    owner = getattr(scope, "parent", None)
    if receiver is None or not isinstance(owner, ast.ClassDef):
        return {}
    of_class, of_instances = fields.get(owner, ({}, {}))
    receives_class = receiver == "cls" or any(dotted_name(decorator) == "classmethod" for decorator in scope.decorator_list)
    return {f"{receiver}.{name}": value for name, value in (of_class if receives_class else of_instances).items()}


def _method_receiver(method: ast.FunctionDef | ast.AsyncFunctionDef, nodes: list[ast.AST]) -> str | None:
    """Return the leading parameter of a bound method when it continues to denote the receiver.

    Args:
        method: Method whose parameters and decorators are inspected.
        nodes: Local nodes that can rebind the receiver.
    """
    parameters = method.args.posonlyargs + method.args.args
    if not parameters or any(dotted_name(d) == "staticmethod" for d in method.decorator_list):
        return None
    receiver = parameters[0].arg
    if any(isinstance(node, ast.Name) and node.id == receiver and isinstance(node.ctx, ast.Store | ast.Del) for node in nodes):
        return None
    return receiver


def _visible_parser_bindings(
    scope: ast.AST, nodes: list[ast.AST], aliases: Mapping[str, str], bindings: dict[ast.AST, dict[str, ast.expr]]
) -> dict[str, ast.expr]:
    """Find unshadowed parser bindings and direct assignments established in this lexical scope.

    Args:
        scope: Module, class or function owning the nodes.
        nodes: Statements and expressions in this scope only.
        aliases: Imports visible here.
        bindings: Earlier enclosing scopes and their verified parser assignments.

    Returns:
        Parser names and the first definite assignment of each.
    """
    parent = getattr(scope, "parent", None)
    while parent is not None and (isinstance(parent, ast.ClassDef) or parent not in bindings):
        parent = getattr(parent, "parent", None)
    shadowed = scope_bound_names(nodes)
    outer = bindings[parent] if parent is not None else {}
    visible = {name: value for name, value in outer.items() if name not in shadowed}
    assignments = scope_assignments(nodes)
    unknown = names_bound_without_value(nodes, assignments)
    for name, values in assignments.items():
        if name in unknown or not all(_is_hardened_parser(value, aliases) for value in values):
            continue
        for value in values:
            statement = getattr(value, "parent", None)
            if isinstance(statement, ast.Assign | ast.AnnAssign) and getattr(statement, "parent", None) is scope:
                visible[name] = value
                break
    return visible


def _is_hardened_parser(value: ast.expr | None, aliases: Mapping[str, str]) -> bool:
    """Accept an ``XMLParser(...)`` that leaves entities alone.

    Args:
        value: Expression that supplies a parser.
        aliases: Imports visible at the construction site.

    Returns:
        True when the call sets ``resolve_entities=False`` and no option that loads a DTD.
    """
    if not isinstance(value, ast.Call) or qualified_call_name(value, aliases) != "lxml.etree.XMLParser":
        return False
    options = {keyword.arg: keyword.value for keyword in value.keywords}
    return "resolve_entities" in options and all(_is_literal_false(options[name]) for name in options.keys() & _LXML_READING_OPTIONS)


def _uses_hardened_lxml_parser(call: ast.Call, scope: ast.AST, bindings: dict[str, ast.expr], aliases: Mapping[str, str]) -> bool:
    """Accept an lxml call that is given a parser which leaves entities alone.

    Args:
        call: Matched lxml call.
        scope: Execution scope of the call. A function body may run after a later outer assignment.
        bindings: Visible names assigned a hardened parser.
        aliases: Imports visible at the parse call.

    Returns:
        True for a hardened parser written in the call or behind one of the names. False for no parser and for one the rule cannot read.
    """
    parser = call.args[1] if len(call.args) > 1 else call_keyword(call, "parser")
    if parser is None or _is_hardened_parser(parser, aliases):
        return parser is not None
    assigned = bindings.get(dotted_name(parser) or "")
    if assigned is None:
        return False
    assignment_scope = getattr(getattr(assigned, "parent", None), "parent", None)
    if isinstance(scope, ast.FunctionDef | ast.AsyncFunctionDef) and assignment_scope is not scope:
        return True
    return (assigned.lineno, assigned.col_offset) < (call.lineno, call.col_offset)


def _name_or_text(expression: ast.expr) -> object:
    """Read the last part of a plain or dotted name, or the value of a literal.

    Args:
        expression: Argument or callee expression.

    Returns:
        Final identifier or literal value; None for any other expression.
    """
    if isinstance(expression, ast.Attribute):
        return expression.attr
    if isinstance(expression, ast.Name):
        return expression.id
    return expression.value if isinstance(expression, ast.Constant) else None


def _is_literal_false(expression: ast.expr) -> bool:
    """Tell a written ``False`` or ``0`` from any other value.

    Args:
        expression: Option or argument value.

    Returns:
        True only for a literal that switches the option off.
    """
    return isinstance(expression, ast.Constant) and expression.value in (False, 0)


def _has_defusedxml_import(tree: ast.AST) -> bool:
    """Check direct module-body imports for defusedxml or one of its submodules.

    A positive result suppresses this rule for the entire file; nested imports are not inspected.

    Args:
        tree: Syntax tree whose direct module-body import statements are inspected.

    Returns:
        True for a matching direct import; False for non-module trees or when no direct import matches.
    """
    if not isinstance(tree, ast.Module):
        return False
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "defusedxml" or alias.name.startswith("defusedxml."):
                    return True
        elif isinstance(node, ast.ImportFrom) and node.module is not None and (node.module == "defusedxml" or node.module.startswith("defusedxml.")):
            return True
    return False


def _build_finding(
    definition: RuleDefinition,
    unit: AnalysisUnit,
    call: ast.Call,
    target: str,
) -> Finding:
    """Build the finding for a matched XML parser call.

    Args:
        definition: Rule metadata supplying identity and classification.
        unit: Source unit supplying the displayed file path.
        call: Matched parser call supplying the source range.
        target: Normalized parser target to include in the message and metadata.

    Returns:
        A finding with XML-parser remediation and external-entity metadata.
    """
    return Finding(
        rule_id=definition.id,
        message=(f"`{target}(...)` parses XML without external-entity protections - XXE / billion-laughs risk."),
        file_path=unit.file.display_path,
        line=call.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=call.end_lineno,
        remediation=_LXML_REMEDIATION if target.startswith("lxml.") else _STANDARD_REMEDIATION,
        secondary_pillars=definition.secondary_pillars,
        metadata={
            "target": target,
            **finding_security_metadata(
                definition.id,
                source_label="xml-input",
                sink_label="xml-parser",
            ),
        },
    )
