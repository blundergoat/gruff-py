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
from dataclasses import dataclass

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
from gruffpy.rule.security._security_node_helper import call_keyword, call_target_name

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
# Any of these makes lxml read another file. ``None`` is the key of a ``**options`` argument, whose content is unknown.
_LXML_READING_OPTIONS: frozenset[str | None] = frozenset({"resolve_entities", "load_dtd", "dtd_validation", "attribute_defaults", None})
_XML_MODULE_PREFIXES: tuple[str, ...] = ("xml.", "lxml.")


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
        aliases = _XmlAliases.from_tree(unit.tree)
        reads_other_files = _turns_external_entities_on(unit.tree)
        hardened_parsers = _hardened_parser_names(unit.tree)
        findings: list[Finding] = []
        for node in walk_nodes(unit.tree):
            if not isinstance(node, ast.Call):
                continue
            target = aliases.normalize(call_target_name(node))
            if target not in _UNSAFE_XML_TARGETS:
                continue
            is_safe = _uses_hardened_lxml_parser(node, hardened_parsers) if target.startswith("lxml.") else not reads_other_files
            if not is_safe:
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
    return any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "setFeature"
        and len(setting := [*node.args, *(keyword.value for keyword in node.keywords)]) == 2
        and _name_or_text(setting[0]) in names
        and not _is_literal_false(setting[1])
        for node in walk_nodes(tree)
    )


def _hardened_parser_names(tree: ast.AST) -> set[str]:
    """Find the names a file only ever gives a hardened lxml parser.

    Args:
        tree: File whose assignments are read.

    Returns:
        Final parts of the names, so ``_parser`` in a class body and ``self._parser`` are one.
    """
    hardened: dict[object, bool] = {}
    for node in walk_nodes(tree):
        if isinstance(node, ast.Assign | ast.AnnAssign) and node.value is not None:
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                name = _name_or_text(target)
                hardened[name] = hardened.get(name, True) and _is_hardened_parser(node.value)
    return {name for name, is_hardened in hardened.items() if isinstance(name, str) and is_hardened}


def _is_hardened_parser(value: ast.expr | None) -> bool:
    """Accept an ``XMLParser(...)`` that leaves entities alone.

    Args:
        value: Expression that supplies a parser.

    Returns:
        True when the call sets ``resolve_entities=False`` and no option that loads a DTD.
    """
    if not isinstance(value, ast.Call) or _name_or_text(value.func) != "XMLParser":
        return False
    options = {keyword.arg: keyword.value for keyword in value.keywords}
    return "resolve_entities" in options and all(_is_literal_false(options[name]) for name in options.keys() & _LXML_READING_OPTIONS)


def _uses_hardened_lxml_parser(call: ast.Call, hardened_names: set[str]) -> bool:
    """Accept an lxml call that is given a parser which leaves entities alone.

    Args:
        call: Matched lxml call.
        hardened_names: Names that only hold hardened parsers.

    Returns:
        True for a hardened parser written in the call or behind one of the names. False for no parser and for one the rule cannot read.
    """
    parser = call.args[1] if len(call.args) > 1 else call_keyword(call, "parser")
    return parser is not None and (
        _is_hardened_parser(parser) or (isinstance(parser, ast.Name | ast.Attribute) and _name_or_text(parser) in hardened_names)
    )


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


@dataclass(frozen=True, slots=True)
class _XmlAliases:
    """Maps local names to fully-qualified ``xml.*`` / ``lxml.*`` dotted paths."""

    aliases: dict[str, str]

    @classmethod
    def from_tree(cls, tree: ast.AST) -> "_XmlAliases":
        """Build an alias map from a module's top-level imports.

        Args:
            tree: Module AST to inspect for XML imports.

        Returns:
            Resolver holding local names and their qualified targets. It leaves targets unchanged without a module tree or qualifying imports.
        """
        aliases: dict[str, str] = {}
        if not isinstance(tree, ast.Module):
            return cls(aliases)
        for node in tree.body:
            if isinstance(node, ast.Import):
                _record_import(node, aliases)
            elif isinstance(node, ast.ImportFrom):
                _record_from_import(node, aliases)
        return cls(aliases)

    def normalize(self, target: str | None) -> str | None:
        """Rewrite a call target through the collected aliases.

        Args:
            target: Dotted call target, or None when the call is dynamic.

        Returns:
            Fully-qualified target when the head matches a known alias,
            otherwise the input target unchanged.
        """
        if target is None:
            return None
        parts = target.split(".")
        head = parts[0]
        replacement = self.aliases.get(head)
        if replacement is None:
            return target
        return ".".join((replacement, *parts[1:]))


def _record_import(node: ast.Import, aliases: dict[str, str]) -> None:
    """Record aliases for direct XML module imports in the supplied map.

    Args:
        node: Import statement to inspect for xml, lxml or their submodules.
        aliases: Alias map to mutate; matching imports are recorded only when they have an explicit alias.

    Returns:
        None; matching imports update aliases in place.
    """
    for alias in node.names:
        if not alias.name.startswith(_XML_MODULE_PREFIXES) and alias.name not in {"xml", "lxml"}:
            continue
        if alias.asname is not None:
            aliases[alias.asname] = alias.name


def _record_from_import(node: ast.ImportFrom, aliases: dict[str, str]) -> None:
    """Record named imports from XML modules in the supplied alias map.

    Args:
        node: From-import statement to inspect for xml, lxml or their submodules. A relative import with no module name adds no alias.
        aliases: Alias map to mutate with qualified imported names; star imports are skipped.

    Returns:
        None; matching imports update aliases in place.
    """
    module = node.module
    if module is None:
        return
    if not module.startswith(_XML_MODULE_PREFIXES) and module not in {"xml", "lxml"}:
        return
    for alias in node.names:
        if alias.name == "*":
            continue
        local = alias.asname or alias.name
        aliases[local] = f"{module}.{alias.name}"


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
