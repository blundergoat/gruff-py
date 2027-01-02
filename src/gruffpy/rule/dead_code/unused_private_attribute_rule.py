"""``self._x`` assigned in a class with no attribute read of that name in the scanned files.

Skip:

- dataclass field declarations (``@dataclass`` class with annotated fields);
- ``@property`` backing fields (``self._x`` paired with ``@property`` getter
  named ``x``);
- classes extending ABC/Protocol (framework hooks).

Names are compared as written, so reading the same name on any receiver in any scanned file keeps the attribute in use.
A partial scan cannot see every file, so it reports only ``__x`` names, which Python keeps inside the class.
Reads in other languages, such as a compiled extension, are outside the rule's scope.
"""

import ast
import re
from collections import deque

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.node_index import child_nodes, nodes_of_type
from gruffpy.rule._python_dynamism import (
    has_dataclass_decorator,
    has_framework_base,
)
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.size._lines import parent_chain, qualified_symbol

# At least one letter, because a bare underscore would match every private name.
_NAME_START = re.compile(r"_+[A-Za-z]\w*")
_ATTRIBUTE_FUNCTIONS = frozenset({"getattr", "setattr", "hasattr", "delattr", "attrgetter", "methodcaller"})
# Their result is a plain value, so assigning to such a class attribute runs no code.
_PLAIN_CONTAINERS = frozenset({"dict", "list", "set", "tuple", "frozenset"})


class UnusedPrivateAttributeRule:
    """Detect private self assignments without a read of that name in the scanned files."""

    ID = "dead-code.unused-private-attribute"

    def definition(self) -> RuleDefinition:
        """Describe the unused-private-attribute rule as a medium-confidence warning.

        Reads outside the scanned Python files are not seen, so an attribute that only compiled code reads can still be reported.

        Returns:
            Definition for the unused-private-attribute rule under the
            dead-code pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Unused private attribute",
            pillar=Pillar.DEAD_CODE,
            tier=RuleTier.V01,
            default_severity=Severity.WARNING,
            confidence=Confidence.MEDIUM,
            description="Flags private self attributes assigned without a matching attribute read in the scanned files.",
        )

    def analyse_project(self, units: list[AnalysisUnit], context: RuleContext) -> list[Finding]:
        """Flag self._x-style assignments that nothing in the scanned files reads or deletes.

        A partial scan cannot see the other files that may read ``_x``, so it checks only ``__x`` names, which Python keeps inside the class.
        Classes with dataclass-style decorators or framework bases are excluded as candidates.
        A direct property, getter or setter exempts an attribute with the same name after its leading underscores are stripped.

        Args:
            units: Parsed source files to inspect together.
            context: Supplies the scan scope, reference-only trees and the dead-code allowlist for paths, symbols and decorators.

        Returns:
            One finding per non-exempt private attribute assigned but never read or deleted; empty when none qualify.
        """
        definition = self.definition()
        allowlist = context.config.dead_code_allowlist
        parsed = [(unit, unit.tree) for unit in units if unit.tree is not None]
        read_names = {name for tree in (*(tree for _, tree in parsed), *context.reference_trees) for name in _attribute_reads(tree)}
        built_names = tuple(name.removesuffix("*") for name in read_names if name.endswith("*"))
        private_prefix = "_" if context.scan_scope == "full-project" else "__"
        return [
            finding
            for unit, tree in parsed
            if not allowlist.matches_path(unit.file.display_path)
            for cls in _candidate_classes(tree)
            if not allowlist.matches_decorator(_decorator_names(cls.decorator_list))
            for finding in _unused_attribute_findings(unit, definition, cls, read_names)
            if finding.metadata["attribute"].startswith(private_prefix)
            and not finding.metadata["attribute"].startswith(built_names)
            and not allowlist.matches_symbol(finding.symbol)
        ]


def _decorator_names(decorators: list[ast.expr]) -> tuple[str, ...]:
    """List each decorator's dotted name, plus its last segment when dotted, for the allowlist decorator match.

    Args:
        decorators: Decorator expressions of a candidate class, in source order.

    Returns:
        Names in decorator order, each dotted name followed by its last segment when the two differ; a decorator that _decorator_repr renders as an
        empty string is omitted, so the tuple may be empty.
    """
    names: list[str] = []
    for decorator in decorators:
        full = _decorator_repr(decorator)
        if not full:
            continue
        names.append(full)
        bare = full.rsplit(".", 1)[-1]
        if bare and bare != full:
            names.append(bare)
    return tuple(names)


def _candidate_classes(tree: ast.AST) -> list[ast.ClassDef]:
    """List every class in the tree, nested ones too, unless has_framework_base or has_dataclass_decorator is true.

    Args:
        tree: Parsed module tree to walk for class definitions.

    Returns:
        Class nodes in ast.walk order; empty when the tree has no class or every class is excluded.
    """
    return [node for node in nodes_of_type(tree, ast.ClassDef) if not has_framework_base(node) and not has_dataclass_decorator(node)]


def _unused_attribute_findings(
    unit: AnalysisUnit,
    definition: RuleDefinition,
    cls: ast.ClassDef,
    read_names: set[str],
) -> list[Finding]:
    """Build a finding for each private self assignment with no matching read or deletion in the scanned files.

    Assignments come from _scan_class_self_attrs and property names from _collect_property_names.
    _is_unused_private_attribute decides each name and skips property backing fields; the caller applies the dead-code allowlist symbol match.

    Args:
        unit: Analysis unit whose display path the findings report.
        definition: Rule definition supplying the rule id, default severity, pillar, tier, confidence and secondary pillars copied into each finding.
        cls: Candidate class whose subtree is scanned and whose qualified symbol prefixes each finding symbol.
        read_names: Attribute names read, deleted or updated by augmented assignment on any receiver anywhere in the scanned files.

    Returns:
        One finding per qualifying attribute name, in the order the class walk first meets each assignment; empty when no name qualifies.
    """
    assigned = _scan_class_self_attrs(cls)
    property_names = _collect_property_names(cls)
    parents = parent_chain(cls)
    class_symbol = qualified_symbol(cls, parents)
    return [
        _unused_attribute_finding(unit, definition, class_symbol, name, attr)
        for name, attr in assigned.items()
        if _is_unused_private_attribute(name, read_names, property_names) and f"_{cls.name.lstrip('_')}{name}" not in read_names
    ]


def _is_unused_private_attribute(
    name: str,
    read: set[str],
    property_names: set[str],
) -> bool:
    """Decide whether a self attribute name is underscore-prefixed, not in read, and not a property backing field.

    Stripping all leading underscores identifies backing fields, so a property named x exempts both _x and __x.

    Args:
        name: Attribute name assigned on self somewhere in the class.
        read: Attribute names read or deleted anywhere in the scanned files.
        property_names: Method names collected from decorators rendered as property or ending in .setter or .getter.

    Returns:
        True when the name should be reported; False when it lacks a leading underscore, is a special name such as ``__name__``, appears in read, or
        matches a property name after its leading underscores are stripped.
    """
    if not name.startswith("_") or name.endswith("__") or name in read:
        return False
    return name.lstrip("_") not in property_names


def _unused_attribute_finding(
    unit: AnalysisUnit,
    definition: RuleDefinition,
    class_symbol: str,
    name: str,
    attribute: ast.Attribute,
) -> Finding:
    """Build the finding for one underscore-prefixed self attribute that the class assigns and no scanned Python file reads.

    The finding symbol is the class symbol and the attribute name joined by a dot, and its metadata records the attribute name under the attribute
    key.

    Args:
        unit: Analysis unit whose display path the finding reports.
        definition: Rule definition supplying the rule id, default severity, pillar, tier, confidence and secondary pillars.
        class_symbol: Qualified symbol of the class, used in the message and as the finding symbol prefix.
        name: Attribute name as assigned on self, leading underscores included.
        attribute: Attribute node of the assignment, whose start and end lines locate the finding.

    Returns:
        Finding at the rule's default severity whose message names the class and attribute and says which files were checked. Its remediation asks
        the reader to look for reads in compiled or other unscanned code before removing the assignment.
    """
    return Finding(
        rule_id=definition.id,
        message=(f"Class {class_symbol!r} assigns {name!r}, but no scanned Python file reads it."),
        file_path=unit.file.display_path,
        line=attribute.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=attribute.end_lineno,
        symbol=f"{class_symbol}.{name}",
        remediation="Check whether compiled or other unscanned code reads it. If nothing does, remove the assignment.",
        secondary_pillars=definition.secondary_pillars,
        metadata={"attribute": name},
    )


def _scan_class_self_attrs(class_node: ast.ClassDef) -> dict[str, ast.Attribute]:
    """Collect assignments on bare self receivers in the class, leaving out nested classes, whose self is another object.

    Args:
        class_node: Class whose body is searched for assignments.

    Returns:
        The first assignment node for each attribute name in breadth-first order.
    """
    assigned: dict[str, ast.Attribute] = {}
    pending: deque[ast.AST] = deque(class_node.body)
    while pending:
        node = pending.popleft()
        if isinstance(node, ast.ClassDef):
            continue
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store) and isinstance(node.value, ast.Name) and node.value.id == "self":
            assigned.setdefault(node.attr, node)
        pending.extend(child_nodes(node))
    return assigned


def _attribute_reads(tree: ast.AST) -> set[str]:
    """Collect private attribute names that one file reads or deletes on any receiver, or names in a string.

    A string can reach an attribute through ``getattr(self, "_x")`` or a list of fields to copy. Augmented assignment also reads the old value.
    An f-string can build the name, as in ``getattr(self, f"_reactive_{name}")``, and then reaches every attribute that starts that way.
    A name in ``_managed_names`` counts too, because assigning to it runs code.

    Args:
        tree: Parsed module.

    Returns:
        Attribute names with at least one such use, and the fixed start of each built name followed by ``*``.
        A ``__slots__`` entry only declares the attribute, so it does not count.
    """
    reads: set[str] = set()
    for node in nodes_of_type(tree, (ast.Attribute, ast.AugAssign, ast.Constant, ast.ClassDef, ast.JoinedStr)):
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load | ast.Del):
            reads.add(node.attr)
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Attribute):
            reads.add(node.target.attr)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.isidentifier() and not _is_slot_name(node):
            # Only an identifier can name an attribute. A pattern such as "__*" would pass for the start of a built name.
            reads.add(node.value)
        elif isinstance(node, ast.ClassDef):
            reads |= _managed_names(node)
        elif isinstance(node, ast.JoinedStr):
            match node.values:
                case [ast.Constant(value=str(start)), *_] if _NAME_START.fullmatch(start) and _names_an_attribute(node):
                    reads.add(f"{start}*")
    return {name for name in reads if name.startswith("_")}


def _names_an_attribute(text: ast.JoinedStr) -> bool:
    """Check whether code hands a built name to ``getattr`` or a similar function.

    Args:
        text: F-string with parent links attached.

    Returns:
        False for any other use, such as a label or a file name.
    """
    call = getattr(text, "parent", None)
    return isinstance(call, ast.Call) and _decorator_repr(call).split(".")[-1] in _ATTRIBUTE_FUNCTIONS


def _managed_names(cls: ast.ClassDef) -> set[str]:
    """Names that a class hands to a descriptor, such as a property or textual's ``_pointer_shape = var("default")``.

    Args:
        cls: Class whose own body is searched.

    Returns:
        Names of the class's properties, and of its attributes whose value is a call.
    """
    values = [
        stmt
        for stmt in cls.body
        if isinstance(stmt, ast.Assign | ast.AnnAssign) and isinstance(stmt.value, ast.Call) and _decorator_repr(stmt.value) not in _PLAIN_CONTAINERS
    ]
    targets = [target for stmt in values for target in (stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target])]
    return _collect_property_names(cls) | {target.id for target in targets if isinstance(target, ast.Name)}


def _is_slot_name(node: ast.Constant) -> bool:
    """Tell a ``__slots__`` entry from other strings.

    Args:
        node: String constant with parent links attached.

    Returns:
        True when the string sits in an assignment to ``__slots__``.
    """
    return any(
        isinstance(target, ast.Name) and target.id == "__slots__"
        for parent in parent_chain(node)
        if isinstance(parent, ast.Assign | ast.AnnAssign)
        for target in (parent.targets if isinstance(parent, ast.Assign) else [parent.target])
    )


def _collect_property_names(cls: ast.ClassDef) -> set[str]:
    """Names of methods decorated with @property (or .setter / .getter).

    Returns:
        Names of methods defined directly in the class body with a decorator rendered exactly as property or ending in .setter or .getter; empty when
        none match.
    """
    names: set[str] = set()
    for stmt in cls.body:
        if not isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        for decorator in stmt.decorator_list:
            decorator_name = _decorator_repr(decorator)
            if decorator_name == "property" or decorator_name.endswith(".setter") or decorator_name.endswith(".getter"):
                names.add(stmt.name)
    return names


def _decorator_repr(decorator: ast.AST) -> str:
    """Render a decorator expression as its dotted name, reducing a call to the expression it calls.

    Args:
        decorator: Decorator expression, or the callee or attribute base reached while recursing.

    Returns:
        The dotted name built from names and attributes; an attribute whose base renders empty yields only the attribute name, and any other
        expression yields an empty string.
    """
    if isinstance(decorator, ast.Call):
        return _decorator_repr(decorator.func)
    if isinstance(decorator, ast.Name):
        return decorator.id
    if isinstance(decorator, ast.Attribute):
        prefix = _decorator_repr(decorator.value)
        return f"{prefix}.{decorator.attr}" if prefix else decorator.attr
    return ""
