"""Flag PyYAML loads that pick no loader, and unsafe loads of web request data.

A ``yaml.load`` call without a loader always reports. An explicit unsafe loader, including
``yaml.unsafe_load``, reports only when ADR-017 taint reaches the loaded stream in the same function.
The rule follows recorded import aliases and earlier loader assignments.
It accepts a fixed choice between PyYAML's safe loaders when the bindings are unambiguous.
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
from gruffpy.rule.security._security_node_helper import binds_name, call_keyword, call_target_name
from gruffpy.rule.security._security_taint_helper import TaintAnalyser, TaintMap

_UNSAFE_LOADERS: frozenset[str] = frozenset(
    {
        "yaml.Loader",
        "yaml.UnsafeLoader",
        "yaml.CLoader",
        "yaml.CUnsafeLoader",
    }
)
_SAFE_LOADERS: frozenset[str] = frozenset({"yaml.SafeLoader", "yaml.CSafeLoader"})


class UnsafeYamlLoadRule(Rule):
    """Find PyYAML calls that can construct arbitrary Python objects."""

    ID = "security.unsafe-yaml-load"

    def definition(self) -> RuleDefinition:
        """Describe the unsafe-yaml-load rule as a high-confidence ERROR.

        Unsafe YAML loaders can construct Python objects; matching covers recognized direct and aliased call targets.

        Returns:
            Definition for the unsafe-yaml-load rule under the security pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Unsafe YAML load",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.ERROR,
            confidence=Confidence.HIGH,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag ``yaml.load`` without a Loader, and unsafe loads of request data.

        Resolve recorded PyYAML import aliases and earlier module-level loader aliases.
        The Loader keyword or second positional argument can select SafeLoader or CSafeLoader.
        Any other explicit loader, and ``yaml.unsafe_load``, needs request data in the loaded stream.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            One finding per matched unsafe call; empty when none match or the unit has no parsed tree.
        """
        if unit.tree is None or "yaml" not in unit.source:
            return []
        definition = self.definition()
        aliases = _YamlAliases.from_tree(unit.tree)
        safe_fallbacks = _safe_loader_fallbacks(unit.tree)
        taint = TaintAnalyser(sanitisers=frozenset()).analyse_tree(unit.tree)
        findings: list[Finding] = []
        for node in walk_nodes(unit.tree):
            if not isinstance(node, ast.Call):
                continue
            target = aliases.normalize(call_target_name(node))
            if not _is_unsafe_yaml_call(node, target, aliases, safe_fallbacks, taint):
                continue
            findings.append(_finding(definition, unit, node, target or "yaml.load"))
        return findings


@dataclass(frozen=True, slots=True)
class _YamlAliases:
    """Resolve PyYAML call and loader names from a file's syntax.

    Call-target normalisation uses the collected import aliases without checking their position relative to the call.
    Loader lookup considers only recorded module-scope assignments on earlier lines, so a later safe assignment cannot clear an earlier warning.
    """

    imports: dict[str, str]
    loader_assignments: tuple[tuple[int, str, str], ...]

    @classmethod
    def from_tree(cls, tree: ast.AST) -> "_YamlAliases":
        """Build YAML imports and module-level loader assignments.

        Args:
            tree: Module AST to inspect for PyYAML usage.

        Returns:
            Resolver wrapping imports plus ordered loader assignments.
        """
        collector = _AliasCollector()
        collector.visit(tree)
        return cls(collector.imports, tuple(collector.loader_assignments))

    def normalize(self, target: str | None) -> str | None:
        """Expand the leading name of a call target using recorded PyYAML import aliases.

        Use resolve_loader when loader assignments must be checked in source order.

        Args:
            target: Bare or dotted call target, or None when the call is dynamic.

        Returns:
            Alias-expanded target, the original target when its head is unknown, or None for a dynamic call.
        """
        if target is None:
            return None
        parts = target.split(".")
        replacement = self.imports.get(parts[0])
        if replacement is None:
            return target
        return ".".join((replacement, *parts[1:]))

    def resolve_loader(self, target: str | None, call_lineno: int) -> str | None:
        """Resolve a loader-argument name at a call site.

        Args:
            target: Loader name or dotted expression; None means the expression has no resolvable static target.
            call_lineno: Line of the enclosing call, used to consider only loader alias assignments on earlier lines.

        Returns:
            Resolved loader name, the original target when no alias applies, or None when no static target is available.
        """
        normalized = self.normalize(target)
        if normalized != target:
            return normalized
        if target is None or "." in target:
            return normalized
        latest: str | None = None
        for lineno, name, value in self.loader_assignments:
            if name == target and lineno < call_lineno:
                latest = value
        return latest if latest is not None else normalized


class _AliasCollector(ast.NodeVisitor):
    """Collects PyYAML imports plus module-level loader assignments."""

    def __init__(self) -> None:
        self.imports: dict[str, str] = {"yaml": "yaml"}
        self.loader_assignments: list[tuple[int, str, str]] = []
        self._scope_depth = 0

    def _enter_scope(self, node: ast.AST) -> None:
        """Visit a nested scope at increased depth and restore the previous depth after visiting its children.

        Args:
            node: Function or class node introducing a new lexical scope.

        Returns:
            None; child traversal may add import aliases to the collector while nested loader assignments remain excluded.
        """
        self._scope_depth += 1
        self.generic_visit(node)
        self._scope_depth -= 1

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """Visit a function while keeping its loader assignments out of the module-level collection.

        Args:
            node: Function whose children are visited at nested scope depth.

        Returns:
            None; child traversal may update the collector's import aliases.
        """
        self._enter_scope(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        """Visit an async function while keeping its loader assignments out of the module-level collection.

        Args:
            node: Async function whose children are visited at nested scope depth.

        Returns:
            None; child traversal may update the collector's import aliases.
        """
        self._enter_scope(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        """Visit a class while keeping its loader assignments out of the module-level collection.

        Args:
            node: Class whose children are visited at nested scope depth.

        Returns:
            None; child traversal may update the collector's import aliases.
        """
        self._enter_scope(node)

    def visit_Import(self, node: ast.Import) -> None:
        """Record ``import yaml`` and ``import yaml as y`` aliases.

        Args:
            node: Import statement to inspect for an exact yaml module import.

        Returns:
            None; matching aliases update the collector's import map.
        """
        _record_yaml_import_aliases(node, self.imports)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        """Record ``from yaml import …`` aliases.

        Args:
            node: From-import statement to inspect for named PyYAML imports.

        Returns:
            None; named PyYAML imports update the collector's import map, while star imports add nothing.
        """
        if node.module == "yaml":
            _record_yaml_from_import_aliases(node, self.imports)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        """Record module-level loader assignments such as ``loader = yaml.SafeLoader``.

        Args:
            node: Assignment to inspect for supported module-level loader bindings.

        Returns:
            None; matching bindings are appended to the collector's loader assignments.
        """
        if self._scope_depth == 0:
            _record_yaml_loader_assignments(node.targets, node.value, self.imports, self.loader_assignments, node.lineno)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        """Record annotated module-level loader assignments.

        Args:
            node: Annotated assignment to inspect for supported module-level loader bindings.

        Returns:
            None; supported bindings update the collector's assignment list, while absent values add nothing.
        """
        if self._scope_depth == 0:
            _record_yaml_loader_assignments([node.target], node.value, self.imports, self.loader_assignments, node.lineno)
        self.generic_visit(node)


def _record_yaml_import_aliases(node: ast.Import, aliases: dict[str, str]) -> None:
    """Record exact yaml module imports in the supplied alias map.

    Args:
        node: Import statement whose module names and local aliases are inspected.
        aliases: Alias map to mutate with each exact yaml import.

    Returns:
        None; matching imports update the supplied alias map.
    """
    for alias in node.names:
        if alias.name != "yaml":
            continue
        aliases[alias.asname or "yaml"] = "yaml"


def _record_yaml_from_import_aliases(node: ast.ImportFrom, aliases: dict[str, str]) -> None:
    """Record named yaml imports in the supplied alias map.

    Args:
        node: From-import statement already checked by the caller to name the yaml module.
        aliases: Alias map to mutate with imported names and aliases; star imports are skipped.

    Returns:
        None; imported names are recorded in the supplied alias map.
    """
    for alias in node.names:
        if alias.name == "*":
            continue
        aliases[alias.asname or alias.name] = f"yaml.{alias.name}"


def _record_yaml_loader_assignments(
    targets: list[ast.expr],
    value: ast.expr | None,
    imports: dict[str, str],
    loader_assignments: list[tuple[int, str, str]],
    lineno: int,
) -> None:
    """Append supported loader bindings to the ordered assignment list.

    Absent values and expressions outside the configured safe or unsafe loader sets add no entries. Existing entries are retained.

    Args:
        targets: Assignment targets; only direct name targets are recorded.
        value: Assigned expression, or None when the assignment has no value.
        imports: Import alias map used to normalize the assigned loader expression.
        loader_assignments: List to mutate with the line, bound name and recognized loader target.
        lineno: One-based assignment line used for later lexical-order resolution.

    Returns:
        None; recognized direct-name bindings are appended to the supplied assignment list.
    """
    if value is None:
        return
    loader_target = _normalize_with_imports(call_target_name_from_expr(value), imports)
    if loader_target not in _SAFE_LOADERS and loader_target not in _UNSAFE_LOADERS:
        return
    for target in targets:
        if isinstance(target, ast.Name):
            loader_assignments.append((lineno, target.id, loader_target))


def _is_unsafe_yaml_call(
    call: ast.Call,
    target: str | None,
    aliases: _YamlAliases,
    safe_fallbacks: dict[str, ast.Assign],
    taint: TaintMap,
) -> bool:
    """Check whether a normalized YAML call picks no loader, or unsafely loads request data.

    Args:
        call: Call whose loader argument, stream and source line are inspected.
        target: Normalized call-target spelling, or None for a dynamic target.
        aliases: Resolver for loader imports and earlier module-level loader assignments.
        safe_fallbacks: Earlier assignments whose PyYAML loader choices are both safe.
        taint: Request-data map for the call's module.

    Returns:
        True for load without a loader, or for unsafe_load or load with a loader not proven safe whose stream is request data.
        False for other targets, safe-loader matches and explicit unsafe loads of other data.
    """
    if target == "yaml.unsafe_load":
        return _stream_is_tainted(call, taint)
    if target != "yaml.load":
        return False
    loader = _loader_argument(call)
    if loader is None:
        return True
    loader_target = aliases.resolve_loader(call_target_name_from_expr(loader), call.lineno)
    if loader_target in _SAFE_LOADERS or _uses_safe_fallback(loader, call, safe_fallbacks):
        return False
    return _stream_is_tainted(call, taint)


def _stream_is_tainted(call: ast.Call, taint: TaintMap) -> bool:
    """Check whether request data reaches the YAML stream argument.

    Args:
        call: YAML load whose first positional or ``stream`` keyword argument is inspected.
        taint: Request-data map for the call's module.

    Returns:
        True when the stream was marked tainted; False when it is absent or untainted.
    """
    stream = call.args[0] if call.args else call_keyword(call, "stream")
    return stream is not None and taint.is_tainted(stream)


def _safe_loader_fallbacks(tree: ast.AST) -> dict[str, ast.Assign]:
    """Find unambiguous assignments that select between PyYAML's safe loaders.

    Args:
        tree: Module whose PyYAML and builtin bindings are checked.

    Returns:
        Safe loader assignments indexed by their sole bound name, or an empty mapping when none can be proved.
    """
    nodes = walk_nodes(tree)
    candidates: dict[str, ast.Assign] = {}
    for node in nodes:
        match node:
            case ast.Assign(
                targets=[ast.Name(id=name)],
                value=ast.Call(
                    func=ast.Name(id="getattr"),
                    args=[ast.Name(id="yaml"), ast.Constant(value=str() as choice), ast.Attribute(value=ast.Name(id="yaml"), attr=fallback)],
                    keywords=[],
                ),
            ):
                owner = getattr(node, "parent", None)
                if isinstance(owner, ast.Module | ast.FunctionDef | ast.AsyncFunctionDef) and {choice, fallback} <= {"SafeLoader", "CSafeLoader"}:
                    candidates[name] = node
    if not candidates:
        return {}

    yaml_imports = [
        node
        for node in nodes
        if isinstance(node, ast.alias)
        and node.name == "yaml"
        and node.asname in (None, "yaml")
        and isinstance(getattr(node, "parent", None), ast.Import)
    ]
    if not yaml_imports or any(binds_name(node, "getattr") for node in nodes):
        return {}
    other_bindings = [node for node in nodes if binds_name(node, "yaml") and node not in yaml_imports]
    if other_bindings:
        # A local optional importer is acceptable if its only successful result is the imported PyYAML module.
        importers = {
            node.name
            for node in nodes
            if isinstance(node, ast.FunctionDef)
            and _returns_optional_pyyaml(node)
            and not any(other is not node and binds_name(other, node.name) for other in nodes)
        }
        for binding in other_bindings:
            match getattr(binding, "parent", None):
                case ast.Assign(targets=[target], value=ast.Call(func=ast.Name(id=name), args=args, keywords=[])) if (
                    target is binding and name in importers and all(isinstance(arg, ast.Constant) for arg in args)
                ):
                    continue
            return {}
    for node in nodes:
        match node:
            case ast.Attribute(value=ast.Name(id="yaml"), attr=("SafeLoader" | "CSafeLoader"), ctx=ast.Store() | ast.Del()):
                return {}
    return {name: node for name, node in candidates.items() if not any(other is not node.targets[0] and binds_name(other, name) for other in nodes)}


def _returns_optional_pyyaml(function: ast.FunctionDef) -> bool:
    """Recognize a module-level optional importer whose only successful result is PyYAML.

    Args:
        function: Candidate function supplying the module used to select a loader.

    Returns:
        True for an undecorated import-or-raise helper returning the freshly imported module.
    """
    if function.decorator_list or not isinstance(getattr(function, "parent", None), ast.Module):
        return False
    match function.body:
        case [
            ast.Try(
                body=[ast.Import(names=[ast.alias(name="yaml", asname=None)])],
                handlers=[ast.ExceptHandler(body=[ast.Raise()])],
                orelse=[ast.Return(value=ast.Name(id="yaml"))],
                finalbody=[],
            )
        ]:
            return True
    return False


def _uses_safe_fallback(loader: ast.expr, call: ast.Call, assignments: dict[str, ast.Assign]) -> bool:
    """Check that the fallback assignment supplies the loader at this call.

    Args:
        loader: Selected loader argument.
        call: YAML load that may use the assigned loader.
        assignments: Safe fallback assignments with unique bindings.

    Returns:
        True when the assignment is on an earlier line and belongs to the nearest enclosing function or the module.
    """
    fallback_assignment = assignments.get(loader.id) if isinstance(loader, ast.Name) else None
    if fallback_assignment is None or fallback_assignment.lineno >= call.lineno:
        return False
    owner = getattr(fallback_assignment, "parent", None)
    if isinstance(owner, ast.Module):
        return True
    parent = getattr(call, "parent", None)
    while parent is not None:
        if isinstance(parent, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda):
            return parent is owner
        parent = getattr(parent, "parent", None)
    return False


def _normalize_with_imports(target: str | None, imports: dict[str, str]) -> str | None:
    """Expand a bare or dotted target's first component using the import alias map.

    Args:
        target: Bare or dotted target spelling, or None for an unresolved expression.
        imports: Map from local import names to qualified targets.

    Returns:
        The rewritten target when its head is known; otherwise the original target, including None.
    """
    if target is None:
        return None
    parts = target.split(".")
    replacement = imports.get(parts[0])
    if replacement is None:
        return target
    return ".".join((replacement, *parts[1:]))


def _loader_argument(call: ast.Call) -> ast.expr | None:
    """Select the explicitly named Loader argument before the positional fallback.

    Args:
        call: YAML call whose keyword arguments and second positional argument are inspected.

    Returns:
        The named Loader value or second positional argument, or None when both are absent.
    """
    keyword_loader = call_keyword(call, "Loader")
    if keyword_loader is not None:
        return keyword_loader
    if len(call.args) >= 2:
        return call.args[1]
    return None


def call_target_name_from_expr(node: ast.expr) -> str | None:
    """Return a dotted target name from a name or attribute expression.

    Args:
        node: Expression to convert into a dotted name.

    Returns:
        A bare name or dotted attribute chain rooted in a name, or None for any other expression shape.
    """
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = call_target_name_from_expr(node.value)
        if prefix is None:
            return None
        return f"{prefix}.{node.attr}"
    return None


def _finding(
    definition: RuleDefinition,
    unit: AnalysisUnit,
    call: ast.Call,
    target: str,
) -> Finding:
    """Build the finding for a matched unsafe YAML call.

    Args:
        definition: Rule metadata supplying identity and classification.
        unit: Source unit supplying the displayed file path.
        call: Matched call supplying the source range.
        target: Normalized call-target spelling to include in the message and metadata.

    Returns:
        A finding with safe-loading remediation and YAML-loader metadata.
    """
    return Finding(
        rule_id=definition.id,
        message=f"`{target}(...)` can construct arbitrary Python objects from YAML input.",
        file_path=unit.file.display_path,
        line=call.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=call.end_lineno,
        remediation="Use ``yaml.safe_load`` or pass ``Loader=yaml.SafeLoader`` for untrusted YAML.",
        secondary_pillars=definition.secondary_pillars,
        metadata={
            "target": target,
            **finding_security_metadata(
                definition.id,
                source_label="yaml-input",
                sink_label="unsafe-yaml-loader",
            ),
        },
    )
