"""Report obsolete parameter names when the signature rules them out.

A function may accept documented options through **kwargs. For a direct wrapper we can sometimes
check those names against the local function that receives them.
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
from gruffpy.rule._python_dynamism import _decorator_name, is_overload_stub
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.docs._docstring_parser import DocstringStyle, extract_docstring, parse_docstring
from gruffpy.rule.docs._helpers import is_property_setter_or_deleter, signature_param_names
from gruffpy.rule.rule import Rule
from gruffpy.rule.security._security_node_helper import binds_name, scope_nodes
from gruffpy.rule.size._lines import parent_chain, qualified_symbol

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef


@dataclass(frozen=True, slots=True)
class _StaleParam:
    """Documented parameter entry that no longer exists in the signature."""

    node: FunctionNode
    symbol: str
    name: str
    style: DocstringStyle


class StaleParamDocRule(Rule):
    """Detect function docstrings that mention stale parameter names."""

    ID = "docs.stale-param-doc"

    def definition(self) -> RuleDefinition:
        """Return the rule metadata used by the registry and reporters.

        Returns:
            Definition for the stale parameter documentation rule.
        """
        return RuleDefinition(
            id=self.ID,
            name="Stale parameter documentation",
            pillar=Pillar.DOCUMENTATION,
            tier=RuleTier.V01,
            default_severity=Severity.WARNING,
            confidence=Confidence.MEDIUM,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Analyze a Python module for stale docstring parameter entries.

        Args:
            unit: Parsed source file to inspect.
            context: Required by the rule interface and unused by this check.

        Returns:
            One finding per stale documented parameter; empty when the tree is absent or no stale entries are found.
        """
        if unit.tree is None:
            return []
        definition = self.definition()
        return [_stale_param_finding(unit, definition, stale_param) for stale_param in _stale_parameters(unit.tree)]


def _stale_parameters(tree: ast.AST) -> list[_StaleParam]:
    """Collect stale parameter entries throughout the module tree, including nested functions and methods.

    Entries follow ast.walk order. Overload stubs and properties are skipped.

    Args:
        tree: Parsed module tree of the analysis unit; the rule calls this only when the unit has a tree.

    Returns:
        Stale parameter entries from checked definitions, or an empty list when none documents a name missing from its signature.
    """
    stale: list[_StaleParam] = []
    for node in walk_nodes(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        stale.extend(_stale_parameters_for_function(node))
    return stale


def _stale_parameters_for_function(node: FunctionNode) -> list[_StaleParam]:
    """Check documented names against the function and any known destination for forwarded keywords.

    Args:
        node: Function or async function definition whose docstring entries are compared with its signature.

    Returns:
        One entry per unsupported name with its function, qualified symbol, original spelling and docstring style.
        No entries when the function is skipped, all names match or the accepted keywords are unknown.
    """
    # A property takes no arguments, so its entries describe the callable it returns, such as networkx's ``G.edges(data=True)``.
    is_property = any(_decorator_name(item).split(".")[-1] in {"property", "cached_property"} for item in node.decorator_list)
    if is_property or is_overload_stub(node) or is_property_setter_or_deleter(node):
        return []
    text = extract_docstring(node)
    if text is None:
        return []
    parsed = parse_docstring(text)
    if parsed is None or not parsed.params:
        return []

    signature_names = _accepted_names(node)
    if signature_names is None:
        return []
    symbol = qualified_symbol(node, parent_chain(node))
    return [
        _StaleParam(node=node, symbol=symbol, name=param.name, style=parsed.style)
        for param in parsed.params
        if param.name is not None and _normalise_param_name(param.name) not in signature_names
    ]


def _accepted_names(node: FunctionNode) -> set[str] | None:
    """Find the names a docstring may describe without changing which parameters need documentation.

    Args:
        node: Documented function or method.

    Returns:
        Accepted names, or None when the rule cannot tell which keyword options the function accepts.
    """
    names = set(signature_param_names(node))
    positional = node.args.posonlyargs or node.args.args
    # The shared helper omits a leading self or cls, but a docstring may still describe it.
    names.update(arg.arg for arg in positional[:1])
    if node.args.kwarg is None:
        return names

    target = _forwarding_target(node, node.args.kwarg.arg)
    # A wrapper parameter can supply a different callable with the same name as a module function.
    if target is None or target.name in names:
        return None
    names.update(arg.arg for arg in (*target.args.args, *target.args.kwonlyargs))
    return names


def _forwarding_target(node: FunctionNode, options: str) -> FunctionNode | None:
    """Recognise a direct return such as ``return invoice(**options)`` after the docstring.

    Args:
        node: Wrapper whose keyword arguments may be documented individually.
        options: Name of the keyword mapping.

    Returns:
        A local callee with a closed signature, or None if the wrapper might handle keys itself or the target is uncertain.
    """
    module = getattr(node, "parent", None)
    if not isinstance(module, ast.Module):
        return None
    if len(node.body) != 2 or not isinstance(node.body[1], ast.Return):
        return None
    call = node.body[1].value
    # An argument such as options.pop("erase") can consume a documented key before the callee sees it.
    if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name) or call.args or len(call.keywords) != 1:
        return None
    keyword = call.keywords[0]
    if keyword.arg is not None or not isinstance(keyword.value, ast.Name) or keyword.value.id != options:
        return None

    # An import or reassignment can replace a function even when there is only one def with that name.
    bindings = [item for item in scope_nodes(module) if binds_name(item, call.func.id)]
    if len(bindings) != 1 or not isinstance(bindings[0], FunctionNode):
        return None
    target = bindings[0]
    if target not in module.body or target.decorator_list or target.args.kwarg is not None:
        return None
    return target


def _normalise_param_name(name: str) -> str:
    """Remove every leading asterisk from a documented parameter name before it is compared with signature names.

    Args:
        name: Documented parameter name as the docstring parser returned it.

    Returns:
        The name with all leading asterisks removed; unchanged when it has none.
    """
    # Parsed varargs entries keep leading asterisks, while signature_param_names returns bare names.
    # Removing the asterisks lets documented varargs names match their signature slots.
    return name.lstrip("*")


def _stale_param_finding(
    unit: AnalysisUnit,
    definition: RuleDefinition,
    stale_param: _StaleParam,
) -> Finding:
    """Build the finding that reports one stale parameter entry against the line range of its function definition.

    The message names the function's qualified symbol and the documented parameter, while severity, pillar, tier, confidence and secondary pillars all
    come from the rule definition.

    Args:
        unit: Analysis unit whose display path becomes the finding's file path.
        definition: Rule definition supplying the rule ID, default severity, pillar, tier, confidence and secondary pillars.
        stale_param: Stale parameter entry supplying the function node for the start and end lines, the qualified symbol, and the documented name and
            docstring style.

    Returns:
        Finding spanning the function's start and end lines, with a remediation to remove or rename the entry and metadata holding the documented
        parameter name and the docstring style value.
    """
    return Finding(
        rule_id=definition.id,
        message=(f"Function {stale_param.symbol!r} docstring documents parameter {stale_param.name!r}, which is not in the signature."),
        file_path=unit.file.display_path,
        line=stale_param.node.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=stale_param.node.end_lineno,
        symbol=stale_param.symbol,
        remediation=("Remove the stale entry or rename it to match the signature."),
        secondary_pillars=definition.secondary_pillars,
        metadata={
            "parameter": stale_param.name,
            "style": stale_param.style.value,
        },
    )
