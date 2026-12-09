"""Flag functions and methods missing a docstring during `gruff-py analyse` and `hook` runs.

Use this rule so reviewers and agents know each callable's contract without reconstructing edge cases from the body.
Every finding tells the developer only the sections that callable actually needs (intent, parameters, Returns/Yields, and Raises).

- Constructors can document their parameters on the class or the method. Other dunders, abstract methods, overloads, protocol stubs,
  property setters/deleters and single-callsite closures retain their exemptions.
- Default scope (`everyCallable: true`): production and helper callables emit `warning`, while `test_*` functions in test files emit `advisory`.
- Narrow scope (`everyCallable: false`): limits findings to public callables and skips underscore-private helpers and `test_*` functions.
"""

import ast

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.node_index import walk_nodes
from gruffpy.rule._python_dynamism import (
    is_abstract_method,
    is_overload_stub,
    is_protocol_method_stub,
)
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.docs._docstring_parser import extract_docstring, parse_docstring
from gruffpy.rule.docs._helpers import (
    EVERY_CALLABLE_OPTION,
    every_callable_enabled,
    has_none_only_return,
    has_raise_in_body,
    has_return_annotation,
    is_generator,
    is_in_documentation_scope,
    is_property_setter_or_deleter,
    is_test_file,
    quoted_names,
    returns_value,
    signature_param_names,
)
from gruffpy.rule.rule import Rule
from gruffpy.rule.size._lines import parent_chain, qualified_symbol

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef


class MissingFunctionDocstringRule(Rule):
    """Detect functions and methods that lack a docstring describing their contract.

    The analyser runs this rule on every parsed Python file and tailors each finding message to the function's real signature and body.
    Missing `test_*` docstrings stay visible at `advisory` severity under `everyCallable: true` so they never trip default `--fail-on warning` gates.
    """

    ID = "docs.missing-function-docstring"

    def definition(self) -> RuleDefinition:
        """Return the rule metadata used by the registry, `list-rules`, and report formatters.

        Returns:
            Definition for the missing function docstring rule, with `everyCallable` enabled by default.
        """
        return RuleDefinition(
            id=self.ID,
            name="Missing function docstring",
            description=(
                "Flags a public function or method with no docstring; with `everyCallable`, also underscore-private "
                "functions and methods (warning) and `test_*` functions in test files (advisory)."
                " Constructor parameters need descriptions in the method or class docstring."
            ),
            pillar=Pillar.DOCUMENTATION,
            tier=RuleTier.V01,
            default_severity=Severity.WARNING,
            confidence=Confidence.HIGH,
            default_options={EVERY_CALLABLE_OPTION: True},
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Inspect one parsed Python module for undocumented functions and methods in the configured scope.

        Called by the analysis runner during `analyse`, `summary`, `report`, and `hook` scans after AST parsing completes.

        Args:
            unit: Parsed source file to inspect; `unit.tree` is None for non-Python files, syntax errors, or budget-skipped files.
            context: Rule execution context supplying the user's `everyCallable` setting.

        Returns:
            Findings for in-scope functions missing docstrings; an empty list when the AST is absent or every callable is documented or exempt.
        """
        # Skip non-Python files, syntax failures, and deep-scan budget skips because no AST is available.
        if unit.tree is None:
            return []
        definition = self.definition()
        every_callable = every_callable_enabled(context, definition)
        findings: list[Finding] = []
        for node in walk_nodes(unit.tree):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            parents = parent_chain(node)
            if node.name == "__init__" and parents and isinstance(parents[-1], ast.ClassDef):
                owner = parents[-1]
                if not every_callable and owner.name.startswith("_"):
                    continue
                if is_overload_stub(node) or is_abstract_method(node) or is_protocol_method_stub(node, parents):
                    continue
                missing = _missing_constructor_parameters(node, owner)
                if not missing:
                    continue
                symbol = qualified_symbol(node, parents)
                message = f"Describe {quoted_names(missing)} in the docstring for {symbol!r} or its class."
            elif _should_report_missing_function_docstring(node, parents, unit.file.display_path, every_callable=every_callable):
                symbol = qualified_symbol(node, parents)
                message = _missing_docstring_message(node, symbol)
            else:
                continue
            findings.append(_missing_function_docstring_finding(unit, definition, node, symbol, message))
        return findings


def _missing_constructor_parameters(node: FunctionNode, owner: ast.ClassDef) -> list[str]:
    """Find constructor inputs whose purpose is absent from both accepted documentation sites.

    Args:
        node: Constructor whose signature supplies public parameter names.
        owner: Class declaring the constructor. Its parameter entries can supplement those on the method.

    Returns:
        Undescribed parameters in signature order, excluding the receiver and private names.
    """
    described: set[str] = set()
    for host in (owner, node):
        parsed = parse_docstring(extract_docstring(host) or "")
        if parsed:
            described.update(p.name.lstrip("*") for p in parsed.params if p.name and p.description and p.description.strip())
    return [name for name in signature_param_names(node) if not name.startswith("_") and name not in described]


def _should_report_missing_function_docstring(
    node: FunctionNode,
    parents: list[ast.AST],
    display_path: str,
    *,
    every_callable: bool,
) -> bool:
    """Check whether one function or method is in scope, lacks a docstring, and matches no exemption.

    Keeps boilerplate stubs (abstract methods, overloads, property setters/deleters, protocol stubs, single-use closures) out of developer reports.

    Args:
        node: Callable definition whose name, existing docstring, and exemption markers are checked.
        parents: Parent chain from module down to immediate parent, used for protocol-stub and nested-closure checks.
        display_path: Relative file path used to recognize pytest-style `test_*` functions inside test files.
        every_callable: True includes private helpers and `test_*` functions; False limits findings to public non-test callables.

    Returns:
        True when the callable should emit a finding; False when out of scope, already documented, or exempt.
    """
    # Constructors have their own parameter check. All other dunders stay exempt.
    if not is_in_documentation_scope(node.name, every_callable=every_callable):
        return False
    # When the user opts out of `everyCallable`, pytest `test_*` functions stay silent in test files.
    if not every_callable and node.name.startswith("test_") and is_test_file(display_path):
        return False
    return not (
        extract_docstring(node) is not None
        or is_abstract_method(node)
        or is_overload_stub(node)
        or is_property_setter_or_deleter(node)
        or is_protocol_method_stub(node, parents)
        or _is_single_callsite_closure(node, parents)
    )


def _is_single_callsite_closure(node: FunctionNode, parents: list[ast.AST]) -> bool:
    """Check whether a nested helper is referenced at most once inside its enclosing function.

    Lets developers write short one-shot callbacks or sort keys inside a function without adding ceremonial docstrings.

    Args:
        node: Function being checked; references inside its own body are ignored.
        parents: Parent chain from module down to immediate parent; the innermost enclosing function defines the search scope.

    Returns:
        True when an enclosing function exists and references `node.name` at most once outside `node`; False for top-level/class methods or reused
        helpers.
    """
    enclosing = next(
        (ancestor for ancestor in reversed(parents) if isinstance(ancestor, ast.FunctionDef | ast.AsyncFunctionDef)),
        None,
    )
    # Top-level functions and ordinary class methods have no enclosing function, so they are never single-callsite closures.
    if enclosing is None:
        return False
    return _name_reference_count_excluding(enclosing, node.name, node) <= 1


def _name_reference_count_excluding(root: ast.AST, name: str, exclude: ast.AST) -> int:
    """Count bare-name references to a nested function inside its enclosing function, skipping the nested body itself.

    Every `ast.Name` context counts (loads and bindings), while attribute accesses such as `obj.name` do not.

    Args:
        root: Enclosing function AST whose descendants are walked.
        name: Nested function name to count.
        exclude: Nested function AST node skipped along with its entire subtree.

    Returns:
        Count of bare-name references outside the nested function; zero when unused or only called via decorators/return values.
    """
    count = 0
    stack: list[ast.AST] = list(ast.iter_child_nodes(root))
    # Walk iteratively so deeply nested helper functions do not hit recursion limits while counting call sites.
    while stack:
        current = stack.pop()
        # Recursive references inside the closure do not count as external uses.
        if current is exclude:
            continue
        # Count each bare identifier match in the enclosing scope to tell one-shot helpers from reused ones.
        if isinstance(current, ast.Name) and current.id == name:
            count += 1
        stack.extend(ast.iter_child_nodes(current))
    return count


def _missing_function_docstring_finding(unit: AnalysisUnit, definition: RuleDefinition, node: FunctionNode, symbol: str, message: str) -> Finding:
    """Build a documentation finding at the callable's declaration.

    Args:
        unit: File containing the declaration.
        definition: Rule metadata and default severity.
        node: Callable that needs documentation.
        symbol: Qualified name of the callable.
        message: Missing documentation identified for this declaration.

    Returns:
        A finding with advisory severity for pytest tests and the rule severity otherwise.
    """
    # Report missing docstrings on pytest `test_*` functions at advisory severity so default warning gates focus on production and helper code.
    severity = Severity.ADVISORY if node.name.startswith("test_") and is_test_file(unit.file.display_path) else definition.default_severity
    return Finding(
        rule_id=definition.id,
        message=message,
        file_path=unit.file.display_path,
        line=node.lineno,
        severity=severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=node.end_lineno,
        symbol=symbol,
        remediation=(
            "Summarise the function's contract: what it does, what it returns at the edge, "
            "and what the caller must satisfy. Describe behaviour, not the signature."
        ),
        secondary_pillars=definition.secondary_pillars,
        metadata={},
    )


def _missing_docstring_message(node: FunctionNode, symbol: str) -> str:
    """Tailor the finding message to the callable's signature and body so developers are only asked for applicable sections.

    Args:
        node: Undocumented function node whose parameters, return behaviour, and raise statements are inspected.
        symbol: Qualified symbol rendered in the developer-facing message.

    Returns:
        Human-readable prompt listing intent, non-private parameters, Returns/Yields when applicable, and Raises when the body raises.
    """
    wanted = ["a brief intent description"]
    parameters = [name for name in signature_param_names(node) if not name.startswith("_")]
    # Ask for parameter descriptions only when the callable accepts non-private arguments beyond self/cls.
    if parameters:
        entries = "an entry for parameter" if len(parameters) == 1 else "entries for parameters"
        wanted.append(f"{entries} {quoted_names(parameters)}")
    # Generators document yielded items; non-generators ask for Returns only when a meaningful value is returned.
    if is_generator(node):
        wanted.append("a Yields section")
    elif _returns_documentable_value(node):
        wanted.append("a Returns section")
    # Ask for Raises only when the function body contains an explicit `raise` statement.
    if has_raise_in_body(node):
        wanted.append("a Raises section")
    listed = wanted[0] if len(wanted) == 1 else f"{', '.join(wanted[:-1])} and {wanted[-1]}"
    return f"Function {symbol!r} needs a docstring with {listed}."


def _returns_documentable_value(node: FunctionNode) -> bool:
    """Decide whether a callable returns a value that callers need documented in a `Returns:` section.

    Args:
        node: Function inspected for a non-None return annotation or an explicit value-bearing return/yield statement.

    Returns:
        True when callers receive a non-None value; False for `-> None` annotations or procedures with no returned value.
    """
    # Trust an explicit return type annotation first so `-> None` procedures never get a noisy Returns prompt.
    if has_return_annotation(node):
        return not has_none_only_return(node)
    return returns_value(node)
