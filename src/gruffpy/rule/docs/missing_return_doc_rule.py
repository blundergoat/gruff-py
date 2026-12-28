"""``docs.missing-return-doc`` checks return descriptions on documented callables and tests.

By default, ``everyCallable`` includes documented functions and methods even when they return ``None`` or omit a return annotation.
A callable without a docstring belongs to ``docs.missing-function-docstring``, whose message already asks for the return.
The exception is an undocumented test that also has parameters or exceptions to describe. It reports here from the start,
because its first docstring may swap the missing-docstring finding for one other finding, but not for two.
Overload stubs, constructors and destructors are always skipped.
Turn ``everyCallable`` off to check only public callables annotated to return a value.
"""

import ast
import inspect
import re

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.node_index import walk_nodes
from gruffpy.rule._python_dynamism import is_overload_stub, unambiguous_module_imports
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.docs._docstring_parser import DocstringStyle, ParsedDocstring, extract_docstring, parse_docstring
from gruffpy.rule.docs._helpers import (
    EVERY_CALLABLE_OPTION,
    every_callable_enabled,
    has_none_only_return,
    has_raise_in_body,
    has_return_annotation,
    is_in_documentation_scope,
    is_left_to_subclasses,
    is_property_setter_or_deleter,
    is_test_file,
    never_returns,
    own_body_nodes,
    returns_value,
    signature_param_names,
)
from gruffpy.rule.rule import Rule
from gruffpy.rule.size._lines import parent_chain, qualified_symbol
from gruffpy.rule.test_quality._test_quality_node_helper import iter_test_functions

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef

# Python fixes what these return, so a Returns entry would tell a reader nothing.
_CONSTRUCTORS_AND_DESTRUCTORS = frozenset({"__init__", "__new__", "__del__"})
# A result can open with markup or brackets, as in "Returns ``True`` when the file exists" or "Returns [] on any error".
# The words before it matter, because "is_null() returns ``True``" describes another callable.
_MARKED_RESULT = re.compile(
    r"(?:^|[.:;,]\)?\s+|\b(?:and|or|it|this|this will|it will)\s+)(?:returns?|yields?)\s+[^\w\s]",
    re.IGNORECASE,
)
# docstring_parser drops some written entries, such as ``Return: text`` or a ``:return:`` that follows a malformed field.
_RESULT_FIELD = re.compile(
    r"^[ \t]*(?::returns?(?:[ \t][^:\n]*)?:|(?:Returns?|Yields?):)[ \t]*(?:\n+[ \t]+)?\S",
    re.MULTILINE,
)


class MissingReturnDocRule(Rule):
    """Detect missing return descriptions on documented functions and tests."""

    ID = "docs.missing-return-doc"

    def definition(self) -> RuleDefinition:
        """Return the rule metadata used by the registry and reporters.

        Returns:
            Definition for the missing return documentation rule.
        """
        return RuleDefinition(
            id=self.ID,
            name="Missing return documentation",
            description=(
                "Flags a documented function or method with no return description, including a callable that returns None. "
                "With `everyCallable`, a test without a docstring is checked too when it has parameters or raises an exception. "
                "A property or functools.cached_property can describe its value in its summary. "
                "Turn off `everyCallable` to check only public callables annotated to return a value."
            ),
            pillar=Pillar.DOCUMENTATION,
            tier=RuleTier.V01,
            default_severity=Severity.ADVISORY,
            confidence=Confidence.MEDIUM,
            default_options={EVERY_CALLABLE_OPTION: True},
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Analyze a Python module for undescribed callable returns.

        Args:
            unit: Parsed source file to inspect.
            context: Rule context whose everyCallable option controls whether all documented callables are checked.

        Returns:
            One finding per eligible callable missing return documentation. Under everyCallable, that includes some tests with no docstring.
            A Returns type hint or qualifying prose can satisfy the rule. Empty when the tree is absent or no function qualifies.
        """
        if unit.tree is None:
            return []
        definition = self.definition()
        every_callable = every_callable_enabled(context, definition)
        tests = set()
        if every_callable and is_test_file(unit.file.display_path):
            tests = {node for node, _scope in iter_test_functions(unit)}
        return [
            _missing_return_doc_finding(unit, definition, node, style)
            for node, style in _missing_return_doc_nodes(unit.tree, tests, every_callable=every_callable)
        ]


def _missing_return_doc_nodes(tree: ast.AST, tests: set[FunctionNode], *, every_callable: bool) -> list[tuple[FunctionNode, DocstringStyle]]:
    """Walk the module tree and pair each function to report with the style of its docstring.

    Args:
        tree: Parsed module tree; ast.walk visits every function and async function in it, including methods and nested functions.
        tests: Test declarations, which can need a return description before they have a docstring.
        every_callable: Whether the rule's everyCallable option is on; passed to _missing_return_doc_style to widen which functions are in scope.

    Returns:
        Each function that _missing_return_doc_style reports, paired with its parsed docstring style, in ast.walk order; empty when no function
        qualifies.
    """
    candidates: list[tuple[FunctionNode, DocstringStyle]] = []
    properties = {"property"}
    for local, imported in unambiguous_module_imports(tree, module="functools").items():
        if imported == "functools":
            properties.add(f"{local}.cached_property")
        elif imported == "functools.cached_property":
            properties.add(local)
    for node in walk_nodes(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        style = _missing_return_doc_style(node, properties, every_callable=every_callable, is_test=node in tests)
        if style is not None:
            candidates.append((node, style))
    return candidates


def _missing_return_doc_style(node: FunctionNode, properties: set[str], *, every_callable: bool, is_test: bool) -> DocstringStyle | None:
    """Decide whether one function is reported, giving its docstring style when no result description is recognized.

    Args:
        node: Function or async function to inspect.
        properties: Decorator names that expose a documented value in this module.
        every_callable: Whether the rule's ``everyCallable`` option is on; passed to _should_skip_return_doc_check.
        is_test: Whether the function is a test, which can need a return finding before it has a docstring.

    Returns:
        The detected style for a missing return description, or UNKNOWN for an undocumented test with parameters or exceptions to describe.
        None when the function is exempt, its docstring cannot be parsed, or its result is documented.
    """
    if _should_skip_return_doc_check(node, every_callable=every_callable):
        return None
    text = extract_docstring(node)
    if not text or not text.strip():
        return DocstringStyle.UNKNOWN if is_test and _needs_parameters_or_exceptions(node) else None
    parsed = parse_docstring(text)
    if parsed is None:
        return None
    if parsed.returns is not None and (parsed.returns.description or parsed.returns.type_hint):
        return None
    if _has_unparsed_result(node, inspect.cleandoc(text)) or _has_prose_return_doc(node, parsed, properties):
        return None
    return parsed.style


def _needs_parameters_or_exceptions(node: FunctionNode) -> bool:
    """Check whether the first docstring of a test must cover more than its intent and result.

    Args:
        node: Test without a docstring.

    Returns:
        True when a docstring holding only a summary would get a finding for its parameters or its exceptions.
    """
    return has_raise_in_body(node) or any(not name.startswith("_") for name in signature_param_names(node))


def _has_unparsed_result(node: FunctionNode, docstring: str) -> bool:
    """Accept result descriptions that docstring_parser and the plain-prose check both miss.

    Args:
        node: Documented callable, whose annotation decides whether "never returns" describes it.
        docstring: Docstring text without its common indentation.

    Returns:
        True for a dropped result field, a result that opens with markup, or a statement that a ``NoReturn`` callable never returns.
    """
    if _RESULT_FIELD.search(docstring):
        return True
    # Sample code is indented, and its ``return`` describes nothing. A blank line ends the sentence before it.
    prose = " ".join(line or "." for line in docstring.splitlines() if not line[:1].isspace())
    if _MARKED_RESULT.search(prose):
        return True
    return never_returns(node) and re.search(r"\b(?:never|not) returns?\b", prose, re.IGNORECASE) is not None


def _has_prose_return_doc(node: FunctionNode, parsed: ParsedDocstring, properties: set[str]) -> bool:
    """Check whether the rule accepts the docstring narrative as result documentation.

    Args:
        node: Callable whose decorators, result annotation and return expressions can qualify its narrative.
        parsed: Parsed docstring whose summary and description are checked.
        properties: Bare or module-qualified property decorators recognized in this file.

    Returns:
        True when the result prose qualifies or a recognized property has a non-empty summary.
        False leaves the callable eligible for a missing-result finding.
    """
    narrative = "\n".join(part for part in (parsed.summary, parsed.description) if part)
    if re.search(r"\b(?:returns?\s+\w|returned\b|yields?\s+\w)", narrative, re.IGNORECASE):
        return True
    if parsed.summary:
        for decorator in node.decorator_list:
            if isinstance(decorator, ast.Name) and decorator.id in properties:
                return True
            if (
                isinstance(decorator, ast.Attribute)
                and isinstance(decorator.value, ast.Name)
                and f"{decorator.value.id}.{decorator.attr}" in properties
            ):
                return True
    if _result_type_named_in_summary(node, parsed.summary or ""):
        return True
    return _simple_return_values_are_described(node, narrative)


def _result_type_named_in_summary(node: FunctionNode, summary: str) -> bool:
    """Recognize article-led prose containing a capitalized name from the return annotation.

    Args:
        node: Callable whose return annotation supplies the names to look for. An absent annotation yields False.
        summary: Parsed introductory prose, without parameter fields.

    Returns:
        True when the summary starts with A, An or The and contains a capitalized annotation name other than Any; False otherwise.
    """
    if node.returns is None or not re.match(r"(?:An?|The)\s+", summary):
        return False
    try:
        annotation = ast.unparse(node.returns)
    except RecursionError:
        # An annotation nested too deeply for ast.unparse names no type the summary can match, so the return still needs its doc.
        return False
    names = re.findall(r"\b[A-Z]\w*\b", annotation)
    return any(name != "Any" and re.search(rf"\b{re.escape(name)}\b", summary) for name in names)


def _simple_return_values_are_described(node: FunctionNode, narrative: str) -> bool:
    """Recognize prose naming every simple value the callable returns.

    Args:
        node: Callable whose own returns are inspected; nested scopes are excluded.
        narrative: Parsed prose, without parameter fields.

    Returns:
        True when at least one return exists and each return matches the prose by its full attribute expression or nonblank string subscript key.
        False otherwise.
    """
    values = [n.value for n in own_body_nodes(node) if isinstance(n, ast.Return)]
    if not values:
        return False
    for value in values:
        if isinstance(value, ast.Attribute):
            try:
                name = ast.unparse(value)
            except RecursionError:
                # A value nested too deeply for ast.unparse cannot be matched against the prose, like any unsupported shape.
                return False
        elif isinstance(value, ast.Subscript) and isinstance(value.slice, ast.Constant) and isinstance(value.slice.value, str):
            name = value.slice.value
        else:
            return False
        if not name.strip() or re.search(rf"(?<!\w){re.escape(name)}(?!\w)", narrative) is None:
            return False
    return True


def _should_skip_return_doc_check(node: FunctionNode, *, every_callable: bool) -> bool:
    """Decide whether the return-documentation rule should skip a definition.

    Args:
        node: Definition supplying the name, decorators, return annotation and body checked by the rule.
        every_callable: Whether documented private, unannotated and None-returning functions are also checked.

    Returns:
        True for overload stubs, constructors and destructors in either mode.
        With everyCallable off, also True for private names, property setters and deleters, and callables annotated -> None or not annotated.
        False when the definition must be checked for a return description.
    """
    if node.name in _CONSTRUCTORS_AND_DESTRUCTORS or is_overload_stub(node):
        return True
    if every_callable:
        return False
    return (
        not is_in_documentation_scope(node.name, every_callable=False)
        or is_property_setter_or_deleter(node)
        or has_none_only_return(node)
        or not has_return_annotation(node)
    )


def _missing_return_doc_finding(
    unit: AnalysisUnit,
    definition: RuleDefinition,
    node: FunctionNode,
    style: DocstringStyle,
) -> Finding:
    """Build the finding for a function whose docstring has no recognized result description.

    Args:
        unit: Analysis unit whose file display path locates the finding.
        definition: Rule definition supplying the rule ID, default severity, pillar, tier, confidence and secondary pillars.
        node: Flagged function; its qualified symbol names it in the message and its start and end lines bound the finding.
        style: Docstring style detected by the parser; its value is recorded under the style metadata key.

    Returns:
        Finding naming the callable and describing the missing return documentation, with its docstring style in metadata.
    """
    symbol = qualified_symbol(node, parent_chain(node))
    problem = "returns a non-None value but no result description was recognized in its docstring"
    remediation = (
        "Explain what callers receive in prose, a `Returns` section or `:returns:`. "
        "If the result can be empty, None or a fallback, say when and what that means."
    )
    if node.returns is None and is_left_to_subclasses(node):
        problem = "leaves its result to subclasses but no result description was recognized in its docstring"
        remediation = "Describe the result a subclass must provide. If it returns None, say what the implementation must do."
    elif never_returns(node):
        problem = "never returns but its docstring does not say so"
        remediation = "Say why the call never returns. Name the exception or exit and what triggers it."
    # A None annotation also permits a body that always exits. Keep the repair truthful in either case.
    elif has_none_only_return(node) or (node.returns is None and not returns_value(node)):
        problem = "returns None but no result description was recognized in its docstring"
        remediation = (
            "If the call completes normally, say it returns None and explain what it does. "
            "If it always exits or raises, use the `Returns` section to explain why it never returns."
        )
    return Finding(
        rule_id=definition.id,
        message=f"Function {symbol!r} {problem}.",
        file_path=unit.file.display_path,
        line=node.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=node.end_lineno,
        symbol=symbol,
        remediation=remediation,
        secondary_pillars=definition.secondary_pillars,
        metadata={"style": style.value},
    )
