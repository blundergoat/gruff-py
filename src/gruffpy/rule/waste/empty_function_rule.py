"""Flag stubbed-out functions and methods whose body is only `pass`, `...`, or a constant during `gruff-py analyse` and `hook` runs.

Use this rule to catch unfinished AI-generated placeholders and leftover no-op methods before they silently ship.
An empty body that is clearly deliberate stays quiet so teams only review suspicious ones.

- Exempt declarations: abstract methods, `@typing.overload` stubs, `Protocol`/ABC/pluggy/`TYPE_CHECKING` stubs, and framework-hook decorators.
- Exempt hooks: a method that a subclass in the scanned files implements. A scan of selected files cannot see every subclass, so there every
  method is exempt, except a test.
- Exempt explained bodies: a comment, the docstring or a name such as `noop` says why it is empty.
- Exempt test inputs: in a test file only an empty `test*` function is reported, because helpers there are stand-ins.
"""

import ast
import re
from collections.abc import Iterable

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.node_index import walk_nodes
from gruffpy.rule._python_dynamism import (
    _decorator_name,
    _is_empty_body,
    has_framework_decorator,
    is_abstract_method,
    is_overload_stub,
    is_pluggy_hookspec,
    is_protocol_method_stub,
    is_type_checking_stub,
)
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.docs._helpers import is_test_file
from gruffpy.rule.size._lines import parent_chain, qualified_symbol
from gruffpy.source.comment_scanner import is_tool_comment, scan_comments

# A comment that admits the body is unfinished does not explain it.
_UNFINISHED = re.compile(
    r"""
    \b(?:todo|fixme|xxx|hack|placeholder|stub|later|implemented|implementation|goes\ here|your\ (?:code|logic)|tbd|wip|unfinished)\b
    |\b(?:work\ in\ progress|coming\ soon|will\ be\ added|fill\ (?:this\ |it\ |me\ )?in|not\ (?:done|finished|ready|written)\ yet)\b
    |(?<!nothing\ )\bto\ be\ (?:added|completed|done|filled)\b
    |\b(?:add|insert|put|write)(?!\ nothing)(?:\ \w+){1,4}\ here\b
    |\A\W*(?:please\ |to\ )?implement\b
    """,
    re.IGNORECASE | re.VERBOSE,
)
# No line of disabled code is this long, and parsing text of any length could exceed Python's stack.
_LONGEST_CODE_COMMENT = 500
# A docstring that opens by saying so: "No-op on macOS" or "Do nothing.". "Ignore layouts" is not one, because it usually describes real work.
_SAYS_NOTHING = re.compile(
    r"\s*(?:this\s+(?:is\s+)?)?(?:an?\s+)?(?:(?:no|null)-?op|do(?:es)?\s+nothing|nothing\s+to\s+do|do(?:es)?(?:\s+not|n't)\s+do\s+anything)\b",
    re.IGNORECASE,
)
# A docstring that offers the method to subclasses. "Subclasses must" is left out, because such a method should be marked abstract.
_SAYS_HOOK = re.compile(
    r"\A\s*(?:an?\s+(?:\w+\s+)?)?hook\b|\boverride\s+(?:this|to)\b|\b(?:be|for)\s+overrid(?:den|ing)\b|\bsubclass(?:es)?\s+(?:should|can|may|could|might)\b",
    re.IGNORECASE,
)
# Function names that promise no work: noop, _noop_log, DO_NOTHING and dummy, but not build_dummy.
_NO_OP_NAME = re.compile(r"_*(?:no_?op|nop|dummy)(?:_\w*)?|(?:\w*_)?(?:no_?op|nothing)_*", re.IGNORECASE)
# Stand-in classes: NullPool and DummyCache, but not NullCharField, which is a field that may be empty. NoCapture is left out, because lint
# rules and errors have such names too.
_NULL_OBJECT_NAME = re.compile(r"(?!\w*Field$)\w*(?:Null|No[Oo]p|Dummy)(?=[A-Z]|$)")
_WITH_METHODS = frozenset({"__enter__", "__exit__", "__aenter__", "__aexit__"})
_VISIT_METHOD = re.compile(r"(?:visit|leave|depart)_")


class EmptyFunctionRule:
    """Detect functions and methods whose body is only a no-op placeholder (`pass`, `...`, or a constant).

    The analyser runs this rule on every parsed Python file so reviewers catch unfinished stubs before merging.
    Abstract interfaces, typing overloads, framework hook declarations, subclass hooks and test helpers are exempted automatically.
    """

    ID = "waste.empty-function"

    def definition(self) -> RuleDefinition:
        """Return the rule metadata for the registry, `list-rules`, and report formatters.

        Returns:
            Definition for the empty-function warning rule under the dead-code pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Empty function",
            pillar=Pillar.DEAD_CODE,
            tier=RuleTier.V01,
            default_severity=Severity.WARNING,
            confidence=Confidence.MEDIUM,
        )

    def analyse_project(self, units: list[AnalysisUnit], context: RuleContext) -> list[Finding]:
        """Report non-exempt placeholder functions in the scanned files.

        The files are read together because a subclass in one file shows that an empty method in another is a hook.

        Args:
            units: Parsed source files. A partial scan supplies only its own files, so it leaves empty methods to the full scan.
            context: Says whether the scan covers the whole project.

        Returns:
            One finding per qualifying empty callable; an empty list when every empty body is exempt.
        """
        definition = self.definition()
        # A partial scan cannot see every subclass that would show an empty method to be a hook. A file that does not parse hides few.
        has_all_files = context.scan_scope == "full-project" or context.has_unparsed_files
        parsed = [(unit, unit.tree) for unit in units if unit.tree is not None]
        implemented = _methods_implemented_by_subclasses(tree for _, tree in parsed)
        return [
            _empty_function_finding(unit, definition, node, parents)
            for unit, tree in parsed
            for node, parents in _empty_functions(unit, tree)
            if not _may_be_hook(node, parents, implemented, has_all_files=has_all_files or is_test_file(unit.file.display_path))
        ]


def _may_be_hook(
    node: ast.FunctionDef | ast.AsyncFunctionDef, parents: list[ast.AST], implemented: set[tuple[str, str]], *, has_all_files: bool
) -> bool:
    """Tell whether an empty method may be there for a subclass to implement.

    Args:
        node: Empty function or method.
        parents: Its outermost-to-innermost ancestors.
        implemented: Base class and method names that a scanned subclass gives a real body.
        has_all_files: False when a subclass may be in a file that this scan left out. An empty test is judged without that doubt.

    Returns:
        True for a method that a scanned subclass implements, and for every method when files were left out. False for plain functions.
    """
    if not parents or not isinstance(parents[-1], ast.ClassDef):
        return False
    return not has_all_files or (parents[-1].name, node.name) in implemented


def _methods_implemented_by_subclasses(trees: Iterable[ast.AST]) -> set[tuple[str, str]]:
    """Pair each base class name with the methods that a direct subclass gives a real body.

    Args:
        trees: Parsed files to search for class definitions.

    Returns:
        Base name and method name pairs. Classes are matched by their final name, without resolving imports.
    """
    return {
        (_decorator_name(base.value if isinstance(base, ast.Subscript) else base).split(".")[-1], method.name)
        for tree in trees
        for cls in walk_nodes(tree)
        if isinstance(cls, ast.ClassDef) and cls.bases
        for method in cls.body
        if isinstance(method, ast.FunctionDef | ast.AsyncFunctionDef) and not _is_empty_body(method.body)
        for base in cls.bases
    }


def _empty_functions(unit: AnalysisUnit, tree: ast.AST) -> list[tuple[ast.FunctionDef | ast.AsyncFunctionDef, list[ast.AST]]]:
    """Collect the empty callables of one file that no declaration, comment or test-file exemption covers.

    Args:
        unit: Source file whose path and comments are read.
        tree: Parsed module of that file, with parent links attached.

    Returns:
        Pairs of reportable empty functions and their outermost-to-innermost ancestors; an empty list when none qualify.
    """
    candidates = [
        (node, parent_chain(node))
        for node in walk_nodes(tree)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and _is_empty_body(node.body)
    ]
    reportable = [(node, parents) for node, parents in candidates if not _is_declaration(node, parents)]
    if is_test_file(unit.file.display_path):
        # A comment cannot excuse these, because an empty test passes without checking anything.
        return [(node, parents) for node, parents in reportable if _is_collected_test(node, parents)]
    if not reportable:
        return []
    lines = unit.source.split("\n")
    comments = {comment.line: comment.body for comment in scan_comments(unit.source)}
    return [
        (node, parents)
        for node, parents in reportable
        if not _is_deliberate(node, parents, [comments[line] for line in _body_lines(node, lines) if line in comments])
    ]


def _body_lines(node: ast.FunctionDef | ast.AsyncFunctionDef, lines: list[str]) -> range:
    """Span a function from the end of its parameters to the last comment indented under it.

    Args:
        node: Function whose syntax-tree node ends at its last statement, so a comment after that statement lies outside it.
        lines: Source lines of the file.

    Returns:
        One-based line numbers, including trailing comments. The lines of parameters below the ``def`` are left out, because a comment there
        describes a parameter and not the empty body. A line such as ``second):`` also starts the body, so its comment counts.
    """
    last = node.end_lineno or node.lineno
    while last < len(lines) and re.match(rf"\s{{{node.col_offset + 1},}}#", lines[last]):
        last += 1
    last_parameter = max((part.end_lineno or 0 for part in ast.walk(node.args) if isinstance(part, ast.arg)), default=0)
    if last_parameter <= node.lineno:
        return range(node.lineno, last + 1)
    starts_body = node.body[0].lineno == last_parameter or lines[last_parameter - 1].split("#")[0].rstrip().endswith(":")
    return range(last_parameter if starts_body else last_parameter + 1, last + 1)


def _is_collected_test(node: ast.FunctionDef | ast.AsyncFunctionDef, parents: list[ast.AST]) -> bool:
    """Find the empty functions of a test file that a runner would collect and pass without checking anything.

    Args:
        node: Function or method with an empty body.
        parents: Its outermost-to-innermost ancestors.

    Returns:
        False for helpers, and for ``test*`` functions defined inside another function, which are inputs of the test around them.
    """
    return node.name.startswith("test") and not any(isinstance(parent, ast.FunctionDef | ast.AsyncFunctionDef) for parent in parents)


def _is_declaration(node: ast.FunctionDef | ast.AsyncFunctionDef, parents: list[ast.AST]) -> bool:
    """Recognise empty bodies that Python or a framework expects to be empty.

    Args:
        node: Function or method with an empty body.
        parents: Outermost-to-innermost ancestors used for the protocol, pluggy and TYPE_CHECKING exemptions.

    Returns:
        True for abstract methods, overloads, hook specifications, protocol stubs and framework-registered callables.
    """
    return (
        is_abstract_method(node)
        or is_overload_stub(node)
        or is_pluggy_hookspec(node, parents)
        or is_type_checking_stub(node, parents)
        or is_protocol_method_stub(node, parents)
        or has_framework_decorator(node)
    )


def _is_deliberate(node: ast.FunctionDef | ast.AsyncFunctionDef, parents: list[ast.AST], notes: list[str]) -> bool:
    """Find the author's reason for an empty body in a comment, the docstring or a name.

    An empty override without such words stays reported, because an unfinished one looks the same.

    Args:
        node: Function or method with an empty body.
        parents: Its outermost-to-innermost ancestors.
        notes: Comments inside the function, without their leading ``#``.

    Returns:
        False when nothing gives a reason, or when the docstring or a comment says that work remains.
    """
    docstring = ast.get_docstring(node) or ""
    if any(_UNFINISHED.search(text) for text in (docstring, *notes)):
        return False
    if any(_explains(note) for note in notes):
        return True
    if _SAYS_NOTHING.match(docstring) or _NO_OP_NAME.fullmatch(node.name):
        return True
    owner = parents[-1] if parents else None
    # Python calls both methods of a `with` block, so a class that needs only one of them must still define the other.
    return isinstance(owner, ast.ClassDef) and bool(
        node.name in _WITH_METHODS or _SAYS_HOOK.search(docstring) or _NULL_OBJECT_NAME.match(owner.name) or _skips_a_node(node, owner)
    )


def _skips_a_node(method: ast.FunctionDef | ast.AsyncFunctionDef, owner: ast.ClassDef) -> bool:
    """Recognise an empty ``visit_X`` beside working ones, which is how a visitor skips a kind of node.

    Args:
        method: Empty method of the class.
        owner: Class that defines it.

    Returns:
        False when every visit method of the class is empty, as in a visitor nobody has written yet.
    """
    return _VISIT_METHOD.match(method.name) is not None and any(
        isinstance(other, ast.FunctionDef | ast.AsyncFunctionDef) and _VISIT_METHOD.match(other.name) and not _is_empty_body(other.body)
        for other in owner.body
    )


def _explains(comment: str) -> bool:
    """Tell a reason such as ``Oracle has no RELEASE SAVEPOINT`` from a tool comment or disabled code.

    Args:
        comment: Comment text without its leading ``#``.

    Returns:
        True when the comment has at least two words and is not Python code.
    """
    if len(re.findall(r"[A-Za-z]{2,}", comment)) < 2 or is_tool_comment(comment):
        return False
    if len(comment) > _LONGEST_CODE_COMMENT:
        return True
    try:
        nodes = list(ast.walk(ast.parse(comment.lstrip("#: "))))
    except (SyntaxError, RecursionError, MemoryError):
        return True
    # Plain words such as ``not needed`` can also parse, as an expression that calls nothing.
    return not any(isinstance(node, ast.Call) or (isinstance(node, ast.stmt) and not isinstance(node, ast.Expr)) for node in nodes)


def _empty_function_finding(
    unit: AnalysisUnit,
    definition: RuleDefinition,
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    parents: list[ast.AST],
) -> Finding:
    """Build a finding for one reportable placeholder function.

    Args:
        unit: Source unit supplying the finding display path.
        definition: Rule metadata supplying the finding identity, classification and confidence.
        node: Reportable function whose declaration line and end line locate the finding.
        parents: Enclosing nodes used with the function name to build its qualified symbol.

    Returns:
        Finding for the function source span, carrying its qualified symbol and the supplied rule metadata.
    """
    symbol = qualified_symbol(node, parents)
    return Finding(
        rule_id=definition.id,
        message=f"Function {symbol!r} has an empty body.",
        file_path=unit.file.display_path,
        line=node.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=node.end_lineno,
        symbol=symbol,
        remediation="Implement the function, delete it, mark it as abstract/overload, or say in a comment inside it why it is empty.",
        secondary_pillars=definition.secondary_pillars,
        metadata={},
    )
