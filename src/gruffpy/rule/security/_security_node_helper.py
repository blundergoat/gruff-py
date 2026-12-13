"""Resolve source evidence shared by security-pillar rules.

Rules use these helpers to identify call targets, read arguments and recognize literal values.
Import and scope helpers identify the library behind a call when the source provides a binding.
Ambiguous imports give rules no library to attribute the call to.
"""

import ast
from collections import Counter
from collections.abc import Iterator, Mapping

from gruffpy.parser.node_index import walk_nodes

# Identifier substrings that suggest a name carries security-sensitive data.
_SECURITY_SMELL_TOKENS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "auth",
        "credential",
        "private_key",
        "session",
        "signature",
        "digest",
        "hmac",
        "otp",
        "nonce",
        "salt",
    }
)

# Imports that mark the file as operating in a given framework's context.
# The values are the framework labels returned by frameworks_in_use().
_FRAMEWORK_IMPORTS: dict[str, str] = {
    "flask": "flask",
    "fastapi": "fastapi",
    "starlette": "fastapi",
    "django": "django",
    "rest_framework": "django",
    "quart": "flask",
    "sqlalchemy": "sqlalchemy",
    "requests": "requests",
}
_LOGGING_LEAVES: frozenset[str] = frozenset({"log", "debug", "info", "warning", "error", "critical", "exception", "print"})
# Nodes whose bodies the detectors examine separately.
_SCOPE_ROOTS: tuple[type[ast.AST], ...] = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)


def call_target_name(call: ast.Call) -> str | None:
    """Return the spelling of a name-based call target without resolving runtime bindings.

    Args:
        call: Call expression to inspect.

    Returns:
        A bare name or a dotted attribute chain rooted in a name, or None for other callee expressions.
    """
    return _resolve_name(call.func)


def _resolve_name(node: ast.AST) -> str | None:
    """Resolve a syntactic chain of names and attributes to dotted text.

    Args:
        node: Expression whose names and attribute receivers are inspected without resolving bindings.

    Returns:
        Bare name or dotted attribute chain. None when the expression or any attribute receiver has an unsupported shape.
    """
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _resolve_name(node.value)
        if prefix is None:
            return None
        return f"{prefix}.{node.attr}"
    return None


def call_keyword(call: ast.Call, name: str) -> ast.expr | None:
    """Return the value expression for a keyword argument.

    Args:
        call: Call whose explicitly named keyword arguments are searched. Keyword unpacking is skipped.
        name: Keyword name to find.

    Returns:
        Keyword value expression, or None when absent.
    """
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def is_false_constant(node: ast.expr) -> bool:
    """Return whether an expression is a constant whose value is False or equals zero.

    Args:
        node: Expression to inspect.

    Returns:
        True when the expression is a false-like constant.
    """
    if not isinstance(node, ast.Constant):
        return False
    return node.value is False or node.value == 0


def is_string_literal(node: ast.expr) -> bool:
    """Return whether an expression is a pure string literal.

    Args:
        node: Parsed expression checked for a string constant at its root.

    Returns:
        True for a string-valued AST constant, including an empty string. False for all other expressions.
    """
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def binds_name(node: ast.AST, name: str) -> bool:
    """Check whether a node syntactically writes, binds or deletes an identifier.

    Args:
        node: Syntax node to check for an identifier binding.
        name: Identifier whose value is being tracked.

    Returns:
        True when the node writes that identifier, deletes it or imports names with a wildcard.
    """
    bound = _bound_name(node)
    return bound == name or bound == "*"


def _bound_name(node: ast.AST) -> str | None:
    """Return the local identifier a binding node writes, or * for a wildcard import.

    Args:
        node: Node from a scope whose bindings are being collected.

    Returns:
        The bound identifier, or None when the node does not bind a name.
    """
    match node:
        case ast.Name(id=bound, ctx=ast.Store() | ast.Del()):
            return bound
        case ast.arg(arg=bound):
            return bound
        case ast.alias(name=original, asname=alias):
            return alias or original.split(".", 1)[0]
        case (
            ast.ExceptHandler(name=bound)
            | ast.MatchAs(name=bound)
            | ast.MatchStar(name=bound)
            | ast.MatchMapping(rest=bound)
            | ast.FunctionDef(name=bound)
            | ast.AsyncFunctionDef(name=bound)
            | ast.ClassDef(name=bound)
        ):
            return bound
        case _:
            return None


def frameworks_in_use(tree: ast.AST) -> frozenset[str]:
    """Infer framework labels from the module's import spellings.

    Rules use these import labels to limit framework-specific checks to matching files.

    Args:
        tree: Module AST to inspect.

    Returns:
        Labels from direct module-body imports; empty for non-module input or when no recognized import is found.
    """
    if not isinstance(tree, ast.Module):
        return frozenset()
    detected: set[str] = set()
    for node in tree.body:
        detected.update(_frameworks_for_import(node))
    return frozenset(detected)


def imported_module_names(tree: ast.AST) -> frozenset[str]:
    """Collect names bound by imports anywhere in a module, including imports inside handlers.

    Request checks use these bindings to see whether a dotted reference starts with an imported name.
    For example, import flask binds flask, import flask as f binds f, import urllib.request binds urllib, and from a import b binds b.

    Args:
        tree: Module AST to inspect.

    Returns:
        Names bound by import statements. Empty for a non-module tree or when no import supplies an explicit name.
    """
    if not isinstance(tree, ast.Module):
        return frozenset()
    bound: set[str] = set()
    for node in walk_nodes(tree):
        if not isinstance(node, ast.Import | ast.ImportFrom):
            continue
        for alias in node.names:
            # A wildcard import can bind names this analyser cannot enumerate.
            if alias.name == "*":
                continue
            bound.add(alias.asname or alias.name.split(".", 1)[0])
    return frozenset(bound)


def _frameworks_for_import(node: ast.stmt) -> set[str]:
    """Map a supported import statement to recognized framework labels.

    Args:
        node: Statement whose imported module roots are matched against the framework table.

    Returns:
        Recognized framework labels, or an empty set for other statements and unrecognized roots.
    """
    if isinstance(node, ast.Import):
        return {_framework_for_name(alias.name) for alias in node.names} - {""}
    if isinstance(node, ast.ImportFrom) and node.module is not None:
        framework = _framework_for_name(node.module)
        return {framework} if framework else set()
    return set()


def _framework_for_name(name: str) -> str:
    """Map an imported module root to its framework label.

    Args:
        name: Imported dotted name whose first component is lowercased for the lookup.

    Returns:
        The recognized framework label, or an empty string when the root is not in the table.
    """
    root = name.split(".")[0].lower()
    return _FRAMEWORK_IMPORTS.get(root, "")


def has_security_smell(name: str) -> bool:
    """Match identifier substrings against the curated security-sensitive token set, ignoring case.

    Args:
        name: Identifier to inspect.

    Returns:
        True when the lowercased name contains a security-sensitive token.
    """
    lowered = name.lower()
    return any(token in lowered for token in _SECURITY_SMELL_TOKENS)


def is_pass_or_ellipsis_body(body: list[ast.stmt]) -> bool:
    """Return whether a body is exactly ``pass`` or ``...``.

    Used by ``security.silent-except`` to recognise empty except handlers.

    Args:
        body: Statement body to inspect.

    Returns:
        True when the body has one pass or ellipsis-like expression.
    """
    if len(body) != 1:
        return False
    stmt = body[0]
    if isinstance(stmt, ast.Pass):
        return True
    return isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)


def does_exception_handler_log(handler: ast.ExceptHandler) -> bool:
    """Detect logging-like call spellings anywhere in an exception handler's AST subtree.

    Args:
        handler: Exception handler to inspect.

    Returns:
        True if a call anywhere in the handler subtree has a recognized final name on a bare name or a name-rooted attribute chain. False otherwise.
    """
    for node in ast.walk(handler):
        if not isinstance(node, ast.Call):
            continue
        target = call_target_name(node)
        if target is None:
            continue
        if _is_logging_leaf(target):
            return True
    return False


def _is_logging_leaf(target: str) -> bool:
    """Recognize a logging-like terminal call name.

    Args:
        target: Dotted call spelling whose final component is compared with the logging-name set.

    Returns:
        True when the final spelling is recognized; False otherwise, without resolving the callable.
    """
    return target.split(".")[-1] in _LOGGING_LEAVES


def import_aliases(nodes: list[ast.AST], inherited: Mapping[str, str] | None = None) -> dict[str, str]:
    """Resolve imported names in one scope and inherit unshadowed names from its parent.

    Args:
        nodes: Nodes of just this module, class or function body, including function arguments.
        inherited: Unambiguous imports visible in the enclosing lexical scope.

    Returns:
        Imported paths for names with one known target and no competing binding. A wildcard import makes that mapping unprovable.
    """
    aliases: dict[str, str] = {}
    blocked = {_bound_name(node) for node in nodes if not isinstance(node, ast.alias)}
    for statement in nodes:
        if not isinstance(statement, ast.Import | ast.ImportFrom):
            continue
        for alias in statement.names:
            if alias.name == "*":
                # A wildcard import can replace any inherited alias.
                return {}
            root = alias.name.split(".", 1)[0]
            name = alias.asname or root
            if isinstance(statement, ast.Import):
                target = alias.name if alias.asname else root
            elif statement.level == 0 and statement.module is not None:
                target = f"{statement.module}.{alias.name}"
            else:
                blocked.add(name)
                continue
            if name in aliases and aliases[name] != target:
                blocked.add(name)
            aliases[name] = target
    return {name: target for name, target in {**(inherited or {}), **aliases}.items() if name not in blocked}


def scope_bound_names(nodes: list[ast.AST]) -> set[str]:
    """Collect names that can shadow bindings from the enclosing scope.

    Args:
        nodes: Nodes from one scope, including its parameters and imports.

    Returns:
        Names written in the scope.
    """
    return {name for node in nodes if (name := _bound_name(node)) is not None}


def qualified_call_name(call: ast.Call, aliases: Mapping[str, str]) -> str | None:
    """Spell a call target with its first name replaced by the dotted path an import bound it to.

    ``ET.parse`` after ``import xml.etree.ElementTree as ET`` becomes ``xml.etree.ElementTree.parse``.

    Args:
        call: Call whose target is spelled.
        aliases: Imported names, as import_aliases returns them.

    Returns:
        The qualified spelling, or None when the target is not a name or attribute chain or its first name was not imported.
    """
    target = call_target_name(call)
    if target is None:
        return None
    root, _, rest = target.partition(".")
    if root not in aliases:
        return None
    return f"{aliases[root]}.{rest}" if rest else aliases[root]


def scopes_with_imports(tree: ast.AST) -> Iterator[tuple[ast.AST, list[ast.AST], dict[str, str]]]:
    """Read each module, class and function with the imports visible in its body.

    Args:
        tree: Parsed module with parent links.

    Yields:
        The scope, its own nodes and its resolved imports in AST walk order.
    """
    aliases_by_scope: dict[ast.AST, dict[str, str]] = {}
    for scope in walk_nodes(tree):
        if not isinstance(scope, _SCOPE_ROOTS):
            continue
        parent = getattr(scope, "parent", None)
        while parent is not None and (isinstance(parent, ast.ClassDef) or parent not in aliases_by_scope):
            # Class bodies do not form a lexical enclosure for methods or nested classes.
            parent = getattr(parent, "parent", None)
        nodes = scope_nodes(scope)
        aliases = import_aliases(nodes, aliases_by_scope.get(parent) if parent is not None else None)
        aliases_by_scope[scope] = aliases
        yield scope, nodes, aliases


def scope_nodes(scope: ast.AST) -> list[ast.AST]:
    """List the nodes of one scope, leaving out the bodies of the classes and functions nested in it.

    A nested class or function is listed itself but not entered, so its body counts only for its own scope. Lambdas and
    comprehensions are entered, so their expressions count for the enclosing scope.

    Args:
        scope: Module, class or function node whose children will be scanned.

    Returns:
        Every node below the scope node, in depth-first source order.
    """
    found: list[ast.AST] = []
    pending = list(reversed(list(ast.iter_child_nodes(scope))))
    while pending:
        node = pending.pop()
        found.append(node)
        if not isinstance(node, _SCOPE_ROOTS):
            pending.extend(reversed(list(ast.iter_child_nodes(node))))
    return found


def names_bound_without_value(nodes: list[ast.AST], assignments: Mapping[str, list[ast.expr]]) -> frozenset[str]:
    """Find the names a scope also binds in a way scope_assignments records no value for.

    Tuple unpacking, a loop target, an augmented assignment and ``except ... as`` are examples. The recorded values of
    such a name do not say everything it can hold, as in ``expected = ""`` followed by ``_, expected = header.split("=")``.

    Args:
        nodes: Nodes of one scope, as scope_nodes lists them.
        assignments: The values scope_assignments recorded for the same nodes.

    Returns:
        Each name with more bindings in the scope than recorded values.
    """
    bindings = Counter(name for node in nodes if (name := _bound_name(node)) is not None)
    return frozenset(name for name, count in bindings.items() if count > len(assignments.get(name, ())))


def scope_assignments(nodes: list[ast.AST]) -> dict[str, list[ast.expr]]:
    """Collect the values one scope assigns to plain names, in the order they appear.

    Plain and annotated assignments, ``:=`` and ``with ... as name`` count. Tuple targets, augmented assignments and loop
    targets do not, so a name bound only that way has no recorded value.

    Args:
        nodes: Nodes of one scope, as scope_nodes lists them.

    Returns:
        Each assigned name with the expressions assigned to it.
    """
    assignments: dict[str, list[ast.expr]] = {}
    for node in nodes:
        pairs: list[tuple[ast.expr, ast.expr]] = []
        if isinstance(node, ast.Assign):
            pairs = [(target, node.value) for target in node.targets]
        elif isinstance(node, ast.AnnAssign | ast.NamedExpr) and node.value is not None:
            pairs = [(node.target, node.value)]
        elif isinstance(node, ast.With | ast.AsyncWith):
            pairs = [(item.optional_vars, item.context_expr) for item in node.items if item.optional_vars is not None]
        for target, value in pairs:
            if isinstance(target, ast.Name):
                assignments.setdefault(target.id, []).append(value)
    return assignments
