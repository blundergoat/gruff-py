"""Resolve source evidence shared by security-pillar rules.

Rules use these helpers to identify call targets, read arguments and recognize literal values.
Import and scope helpers identify the library behind a call when the source provides a binding.
Ambiguous imports give rules no library to attribute the call to.
"""

import ast
import re
from collections import ChainMap, Counter
from collections.abc import Iterator, Mapping, Set

from gruffpy.parser.node_index import IMPORT_TYPES, child_nodes, nodes_of_type, walk_subtree

# Words that suggest a name carries security-sensitive data. The conditions keep out ``author``, ``root_path`` and ``traversal_type``.
_SECURITY_WORD = re.compile(
    r"password|passwd|secret|token|api_?key|credential|private_key|session|signature|digest|hmac|nonce"
    r"|auth(?!or(?!i[sz]))|(?<![a-z])salt|(?<![a-z])[ht]?otps?(?![a-z])"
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
# One module, class or function with its own nodes and the imports visible in its body.
Imports = dict[str, str] | ChainMap[str, str]
_Scope = tuple[ast.AST, list[ast.AST], Imports]
_SCOPES_ATTR = "_gruffpy_scopes"


def call_target_name(call: ast.Call) -> str | None:
    """Return the spelling of a name-based call target without resolving runtime bindings.

    Args:
        call: Call expression to inspect.

    Returns:
        A bare name or a dotted attribute chain rooted in a name, or None for other callee expressions.
    """
    return dotted_name(call.func)


def dotted_name(node: ast.AST) -> str | None:
    """Resolve a syntactic chain of names and attributes to dotted text.

    Args:
        node: Expression whose names and attribute receivers are inspected without resolving bindings.

    Returns:
        Bare name or dotted attribute chain. None when the expression or any attribute receiver has an unsupported shape.
    """
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = dotted_name(node.value)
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


_BINDING_CLASSES: frozenset[type[ast.AST]] = frozenset(
    {
        ast.Name,
        ast.arg,
        ast.alias,
        ast.ExceptHandler,
        ast.MatchAs,
        ast.MatchStar,
        ast.MatchMapping,
        ast.FunctionDef,
        ast.AsyncFunctionDef,
        ast.ClassDef,
    }
)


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
    if node.__class__ not in _BINDING_CLASSES:
        return None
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
    for node in nodes_of_type(tree, IMPORT_TYPES):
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
    """Decide whether an identifier contains a word for security-sensitive data, in snake_case or camelCase.

    Args:
        name: Identifier to inspect.

    Returns:
        True for names such as ``api_key``, ``sessionToken`` or ``otp``. False for ``author`` and ``rootpath``.
    """
    return _SECURITY_WORD.search(re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower()) is not None


def feeds_security_name(call: ast.Call) -> bool:
    """Check whether the nearest assignment or function around a call has a security-related name.

    Args:
        call: Call with parent links.

    Returns:
        True when a name or attribute the call is assigned to, or else its enclosing function, suggests security-sensitive data.
    """
    parent = getattr(call, "parent", None)
    while parent is not None:
        if isinstance(parent, ast.Assign | ast.AnnAssign):
            targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
            names = [target.id if isinstance(target, ast.Name) else target.attr for target in targets if isinstance(target, ast.Name | ast.Attribute)]
            return any(map(has_security_smell, names))
        if isinstance(parent, ast.FunctionDef | ast.AsyncFunctionDef):
            return has_security_smell(parent.name)
        parent = getattr(parent, "parent", None)
    return False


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
    for node in walk_subtree(handler):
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


def import_aliases(nodes: list[ast.AST], inherited: Imports | None = None) -> Imports:
    """Resolve imported names in one scope and inherit unshadowed names from its parent.

    Args:
        nodes: Nodes of just this module, class or function body, including function arguments.
        inherited: Unambiguous imports visible in the enclosing lexical scope.

    Returns:
        Imported paths for names with one known target and no competing binding. An empty path marks an outer import that this scope hides.
    """
    aliases: dict[str, str] = {}
    blocked = {_bound_name(node) for node in nodes if not isinstance(node, ast.alias)}
    for statement in nodes:
        if not isinstance(statement, ast.Import | ast.ImportFrom):
            continue
        for alias in statement.names:
            if alias.name == "*":
                # It rarely exports the name of another import, so the other imports keep their meaning.
                continue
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
    if not inherited:
        return {name: target for name, target in aliases.items() if name not in blocked}
    # Copying every outer import into every function would exhaust memory in a file with thousands of both. So a scope keeps only
    # what it adds, and an empty path for each outer import it hides.
    own = {name: target for name, target in aliases.items() if name not in blocked}
    own.update({name: "" for name in blocked if name is not None and (name in aliases or inherited.get(name))})
    outer = inherited.maps if isinstance(inherited, ChainMap) else [inherited]
    return ChainMap(own, *outer) if own else inherited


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
    return qualified_name(call.func, aliases)


def qualified_name(node: ast.AST, aliases: Mapping[str, str]) -> str | None:
    """Spell a name or attribute chain with its first name replaced by the dotted path an import bound it to.

    Args:
        node: Expression to spell, such as a constant or class a library exports.
        aliases: Imported names, as import_aliases returns them.

    Returns:
        The qualified spelling, or None when the expression is not a name or attribute chain or its first name was not imported.
    """
    target = dotted_name(node)
    if target is None:
        return None
    root, _, rest = target.partition(".")
    path = aliases.get(root)
    if not path:
        return None
    return f"{path}.{rest}" if rest else path


def nodes_with_hidden_names(tree: ast.Module) -> Iterator[tuple[ast.AST, set[str]]]:
    """Walk a file together with the module names that each function or class hides behind a parameter or name of its own.

    Args:
        tree: Parsed file.

    Yields:
        Every node with the names its scope binds. The module's own nodes come with an empty set.
    """
    for scope, nodes, _ in scopes_with_imports(tree):
        hidden = set() if scope is tree else scope_bound_names(nodes)
        for node in nodes:
            yield node, hidden


def calls_to(targets: frozenset[str], nodes: list[ast.AST], aliases: Mapping[str, str]) -> Iterator[tuple[ast.Call, str]]:
    """Find the calls to known library functions in one scope, whatever name an import gave them.

    ``run(...)`` after ``from subprocess import run`` is a call to ``subprocess.run``. The written name counts too, because a drop-in module
    such as ``from gevent import subprocess`` behaves like the one it replaces.

    Args:
        targets: Dotted names to look for, such as ``subprocess.run``.
        nodes: Nodes of one scope, as scopes_with_imports yields them.
        aliases: Imports visible in that scope.

    Yields:
        Each matching call with its dotted name from targets.
    """
    for node in nodes:
        if isinstance(node, ast.Call):
            for name in (qualified_call_name(node, aliases), call_target_name(node)):
                if name in targets:
                    yield node, name
                    break


def scopes_with_imports(tree: ast.AST) -> tuple[_Scope, ...]:
    """Read each module, class and function with the imports visible in its body.

    A module keeps the result, because many rules ask for it. Callers must not change what they receive.

    Args:
        tree: Parsed module with parent links.

    Returns:
        Each scope with its own nodes and its resolved imports, in AST walk order.
    """
    known: tuple[_Scope, ...] | None = getattr(tree, _SCOPES_ATTR, None)
    if known is None:
        known = tuple(_read_scopes(tree))
        setattr(tree, _SCOPES_ATTR, known)
    return known


def _read_scopes(tree: ast.AST) -> Iterator[_Scope]:
    """Walk a module once for its scopes.

    Args:
        tree: Parsed module with parent links.

    Yields:
        The scope, its own nodes and its resolved imports in AST walk order.
    """
    aliases_by_scope: dict[ast.AST, Imports] = {}
    for scope in nodes_of_type(tree, _SCOPE_ROOTS):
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
    pending = list(child_nodes(scope))[::-1]
    while pending:
        node = pending.pop()
        found.append(node)
        if not isinstance(node, _SCOPE_ROOTS):
            pending.extend(child_nodes(node)[::-1])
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


def _writes_repr(value: ast.expr) -> bool:
    """Tell whether formatting puts quotes of Python's own around a value, as ``f"{name!r}"``, ``"{!r}".format(name)`` and ``"%r" % name`` do.

    Args:
        value: Expression to read.

    Returns:
        True for the ``r`` and ``a`` conversions in an f-string part or in a template written beside its values.
    """
    match value:
        case ast.FormattedValue(conversion=conversion):
            return conversion in (ord("r"), ord("a"))
        case ast.Call(func=ast.Attribute(value=ast.Constant(value=str(template)), attr="format")):
            return re.search(r"\{[^{}]*![ra]", template) is not None
        case ast.BinOp(left=ast.Constant(value=str(template)), op=ast.Mod()):
            return re.search(r"%(?:\(\w+\))?[-+#0-9.]*[ra]", template) is not None
    return False


def is_written_out(value: ast.expr, literal_names: Set[str], safe_calls: Set[ast.Call] = frozenset()) -> bool:
    """Decide whether every part of a value is a literal in the source, so nothing outside the program can change it.

    Args:
        value: Expression to read, such as a shell command.
        literal_names: Names that only hold literals, as literal_names and module_constants return them.
        safe_calls: Calls whose result counts as a literal, such as ``shlex.quote(name)``.

    Returns:
        True for literals, and for conditionals, concatenations, f-strings, lists, tuples and string formatting built only from them.
        False for anything else, and for a ``!r`` in code with safe calls, because the quotes it adds undo the quoting of ``shlex.quote``.
    """
    if safe_calls and _writes_repr(value):
        return False
    match value:
        case ast.Constant():
            return True
        case ast.Name(id=name):
            return name in literal_names
        case ast.IfExp(body=first, orelse=second) | ast.BinOp(left=first, right=second):
            parts = [first, second]
        case ast.List(elts=parts) | ast.Tuple(elts=parts) | ast.JoinedStr(values=parts):
            pass
        case ast.FormattedValue(value=part, format_spec=ast.JoinedStr() as width):
            parts = [part, width]
        case ast.FormattedValue(value=part) | ast.Starred(value=part) | ast.GeneratorExp(elt=part) | ast.ListComp(elt=part):
            parts = [part]
        case ast.Call(func=ast.Attribute(value=template, attr="format" | "join"), args=args, keywords=keywords) if value not in safe_calls:
            parts = [template, *args, *(keyword.value for keyword in keywords)]
        case _:
            return value in safe_calls
    return all(is_written_out(part, literal_names, safe_calls) for part in parts)


def literal_names(nodes: list[ast.AST], constants: frozenset[str] = frozenset(), safe_calls: Set[ast.Call] = frozenset()) -> frozenset[str]:
    """Find the names in one scope that only ever hold literals, as in ``command = "clear"`` or ``for name in ("npx", "npm")``.

    A name assigned a list is left out, because code can append to the list later.

    Args:
        nodes: Nodes of one scope, as scope_nodes lists them.
        constants: Names from the enclosing module that hold literals.
        safe_calls: Calls whose result counts as a literal, as in is_written_out.

    Returns:
        The scope's own literal names together with constants.
    """
    values = scope_assignments(nodes)
    for node in nodes:
        if isinstance(node, ast.For) and isinstance(node.target, ast.Name) and isinstance(node.iter, ast.List | ast.Tuple):
            values.setdefault(node.target.id, []).append(ast.Tuple(elts=node.iter.elts, ctx=ast.Load()))
    known = set(constants) | (values.keys() - names_bound_without_value(nodes, values))
    used_by: dict[str, list[str]] = {}
    for name in known & values.keys():
        for part in (part for value in values[name] for part in walk_subtree(value) if isinstance(part, ast.Name)):
            used_by.setdefault(part.id, []).append(name)
    # Look at every name once, and again when a name it is built from turns out to hold something else.
    pending = list(known & values.keys())
    while pending:
        name = pending.pop()
        if name in known and any(isinstance(value, ast.List) or not is_written_out(value, known, safe_calls) for value in values[name]):
            known.remove(name)
            pending.extend(used_by.get(name, ()))
    return frozenset(known)


def module_constants(tree: ast.AST) -> frozenset[str]:
    """Find the module-level names that hold literals and that nothing else in the file rebinds.

    Args:
        tree: Parsed module.

    Returns:
        Names a function in the module can rely on. A name that any function also binds is left out, even when it is a separate local name.
    """
    bindings = Counter(_bound_name(node) for node in nodes_of_type(tree, tuple(_BINDING_CLASSES)))
    return frozenset(name for name in literal_names(scope_nodes(tree)) if bindings[name] == 1)
