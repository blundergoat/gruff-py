"""Share the checks that decide which documentation a Python declaration needs.

The documentation rules use these helpers to select callables, read signatures and recognize property methods and test files.
The missing-docstring and missing-Raises checks share one analysis of which explicit raises may reach the caller.
"""

import ast
import builtins
from collections.abc import Sequence

from gruffpy.parser.node_index import child_nodes, nodes_of_type, walk_subtree
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.security._security_node_helper import scope_bound_names, scope_nodes
from gruffpy.rule.size._lines import parent_chain

EVERY_CALLABLE_OPTION = "everyCallable"
"""Rule option that widens a docs rule to every callable; each rule's ``default_options`` sets its own default."""
_RAISE_CACHE_ATTR = "_gruffpy_has_raise_in_body"
_BODY_CACHE_ATTR = "_gruffpy_own_body"
_RAISING_CACHE_ATTR = "_gruffpy_raising_functions"
_SCOPE_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
_BINDINGS_CACHE_ATTR = "_gruffpy_exception_bindings"


def every_callable_enabled(context: RuleContext, definition: RuleDefinition) -> bool:
    """Return whether a docs rule's everyCallable option is on for this run.

    Args:
        context: Rule execution context carrying the resolved rule settings.
        definition: Definition of the rule that reads the option.

    Returns:
        True when the resolved settings turn the option on, from the rule's default or the project configuration.
    """
    return bool(context.settings_for(definition).options.get(EVERY_CALLABLE_OPTION, False))


def is_in_documentation_scope(name: str, *, every_callable: bool) -> bool:
    """Return whether a callable's name puts it in a docs rule's scope.

    Dunder hooks stay out of scope. Underscore-private names come into scope
    only when the rule's ``everyCallable`` option is on.

    Args:
        name: Identifier of the function or method.
        every_callable: Whether the rule's ``everyCallable`` option is on.

    Returns:
        True when the rule should inspect the callable.
    """
    if is_dunder(name):
        return False
    return every_callable or not name.startswith("_")


def own_body_nodes(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> Sequence[ast.AST]:
    """Yield every node in a function's own body, without entering nested scopes.

    A nested function, lambda or class owns its own ``return`` and ``yield``, so
    the walk stops at them.

    Args:
        fn: Function node whose body should be walked.

    Returns:
        Each node that belongs to the function's own scope.
    """
    # Five documentation rules ask for the same list, so the function node keeps it.
    known: list[ast.AST] | None = getattr(fn, _BODY_CACHE_ATTR, None)
    if known is None:
        known = []
        stack: list[ast.AST] = list(fn.body)
        while stack:
            node = stack.pop()
            if isinstance(node, _SCOPE_NODES):
                continue
            known.append(node)
            stack.extend(child_nodes(node))
        setattr(fn, _BODY_CACHE_ATTR, known)
    return known


def is_generator(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Return whether a function yields from its own body.

    Args:
        fn: Function node to inspect.

    Returns:
        True when the function's own scope contains ``yield`` or ``yield from``.
    """
    return any(isinstance(node, ast.Yield | ast.YieldFrom) for node in own_body_nodes(fn))


def returns_value(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Return whether a function's own body returns or yields a value.

    A bare ``return`` and ``return None`` are not values.

    Args:
        fn: Function node to inspect.

    Returns:
        True when the function returns a value or is a generator.
    """
    for node in own_body_nodes(fn):
        if isinstance(node, ast.Yield | ast.YieldFrom):
            return True
        if isinstance(node, ast.Return) and node.value is not None and not _is_none_constant(node.value):
            return True
    return False


def never_returns(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Recognize a function that can only end by raising or exiting.

    Args:
        fn: Function node whose return annotation and own body are inspected.

    Returns:
        True for a ``NoReturn`` or ``Never`` annotation, bare, qualified or quoted.
        True also for an unannotated body that ends in ``raise`` and has no ``return`` or ``yield``.
    """
    annotation = fn.returns
    if annotation is None:
        return isinstance(fn.body[-1], ast.Raise) and not any(isinstance(node, ast.Return | ast.Yield | ast.YieldFrom) for node in own_body_nodes(fn))
    if isinstance(annotation, ast.Constant):
        return annotation.value in {"NoReturn", "Never"}
    if isinstance(annotation, ast.Attribute):
        return annotation.attr in {"NoReturn", "Never"}
    return isinstance(annotation, ast.Name) and annotation.id in {"NoReturn", "Never"}


def quoted_names(names: list[str]) -> str:
    """Return names as a quoted English list, such as 'x', 'y' and 'z'.

    Args:
        names: Identifiers to list, in order; at least one.

    Returns:
        A single quoted name, or multiple quoted names with a final "and" and commas between earlier names.
    """
    quoted = [repr(name) for name in names]
    if len(quoted) == 1:
        return quoted[0]
    return f"{', '.join(quoted[:-1])} and {quoted[-1]}"


def _is_none_constant(node: ast.AST) -> bool:
    """Return whether an expression is the literal None.

    Args:
        node: Expression to test; returns_value passes the value of a return statement here.

    Returns:
        True only when the node is an ast.Constant whose value is None; False for every other node.
    """
    return isinstance(node, ast.Constant) and node.value is None


def is_dunder(name: str) -> bool:
    """Recognize names that the documentation rules treat as double-underscore hooks.

    Args:
        name: Identifier whose spelling determines whether the documentation rules treat it as a hook.

    Returns:
        True when the name has at least four characters and starts and ends with two underscores.
    """
    return name.startswith("__") and name.endswith("__") and len(name) >= 4


def is_public(name: str) -> bool:
    """Return whether a name should be treated as public documentation surface.

    Names that start with an underscore, including dunder names, are outside the public documentation surface.

    Args:
        name: Identifier whose leading underscore marks it as outside the public documentation surface.

    Returns:
        True when the name is public and not a dunder hook.
    """
    if is_dunder(name):
        return False
    return not name.startswith("_")


def is_test_file(display_path: str) -> bool:
    """Return whether a display path points at a conventional Python test file.

    Args:
        display_path: Source path shown in findings, matched case-insensitively with either slash style.

    Returns:
        True when the path sits under a test, tests, or testing directory or uses a test_*.py or *_test.py filename.
    """
    *directories, name = display_path.replace("\\", "/").lower().split("/")
    # Any file under a test folder counts as test code, whatever its name.
    if any(directory in {"test", "tests", "testing"} for directory in directories):
        return True
    return (name.startswith("test_") or name.endswith("_test.py")) and name.endswith(".py")


def is_nested_in_function(node: ast.ClassDef) -> bool:
    """Return whether a class definition is nested inside any function or method.

    Args:
        node: Class definition whose attached parent chain is inspected.

    Returns:
        True when an enclosing FunctionDef or AsyncFunctionDef exists in the parent chain; False otherwise.
    """
    return any(isinstance(parent, ast.FunctionDef | ast.AsyncFunctionDef) for parent in parent_chain(node))


def is_property_setter_or_deleter(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Identify functions the documentation rules treat as property setters or deleters by their decorator spelling.

    The missing-function-docstring rule treats these accessors as covered by the property's getter documentation.

    Args:
        fn: Definition whose decorator spellings determine whether it counts as a setter or deleter.

    Returns:
        True when a decorator's extracted dotted name has setter or deleter as its final component. False otherwise.
    """
    for d in fn.decorator_list:
        name = _decorator_name(d)
        leaf = name.split(".")[-1] if "." in name else ""
        if leaf in {"setter", "deleter"}:
            return True
    return False


def signature_param_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    """Return the user-facing parameter names for a function.

    Excludes self or cls as the first positional parameter and includes positional-only, positional, keyword-only, variadic positional
    and variadic keyword names for docstring matching.

    Args:
        fn: Function node whose signature should be inspected.

    Returns:
        Parameter names that should appear in function documentation.
    """
    args = fn.args
    names: list[str] = []
    positional = list(args.posonlyargs) + list(args.args)
    if positional and positional[0].arg in {"self", "cls"}:
        positional = positional[1:]
    names.extend(a.arg for a in positional)
    names.extend(a.arg for a in args.kwonlyargs)
    if args.vararg is not None:
        names.append(args.vararg.arg)
    if args.kwarg is not None:
        names.append(args.kwarg.arg)
    return names


def annotated_doc_parameters(node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Find parameters documented in the signature, as in ``name: Annotated[str, Doc("Who to greet.")]``.

    Args:
        node: Function whose parameter annotations are read.

    Returns:
        Names whose annotation carries a ``Doc`` call with literal text; empty when none do.
    """
    arguments = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
    arguments += [argument for argument in (node.args.vararg, node.args.kwarg) if argument]
    return {argument.arg for argument in arguments if any(_is_doc_text(item) for item in _annotated_metadata(argument.annotation))}


def _annotated_metadata(annotation: ast.expr | None) -> list[ast.expr]:
    """List what follows the type inside ``Annotated[...]``.

    Args:
        annotation: Parameter annotation, or None when the parameter has none.

    Returns:
        Metadata expressions in source order; empty for any other annotation.
    """
    if not isinstance(annotation, ast.Subscript) or not isinstance(annotation.slice, ast.Tuple):
        return []
    return annotation.slice.elts[1:] if _decorator_name(annotation.value).split(".")[-1] == "Annotated" else []


def _is_doc_text(item: ast.expr) -> bool:
    """Recognise a ``Doc("...")`` call that holds non-blank literal text.

    Args:
        item: One metadata expression from an ``Annotated`` annotation.

    Returns:
        True when the call documents the parameter.
    """
    if not isinstance(item, ast.Call) or _decorator_name(item).split(".")[-1] != "Doc" or not item.args:
        return False
    text = item.args[0]
    return isinstance(text, ast.Constant) and isinstance(text.value, str) and bool(text.value.strip())


def has_none_only_return(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Return whether a function's return annotation is exactly None.

    With everyCallable enabled, the rule asks documented procedures to say they return None. Turning it off skips procedures.

    Args:
        fn: Function node whose return annotation should be inspected.

    Returns:
        True for an explicit None annotation; False when the annotation is absent or different.
    """
    annotation = fn.returns
    # Without an annotation the caller must inspect the body to distinguish a procedure from a value-returning function.
    if annotation is None:
        return False
    # Quoting None in a forward annotation leaves the documentation requirement unchanged.
    if isinstance(annotation, ast.Constant) and (annotation.value is None or annotation.value == "None"):
        return True
    return isinstance(annotation, ast.Name) and annotation.id == "None"


def has_return_annotation(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Return whether a function declares any return annotation.

    Args:
        fn: Function node whose signature should be inspected.

    Returns:
        True when the function has a return annotation.
    """
    return fn.returns is not None


def has_raise_in_body(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Check whether an explicit raise can reach the caller.

    The missing-docstring and missing-Raises checks share the answer so their advice agrees and they walk the body only once.

    Args:
        fn: Function node whose body should be inspected; later changes to its body do not refresh the stored answer.

    Returns:
        True for an escaping raise or an uncertain match.
        False when every explicit raise is handled locally, when there are none, or when the method only leaves its work to subclasses.
    """
    cached = getattr(fn, _RAISE_CACHE_ATTR, None)
    if isinstance(cached, bool):
        return cached
    raises = not is_left_to_subclasses(fn) and _own_scope_raises(fn)
    setattr(fn, _RAISE_CACHE_ATTR, raises)
    return raises


def is_left_to_subclasses(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Recognize a method that only raises ``NotImplementedError``, because callers use the subclass method that replaces it.

    Args:
        fn: Function node with parent links attached.

    Returns:
        True when that ``raise`` is the whole body after any docstring. False for a plain function, which no subclass can replace.
    """
    if not isinstance(getattr(fn, "parent", None), ast.ClassDef):
        return False
    statements = fn.body if ast.get_docstring(fn) is None else fn.body[1:]
    if len(statements) != 1 or not isinstance(statements[0], ast.Raise) or statements[0].exc is None:
        return False
    return _decorator_name(statements[0].exc) == "NotImplementedError"


def _holds_raise(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Tell whether any raise statement sits below a function, so a function without one is never walked.

    Args:
        fn: Function node with parent links.

    Returns:
        True when the function or anything nested in it holds a raise statement, or when the function has no parsed module above it.
    """
    root: ast.AST = fn
    while (parent := getattr(root, "parent", None)) is not None:
        root = parent
    if not isinstance(root, ast.Module):
        return True
    raising: set[ast.AST] | None = getattr(root, _RAISING_CACHE_ATTR, None)
    if raising is None:
        raising = set()
        for statement in nodes_of_type(root, ast.Raise):
            above = getattr(statement, "parent", None)
            while above is not None and above not in raising:
                raising.add(above)
                above = getattr(above, "parent", None)
        setattr(root, _RAISING_CACHE_ATTR, raising)
    return fn in raising


def _own_scope_raises(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Track the handlers protecting each statement without recursing into deeply nested expressions.

    Args:
        fn: Function node whose body should be inspected.

    Returns:
        True at the first raise without a matching handler, including raises in class bodies executed during the call.
    """
    if not _holds_raise(fn):
        return False
    stack: list[tuple[ast.AST, tuple[ast.ExceptHandler, ...]]] = [(stmt, ()) for stmt in fn.body]
    while stack:
        node, handlers = stack.pop()
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
            continue
        if isinstance(node, ast.Raise):
            if not any(_handles_raise(handler.type, node.exc) for handler in handlers):
                return True
            continue
        if isinstance(node, ast.Try | ast.TryStar):
            # Only the try body is protected here. A rethrow or a failure in else or finally can still reach an outer handler.
            protected = (*node.handlers, *handlers)
            stack.extend((stmt, protected) for stmt in node.body)
            stack.extend((child, handlers) for child in (*node.handlers, *node.orelse, *node.finalbody))
            continue
        stack.extend((child, handlers) for child in child_nodes(node))
    return False


def _exception_binding(name: ast.Name) -> ast.AST | None:
    """Find the scope binding an exception name without executing the scanned module.

    Args:
        name: An exception reference in a raise or except clause.

    Returns:
        The nearest scope that binds the name or imports a wildcard. None leaves a built-in match possible.
        The check ignores statement order.
    """
    is_innermost_scope = True
    for scope in reversed(parent_chain(name)):
        # A class body sees its own namespace. Methods and nested classes skip enclosing class namespaces.
        if not isinstance(scope, ast.FunctionDef | ast.AsyncFunctionDef | ast.Module | ast.ClassDef):
            continue
        if isinstance(scope, ast.ClassDef) and not is_innermost_scope:
            continue
        is_innermost_scope = False
        bindings = getattr(scope, _BINDINGS_CACHE_ATTR, None)
        if bindings is None:
            nodes = scope_nodes(scope)
            if isinstance(scope, ast.ClassDef):
                # An annotation alone creates no class attribute. Comprehension targets belong to the comprehension.
                nonbinding_targets = {
                    target
                    for node in nodes
                    if isinstance(node, ast.comprehension) or (isinstance(node, ast.AnnAssign) and node.value is None)
                    for target in walk_subtree(node.target)
                }
                nodes = [node for node in nodes if node not in nonbinding_targets]
            bindings = scope_bound_names(nodes)
            setattr(scope, _BINDINGS_CACHE_ATTR, bindings)
        if name.id in bindings or "*" in bindings:
            return scope
    return None


def _handles_raise(handler: ast.expr | None, raised: ast.expr | None) -> bool:
    """Match explicit exception names and known built-in subclasses without importing the scanned module.

    Args:
        handler: Exception type or tuple in an except clause. None means a bare except.
        raised: Exception expression, or None for a rethrow.

    Returns:
        True for a catch-all, identical names that resolve to the same binding or a proven built-in match.
        If the match is uncertain, the caller still checks the function's Raises section.
    """
    if handler is None:
        return True
    if isinstance(handler, ast.Tuple):
        return any(_handles_raise(item, raised) for item in handler.elts)
    exception = raised.func if isinstance(raised, ast.Call) else raised
    if isinstance(handler, ast.Attribute):
        # Two libraries can both define InvalidStateError. Compare every attribute and the scope that binds the root name.
        while isinstance(handler, ast.Attribute) and isinstance(exception, ast.Attribute):
            if handler.attr != exception.attr:
                return False
            handler, exception = handler.value, exception.value
        return (
            isinstance(handler, ast.Name)
            and isinstance(exception, ast.Name)
            and handler.id == exception.id
            and _exception_binding(handler) is _exception_binding(exception)
        )
    if not isinstance(handler, ast.Name):
        return False
    binding = _exception_binding(handler)
    if isinstance(exception, ast.Name) and handler.id == exception.id:
        return binding is _exception_binding(exception)
    if binding is not None:
        return False
    if handler.id == "BaseException":
        return True

    if not isinstance(exception, ast.Name) or _exception_binding(exception) is not None:
        return False
    caught_type = vars(builtins).get(handler.id)
    raised_type = vars(builtins).get(exception.id)
    return (
        isinstance(caught_type, type)
        and issubclass(caught_type, BaseException)
        and isinstance(raised_type, type)
        and issubclass(raised_type, caught_type)
    )


def _decorator_name(decorator: ast.AST) -> str:
    """Return a dotted form of decorator, such as app.route for @app.route(...).

    Args:
        decorator: Decorator expression from a function's decorator list, or the callee or attribute base reached while recursing; a call is resolved
            through its callee and its arguments are ignored.

    Returns:
        The dotted name joined from Name and Attribute parts; an empty string when the expression, after unwrapping calls, is neither a Name nor an
        Attribute, and only the attribute name when an attribute's base resolves to an empty string.
    """
    if isinstance(decorator, ast.Call):
        return _decorator_name(decorator.func)
    if isinstance(decorator, ast.Name):
        return decorator.id
    if isinstance(decorator, ast.Attribute):
        prefix = _decorator_name(decorator.value)
        return f"{prefix}.{decorator.attr}" if prefix else decorator.attr
    return ""
