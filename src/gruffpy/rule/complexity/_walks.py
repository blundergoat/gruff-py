"""Share AST traversal across the complexity rules.

`iter_functions` gives each function, async function and lambda its own turn in `ast.walk` order.
For a named function, `body_nodes` stops at nested definitions so their bodies do not inflate its cyclomatic score.
"""

import ast
from collections.abc import Iterator
from typing import cast

from gruffpy.parser.node_index import CALLABLE_TYPES, child_nodes, nodes_of_type, walk_subtree

FunctionLike = ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda


def iter_functions(tree: ast.AST) -> Iterator[FunctionLike]:
    """Yield function-like nodes in ast.walk order, from the module's node index when tree is a module.

    Args:
        tree: AST root to inspect; a module's index is built once and later AST changes do not refresh it.

    Yields:
        Function, async function and lambda nodes in ast.walk order.
    """
    yield from cast(tuple[FunctionLike, ...], nodes_of_type(tree, CALLABLE_TYPES))


def body_nodes(fn: FunctionLike) -> Iterator[ast.AST]:
    """Yield the function node first so callers can inspect its arguments or decorators.

    For a named function, stop at nested functions, classes and lambdas. For a lambda, walk the whole body expression.

    Args:
        fn: Function-like node whose body should be walked.

    Returns:
        Iterator over the function-like node followed by its body nodes within those boundaries.
    """
    if isinstance(fn, ast.Lambda):
        yield fn
        yield from walk_subtree(fn.body)
        return

    yield fn
    for child in fn.body:
        yield from _walk_skip_nested(child)


def _walk_skip_nested(node: ast.AST) -> Iterator[ast.AST]:
    """Walk a subtree depth-first, yielding a nested function, lambda, or class node but not its contents.

    The boundary check runs after the node is yielded, so a nested definition node is still produced, but none of its children are visited, including
    its decorators, default argument values, and body.

    Args:
        node: Root of the subtree to walk, typically one statement from a function body; it is always yielded first, even when it is itself a nested
            definition.

    Yields:
        Each AST node in depth-first pre-order, following ast.iter_child_nodes order below each node.
    """
    yield node
    if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda | ast.ClassDef):
        return
    for child in child_nodes(node):
        yield from _walk_skip_nested(child)


def is_wildcard_pattern(pattern: ast.pattern) -> bool:
    """Identify an unbound wildcard for cyclomatic counting; named catch-alls still count as decisions.

    Args:
        pattern: Pattern node from a match case.

    Returns:
        True only for MatchAs with both pattern and name unset; False for every other pattern.
    """
    return isinstance(pattern, ast.MatchAs) and pattern.pattern is None and pattern.name is None
