"""Share one traversal of a parsed module among whole-module AST checks.

The parser fills the index while attaching parent links. Views preserve ``ast.walk`` order so rule findings keep their order.
The index assumes the module's AST structure stays fixed after parsing.

Subtrees are walked afresh so callers see their current contents without attaching another index.
"""

import ast
from collections.abc import Sequence
from typing import TypeVar, cast

NodeT = TypeVar("NodeT", bound=ast.AST)
# Typed tuples preserve the union of the requested classes in each filtered view.
FUNCTION_TYPES: tuple[type[ast.FunctionDef | ast.AsyncFunctionDef], ...] = (ast.FunctionDef, ast.AsyncFunctionDef)
IMPORT_TYPES: tuple[type[ast.Import | ast.ImportFrom], ...] = (ast.Import, ast.ImportFrom)
DECLARATION_TYPES: tuple[type[ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef], ...] = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
CALLABLE_TYPES: tuple[type[ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda], ...] = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
SCOPE_TYPES: tuple[type[ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda], ...] = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.ClassDef,
    ast.Lambda,
)

_INDEX_ATTR = "_gruffpy_node_index"
# Fields that never hold a node, so a walk can skip them. TypeAlias.name is the one "name" that holds a node.
_PLAIN_FIELDS = frozenset(
    {"id", "attr", "asname", "module", "level", "type_comment", "conversion", "is_async", "simple", "tag", "lineno", "arg", "kind", "name"}
)


class _ChildFields(dict[type, tuple[str, ...]]):
    """For each node class, the fields that can hold child nodes, worked out the first time the class is seen."""

    def __missing__(self, node_class: type) -> tuple[str, ...]:
        """Cache the child fields of one node class.

        Args:
            node_class: Node type encountered during traversal.

        Returns:
            Child field names in the order used by ast.walk.
        """
        names: tuple[str, ...] = getattr(node_class, "_fields", ())
        if node_class is ast.Constant:
            names = ()
        elif node_class.__name__ != "TypeAlias":
            names = tuple(name for name in names if name not in _PLAIN_FIELDS)
        self[node_class] = names
        return names


_CHILD_FIELDS = _ChildFields()


def child_nodes(node: ast.AST) -> Sequence[ast.AST]:
    """Return the direct children of ``node`` in ``ast.iter_child_nodes`` order.

    Args:
        node: Any syntax-tree node.

    Returns:
        The children; empty for a leaf such as a constant.
    """
    fields = _CHILD_FIELDS[node.__class__]
    if not fields:
        return ()
    children: list[ast.AST] = []
    for name in fields:
        value = getattr(node, name, None)
        if value.__class__ is list:
            children.extend([item for item in value if isinstance(item, ast.AST)])
        elif isinstance(value, ast.AST):
            children.append(value)
    return children


def walk_subtree(node: ast.AST) -> list[ast.AST]:
    """Return ``node`` and all its descendants in ``ast.walk`` order.

    Args:
        node: Root of the subtree to walk.

    Returns:
        The nodes, breadth first.
    """
    nodes = [node]
    for current in nodes:
        if _CHILD_FIELDS[current.__class__]:
            nodes.extend(child_nodes(current))
    return nodes


def prepare_module(tree: ast.Module, depth_limit: int) -> bool:
    """Link each node to its parent and index the module in one walk.

    Args:
        tree: Freshly parsed module.
        depth_limit: Deepest level the rules can walk; the module counts as level 1.

    Returns:
        False when a node sits deeper than ``depth_limit``; the tree must then be dropped.
    """
    nodes: list[ast.AST] = []
    level: list[ast.AST] = [tree]
    depth = 1
    child_fields = _CHILD_FIELDS
    is_node = ast.AST
    while level:
        if depth > depth_limit:
            return False
        nodes += level
        deeper: list[ast.AST] = []
        add = deeper.append
        for node in level:
            for name in child_fields[node.__class__]:
                value = getattr(node, name, None)
                if value.__class__ is list:
                    for item in value:
                        if isinstance(item, is_node):
                            item.parent = node  # type: ignore[attr-defined]  # ast.AST has no declared parent attribute
                            add(item)
                elif isinstance(value, is_node):
                    value.parent = node  # type: ignore[attr-defined]  # ast.AST has no declared parent attribute
                    add(value)
        level = deeper
        depth += 1
    setattr(tree, _INDEX_ATTR, _NodeIndex(tuple(nodes)))
    return True


class _NodeIndex:
    """The nodes of one module in ``ast.walk`` order, with filtered views built on first request."""

    __slots__ = ("nodes", "_views")

    def __init__(self, nodes: tuple[ast.AST, ...]) -> None:
        """Keep the walked nodes and start with no filtered views.

        Args:
            nodes: Every node of the module, in ``ast.walk`` order.

        Returns:
            None; the index holds the tuple and an empty view table.
        """
        self.nodes = nodes
        self._views: dict[type[ast.AST] | tuple[type[ast.AST], ...], tuple[ast.AST, ...]] = {}

    def view(self, node_types: type[ast.AST] | tuple[type[ast.AST], ...]) -> tuple[ast.AST, ...]:
        """Return the nodes that are instances of ``node_types``, building the view once per key.

        Args:
            node_types: One node class or a tuple of them, matched with ``isinstance`` as a rule's own check would be.

        Returns:
            The matching nodes in walk order.
        """
        cached = self._views.get(node_types)
        if cached is None:
            # Filter the shared walk directly. Keeping a second table of positions duplicates it in the parent and every worker.
            cached = tuple(node for node in self.nodes if isinstance(node, node_types))
            self._views[node_types] = cached
        return cached


def release_worker_caches(tree: ast.AST | None) -> None:
    """Release file-rule caches after a forked worker has finished with a module.

    Args:
        tree: The worker's copy of the parsed module, absent for text and parser failures.

    Returns:
        None. The original traversal and parent links stay intact.
    """
    if not isinstance(tree, ast.Module):
        return
    index = getattr(tree, _INDEX_ATTR, None)
    if isinstance(index, _NodeIndex):
        index._views.clear()
    # These per-module collections hold references to entire scopes or sets of line numbers.
    for name in ("_gruffpy_scopes", "_gruffpy_test_scopes", "_gruffpy_raising_functions", "_gruff_code_lines"):
        vars(tree).pop(name, None)


def _build_index(tree: ast.Module) -> _NodeIndex:
    """Walk a module once and store the index on it.

    Args:
        tree: Parsed module; later changes to its nodes do not refresh the stored index.

    Returns:
        The new index, also stored on ``tree``.
    """
    index = _NodeIndex(tuple(walk_subtree(tree)))
    setattr(tree, _INDEX_ATTR, index)
    return index


def _index_for(tree: ast.Module) -> _NodeIndex:
    """Return the module's stored index, building it on first use.

    Args:
        tree: Parsed module.

    Returns:
        The index stored on ``tree``.
    """
    index = getattr(tree, _INDEX_ATTR, None)
    if isinstance(index, _NodeIndex):
        return index
    return _build_index(tree)


def walk_nodes(tree: ast.AST) -> tuple[ast.AST, ...]:
    """Return every node under ``tree`` in ``ast.walk`` order, from the module's index when ``tree`` is a module.

    Args:
        tree: Module to read from its index, or any other node to walk afresh.

    Returns:
        ``tree`` and all its descendants, in the order ``ast.walk`` yields them.
    """
    if isinstance(tree, ast.Module):
        return _index_for(tree).nodes
    return tuple(walk_subtree(tree))


def nodes_of_type(tree: ast.AST, node_types: type[NodeT] | tuple[type[NodeT], ...]) -> tuple[NodeT, ...]:
    """Return the nodes under ``tree`` that are instances of ``node_types``, in ``ast.walk`` order.

    Args:
        tree: Module to read from its index, or any other node to walk afresh.
        node_types: One node class or a tuple of them, matched with ``isinstance``.

    Returns:
        The matching nodes in walk order; a module serves repeated requests for the same key from one stored view.
    """
    if isinstance(tree, ast.Module):
        return cast(tuple[NodeT, ...], _index_for(tree).view(node_types))
    return tuple(node for node in walk_subtree(tree) if isinstance(node, node_types))
