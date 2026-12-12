"""Share one traversal of a parsed module among whole-module AST checks.

The parser fills the index while attaching parent links. Views preserve ``ast.walk`` order so rule findings keep their order.
The index assumes the module's AST structure stays fixed after parsing.

Subtrees are walked afresh so callers see their current contents without attaching another index.
"""

import ast
from typing import TypeVar, cast

NodeT = TypeVar("NodeT", bound=ast.AST)
_INDEX_ATTR = "_gruffpy_node_index"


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
            cached = tuple(node for node in self.nodes if isinstance(node, node_types))
            self._views[node_types] = cached
        return cached


def _build_index(tree: ast.Module) -> _NodeIndex:
    """Walk a module once and store the index on it.

    Args:
        tree: Parsed module; later changes to its nodes do not refresh the stored index.

    Returns:
        The new index, also stored on ``tree``.
    """
    index = _NodeIndex(tuple(ast.walk(tree)))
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
    return tuple(ast.walk(tree))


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
    return tuple(node for node in ast.walk(tree) if isinstance(node, node_types))
