"""Tests for the node index that lets every rule read a module's single walk instead of walking it again.

- Both views of a module, all nodes and nodes of a type, match ``ast.walk`` exactly, including order.
- A parsed unit's index comes from the parser's own walk, and a subtree is walked afresh rather than cached.
"""

import ast
from pathlib import Path

import pytest

from gruffpy.parser import node_index
from gruffpy.parser.node_index import nodes_of_type, walk_nodes
from gruffpy.parser.python_parser import PythonFileParser
from gruffpy.source.source_file import SourceFile

# Nested scopes put nodes of one type at several depths, so walk order differs from source order.
_SOURCE = '''"""Module docstring."""

import os


class Outer:
    """Outer docstring."""

    def method(self, value: int = 1) -> int:
        inner = lambda item: [x for x in item if x]
        return inner(value)

    class Nested:
        def deep(self):
            return os.sep


async def later(*args, **kwargs):
    async with args[0] as handle:
        return {key: handle for key in kwargs}
'''


@pytest.mark.parametrize("node_type", [cls for cls in vars(ast).values() if isinstance(cls, type) and issubclass(cls, ast.AST)])
def test_every_node_type_matches_ast_walk(node_type: type[ast.AST]) -> None:
    """Exercise every field that can contain a child, including optional and newly added fields.

    Args:
        node_type: A node class exported by the running interpreter.

    Returns:
        None. Both traversals must visit the same objects in the same order.
    """
    # Bypass constructors so deprecated aliases and abstract classes can be inspected too.
    node = ast.AST.__new__(node_type)
    for field in node_type._fields:
        if not _scalar_field(node_type, field):
            setattr(node, field, ast.Pass())
    assert node_index.walk_subtree(node) == list(ast.walk(node))

    for field in node_type._fields:
        if _scalar_field(node_type, field):
            continue
        setattr(node, field, [ast.Pass(), None, ast.Pass()])
    assert node_index.walk_subtree(node) == list(ast.walk(node))


def _scalar_field(node_type: type[ast.AST], field: str) -> bool:
    """Identify scalar fields independently of the walker's lookup table.

    Args:
        node_type: Owner of the field.
        field: Attribute to inspect.

    Returns:
        True for known non-child fields on the supported interpreters.
    """
    field_types = getattr(node_type, "_field_types", {})
    if field in field_types:
        # Python 3.13 exposes each field's type, including optional nodes and lists.
        return field_types[field] in (int, str, int | None, str | None, list[str], object)
    if field == "name":
        return node_type.__name__ != "TypeAlias"
    if field == "value":
        return node_type in (ast.Constant, ast.MatchSingleton)
    return field in {
        "arg",
        "asname",
        "attr",
        "conversion",
        "id",
        "is_async",
        "kind",
        "kwd_attrs",
        "level",
        "lineno",
        "module",
        "rest",
        "simple",
        "tag",
        "type_comment",
    } or (field == "names" and node_type in (ast.Global, ast.Nonlocal))


def test_walk_nodes_returns_the_module_walk_in_ast_walk_order() -> None:
    """Return every module node in ``ast.walk`` order, and the same stored tuple on a second call.

    Returns:
        None. Asserts node identity and order against a fresh walk, and that the second call reuses the first result.
    """
    tree = ast.parse(_SOURCE)

    nodes = walk_nodes(tree)

    assert [id(node) for node in nodes] == [id(node) for node in ast.walk(tree)]
    assert walk_nodes(tree) is nodes


def test_nodes_of_type_matches_an_isinstance_filter_over_ast_walk() -> None:
    """Return the same nodes, in the same order, as an ``isinstance`` filter over ``ast.walk`` for leaf, tuple and abstract types.

    Returns:
        None. Asserts each view against a filtered fresh walk, including the abstract ``ast.expr`` and ``ast.stmt`` bases, and that a
        repeated query returns the stored view.
    """
    tree = ast.parse(_SOURCE)
    queries: list[type[ast.AST] | tuple[type[ast.AST], ...]] = [
        ast.Name,
        (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda),
        ast.expr,
        ast.stmt,
        ast.ClassDef,
    ]

    for query in queries:
        expected = [id(node) for node in ast.walk(tree) if isinstance(node, query)]
        assert [id(node) for node in nodes_of_type(tree, query)] == expected, query
        assert nodes_of_type(tree, query) is nodes_of_type(tree, query), query


def test_parsed_unit_index_matches_ast_walk(tmp_path: Path) -> None:
    """Give a parsed unit an index that matches ``ast.walk`` of its tree, built during the parser's parent pass.

    Args:
        tmp_path: Holds the module handed to the parser.

    Returns:
        None. Asserts the parser stored the index before any rule asked for it, and that it matches a fresh walk.
    """
    source_path = tmp_path / "sample.py"
    source_path.write_text(_SOURCE, encoding="utf-8")

    unit = PythonFileParser().parse(SourceFile(absolute_path=str(source_path), display_path="sample.py"))

    assert isinstance(unit.tree, ast.Module)
    assert hasattr(unit.tree, node_index._INDEX_ATTR)
    assert [id(node) for node in walk_nodes(unit.tree)] == [id(node) for node in ast.walk(unit.tree)]


def test_worker_releases_views_but_preserves_the_module_walk() -> None:
    """Check that worker cleanup drops derived data without changing traversal order or source nodes.

    Returns:
        None. The next lookup must rebuild an equivalent view from the same module walk.
    """
    tree = ast.parse(_SOURCE)
    nodes = walk_nodes(tree)
    functions = nodes_of_type(tree, ast.FunctionDef)
    vars(tree)["_gruff_code_lines"] = {1}

    node_index.release_worker_caches(tree)

    assert "_gruff_code_lines" not in vars(tree)
    assert walk_nodes(tree) is nodes
    rebuilt = nodes_of_type(tree, ast.FunctionDef)
    assert rebuilt == functions
    assert rebuilt is not functions


def test_a_subtree_is_walked_afresh_on_every_call() -> None:
    """Walk a function node afresh each time, so a statement added after the first call appears in the second.

    Returns:
        None. Asserts that the later walk sees the added statement and still matches ``ast.walk`` of the subtree.
    """
    tree = ast.parse(_SOURCE)
    function = next(node for node in ast.walk(tree) if isinstance(node, ast.AsyncFunctionDef))
    before = walk_nodes(function)
    added = ast.Pass()

    function.body.append(added)

    after = walk_nodes(function)
    assert added not in before
    assert added in after
    assert [id(node) for node in after] == [id(node) for node in ast.walk(function)]
