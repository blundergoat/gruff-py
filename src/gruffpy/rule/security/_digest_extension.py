"""Give the weak-crypto rule the calls in digest-extension loops that cannot enter their bodies.

When a complete MD5 digest already meets a fixed local length, the rule can skip findings in the loop body.
The initial hash and any loop else suite remain eligible for inspection.
"""

import ast

from gruffpy.parser.node_index import nodes_of_type, walk_nodes
from gruffpy.rule.security._security_node_helper import binds_name, call_target_name


def skipped_digest_calls(tree: ast.AST) -> set[ast.Call]:
    """Collect calls in loop bodies skipped by a known digest length.

    Args:
        tree: Parsed module with parent links.

    Returns:
        Calls in the body of a proven zero-iteration loop. Its else suite still runs.
    """
    loops = [loop for loop in nodes_of_type(tree, ast.While) if _digest_meets_bound(loop)]
    if not loops or not isinstance(tree, ast.Module) or not _uses_standard_hash_and_length(tree):
        return set()
    return {call for loop in loops for statement in loop.body for call in nodes_of_type(statement, ast.Call)}


def _uses_standard_hash_and_length(module: ast.Module) -> bool:
    """Check the module for an ordinary hashlib import and conflicting bindings.

    Args:
        module: Module containing a candidate digest-length loop.

    Returns:
        True for a direct import with no visible substitution of hashlib, MD5 or len.
    """
    imports = {
        alias for stmt in module.body if isinstance(stmt, ast.Import) for alias in stmt.names if alias.name == "hashlib" and alias.asname is None
    }
    if not imports:
        return False
    for node in walk_nodes(module):
        if node not in imports and (binds_name(node, "hashlib") or binds_name(node, "len")):
            return False
        # Explicit access to builtins or dotted patch targets can change the length check at runtime.
        if isinstance(node, ast.alias) and node.name == "builtins" or isinstance(node, ast.Name) and node.id == "__builtins__":
            return False
        if isinstance(node, ast.Constant) and node.value in ("hashlib.md5", "builtins.len"):
            return False
        if isinstance(node, ast.Attribute) and node.attr in {"md5", "len"} and isinstance(node.ctx, ast.Store | ast.Del):
            return False
        if isinstance(node, ast.Name) and node.id == "hashlib":
            # A reference to the module or its dictionary can let other code replace MD5.
            member = getattr(node, "parent", None)
            caller = getattr(member, "parent", None)
            if not isinstance(member, ast.Attribute) or not isinstance(caller, ast.Call) or caller.func is not member:
                return False
    return True


def _digest_meets_bound(loop: ast.While) -> bool:
    """Prove the first condition false from assignments in the loop's own suite.

    Args:
        loop: Candidate while statement.

    Returns:
        True when a local integer limit is already met by the preceding MD5 digest.
    """
    match loop.test:
        case ast.Compare(
            left=ast.Name(id=limit), ops=[ast.Gt()], comparators=[ast.Call(func=ast.Name(id="len"), args=[ast.Name(id=buffer)], keywords=[])]
        ):
            pass
        case _:
            return False
    parent = getattr(loop, "parent", None)
    if not isinstance(parent, ast.If | ast.FunctionDef | ast.AsyncFunctionDef):
        return False
    suite = parent.orelse if isinstance(parent, ast.If) and loop in parent.orelse else parent.body
    position = suite.index(loop)
    if position == 0 or not _assigns_md5_digest(suite[position - 1], buffer):
        return False
    for statement in reversed(suite[: position - 1]):
        match statement:
            case ast.Assign(targets=[ast.Name(id=name) as binding], value=ast.Constant(value=int(size))) if name == limit:
                return size <= 16 and _has_fixed_local_bound(parent, binding, buffer)
    return False


def _assigns_md5_digest(statement: ast.stmt, buffer: str) -> bool:
    """Recognize a direct assignment of the complete binary digest.

    Args:
        statement: Statement immediately before the loop in the same suite.
        buffer: Local name measured by the loop guard.

    Returns:
        True when the assigned buffer is the result of hashlib.md5(...).digest().
    """
    match statement:
        case ast.Assign(
            targets=[ast.Name(id=name)], value=ast.Call(func=ast.Attribute(value=ast.Call() as constructor, attr="digest"), args=[], keywords=[])
        ):
            return name == buffer and call_target_name(constructor) == "hashlib.md5"
        case _:
            return False


def _has_fixed_local_bound(parent: ast.AST | None, binding: ast.Name, buffer: str) -> bool:
    """Require one binding for the limit and local storage for both guard operands.

    Args:
        parent: Suite owner of the loop.
        binding: The assignment target that supplied the integer limit.
        buffer: Name of the freshly assigned digest.

    Returns:
        True if the function owns both names and no other statement can bind the limit.
    """
    while isinstance(parent, ast.If):
        parent = getattr(parent, "parent", None)
    if (
        not isinstance(parent, ast.FunctionDef | ast.AsyncFunctionDef)
        or parent.decorator_list
        or not isinstance(getattr(parent, "parent", None), ast.Module)
    ):
        return False
    for node in walk_nodes(parent):
        if isinstance(node, ast.Global | ast.Nonlocal) and (binding.id in node.names or buffer in node.names):
            return False
        if node is not binding and binds_name(node, binding.id):
            return False
    return True
