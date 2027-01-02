"""Statements that control never reaches.

A statement is dead after ``return``, ``raise``, ``continue`` or ``break`` in the same block, and after an ``if``, ``try``
or ``match`` whose every path ends that way or a ``while True`` loop without ``break``. A ``with`` block never counts,
because its context manager may swallow an exception and carry on.
"""

import ast
from collections.abc import Callable, Iterator

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.node_index import child_nodes, nodes_of_type, walk_subtree
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.docs._helpers import own_body_nodes
from gruffpy.rule.rule import Rule
from gruffpy.rule.size._lines import parent_chain

_TERMINATORS = (ast.Return, ast.Raise, ast.Continue, ast.Break)
_SOURCE_NEEDLES: tuple[str, ...] = ("return", "raise", "continue", "break", "if", "while")
_FIRST_YIELD_ATTR = "_gruffpy_first_yield"
_BlockHandler = Callable[[ast.AST], Iterator[list[ast.stmt]]]


class UnreachableCodeRule(Rule):
    """Detect statements that no path through the preceding statement reaches."""

    ID = "waste.unreachable-code"

    def definition(self) -> RuleDefinition:
        """Describe the unreachable-code rule as a high-confidence dead-code warning.

        High confidence comes from structural terminators and literal ast.Constant conditions; dynamic condition expressions are not evaluated.

        Returns:
            Definition for the unreachable-code rule under the dead-code pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Unreachable code",
            pillar=Pillar.DEAD_CODE,
            tier=RuleTier.V01,
            default_severity=Severity.WARNING,
            confidence=Confidence.HIGH,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag the first unreachable statement of each supported block and of each dead literal-condition branch.

        Supported blocks exclude try-star statements; literal conditions are limited to ast.Constant nodes.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            Findings for detected unreachable statements; empty when the AST is absent, no candidate keyword occurs, or nothing qualifies.
        """
        if unit.tree is None or not any(needle in unit.source for needle in _SOURCE_NEEDLES):
            return []
        definition = self.definition()
        findings: list[Finding] = []
        for block in _iter_blocks(unit.tree):
            for terminator_idx, stmt in enumerate(block):
                if terminator_idx + 1 < len(block) and _never_continues(stmt):
                    if _holds_the_only_yield(block[terminator_idx + 1 :]):
                        break
                    next_stmt = block[terminator_idx + 1]
                    terminator = type(stmt).__name__.lower()
                    findings.append(
                        Finding(
                            rule_id=definition.id,
                            message=f"Statement on line {next_stmt.lineno} is unreachable: {_cause(stmt, terminator)}.",
                            file_path=unit.file.display_path,
                            line=next_stmt.lineno,
                            severity=definition.default_severity,
                            pillar=definition.pillar,
                            tier=definition.tier,
                            confidence=definition.confidence,
                            end_line=getattr(next_stmt, "end_lineno", None),
                            remediation=("Remove the unreachable code or move it before the terminator."),
                            secondary_pillars=definition.secondary_pillars,
                            metadata={
                                "terminator": terminator,
                                "terminatorLine": stmt.lineno,
                            },
                        ),
                    )
                    # Report only the first unreachable statement per block to
                    # avoid cascading noise.
                    break
        findings.extend(_literal_condition_findings(unit, definition))
        return findings


def _never_continues(stmt: ast.stmt) -> bool:
    """Decide whether control can never pass from a statement to the one after it.

    Args:
        stmt: Statement that another statement follows.

    Returns:
        True when the statement, or every path through it, ends its block. False whenever some path may carry on.
    """
    match stmt:
        case ast.Return() | ast.Raise() | ast.Continue() | ast.Break():
            return True
        case ast.If():
            # Follow an elif chain in a loop, because each elif nests one level deeper. Read each branch once, or nested ifs double the work.
            while _ends(stmt.body):
                if len(stmt.orelse) != 1 or not isinstance(stmt.orelse[0], ast.If):
                    return _ends(stmt.orelse)
                stmt = stmt.orelse[0]
            return False
        case ast.While(test=test, body=body):
            return _is_literal_truthy(test) is True and not _breaks_out(body)
        case ast.Try(body=body, handlers=handlers, orelse=orelse, finalbody=finalbody):
            return _ends(finalbody) or ((_ends(body) or _ends(orelse)) and all(_ends(handler.body) for handler in handlers))
        case ast.Match(cases=[*_, ast.match_case(pattern=ast.MatchAs(pattern=None), guard=None)] as cases):
            return all(_ends(case.body) for case in cases)
        case _:
            return False


def _ends(block: list[ast.stmt]) -> bool:
    """Decide whether control never reaches the end of a block.

    Args:
        block: Statements of one branch, empty when the branch is absent.

    Returns:
        True when one of the statements never continues.
    """
    return any(_never_continues(stmt) for stmt in block)


def _breaks_out(block: list[ast.stmt]) -> bool:
    """Look for a ``break`` that leaves the loop a block belongs to.

    Args:
        block: Body of the loop, or a block nested in it.

    Returns:
        True for a ``break`` at any depth, except inside a nested function, class or loop, where it belongs to that loop.
    """
    pending: list[ast.AST] = list(block)
    while pending:
        node = pending.pop()
        if isinstance(node, ast.Break):
            return True
        if isinstance(node, ast.For | ast.AsyncFor | ast.While):
            # A break in the inner loop's else suite leaves the outer loop.
            pending.extend(node.orelse)
        elif not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            pending.extend(child_nodes(node))
    return False


def _cause(stmt: ast.stmt, keyword: str) -> str:
    """Say why nothing after a statement runs.

    Args:
        stmt: Statement before the unreachable one.
        keyword: Python keyword that starts it.

    Returns:
        Clause that completes the finding's message.
    """
    if isinstance(stmt, _TERMINATORS):
        return f"preceded by `{keyword}` on line {stmt.lineno}"
    if isinstance(stmt, ast.While):
        return f"the endless `while` loop on line {stmt.lineno} has no `break`"
    return f"every path through the `{keyword}` on line {stmt.lineno} ends before it"


def _holds_the_only_yield(dead: list[ast.stmt]) -> bool:
    """Recognise the dead ``yield`` that turns a function into a generator, as in ``raise StreamConsumed()`` followed by ``yield b""``.

    Args:
        dead: Statements after the terminator in one block.

    Returns:
        True when these statements hold every ``yield`` of their function, so that removing them would change what a call returns.
    """
    dead_yields = {node for statement in dead for node in walk_subtree(statement) if isinstance(node, ast.Yield | ast.YieldFrom)}
    function = next((node for node in reversed(parent_chain(dead[0])) if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)), None)
    if not dead_yields or function is None:
        return False
    # Reading stops at the first ``yield`` elsewhere. The function keeps it, because each of its dead blocks asks again.
    first: ast.AST | None = getattr(function, _FIRST_YIELD_ATTR, None)
    if first is None:
        # The function itself stands for "no yield of its own".
        first = next((node for node in own_body_nodes(function) if isinstance(node, ast.Yield | ast.YieldFrom)), function)
        setattr(function, _FIRST_YIELD_ATTR, first)
    return first in dead_yields and all(node in dead_yields for node in own_body_nodes(function) if isinstance(node, ast.Yield | ast.YieldFrom))


def _iter_blocks(tree: ast.AST) -> Iterator[list[ast.stmt]]:
    """Iterate over the statement lists exposed by the supported block handlers.

    Dispatch uses each node's exact type. A node without an entry in _BLOCK_HANDLERS contributes no statement list.

    Args:
        tree: AST root whose nodes are visited to find registered statement-block containers.

    Returns:
        Lazy iterator over the existing statement lists, including empty lists, in AST walk and handler order; lists are not copied.
    """
    for node in nodes_of_type(tree, tuple(_BLOCK_HANDLERS)):
        handler = _BLOCK_HANDLERS.get(type(node))
        if handler is not None:
            yield from handler(node)


def _body_block(node: ast.AST) -> Iterator[list[ast.stmt]]:
    """Iterate over the body of a module, class or function.

    Args:
        node: Module, class, synchronous function or asynchronous function node whose body the caller will scan.

    Returns:
        Lazy iterator yielding the original body list once, even when it is empty.

    Raises:
        AssertionError: If iteration begins with a node outside the accepted module, class and function types.
    """
    assert isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Module)
    yield node.body


def _body_and_orelse_blocks(node: ast.AST) -> Iterator[list[ast.stmt]]:
    """Iterate over the body and alternate branch of a conditional or loop.

    Args:
        node: If, For, AsyncFor or While node whose body and orelse lists the caller will scan.

    Returns:
        Lazy iterator yielding the original body list and then the original orelse list, including empty lists.

    Raises:
        AssertionError: If iteration begins with a node other than If, For, AsyncFor or While.
    """
    assert isinstance(node, ast.If | ast.For | ast.AsyncFor | ast.While)
    yield node.body
    yield node.orelse


def _try_blocks(node: ast.AST) -> Iterator[list[ast.stmt]]:
    """Iterate over a try statement's body, handlers, else and finally blocks.

    Args:
        node: Try node whose statement lists the caller will scan; TryStar nodes are not accepted.

    Returns:
        Lazy iterator yielding the original body, each handler body in order, orelse and finalbody lists, including empty lists.

    Raises:
        AssertionError: If iteration begins with a node that is not an ast.Try.
    """
    assert isinstance(node, ast.Try)
    yield node.body
    for handler in node.handlers:
        yield handler.body
    yield node.orelse
    yield node.finalbody


def _with_blocks(node: ast.AST) -> Iterator[list[ast.stmt]]:
    """Iterate over a synchronous or asynchronous context-manager body.

    Args:
        node: With or AsyncWith node whose body the caller will scan.

    Returns:
        Lazy iterator yielding the original body list once, even when it is empty.

    Raises:
        AssertionError: If iteration begins with a node other than With or AsyncWith.
    """
    assert isinstance(node, ast.With | ast.AsyncWith)
    yield node.body


def _match_blocks(node: ast.AST) -> Iterator[list[ast.stmt]]:
    """Iterate over the statement body of each match case.

    Args:
        node: Match node whose cases supply the statement lists to scan.

    Returns:
        Lazy iterator yielding each case's original body list in case order, including any empty body lists.

    Raises:
        AssertionError: If iteration begins with a node that is not an ast.Match.
    """
    assert isinstance(node, ast.Match)
    for case in node.cases:
        yield case.body


def _literal_condition_findings(
    unit: AnalysisUnit,
    definition: RuleDefinition,
) -> list[Finding]:
    """Find the first statement of each nonempty branch made unreachable by an ast.Constant condition.

    False conditions select if and while bodies; true conditions select if else branches. Dynamic expressions are not evaluated.

    Args:
        unit: Parsed source with a non-None AST; its display path is attached to each finding.
        definition: Rule metadata to attach to each unreachable-branch finding.

    Returns:
        One finding at the first statement of each non-empty literal-false if or while body, or literal-true if alternate branch; empty when none is
        found.

    Raises:
        AssertionError: If the source unit has no parsed AST.
    """
    assert unit.tree is not None
    findings: list[Finding] = []
    for node in nodes_of_type(unit.tree, (ast.If, ast.While)):
        if isinstance(node, ast.If):
            truthiness = _is_literal_truthy(node.test)
            if truthiness is False and not _gives_meaning(node.body):
                findings.append(_literal_condition_finding(unit, definition, node.body[0], node, "literal-false-condition"))
            elif truthiness is True and node.orelse:
                findings.append(_literal_condition_finding(unit, definition, node.orelse[0], node, "literal-true-condition"))
        elif isinstance(node, ast.While) and _is_literal_truthy(node.test) is False and node.body:
            findings.append(_literal_condition_finding(unit, definition, node.body[0], node, "literal-false-condition"))
    return findings


def _gives_meaning(dead: list[ast.stmt]) -> bool:
    """Recognise an ``if False:`` body that matters although it never runs.

    Args:
        dead: Statements of the branch.

    Returns:
        True for imports that only a type checker reads, and for the ``yield`` that makes the function a generator.
    """
    return all(isinstance(stmt, ast.Import | ast.ImportFrom) for stmt in dead) or _holds_the_only_yield(dead)


def _is_literal_truthy(test: ast.expr) -> bool | None:
    """Return the truth value of test if it's a syntactic constant; else None.

    Args:
        test: Condition expression to classify; only an ast.Constant is evaluated for truthiness.

    Returns:
        The constant value's boolean truth value, or None when the expression is not an ast.Constant.
    """
    if not isinstance(test, ast.Constant):
        return None
    return bool(test.value)


def _literal_condition_finding(
    unit: AnalysisUnit,
    definition: RuleDefinition,
    stmt: ast.stmt,
    condition_node: ast.If | ast.While,
    cause: str,
) -> Finding:
    """Build a finding for the first statement in a branch rejected by a literal condition.

    Args:
        unit: Source unit supplying the finding display path.
        definition: Rule metadata supplying the finding identity, classification and confidence.
        stmt: First statement of the unreachable branch; its span locates the finding.
        condition_node: Enclosing If or While node; its type and line identify the condition in the message.
        cause: Caller-supplied reason code recorded in the finding metadata.

    Returns:
        Finding on the unreachable statement, with the reason code and condition line recorded in its metadata.
    """
    keyword = "if" if isinstance(condition_node, ast.If) else "while"
    return Finding(
        rule_id=definition.id,
        message=(f"Statement on line {stmt.lineno} is unreachable: the `{keyword}` on line {condition_node.lineno} has a literal condition."),
        file_path=unit.file.display_path,
        line=stmt.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=getattr(stmt, "end_lineno", None),
        remediation=("Remove the unreachable branch or replace the literal condition with the real check."),
        secondary_pillars=definition.secondary_pillars,
        metadata={
            "cause": cause,
            "causeLine": condition_node.lineno,
        },
    )


_BLOCK_HANDLERS: dict[type[ast.AST], _BlockHandler] = {
    ast.Module: _body_block,
    ast.FunctionDef: _body_block,
    ast.AsyncFunctionDef: _body_block,
    ast.ClassDef: _body_block,
    ast.If: _body_and_orelse_blocks,
    ast.For: _body_and_orelse_blocks,
    ast.AsyncFor: _body_and_orelse_blocks,
    ast.While: _body_and_orelse_blocks,
    ast.Try: _try_blocks,
    ast.With: _with_blocks,
    ast.AsyncWith: _with_blocks,
    ast.Match: _match_blocks,
}
