"""Share code-line counts among rules that measure the size of a file or declaration.

Blank lines, comments, PEP 257 docstrings and decorators stay out of the counts used by ADR-002 and the family contract.
A reviewer can compare code size without documentation or formatting padding raising the count.

- File, class and function size count physical lines that carry code or data.
- Budget-limited file scans use token-based counts because the AST is unavailable.
"""

import ast
import bisect
import io
import tokenize
from collections.abc import Iterator

from gruffpy.parser.node_index import walk_nodes

LineCountableNode = ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda

# Cache code lines on the parsed tree so rules that measure the same file can share them.
_CODE_LINES_ATTRIBUTE = "_gruff_code_lines"
_IGNORED_TOKEN_TYPES = frozenset(
    {
        tokenize.COMMENT,
        tokenize.DEDENT,
        tokenize.ENCODING,
        tokenize.ENDMARKER,
        tokenize.INDENT,
        tokenize.NEWLINE,
        tokenize.NL,
    }
)


def code_line_numbers(source: str, tree: ast.AST | None) -> frozenset[int]:
    """Return physical lines containing code or data.

    Comment and layout tokens do not count; an available AST also excludes docstrings and decorator lines.
    Tokenization failures keep nonblank lines except full-line comments, then remove any AST-known decorator lines.

    Args:
        source: Full source text of the analysed file.
        tree: AST for the same source, or None; an AST's _gruff_code_lines cache is reused or populated.

    Returns:
        One-based line numbers that hold code or data.
    """
    if tree is not None:
        cached = getattr(tree, _CODE_LINES_ATTRIBUTE, None)
        if isinstance(cached, frozenset):
            return cached
    lines = _token_code_lines(source, tree) - _decorator_lines(tree)
    if tree is not None:
        setattr(tree, _CODE_LINES_ATTRIBUTE, lines)
    return lines


def lines_for_size(node: LineCountableNode, code_lines: frozenset[int]) -> int:
    """Return how many code lines a node spans, from its def, class or lambda line to its end line.

    Decorators sit above that start line and decorator lines inside the span are not code lines, so neither counts.

    Args:
        node: Function, class, async function, or lambda node to measure.
        code_lines: The file's code lines, from code_line_numbers.

    Returns:
        Number of code lines in the node's span. A node with no end line counts as one line.
    """
    end = node.end_lineno
    if end is None:
        # A node with no end line still contributes one line to the size metric.
        return 1
    return sum(1 for line in range(node.lineno, end + 1) if line in code_lines)


def fallback_code_line_count(source: str) -> int:
    """Measure file size when the scan budget leaves the AST unavailable.
    Use token boundaries to keep docstrings and decorators out of the count while still counting multiline data.

    Args:
        source: Source text, possibly invalid or truncated.

    Returns:
        Number of lines carrying code tokens. Malformed input falls back to nonblank, non-comment lines.
    """
    lines: set[int] = set()
    may_start_docstring = True
    try:
        # Walk statements without building the AST that this scan's budget excluded.
        for statement in _token_statements(source):
            header_end = _declaration_colon(statement)
            # Keep the header line even for a short definition whose docstring starts on that same line.
            if header_end is not None:
                _add_token_lines(lines, statement[: header_end + 1])
                statement = statement[header_end + 1 :]
                # A header with no inline body moves the docstring check to the first statement below it.
                if not statement:
                    may_start_docstring = True
                    continue
                may_start_docstring = True
            # Decorators and opening docstrings are free. A later string expression can still be code or data.
            if statement[0].string != "@" and not (may_start_docstring and _is_string_statement(statement)):
                _add_token_lines(lines, statement)
            may_start_docstring = False
    except (SyntaxError, tokenize.TokenError):
        # An unfinished multiline literal can leave token boundaries unknown. Report the approximate size from readable lines.
        return len(_fallback_code_lines(source))
    return len(lines)


def _token_statements(source: str) -> Iterator[list[tokenize.TokenInfo]]:
    """Group Python tokens into statements for the budget-limited size check.
    A call or literal can span several lines. Separators inside expressions stay in the same statement.

    Args:
        source: Python text, with the same newlines used by the parser.

    Yields:
        Nonempty token lists without comments, layout, or statement separators.
    """
    statement: list[tokenize.TokenInfo] = []
    depth = 0
    # Read in source order to separate statements without retaining all the file's tokens.
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        # A separator at the outer level ends one statement, but a nested expression stays together.
        if token.type == tokenize.NEWLINE or token.exact_type == tokenize.SEMI and depth == 0:
            # Empty segments add no code lines to the report.
            if statement:
                yield statement
            statement = []
        # Skip indentation and comments so layout alone cannot raise the measured size.
        elif token.type not in _IGNORED_TOKEN_TYPES:
            statement.append(token)
            depth = _bracket_depth(depth, token)
    # Include any final statement still buffered when tokenization reaches the end.
    if statement:
        yield statement


def _declaration_colon(tokens: list[tokenize.TokenInfo]) -> int | None:
    """Find where a function or class header ends so its first body statement can be checked for a docstring.
    Colons inside parameters or other bracketed expressions do not end the header.

    Args:
        tokens: One statement, with an inline suite still present if it has one.

    Returns:
        The header colon index, or None for a different kind of statement.
    """
    introducer = 1 if tokens[0].string == "async" and len(tokens) > 1 else 0
    # Only class and function bodies can start another docstring after the module's own first statement.
    if tokens[introducer].string not in {"class", "def"}:
        return None
    depth = 0
    # Read the header through any type annotations or default values before treating a colon as the start of a body.
    for index, token in enumerate(tokens):
        # For example, the colon in `arg: str` must not make the rest of the signature look like a docstring.
        if token.exact_type == tokenize.COLON and depth == 0:
            return index
        depth = _bracket_depth(depth, token)
    return None


def _bracket_depth(depth: int, token: tokenize.TokenInfo) -> int:
    """Track whether the scanner is inside a bracketed expression.
    The line counter uses this to avoid splitting one multiline call or literal into unrelated statements.

    Args:
        depth: Number of open brackets.
        token: Next source token.

    Returns:
        Updated bracket depth.
    """
    return depth + int(token.string in {"(", "[", "{"}) - int(token.string in {")", "]", "}"})


def _is_string_statement(tokens: list[tokenize.TokenInfo]) -> bool:
    """Recognise a plain string expression that can serve as a docstring.
    A reviewer should see its lines excluded without also excluding strings assigned as data.

    Args:
        tokens: Tokens on the first statement of a module or declaration body.

    Returns:
        True for plain string literals, including parenthesized or implicitly concatenated literals.
    """
    values = [token for token in tokens if token.string not in {"(", ")"}]
    return bool(values) and all(token.type == tokenize.STRING and token.string.lstrip("rRuU").startswith(('"', "'")) for token in values)


def _add_token_lines(lines: set[int], tokens: list[tokenize.TokenInfo]) -> None:
    """Add the physical lines covered by the remaining code tokens to the size calculation.
    Multiline data counts on each occupied line, including lines that happen to begin with `#`.

    Args:
        lines: Accumulated physical code lines, updated in place.
        tokens: Code tokens whose line spans contribute to the count. An empty list leaves the measurement unchanged.

    Returns:
        None.
    """
    # Count each physical line once even when multiple tokens share it.
    for token in tokens:
        # A whitespace-only tokenizer error contributes no code or data to the size measure.
        if token.type != tokenize.ERRORTOKEN or not token.string.isspace():
            lines.update(range(token.start[0], token.end[0] + 1))


def _token_code_lines(source: str, tree: ast.AST | None) -> frozenset[int]:
    """Find the physical lines that affect a file or declaration's size.
    Count multiline data and exclude recognised docstrings and layout. The caller removes decorator lines.
    If tokenization fails, report the best available count from nonblank, non-comment lines.

    Args:
        source: Full source text of the analysed file.
        tree: Parsed AST for the same source, used only to locate docstrings; None means no docstring lines are left out.

    Returns:
        One-based line numbers that hold code or data, still including decorator lines.
    """
    docstring_spans = _docstring_source_spans(tree, source.split("\n"))
    docstring_starts = [start for start, _ in docstring_spans]
    try:
        tokens = tuple(tokenize.generate_tokens(io.StringIO(source).readline))
    except (IndentationError, SyntaxError, tokenize.TokenError):
        # Broken indentation or an unfinished expression can still yield an approximate count for the file-level rule.
        return _fallback_code_lines(source)
    lines: set[int] = set()
    # Inspect tokens instead of splitting text so a line inside a data string is measured as data.
    for token in tokens:
        # Layout and comments do not count against the user's size threshold.
        if token.type in _IGNORED_TOKEN_TYPES:
            continue
        # Whitespace stays free if the tokenizer emits it as a recovery token.
        if token.type == tokenize.ERRORTOKEN and token.string.isspace():
            continue
        # Documentation is free even when the first line shares a physical line with executable code.
        if _is_inside_docstring_span(token, docstring_spans, docstring_starts):
            continue
        lines.update(range(token.start[0], token.end[0] + 1))
    return frozenset(lines)


def _fallback_code_lines(source: str) -> frozenset[int]:
    """Pick out the nonblank lines that are not full-line # comments, without tokenizing or parsing the source.

    Docstrings are not recognised here, so their lines count.

    Args:
        source: Source text, possibly invalid or truncated.

    Returns:
        One-based numbers of the lines whose stripped text is not empty and does not start with #.
    """
    return frozenset(number for number, line in enumerate(source.splitlines(), start=1) if line.strip() and not line.strip().startswith("#"))


def _decorator_lines(tree: ast.AST | None) -> frozenset[int]:
    """Collect every line covered by a decorator on a function, async function or class anywhere in the file.

    Args:
        tree: Parsed AST of the file, or None for text files and parse failures, in which case no decorator lines are found.

    Returns:
        One-based line numbers from each decorator expression's first line to its last; empty when tree is None.
    """
    if tree is None:
        return frozenset()
    lines: set[int] = set()
    for node in walk_nodes(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            for decorator in node.decorator_list:
                lines.update(range(decorator.lineno, (decorator.end_lineno or decorator.lineno) + 1))
    return frozenset(lines)


def _docstring_source_spans(
    tree: ast.AST | None,
    source_lines: list[str],
) -> tuple[tuple[tuple[int, int], tuple[int, int]], ...]:
    """Collect token-compatible source spans for PEP 257 docstrings.

    Args:
        tree: Parsed AST, or None when the source did not parse.
        source_lines: Source without newline terminators, used to normalize byte columns.

    Returns:
        Start/end line and character-column pairs enclosing docstring expressions, sorted by start; empty when tree is None or no docstrings are
        found. The spans never overlap, because each one is a single string statement.
    """
    if tree is None:
        return ()
    spans: list[tuple[tuple[int, int], tuple[int, int]]] = []
    for node in walk_nodes(tree):
        if not isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        body = getattr(node, "body", [])
        if not body:
            continue
        first = body[0]
        is_docstring = isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str)
        if not is_docstring:
            continue
        end_line = first.end_lineno or first.lineno
        end_column = first.end_col_offset or first.col_offset
        spans.append(
            (
                (first.lineno, _character_column(source_lines, first.lineno, first.col_offset)),
                (end_line, _character_column(source_lines, end_line, end_column)),
            )
        )
    return tuple(sorted(spans))


def _character_column(source_lines: list[str], line_number: int, byte_column: int) -> int:
    """Convert an AST UTF-8 byte column to tokenize's character column.

    Args:
        source_lines: Source without newline terminators.
        line_number: One-based source line containing the offset.
        byte_column: Zero-based UTF-8 byte offset reported by the AST.

    Returns:
        Zero-based Unicode character offset on the same line.
    """
    line = source_lines[line_number - 1]
    return len(line.encode("utf-8")[:byte_column].decode("utf-8"))


def _is_inside_docstring_span(
    token: tokenize.TokenInfo,
    spans: tuple[tuple[tuple[int, int], tuple[int, int]], ...],
    starts: list[tuple[int, int]],
) -> bool:
    """Return whether a token belongs to a conventional docstring expression.

    Args:
        token: Token whose physical lines would otherwise count as source.
        spans: Parsed docstring boundaries in tokenize-compatible coordinates, sorted by start and never overlapping.
        starts: The start of each span, in the same order, for the binary search.

    Returns:
        True only when the complete token lies inside one docstring expression.
    """
    # Spans never overlap, so only the last span starting at or before the token can contain it.
    index = bisect.bisect_right(starts, token.start) - 1
    return index >= 0 and token.end <= spans[index][1]


def qualified_symbol(node: ast.AST, parents: list[ast.AST]) -> str:
    """Return the dotted symbol used by size-rule findings.

    Named ancestors precede the node name; a lambda adds a marker containing its source line.

    Args:
        node: AST node whose symbol should be rendered.
        parents: Parent AST chain from outermost to immediate parent.

    Returns:
        Dotted symbol name, lambda marker, or ``<module>`` fallback.
    """
    parts: list[str] = []
    for ancestor in parents:
        name = getattr(ancestor, "name", None)
        if isinstance(name, str):
            parts.append(name)
    own = getattr(node, "name", None)
    if isinstance(own, str):
        parts.append(own)
    elif isinstance(node, ast.Lambda):
        parts.append(f"<lambda:{node.lineno}>")
    return ".".join(parts) if parts else "<module>"


def owning_scope(node: ast.AST) -> ast.AST | None:
    """Find the function or class whose body holds a node, so a naming rule can report each name once per scope.

    Args:
        node: AST node with parent links attached by the parser.

    Returns:
        Nearest enclosing function or class; None for module-level code.
    """
    scopes = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    return next((ancestor for ancestor in reversed(parent_chain(node)) if isinstance(ancestor, scopes)), None)


def parent_chain(node: ast.AST) -> list[ast.AST]:
    """Return ancestors in outermost-to-immediate-parent order, excluding the supplied node.

    Parent links come from the parser's _attach_parents pass; a missing parent link ends the walk.

    Args:
        node: AST node whose ancestors should be returned.

    Returns:
        Ancestors including the module when linked; an empty list when node has no parent link.
    """
    chain: list[ast.AST] = []
    current = getattr(node, "parent", None)
    while current is not None:
        chain.append(current)
        current = getattr(current, "parent", None)
    chain.reverse()
    return chain
