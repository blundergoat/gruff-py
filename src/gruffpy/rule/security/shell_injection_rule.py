"""``security.shell-injection`` - subprocess with ``shell=True`` or ``os.system`` on dynamic input.

Catches these calls when the command is not written out in the source:

- ``subprocess.run/call/check_call/check_output/Popen(..., shell=True)``
- ``subprocess.getoutput/getstatusoutput``, ``os.system``, ``os.popen`` and
  ``asyncio.create_subprocess_shell``, which always use a shell

A command counts as written out when every part is a literal, including a name that only ever holds literals, as in
``command = "cls" if windows else "clear"``. A part quoted with ``shlex.quote`` counts too, as the rule's own advice says.
Inside other quotes it does not, because the shell then reads its quotes as text.
"""

import ast
import re
import string
from collections.abc import Iterable, Mapping
from itertools import islice, product

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.node_index import walk_subtree
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.rule import Rule
from gruffpy.rule.security._security_node_helper import (
    call_keyword,
    calls_to,
    is_written_out,
    literal_names,
    module_constants,
    scope_assignments,
    scope_nodes,
    scopes_with_imports,
)

_SUBPROCESS_TARGETS: frozenset[str] = frozenset(
    {
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.Popen",
    }
)
_SHELL_TARGETS: frozenset[str] = frozenset(
    {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "asyncio.create_subprocess_shell"}
)
_QUOTING_TARGETS: frozenset[str] = frozenset({"shlex.quote", "shlex.join", "pipes.quote"})
_PERCENT_PLACEHOLDER = re.compile(r"(?<!%)%(?:\((\w+)\))?[^%a-zA-Z(]*[a-zA-Z]")
_QUOTE = re.compile(r"(?<!\\)['\"]")
# Names are followed to the text they hold. These limits keep names that are built from each other from multiplying the work.
_MAX_NAME_HOPS = 5
_MAX_SPELLINGS = 16
_COMMAND_KEYWORDS: tuple[str, ...] = ("args", "command", "cmd")
_SOURCE_NEEDLES: tuple[str, ...] = ("subprocess", "system", "popen")


class ShellInjectionRule(Rule):
    """Detect `subprocess.*(shell=True)` or `os.system`/`popen` calls receiving dynamic commands."""

    ID = "security.shell-injection"

    def definition(self) -> RuleDefinition:
        """Describe the shell-injection rule as a high-confidence ERROR.

        Nonliteral commands at supported subprocess or os shell-call shapes can allow shell injection.

        Returns:
            Definition for the shell-injection rule under the security pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Shell injection",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.ERROR,
            confidence=Confidence.HIGH,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag shell calls whose command holds something the source does not write out.

        Subprocess calls require literal shell=True; the other supported calls always use a shell.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            One finding per matched call, or an empty list when parsing is unavailable or none match.
        """
        if unit.tree is None or not any(needle in unit.source for needle in _SOURCE_NEEDLES):
            return []
        definition = self.definition()
        constants = module_constants(unit.tree)
        fixed_text = {name: values for name, values in _values_by_name(scope_nodes(unit.tree)).items() if name in constants}
        findings: list[Finding] = []
        for _, nodes, aliases in scopes_with_imports(unit.tree):
            calls = [(call, target, _shell_command(call, target)) for call, target in calls_to(_SUBPROCESS_TARGETS | _SHELL_TARGETS, nodes, aliases)]
            if not calls:
                continue
            assigned = _values_by_name(nodes)
            named = fixed_text | assigned
            # Only text that a shell gets matters. ``print(f"Can't open {part}")`` says nothing about ``part`` in a command.
            command_parts = {part for _, _, command in calls if command for part in walk_subtree(command) if isinstance(part, ast.expr)}
            command_parts |= _values_given_to(command_parts, named)
            try:
                inside_quotes = _values_after_open_quote([node for node in nodes if node in command_parts], named)
            except RecursionError:
                # Quotes nested too deeply to follow can be anywhere, so no quoting in these commands counts.
                inside_quotes = command_parts
            inside_quotes |= _values_given_to(inside_quotes, assigned)
            quoted = {quoting for quoting, _ in calls_to(_QUOTING_TARGETS, nodes, aliases)} - inside_quotes
            known = literal_names(nodes, constants, quoted)
            for call, target, command in calls:
                if command is None or is_written_out(command, known, quoted):
                    continue
                label = f"{target}(..., shell=True)" if target in _SUBPROCESS_TARGETS else f"{target}(...)"
                findings.append(
                    Finding(
                        rule_id=definition.id,
                        message=f"`{label}` runs a non-literal command through a shell.",
                        file_path=unit.file.display_path,
                        line=call.lineno,
                        severity=definition.default_severity,
                        pillar=definition.pillar,
                        tier=definition.tier,
                        confidence=definition.confidence,
                        end_line=call.end_lineno,
                        remediation=("Pass argv as a list with ``shell=False`` (the default), or use ``shlex.quote`` if a shell really is required."),
                        secondary_pillars=definition.secondary_pillars,
                        metadata={"target": target},
                    ),
                )
        return findings


def _values_by_name(nodes: list[ast.AST]) -> dict[str, list[ast.expr]]:
    """Collect the values that the names of one scope can hold.

    Args:
        nodes: Nodes of one scope.

    Returns:
        Each name with the values assigned to it and, for the name of a loop over a written list, the parts of that list.
    """
    values = scope_assignments(nodes)
    for node in nodes:
        match node:
            case ast.For(target=ast.Name(id=name), iter=ast.List(elts=parts) | ast.Tuple(elts=parts)):
                values.setdefault(name, []).extend(parts)
    return values


def _values_after_open_quote(nodes: list[ast.AST], named: Mapping[str, list[ast.expr]]) -> set[ast.expr]:
    """Find the values that text puts inside quotes, as in ``f"echo '{shlex.quote(name)}'"``.

    ``shlex.quote`` adds quotes of its own there, which close the open one and leave the value outside.

    Args:
        nodes: Nodes of one scope that a command is built from.
        named: Values that a name in this scope can hold, because the quote can open in text that has a name.

    Returns:
        Values that an f-string, a concatenation, a joined list or a format template writes after a quote that is still open, with all their parts.
    """
    reader = _QuoteReader(named)
    for node in nodes:
        parent = getattr(node, "parent", None)
        # A quote can open in an earlier part, so a part of a longer text is read only together with the rest.
        if isinstance(node, ast.JoinedStr | ast.BinOp | ast.Call) and not isinstance(parent, ast.FormattedValue) and not _is_sum(parent):
            reader.read(node, frozenset({""}))
    return reader.inside


def _is_sum(node: ast.AST | None) -> bool:
    """Tell whether a node adds two values, as in ``"echo " + name``.

    Args:
        node: Node to check, or None at the top of the file.

    Returns:
        True for an addition.
    """
    return isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add)


def _added_values(text: ast.BinOp) -> list[ast.expr]:
    """List the values of a sum in the order in which they are written.

    A sum of hundreds of texts is as many levels deep. The loop reads it without a nested call for each level.

    Args:
        text: Sum such as ``"echo " + name + end``.

    Returns:
        Every value between the plus signs, also those inside brackets.
    """
    values: list[ast.expr] = []
    pending: list[ast.expr] = [text]
    while pending:
        value = pending.pop()
        if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Add):
            pending += [value.right, value.left]
        else:
            values.append(value)
    return values


class _QuoteReader:
    """Follows the quotes through the text that one scope builds, also where a name holds a part of it.

    A name can hold one of several texts, so every step works with all the quotes that can be open: ``"'"``, ``'"'`` or an empty string for none.

    Attributes:
        inside: Values found after an open quote, with all their parts.
    """

    def __init__(self, named: Mapping[str, list[ast.expr]]) -> None:
        """Start with nothing read.

        Args:
            named: Values that each name can hold.
        """
        self.inside: set[ast.expr] = set()
        self._named = named
        self._left_open: dict[tuple[str, str], frozenset[str]] = {}
        self._hops = 0

    def read(self, text: ast.expr, marks: frozenset[str]) -> frozenset[str]:
        """Read text in the order in which the shell sees it, and record the values it puts inside quotes.

        Args:
            text: F-string, sum, ``%`` expression, ``.format()`` or ``.join()`` call or any other expression.
            marks: Quotes that can be open where the text starts.

        Returns:
            Quotes that can be open where it ends. An inserted value leaves them as they are.
        """
        match text:
            case ast.Constant(value=str(fixed)):
                return frozenset(_open_quote(fixed, mark) for mark in marks)
            case ast.FormattedValue(value=value):
                return self.read(value, marks)
            case ast.JoinedStr(values=parts):
                return self._read_parts(parts, marks)
            case ast.BinOp(op=ast.Add()):
                return self._read_parts(_added_values(text), marks)
            # `shlex.join([name])` quotes its values itself, so it is read as one inserted value below.
            case ast.Call(func=ast.Attribute(value=ast.Constant() as separator, attr="join"), args=[ast.List(elts=parts) | ast.Tuple(elts=parts)]):
                return self._read_parts([text for part in parts for text in (separator, part)][1:], marks)
            case ast.IfExp(body=first, orelse=second):
                return self.read(first, marks) | self.read(second, marks)
            case ast.BinOp(left=template, op=ast.Mod()) | ast.Call(func=ast.Attribute(value=template, attr="format")):
                ends = [self._read_parts(_filled_text(spelling, text), marks, text) for spelling in self._spellings(template)]
                if ends:
                    return frozenset().union(*ends)
        self._insert(text, marks)
        if isinstance(text, ast.Name) and text.id in self._named:
            return frozenset().union(*(self._after_name(text.id, mark) for mark in marks))
        return marks

    def _insert(self, value: ast.expr, marks: frozenset[str]) -> None:
        """Record a value, with all its parts, when a quote can be open around it.

        Args:
            value: Value that the text inserts.
            marks: Quotes that can be open there.

        Returns:
            None; adds to ``inside``.
        """
        if any(marks) and value not in self.inside:
            self.inside.update(part for part in walk_subtree(value) if isinstance(part, ast.expr))

    def _read_parts(self, parts: Iterable[str | ast.expr], marks: frozenset[str], whole: ast.expr | None = None) -> frozenset[str]:
        """Read the parts of one text after each other.

        Args:
            parts: Fixed text as strings and inserted values as expressions.
            marks: Quotes that can be open where the first part starts.
            whole: Expression that is being read, when it also stands in for a value whose place is not known.

        Returns:
            Quotes that can be open after the last part.
        """
        for part in parts:
            if isinstance(part, str):
                marks = frozenset(_open_quote(part, mark) for mark in marks)
            elif part is whole:
                self._insert(part, marks)
            else:
                marks = self.read(part, marks)
        return marks

    def _after_name(self, name: str, mark: str) -> frozenset[str]:
        """Work out which quotes the text in a name can leave open. Each name is read once for each quote.

        Args:
            name: Name with known values.
            mark: Quote that is open where its text starts.

        Returns:
            Quotes that can be open behind it. The same quote for a name that is still being read or is too many names away.
        """
        if (name, mark) not in self._left_open:
            # A name that refers to itself finds this answer and ends there.
            self._left_open[name, mark] = frozenset({mark})
            if self._hops < _MAX_NAME_HOPS:
                self._hops += 1
                self._left_open[name, mark] = frozenset().union(*(self.read(value, frozenset({mark})) for value in self._named[name]))
                self._hops -= 1
        return self._left_open[name, mark]

    def _spellings(self, template: ast.expr, hops: int = 0) -> list[str]:
        """List the texts that a format template can hold.

        Args:
            template: Expression in front of ``%`` or ``.format()``.
            hops: Number of names followed to get here.

        Returns:
            At most ``_MAX_SPELLINGS`` texts. Empty when the source does not write the template out, so the values cannot be placed.
        """
        parts: list[ast.expr]
        match template:
            case ast.Constant(value=str(fixed)):
                return [fixed]
            case ast.Name(id=name) if hops < _MAX_NAME_HOPS:
                return [text for value in self._named.get(name, ()) for text in self._spellings(value, hops + 1)][:_MAX_SPELLINGS]
            case ast.IfExp(body=first, orelse=second):
                return [*self._spellings(first, hops), *self._spellings(second, hops)][:_MAX_SPELLINGS]
            case ast.FormattedValue(value=value):
                return self._spellings(value, hops)
            case ast.BinOp(op=ast.Add()):
                parts = _added_values(template)
            case ast.JoinedStr(values=joined):
                parts = joined
            case _:
                return []
        return ["".join(chosen) for chosen in islice(product(*(self._spellings(part, hops) for part in parts)), _MAX_SPELLINGS)]


def _filled_text(template: str, whole: ast.expr) -> list[str | ast.expr]:
    """Split a finished text into the fixed parts of its template and the values between them.

    Args:
        template: Text of the template.
        whole: The ``%`` expression or ``.format()`` call that fills it.

    Returns:
        Fixed parts and inserted values in order. Empty when Python refuses the template, because such a call never builds a command.
    """
    match whole:
        case ast.BinOp(right=value):
            split = _PERCENT_PLACEHOLDER.split(template)
            names = [*(name or "" for name in split[1::2]), None]
            return _filled_template(zip(split[::2], names, strict=True), value.elts if isinstance(value, ast.Tuple) else [value], {}, whole)
        case ast.Call(args=values, keywords=keywords):
            try:
                fields = [(fixed, name) for fixed, name, _, _ in string.Formatter().parse(template)]
            except ValueError:
                return []
            return _filled_template(fields, values, {keyword.arg: keyword.value for keyword in keywords if keyword.arg}, whole)
    return []


def _filled_template(
    fields: Iterable[tuple[str, str | None]], values: list[ast.expr], named: dict[str, ast.expr], whole: ast.expr
) -> list[str | ast.expr]:
    """Put the values of a template between its fixed parts.

    Args:
        fields: Each fixed part with the name or number of the placeholder behind it: empty for the next value, None at the end.
        values: Values given by position.
        named: Values given by name.
        whole: Expression that stands in for a value which cannot be matched to its placeholder, as after ``*values``.

    Returns:
        Fixed parts and inserted values in the order of the finished text.
    """
    known = {} if any(isinstance(value, ast.Starred) for value in values) else {str(position): value for position, value in enumerate(values)}
    known.update(named)
    parts: list[str | ast.expr] = []
    following = 0
    for fixed, placeholder in fields:
        parts.append(fixed)
        if placeholder is None:
            continue
        # ``{user.name}`` and ``{0[key]}`` insert a part of the value.
        name = re.split(r"[.\[]", placeholder, maxsplit=1)[0]
        if not name:
            name = str(following)
            following += 1
        parts.append(known.get(name, whole))
    return parts


def _values_given_to(inserted: set[ast.expr], named: Mapping[str, list[ast.expr]]) -> set[ast.expr]:
    """Find the values behind the names among some inserted values, also through other names, as in ``part = quoted``.

    Args:
        inserted: Expressions that text puts inside quotes.
        named: Values that each name of the scope can hold.

    Returns:
        Every value that one of those names can hold, with all its parts.
    """
    unread = dict(named)
    found: set[ast.expr] = set()
    pending = [value.id for value in inserted if isinstance(value, ast.Name)]
    while pending:
        # Taking a name out of the map visits it once, so names that refer to each other end.
        for value in unread.pop(pending.pop(), []):
            parts = [part for part in walk_subtree(value) if isinstance(part, ast.expr)]
            found.update(parts)
            pending += [part.id for part in parts if isinstance(part, ast.Name)]
    return found


def _open_quote(text: str, mark: str = "") -> str:
    """Follow the quotes in a piece of shell text.

    Args:
        text: Literal text of the command.
        mark: Quote that is open where the text starts.

    Returns:
        The quote that is still open where the text ends, or an empty string.
    """
    for found in _QUOTE.finditer(text):
        if mark in ("", found[0]):
            mark = "" if mark else found[0]
    return mark


def _shell_command(call: ast.Call, target: str) -> ast.expr | None:
    """Find the command a supported call hands to a shell.

    Args:
        call: Call to one of the supported functions.
        target: Dotted name of that function.

    Returns:
        The first positional argument or the command keyword. None when the call gives no command or a subprocess call has no literal shell=True.
    """
    if target in _SUBPROCESS_TARGETS:
        shell = call_keyword(call, "shell")
        if not isinstance(shell, ast.Constant) or shell.value is not True:
            return None
    if call.args:
        return call.args[0]
    return next((keyword.value for keyword in call.keywords if keyword.arg in _COMMAND_KEYWORDS), None)
