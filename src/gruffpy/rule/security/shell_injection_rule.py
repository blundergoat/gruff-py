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

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.rule import Rule
from gruffpy.rule.security._security_node_helper import (
    call_keyword,
    calls_to,
    is_written_out,
    literal_names,
    module_constants,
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
_PLACEHOLDER = re.compile(r"%(?:\(\w+\))?s|\{[^{}]*\}")
_QUOTE = re.compile(r"(?<!\\)['\"]")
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
        findings: list[Finding] = []
        for _, nodes, aliases in scopes_with_imports(unit.tree):
            calls = [(call, target, _shell_command(call, target)) for call, target in calls_to(_SUBPROCESS_TARGETS | _SHELL_TARGETS, nodes, aliases)]
            if not calls:
                continue
            inside_quotes = _values_after_open_quote(nodes)
            quoted = {quoting for quoting, _ in calls_to(_QUOTING_TARGETS, nodes, aliases)} - inside_quotes - _values_given_to(inside_quotes, nodes)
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


def _values_after_open_quote(nodes: list[ast.AST]) -> set[ast.expr]:
    """Find the values that text puts inside quotes, as in ``f"echo '{shlex.quote(name)}'"``.

    ``shlex.quote`` adds quotes of its own there, which close the open one and leave the value outside.

    Args:
        nodes: Nodes of one scope.

    Returns:
        Values that an f-string, a concatenation or a format template writes after a quote that is still open.
    """
    found: set[ast.expr] = set()
    for node in nodes:
        match node:
            case ast.JoinedStr(values=pieces):
                mark = ""
                for piece in pieces:
                    if isinstance(piece, ast.Constant):
                        mark = _open_quote(str(piece.value), mark)
                    elif mark and isinstance(piece, ast.FormattedValue):
                        found.add(piece.value)
            case ast.BinOp(left=ast.BinOp(right=ast.Constant(value=str(text))) | ast.Constant(value=str(text)), op=ast.Add(), right=value):
                if _open_quote(text):
                    found.add(value)
            case ast.BinOp(left=ast.Constant(value=str(text)), op=ast.Mod(), right=value):
                if any(map(_open_quote, _PLACEHOLDER.split(text))):
                    found.update(value.elts if isinstance(value, ast.Tuple) else [value])
            case ast.Call(func=ast.Attribute(value=ast.Constant(value=str(text)), attr="format"), args=values):
                if any(map(_open_quote, _PLACEHOLDER.split(text))):
                    found.update(values)
    return found


def _values_given_to(inserted: set[ast.expr], nodes: list[ast.AST]) -> set[ast.expr]:
    """Find the values behind the names among some inserted values, also through other names, as in ``part = quoted``.

    Args:
        inserted: Expressions that text puts inside quotes.
        nodes: Nodes of the scope that holds them.

    Returns:
        Every value assigned to one of those names anywhere in the scope, with all its parts.
    """
    assigned: dict[str, list[ast.expr]] = {}
    for node in nodes:
        match node:
            case ast.Assign(targets=targets, value=value):
                for target in targets:
                    if isinstance(target, ast.Name):
                        assigned.setdefault(target.id, []).append(value)
            case ast.AnnAssign(target=ast.Name(id=name), value=ast.expr() as value) | ast.NamedExpr(target=ast.Name(id=name), value=value):
                assigned.setdefault(name, []).append(value)
    found: set[ast.expr] = set()
    pending = [value.id for value in inserted if isinstance(value, ast.Name)]
    while pending:
        # Taking a name out of the map visits it once, so names that refer to each other end.
        for value in assigned.pop(pending.pop(), []):
            parts = [part for part in ast.walk(value) if isinstance(part, ast.expr)]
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
