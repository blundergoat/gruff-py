"""Report literal remote HTTP endpoints passed to supported Python clients.

Check request URLs and configured base URLs for ``requests``, ``httpx``, ``aiohttp`` and ``urllib.request``, as supported by each API.
Use a literal host from the expression or a visible assignment so the finding identifies the endpoint a maintainer can change.

For example, ``requests.get("http://example.com/" + path)`` can report because the host is known before the variable path.
Loopback, link-local and known metadata hosts are exempt. The rule makes no finding when the host is assembled at runtime.
"""

import ast
from collections.abc import Mapping
from dataclasses import dataclass
from ipaddress import IPv6Address, ip_address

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
    qualified_call_name,
    scope_assignments,
    scope_bound_names,
    scope_nodes,
    scopes_with_imports,
)

_VERBS = frozenset({"delete", "get", "head", "options", "patch", "post", "put"})
# Client methods that take the HTTP method first and the URL second.
_METHOD_FIRST = frozenset({"request", "stream"})
_URL_FIRST_CALLS = frozenset(
    {f"{library}.{verb}" for library in ("requests", "httpx") for verb in _VERBS} | {"urllib.request.urlopen", "urllib.request.Request"}
)
_URL_SECOND_CALLS = frozenset({"requests.request", "httpx.request", "httpx.stream"})
_CLIENT_CONSTRUCTORS = frozenset({"requests.Session", "requests.session", "httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession"})
_BASE_URL_CONSTRUCTORS = frozenset({"httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession"})
_SCHEME = "http://"
# Characters that show a host built from a template or format placeholder rather than written out.
_PLACEHOLDER_CHARACTERS = frozenset("%{}$<> ")
_LOCAL_HOSTS = frozenset({"localhost", "::1", "0.0.0.0", "metadata", "metadata.google.internal"})
# How many assigned names one URL may pass through before the rule stops following it.
_MAX_NAME_HOPS = 3
_REMEDIATION = (
    "Use https:// for remote endpoints; keep http:// for loopback and metadata addresses, "
    "or for a network path you have confirmed is private and trusted."
)


class PlaintextTransportLiteralRule(Rule):
    """Detect an ``http://`` URL naming a remote host that reaches an HTTP client call."""

    ID = "security.plaintext-transport-literal"

    def definition(self) -> RuleDefinition:
        """Describe the plaintext-transport rule as a medium-confidence warning.

        Returns:
            Definition for the rule under the security pillar, enabled by default.
        """
        return RuleDefinition(
            id=self.ID,
            name="Plaintext HTTP endpoint",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.WARNING,
            confidence=Confidence.MEDIUM,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Report supported client calls that use or configure a literal remote HTTP endpoint.

        Use the assignment visible at each call so a later URL change cannot reclassify an earlier request.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            One finding per reported call; empty when the file has no syntax tree or no ``http://`` text.
        """
        if unit.tree is None or _SCHEME not in unit.source.lower():
            return []
        definition = self.definition()
        module_values = scope_assignments(scope_nodes(unit.tree))
        findings: list[Finding] = []
        for _, nodes, aliases in scopes_with_imports(unit.tree):
            local_values = scope_assignments(nodes)
            bound = scope_bound_names(nodes)
            inherited = {name: assigned for name, assigned in module_values.items() if name not in bound}
            values = _UrlBindings(local_values, inherited)
            for node in nodes:
                if not isinstance(node, ast.Call) or (sink := _url_argument(node, aliases, values)) is None:
                    continue
                sink_name, url = sink
                host = _remote_http_host(url, values)
                if host is not None:
                    findings.append(_build_finding(definition, unit, node, sink_name, host))
        return findings


@dataclass(frozen=True, slots=True)
class _UrlBindings:
    """Assignments available to a URL expression or an HTTP client receiver.

    Attributes:
        local: Local assignments grouped by name.
        inherited: Module assignments whose names the scope does not shadow.
    """

    local: Mapping[str, list[ast.expr]]
    inherited: Mapping[str, list[ast.expr]]

    def value_at(self, use: ast.Name) -> ast.expr | None:
        """Resolve the value visible at a name load in a client call or URL expression.

        Args:
            use: Name load whose assignment is needed.

        Returns:
            The value of a preceding assignment, an enclosing context manager, or a unique direct module assignment.
            None when the visible bindings do not establish a value at the use.
        """
        local_assignments = self.local.get(use.id)
        if local_assignments is None:
            module_assignments = self.inherited.get(use.id, [])
            if len(module_assignments) == 1 and isinstance(getattr(getattr(module_assignments[0], "parent", None), "parent", None), ast.Module):
                return module_assignments[0]
            return None
        position = (use.lineno, use.col_offset)
        for value in reversed(local_assignments):
            if (value.lineno, value.col_offset) < position:
                return value if _assignment_reaches_use(value, use) else None
        return None


def _assignment_reaches_use(value: ast.expr, use: ast.Name) -> bool:
    """Check whether the use follows the assignment in the same statement suite.

    Args:
        value: Expression assigned before the name load in source order.
        use: Name load being resolved.

    Returns:
        True when the use follows the assignment in its suite or belongs to the assigning manager's with body.
    """
    assignment = getattr(value, "parent", None)
    owner = getattr(assignment, "parent", None)
    if owner is None:
        return False
    child: ast.AST = use
    while (parent := getattr(child, "parent", None)) is not None:
        if parent is owner:
            if isinstance(assignment, ast.withitem) and isinstance(owner, ast.With | ast.AsyncWith):
                return child in owner.body
            return child is not assignment and any(
                isinstance(suite, list) and assignment in suite and child in suite for _, suite in ast.iter_fields(owner)
            )
        child = parent
    return False


def _client_constructor(expression: ast.expr | None, aliases: Mapping[str, str]) -> str | None:
    """Return the client constructor an expression calls, such as ``requests.Session``.

    Args:
        expression: Assigned value or receiver to judge.
        aliases: Imported names with the dotted paths they import.

    Returns:
        The qualified constructor name, or None when the expression does not construct a known client.
    """
    if not isinstance(expression, ast.Call):
        return None
    target = qualified_call_name(expression, aliases)
    return target if target in _CLIENT_CONSTRUCTORS else None


def _url_argument(call: ast.Call, aliases: Mapping[str, str], values: _UrlBindings) -> tuple[str, ast.expr] | None:
    """Return the sink a call sends a request through and the expression it passes as the URL.

    Args:
        call: Call to judge.
        aliases: Imported names with the dotted paths they import.
        values: Scoped assignments used to resolve a named client receiver.

    Returns:
        The sink's spelling and the URL or base_url expression; None for a call that sends no request or passes no URL.
    """
    target = qualified_call_name(call, aliases)
    url: ast.expr | None = None
    if target in _URL_FIRST_CALLS:
        url = _argument(call, 0)
    elif target in _URL_SECOND_CALLS:
        url = _argument(call, 1)
    elif target in _BASE_URL_CONSTRUCTORS:
        url = call_keyword(call, "base_url")
    elif isinstance(call.func, ast.Attribute):
        receiver = call.func.value
        client = _client_constructor(values.value_at(receiver) if isinstance(receiver, ast.Name) else receiver, aliases)
        if client is not None and call.func.attr in _VERBS | _METHOD_FIRST:
            target = f"{client}().{call.func.attr}"
            url = _argument(call, 1 if call.func.attr in _METHOD_FIRST else 0)
    if target is None or url is None:
        return None
    return target, url


def _argument(call: ast.Call, position: int) -> ast.expr | None:
    """Return the URL a call passes by the ``url`` keyword or at a position.

    Args:
        call: Client call.
        position: Position of the URL when it is passed without its keyword.

    Returns:
        The URL expression, or None when the call passes none there or unpacks its arguments.
    """
    keyword = call_keyword(call, "url")
    if keyword is not None:
        return keyword
    arguments = call.args
    if len(arguments) <= position or any(isinstance(argument, ast.Starred) for argument in arguments[: position + 1]):
        return None
    return arguments[position]


def _remote_http_host(url: ast.expr, values: _UrlBindings) -> str | None:
    """Return the remote host an ``http://`` URL expression names, when its literal text says so.

    Args:
        url: URL expression passed to the client.
        values: Local and module assignments available at the URL expression.

    Returns:
        The lower-case host; None for another scheme, a host the literal text does not hold, or a local-only host.
    """
    text = _url_text(url, values, _MAX_NAME_HOPS)
    if text is None:
        return None
    host = _http_literal_host(text)
    if host is None or _is_local_only_host(host):
        return None
    return host


def _url_text(expression: ast.expr, values: _UrlBindings, hops: int) -> str | None:
    """Return the text of a URL expression, with one placeholder brace for each part that is not literal.

    Args:
        expression: URL expression passed to the client.
        values: Local and module assignments available at the expression.
        hops: How many names may be followed.

    Returns:
        The text of a string literal, an f-string, a ``+`` chain, the left side of ``%``, a literal ``.format()`` receiver,
        or a name's value at the point of use. Each interpolated or non-literal part becomes ``{``, so a host cut short
        there never reads as complete. None when the expression does not start with literal text.
    """
    appended: list[str] = []
    # Follow the left side in a loop, because a long concatenation nests deeper than Python's recursion limit allows.
    while True:
        if isinstance(expression, ast.BinOp) and isinstance(expression.op, ast.Add):
            text = _literal_text(expression.right)
            appended.append("{" if text is None else text)
            expression = expression.left
        elif isinstance(expression, ast.BinOp) and isinstance(expression.op, ast.Mod):
            expression = expression.left
        elif isinstance(expression, ast.Call) and isinstance(expression.func, ast.Attribute) and expression.func.attr == "format":
            expression = expression.func.value
        elif isinstance(expression, ast.Name) and hops > 0:
            value = values.value_at(expression)
            if value is None:
                return None
            expression, hops = value, hops - 1
        else:
            break
    start = _literal_text(expression)
    return None if start is None else start + "".join(reversed(appended))


def _literal_text(expression: ast.expr) -> str | None:
    """Return the text of a string literal, or of an f-string that starts with literal text.

    Args:
        expression: One part of a URL expression.

    Returns:
        The literal's text. For an f-string, its text with ``{`` in place of each interpolated value, which keeps what follows
        a value, such as ``@localhost`` after a password. None for anything else, including an f-string that starts with a value.
    """
    if isinstance(expression, ast.Constant):
        return expression.value if isinstance(expression.value, str) else None
    if isinstance(expression, ast.JoinedStr) and expression.values and isinstance(expression.values[0], ast.Constant):
        return "".join(part.value if isinstance(part, ast.Constant) and isinstance(part.value, str) else "{" for part in expression.values)
    return None


def _http_literal_host(text: str) -> str | None:
    """Return the host written in ``http://`` URL text, without user information or port.

    Args:
        text: URL text, with ``{`` where a part is not literal.

    Returns:
        The lower-case host; None for another scheme, an empty host, or a host built from a placeholder.
    """
    if text[: len(_SCHEME)].lower() != _SCHEME:
        return None
    authority = text[len(_SCHEME) :]
    for separator in "/?#":
        authority = authority.split(separator, 1)[0]
    host = authority.rsplit("@", 1)[-1]
    if host.startswith("["):
        host = host[1 : host.index("]")] if "]" in host else host
    elif ":" in host:
        host = host.rsplit(":", 1)[0]
    if not host or any(character in _PLACEHOLDER_CHARACTERS for character in host):
        return None
    return host.lower()


def _is_local_only_host(host: str) -> bool:
    """Check the rule's exceptions for local addresses and known metadata hostnames.

    Args:
        host: Lower-case host.

    Returns:
        True for an explicit local or metadata hostname, a loopback or link-local IP address, or ``0.0.0.0``.
        IPv4-mapped addresses are checked using the underlying IPv4 address.
    """
    host = host.rstrip(".")
    if host in _LOCAL_HOSTS or host.endswith(".localhost"):
        return True
    try:
        address = ip_address(host)
    except ValueError:
        return False
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped.is_loopback or address.ipv4_mapped.is_link_local
    return address.is_loopback or address.is_link_local


def _build_finding(definition: RuleDefinition, unit: AnalysisUnit, call: ast.Call, sink: str, host: str) -> Finding:
    """Build the finding for a plaintext request to a remote host.

    Args:
        definition: Rule metadata supplying identity and classification.
        unit: Source unit supplying the displayed file path.
        call: Client call that sends the request.
        sink: Spelling of the client call.
        host: Remote host the URL names.

    Returns:
        A finding naming the client call and the host, with both in its metadata.
    """
    return Finding(
        rule_id=definition.id,
        message=f"`{sink}(...)` sends a request to http://{host} without TLS, so anyone on the network path can read or change it.",
        file_path=unit.file.display_path,
        line=call.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=call.end_lineno,
        remediation=_REMEDIATION,
        secondary_pillars=definition.secondary_pillars,
        metadata={"host": host, "sink": sink},
    )
