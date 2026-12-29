"""``security.disabled-ssl-verification`` - explicit SSL/TLS verify disablement.

Catches:

- ``verify=False`` on an HTTP call or client in a file that uses requests or
  httpx, ``ssl=False`` or ``verify_ssl=False`` with aiohttp, and
  ``session.verify = False`` on a requests session
- ``ssl._create_unverified_context``, called or assigned
- ``cert_reqs="CERT_NONE"``, and a context with both ``check_hostname = False``
  and ``verify_mode = ssl.CERT_NONE``
- ``urllib3.disable_warnings()``, which only hides the warnings about such requests

A context that is loosened only inside an ``if`` stays quiet: it passes on a
caller's choice, such as ``verify=False``, which is reported where it is made.
"""

import ast
import re
from collections.abc import Mapping
from dataclasses import dataclass

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.rule import Rule
from gruffpy.rule.security._security_metadata import finding_security_metadata
from gruffpy.rule.security._security_node_helper import (
    Imports,
    call_keyword,
    call_target_name,
    calls_to,
    dotted_name,
    is_false_constant,
    qualified_name,
    scopes_with_imports,
)

# Keywords that switch certificate checks off, by HTTP client, and the calls that take them.
_CLIENT_KEYWORDS: dict[str, tuple[str, ...]] = {"requests": ("verify",), "httpx": ("verify",), "aiohttp": ("ssl", "verify_ssl")}
_CLIENT_CALLS: frozenset[str] = frozenset(
    {
        "get",
        "post",
        "put",
        "delete",
        "patch",
        "head",
        "options",
        "request",
        "stream",
        "send",
        "Client",
        "AsyncClient",
        "TCPConnector",
    }
)
_Scopes = list[tuple[list[ast.AST], Imports]]
_SESSION_FACTORIES: frozenset[str] = frozenset({"requests.Session", "requests.session", "requests.sessions.Session"})
_CLIENT_FACTORIES: frozenset[str] = _SESSION_FACTORIES | {"httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession"}
# Every way to switch the checks off writes one of these. Words such as "ssl" alone are too common to search a file for.
_SIGNS = re.compile(r"\b(?:verify|verify_ssl|ssl|cert_reqs)\s*=|_create_unverified_context|CERT_NONE|disable_warnings")
# Receivers whose type the file does not show: a parameter called ``session`` is taken at its word.
_CLIENT_NAME = re.compile(r"session|client|http|requests|\baiohttp\b", re.IGNORECASE)
_TLS_REMEDIATION = "Use a properly verified TLS context. If you need a custom trust store, configure CA bundles instead of disabling verification."
_HIDDEN_WARNINGS_REMEDIATION = "Remove this call, then turn certificate checks back on for the requests that the warnings name."


class DisabledSslVerificationRule(Rule):
    """Find code paths that explicitly disable TLS certificate verification."""

    ID = "security.disabled-ssl-verification"

    def definition(self) -> RuleDefinition:
        """Describe the disabled-SSL-verification rule as a high-confidence ERROR.

        ERROR severity because disabling TLS verification on outbound
        requests defeats certificate-pinning and exposes the caller to
        active MITM attacks; high confidence because the matched shapes
        (``verify=False``, ``_create_unverified_context``,
        ``disable_warnings``) are deliberate, not incidental.

        Returns:
            Definition for the disabled-SSL-verification rule under the
            security pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Disabled SSL verification",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.ERROR,
            confidence=Confidence.HIGH,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag explicit TLS-verification disablement across HTTP clients, ssl and urllib3.

        A keyword counts with literal ``False`` or a same-scope ``False`` alias. Alias tracking is reset at function,
        async-function, and class boundaries to avoid leaking state across unrelated scopes.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            One finding per call or assignment that disables TLS verification, in source order.
        """
        if unit.tree is None or not _SIGNS.search(unit.source):
            return []
        definition = self.definition()
        scopes = [(nodes, aliases) for _, nodes, aliases in scopes_with_imports(unit.tree)]
        visitor = _DisabledSslVerificationVisitor(unit, definition, _FileNames.from_scopes(scopes))
        visitor.visit(unit.tree)
        settings = [
            _finding(_SslFindingParts(unit=unit, definition=definition, node=node, target=text, reason=f"`{text}`", source_label="tls-setting"))
            for node, text in _loosened_settings(scopes)
        ]
        return sorted([*visitor.findings, *settings], key=lambda finding: finding.line or 0)


@dataclass(frozen=True, slots=True)
class _FileNames:
    """What the imports and spellings of one file say about its calls.

    Attributes:
        targets: Imported function behind each call that has one.
        keywords: Keywords that switch certificate checks off for the HTTP clients the file uses.
        on_clients: Method calls on a name that holds a client made in this file.
    """

    targets: Mapping[ast.Call, str]
    keywords: tuple[str, ...]
    on_clients: frozenset[ast.Call]

    @classmethod
    def from_scopes(cls, scopes: _Scopes) -> "_FileNames":
        """Resolve the calls and HTTP clients of a file.

        Args:
            scopes: Nodes and visible imports of each scope.

        Returns:
            The resolved call names and the keywords worth checking.
        """
        calls = [(node, aliases) for nodes, aliases in scopes for node in nodes if isinstance(node, ast.Call)]
        targets = {call: name for call, aliases in calls if (name := qualified_name(call.func, aliases))}
        imports = [node for nodes, _ in scopes for node in nodes if isinstance(node, ast.Import | ast.ImportFrom)]
        used = {alias.name.split(".")[0] for node in imports if isinstance(node, ast.Import) for alias in node.names}
        used.update((node.module or "").split(".")[0] for node in imports if isinstance(node, ast.ImportFrom) and not node.level)
        # ``requests.get(...)`` names its client even in a file that gets the module some other way.
        used.update(name.split(".")[0] for call, _ in calls if (name := call_target_name(call)))
        on_clients = frozenset(
            node
            for (nodes, _), names in zip(scopes, _stored_clients(_CLIENT_FACTORIES, scopes), strict=True)
            for node in nodes
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and dotted_name(node.func.value) in names
        )
        return cls(targets, tuple(keyword for client, keywords in _CLIENT_KEYWORDS.items() if client in used for keyword in keywords), on_clients)

    def may_send(self, call: ast.Call) -> bool:
        """Tell whether a call can be one that sends an HTTP request.

        Args:
            call: Call to judge.

        Returns:
            True for a client library, a client made in this file, and anything named after a client or called on a call result.
            False for ``cache.get(...)``, whose ``verify`` keyword has nothing to do with certificates.
        """
        if call in self.on_clients or self.targets.get(call, "").split(".")[0] in _CLIENT_KEYWORDS or not isinstance(call.func, ast.Attribute):
            return True
        receiver = dotted_name(call.func.value)
        return receiver is None or _CLIENT_NAME.search(receiver.rsplit(".", 1)[-1]) is not None


def _stored_clients(factories: frozenset[str], scopes: _Scopes) -> list[set[str]]:
    """List the names that hold a client in each scope.

    Args:
        factories: Calls that make a client.
        scopes: Nodes and visible imports of each scope, the module first.

    Returns:
        One set per scope: its own names, those of the module, and every attribute such as ``self.session``, which the methods of a class share.
    """
    stored = [
        {name for call, _ in calls_to(factories, nodes, aliases) for target in _bound_to(call) if (name := dotted_name(target))}
        for nodes, aliases in scopes
    ]
    shared = {name for names in stored for name in names if "." in name}.union(*stored[:1])
    return [names | shared for names in stored]


def _loosened_settings(scopes: _Scopes) -> list[tuple[ast.Assign | ast.Attribute | ast.keyword, str]]:
    """Find the assignments and arguments that switch certificate checks off for a session, context or connection pool.

    Args:
        scopes: Nodes and visible imports of each scope in the file.

    Returns:
        Each matching node with the setting as the source writes it.
    """
    found: list[tuple[ast.Assign | ast.Attribute | ast.keyword, str]] = []
    for (nodes, aliases), sessions in zip(scopes, _stored_clients(_SESSION_FACTORIES, scopes), strict=True):
        assigned = _attribute_values(nodes)
        unchecked_hosts = {dotted_name(target.value) for target, value in assigned if target.attr == "check_hostname" and is_false_constant(value)}
        for target, value in assigned:
            owner = dotted_name(target.value)
            if owner is None:
                continue
            if (target.attr == "verify" and owner in sessions and is_false_constant(value)) or (
                target.attr == "verify_mode" and owner in unchecked_hosts and _is_no_check(value, aliases) and not _is_conditional(target)
            ):
                found.append((target, f"{ast.unparse(target)} = {ast.unparse(value)}"))
        for node in nodes:
            if isinstance(node, ast.Assign) and qualified_name(node.value, aliases) == "ssl._create_unverified_context":
                names = [name for part in (*node.targets, node.value) if (name := dotted_name(part))]
                found.append((node, " = ".join(names)))
            elif isinstance(node, ast.keyword) and node.arg == "cert_reqs" and _is_no_check(node.value, aliases):
                if _is_conditional(node) or _is_server(node):
                    continue
                found.append((node, f"cert_reqs={ast.unparse(node.value)}"))
    return found


def _attribute_values(nodes: list[ast.AST]) -> list[tuple[ast.Attribute, ast.expr]]:
    """List the attributes a scope assigns with the values they get.

    Args:
        nodes: Nodes of one scope.

    Returns:
        One pair per attribute target of a plain assignment.
    """
    return [(target, node.value) for node in nodes if isinstance(node, ast.Assign) for target in node.targets if isinstance(target, ast.Attribute)]


def _bound_to(call: ast.Call) -> list[ast.expr]:
    """List the names or attributes a call's result is stored in.

    Args:
        call: Call with parent links.

    Returns:
        Targets of the assignment or ``with`` clause directly around the call. Empty for any other use.
    """
    parent = getattr(call, "parent", None)
    if isinstance(parent, ast.Assign):
        return parent.targets
    if isinstance(parent, ast.AnnAssign):
        return [parent.target]
    if isinstance(parent, ast.withitem) and parent.optional_vars is not None:
        return [parent.optional_vars]
    return []


def _is_no_check(value: ast.expr, aliases: Mapping[str, str]) -> bool:
    """Recognise a certificate requirement that checks nothing.

    Args:
        value: Value given to a certificate setting.
        aliases: Imports visible in the scope.

    Returns:
        True for ``ssl.CERT_NONE`` and for the names urllib3 accepts for it, ``"CERT_NONE"`` and ``"NONE"``.
    """
    if isinstance(value, ast.Constant):
        return value.value in ("CERT_NONE", "NONE")
    return qualified_name(value, aliases) in ("ssl.CERT_NONE", "ssl.VerifyMode.CERT_NONE")


def _is_server(setting: ast.keyword) -> bool:
    """Tell whether a setting belongs to the server's end of a connection, which never checks its own certificate.

    Args:
        setting: Keyword argument with a parent link.

    Returns:
        True when the same call passes ``server_side=True``.
    """
    call = getattr(setting, "parent", None)
    side = call_keyword(call, "server_side") if isinstance(call, ast.Call) else None
    return isinstance(side, ast.Constant) and side.value is True


def _is_conditional(node: ast.AST) -> bool:
    """Check whether code runs only when an ``if`` in the same function chooses it.

    Args:
        node: Node with parent links.

    Returns:
        True when an ``if`` statement or expression encloses the node before its function or module does.
    """
    parent = getattr(node, "parent", None)
    while parent is not None and not isinstance(parent, ast.FunctionDef | ast.AsyncFunctionDef):
        if isinstance(parent, ast.If | ast.IfExp):
            return True
        parent = getattr(parent, "parent", None)
    return False


class _DisabledSslVerificationVisitor(ast.NodeVisitor):
    """AST visitor that tracks false aliases within each lexical scope.

    Args:
        unit: Source unit where the visitor locates findings.
        definition: Rule metadata attached to each finding.
        names: Imported functions and client keywords of the file.
    """

    def __init__(self, unit: AnalysisUnit, definition: RuleDefinition, names: _FileNames) -> None:
        self._unit = unit
        self._definition = definition
        self._names = names
        self._false_aliases: set[str] = set()
        self.findings: list[Finding] = []

    def visit_Module(self, node: ast.Module) -> None:
        """Visit a module body with a fresh alias set.

        Args:
            node: Module node to inspect.

        Returns:
            None. Appends a finding for each matched call to the visitor's findings list.
        """
        self._visit_scope_body(node.body, false_aliases=set())

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """Visit a function body with aliases isolated from outer scope.

        Args:
            node: Function definition to inspect.

        Returns:
            None. Appends a finding for each matched call to the visitor's findings list.
        """
        self._visit_scope_body(node.body, false_aliases=set())

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        """Visit an async function body with aliases isolated from outer scope.

        Args:
            node: Async function definition to inspect.

        Returns:
            None. Appends a finding for each matched call to the visitor's findings list.
        """
        self._visit_scope_body(node.body, false_aliases=set())

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        """Visit a class body with aliases isolated from outer scope.

        Args:
            node: Class definition to inspect.

        Returns:
            None. Appends a finding for each matched call to the visitor's findings list.
        """
        self._visit_scope_body(node.body, false_aliases=set())

    def visit_Call(self, node: ast.Call) -> None:
        """Inspect a call expression for TLS verification disablement.

        Args:
            node: Call expression to inspect.

        Returns:
            None; findings for this call and any matched nested calls are appended to this visitor's findings.
        """
        imported = self._names.targets.get(node)
        target = imported or call_target_name(node)
        if target is None and isinstance(node.func, ast.Attribute):
            # A method on a call result, as in requests.Session().get(...).
            target = f".{node.func.attr}"
        if target is not None:
            keywords = self._names.keywords if self._names.may_send(node) else ()
            if imported is not None and "aiohttp" not in imported.split("."):
                # ``redis.Client(ssl=False)`` turns encryption off, which is another choice than skipping aiohttp's certificate check.
                keywords = tuple(keyword for keyword in keywords if keyword not in _CLIENT_KEYWORDS["aiohttp"])
            reason, source_label = _ssl_verification_disabled_reason(target, node, self._false_aliases, keywords)
            if reason is not None:
                self.findings.append(
                    _finding(
                        _SslFindingParts(
                            unit=self._unit,
                            definition=self._definition,
                            node=node,
                            target=target,
                            reason=reason,
                            source_label=source_label,
                        )
                    )
                )
        self.generic_visit(node)

    def _visit_scope_body(self, body: list[ast.stmt], false_aliases: set[str]) -> None:
        """Visit a statement sequence with a private copy of its initial aliases.

        Args:
            body: Statements to visit in source order.
            false_aliases: Initial false-value names, copied so the caller's set is unchanged.

        Returns:
            None. Appends a finding for each matched call to the visitor's findings list.
        """
        aliases = set(false_aliases)
        for stmt in body:
            self._visit_scope_statement(stmt, aliases)

    def _visit_scope_statement(self, stmt: ast.stmt, aliases: set[str]) -> None:
        """Dispatch a statement while carrying the current false-value aliases.

        Specialized handlers preserve scope boundaries; other statements use the supplied aliases during normal traversal.

        Args:
            stmt: Statement whose calls and bindings are inspected.
            aliases: Current scope's mutable alias set, updated by handled bindings and branches.

        Returns:
            None. Appends a finding for each matched call to the visitor's findings list.
        """
        if self._did_visit_definition_or_assignment(stmt, aliases):
            return
        if self._did_visit_conditional_or_branching_statement(stmt, aliases):
            return
        self._visit_with_aliases(stmt, aliases)

    def _did_visit_definition_or_assignment(self, stmt: ast.stmt, aliases: set[str]) -> bool:
        """Handle definitions and assignments before generic traversal, appending any matches to this visitor's findings.

        Args:
            stmt: Statement to dispatch when it defines a scope or assigns a value.
            aliases: Mutable current-scope aliases to invalidate or record.

        Returns:
            True when a specialized handler visited the statement; false when dispatch remains necessary.
        """
        if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            self._visit_nested_scope(stmt, aliases)
            return True
        if isinstance(stmt, ast.Assign):
            self._visit_assignment(stmt, aliases)
            return True
        if isinstance(stmt, ast.AnnAssign):
            self._visit_annotated_assignment(stmt, aliases)
            return True
        if isinstance(stmt, ast.AugAssign):
            self._visit_augmented_assignment(stmt, aliases)
            return True
        return False

    def _did_visit_conditional_or_branching_statement(
        self,
        stmt: ast.stmt,
        aliases: set[str],
    ) -> bool:
        """Visit supported branches with local aliases and append any matches to this visitor's findings.

        Args:
            stmt: Statement to check for an if, loop, or try suite.
            aliases: Mutable outer aliases from which branch state is copied and later invalidated.

        Returns:
            True when the statement was handled; false for unsupported statement shapes.
        """
        if isinstance(stmt, ast.If):
            self._visit_if_statement(stmt, aliases)
            return True
        if isinstance(stmt, ast.For | ast.AsyncFor | ast.While | ast.Try):
            self._visit_branching_scope_statement(stmt, aliases)
            return True
        return False

    def _visit_nested_scope(
        self,
        stmt: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef,
        aliases: set[str],
    ) -> None:
        """Visit a nested definition without inheriting outer false-value aliases.

        Args:
            stmt: Function or class definition whose body starts a fresh alias scope.
            aliases: Outer alias set from which the definition's bound name is removed.

        Returns:
            None. Appends a finding for each matched call to the visitor's findings list.
        """
        aliases.discard(stmt.name)
        self.visit(stmt)

    def _visit_assignment(self, stmt: ast.Assign, aliases: set[str]) -> None:
        """Inspect an assigned value before recording its new false-value bindings.

        Args:
            stmt: Assignment whose value is visited before its targets change state.
            aliases: Current alias set, mutated to reflect the assigned value.

        Returns:
            None. Appends a finding for each matched call to the visitor's findings list.
        """
        self._visit_with_aliases(stmt.value, aliases)
        self._record_assignment(stmt.targets, stmt.value, aliases)

    def _visit_annotated_assignment(self, stmt: ast.AnnAssign, aliases: set[str]) -> None:
        """Inspect an annotated assignment and refresh its target's alias state.

        Args:
            stmt: Annotated assignment; an absent value still invalidates its target aliases.
            aliases: Current alias set, mutated after any value is visited.

        Returns:
            None. Appends a finding for each matched call to the visitor's findings list.
        """
        if stmt.value is not None:
            self._visit_with_aliases(stmt.value, aliases)
        self._record_assignment([stmt.target], stmt.value, aliases)

    def _visit_augmented_assignment(self, stmt: ast.AugAssign, aliases: set[str]) -> None:
        """Inspect an augmented value and invalidate aliases for its targets.

        Args:
            stmt: Augmented assignment whose value is inspected for calls.
            aliases: Current alias set from which the assigned target names are removed.

        Returns:
            None. Appends a finding for each matched call to the visitor's findings list.
        """
        self._visit_with_aliases(stmt.value, aliases)
        aliases.difference_update(_target_names(stmt.target))

    def _visit_if_statement(self, stmt: ast.If, aliases: set[str]) -> None:
        """Inspect an if test and isolate alias changes in each branch.

        Each branch starts with a copy of the incoming aliases, so branch assignments do not establish outer aliases.

        Args:
            stmt: Conditional whose test, body, and alternative suite are visited.
            aliases: Outer aliases; assigned names outside nested definitions and the definitions' bound names are removed afterward.

        Returns:
            None. Appends a finding for each matched call to the visitor's findings list.
        """
        self._visit_with_aliases(stmt.test, aliases)
        self._visit_scope_body(stmt.body, set(aliases))
        self._visit_scope_body(stmt.orelse, set(aliases))
        aliases.difference_update(_assigned_names(stmt))

    def _visit_branching_scope_statement(self, stmt: ast.stmt, aliases: set[str]) -> None:
        """Visit a loop or try statement and invalidate its outer assigned names.

        Args:
            stmt: Loop or try statement delegated to the branching visitor.
            aliases: Outer alias set. Removes stored names and nested definition names, skipping bindings inside those definitions.

        Returns:
            None. Appends a finding for each matched call to the visitor's findings list.
        """
        self._visit_branching_statement(stmt, aliases)
        aliases.difference_update(_assigned_names(stmt))

    def _visit_branching_statement(self, stmt: ast.stmt, aliases: set[str]) -> None:
        """Inspect supported loop and exception suites using independent alias copies.

        Loop iterables or tests are inspected before their suites; try bodies, handlers, alternatives, and finalizers each receive separate copies.

        Args:
            stmt: For, async-for, while, or try statement; other shapes receive no traversal here.
            aliases: Initial aliases copied for each suite and used while inspecting loop expressions.

        Returns:
            None. Appends a finding for each matched call to the visitor's findings list.
        """
        if isinstance(stmt, ast.For | ast.AsyncFor):
            self._visit_with_aliases(stmt.iter, aliases)
            self._visit_scope_body(stmt.body, set(aliases))
            self._visit_scope_body(stmt.orelse, set(aliases))
            return
        if isinstance(stmt, ast.While):
            self._visit_with_aliases(stmt.test, aliases)
            self._visit_scope_body(stmt.body, set(aliases))
            self._visit_scope_body(stmt.orelse, set(aliases))
            return
        if isinstance(stmt, ast.Try):
            self._visit_scope_body(stmt.body, set(aliases))
            for handler in stmt.handlers:
                self._visit_scope_body(handler.body, set(aliases))
            self._visit_scope_body(stmt.orelse, set(aliases))
            self._visit_scope_body(stmt.finalbody, set(aliases))

    def _visit_with_aliases(self, node: ast.AST, aliases: set[str]) -> None:
        """Visit a subtree with temporary alias state and restore the prior state.

        The visitor's previous alias reference is restored in finally, including when traversal fails.

        Args:
            node: Syntax subtree to visit using the supplied aliases.
            aliases: Alias set exposed to nested call checks during this visit.

        Returns:
            None. Appends a finding for each matched call to the visitor's findings list.
        """
        previous = self._false_aliases
        self._false_aliases = aliases
        try:
            self.visit(node)
        finally:
            self._false_aliases = previous

    @staticmethod
    def _record_assignment(
        targets: list[ast.expr],
        value: ast.expr | None,
        aliases: set[str],
    ) -> None:
        """Refresh target aliases from a directly assigned false-like constant.

        False or zero-valued constants establish aliases; assigning another name does not propagate its alias state.

        Args:
            targets: Assignment targets from which plain or destructured names are collected.
            value: Assigned expression; None or a value outside the false-constant check clears the names.
            aliases: Mutable alias set receiving or losing the collected target names.

        Returns:
            None. Adds the assigned names to aliases for a false-like constant and removes them otherwise.
        """
        assigned = {name for target in targets for name in _target_names(target)}
        if value is not None and is_false_constant(value):
            aliases.update(assigned)
            return
        aliases.difference_update(assigned)


def _ssl_verification_disabled_reason(
    target: str,
    call: ast.Call,
    false_aliases: set[str],
    client_keywords: tuple[str, ...],
) -> tuple[str | None, str]:
    """Label recognized TLS-related call syntax using the current false aliases.

    Client calls accept a false-like literal or recorded alias; the other supported targets match by spelling alone.

    Args:
        target: Resolved call-target spelling to match against supported names.
        call: Call whose verification keyword is inspected for supported request methods.
        false_aliases: Names currently recorded from false-like assignments.
        client_keywords: Keywords that switch certificate checks off for the clients this file imports.

    Returns:
        Reason and source label for a match, or (None, an empty string) when no shape matches.
    """
    if target.rsplit(".", 1)[-1] in _CLIENT_CALLS:
        for keyword in client_keywords:
            value = call_keyword(call, keyword)
            if value is not None and is_false_constant(value):
                return f"`{target}({keyword}=False)`", "literal-false"
            if isinstance(value, ast.Name) and value.id in false_aliases:
                return f"`{target}({keyword}={value.id})`", "literal-false-origin"
    if target in {"ssl._create_unverified_context", "_create_unverified_context"}:
        return "`ssl._create_unverified_context()`", "unverified-context"
    if target in {"urllib3.disable_warnings", "disable_warnings"}:
        return "`urllib3.disable_warnings()`", "warning-suppression"
    return None, ""


@dataclass(frozen=True, slots=True)
class _SslFindingParts:
    """Values needed to render a disabled TLS verification finding."""

    unit: AnalysisUnit
    definition: RuleDefinition
    node: ast.Call | ast.Assign | ast.Attribute | ast.keyword
    target: str
    reason: str
    source_label: str


def _finding(parts: _SslFindingParts) -> Finding:
    """Build a TLS finding from the visitor's matched call details.

    Args:
        parts: Rule, unit, call location, target, reason, and source label collected for the match.

    Returns:
        Finding carrying the matched call span, advice that fits the effect of the call, and derived metadata.
    """
    definition = parts.definition
    # Hiding the warnings leaves certificate checks as they are, so the message must not claim that they are off.
    hides_warnings = parts.source_label == "warning-suppression"
    effect = "hides the warnings about requests without certificate checks" if hides_warnings else "disables TLS certificate verification"
    return Finding(
        rule_id=definition.id,
        message=f"{parts.reason} {effect}.",
        file_path=parts.unit.file.display_path,
        line=parts.node.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=parts.node.end_lineno,
        remediation=_HIDDEN_WARNINGS_REMEDIATION if hides_warnings else _TLS_REMEDIATION,
        secondary_pillars=definition.secondary_pillars,
        metadata=_finding_metadata(parts),
    )


def _finding_metadata(parts: _SslFindingParts) -> dict[str, str]:
    """Describe a TLS match for the finding metadata.

    Args:
        parts: Matched target and reason plus the rule and source label used for security metadata.

    Returns:
        New metadata dictionary containing the target, reason, and TLS source and sink classification.
    """
    return {
        "target": parts.target,
        "reason": parts.reason,
        **finding_security_metadata(
            parts.definition.id,
            source_label=parts.source_label,
            sink_label="tls-verification",
        ),
    }


def _target_names(target: ast.expr) -> set[str]:
    """Collect plain names from an assignment target or nested tuple or list.

    Args:
        target: Target expression to inspect recursively through tuple and list elements.

    Returns:
        Distinct bound names; an empty set for unsupported targets such as attributes.
    """
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, ast.Tuple | ast.List):
        return {name for item in target.elts for name in _target_names(item)}
    return set()


def _assigned_names(node: ast.AST) -> set[str]:
    """Collect bindings that invalidate aliases after a branching statement.

    Args:
        node: Statement subtree to inspect for stored names and nested definition bindings.

    Returns:
        Set of stored names and nested definition names, excluding bindings inside nested definition bodies.
    """
    collector = _AssignedNameCollector()
    collector.visit(node)
    return collector.names


class _AssignedNameCollector(ast.NodeVisitor):
    """Collect names assigned anywhere inside a statement subtree."""

    def __init__(self) -> None:
        self.names: set[str] = set()

    def visit_Name(self, node: ast.Name) -> None:
        """Record stored names.

        Args:
            node: Name node to inspect.

        Returns:
            None; store-context names are added to this collector's names.
        """
        if isinstance(node.ctx, ast.Store):
            self.names.add(node.id)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """Record a nested function definition name without visiting its body.

        Args:
            node: Function definition to record.

        Returns:
            None; the definition's name is added to this collector's names.
        """
        self.names.add(node.name)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        """Record a nested async function definition name without visiting its body.

        Args:
            node: Async function definition to record.

        Returns:
            None; the definition's name is added to this collector's names.
        """
        self.names.add(node.name)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        """Record a nested class definition name without visiting its body.

        Args:
            node: Class definition to record.

        Returns:
            None; the definition's name is added to this collector's names.
        """
        self.names.add(node.name)
