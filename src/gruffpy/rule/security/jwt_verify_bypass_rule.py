"""Check how PyJWT and python-jose callers configure signature verification and use decoded claims.

Warn whenever a decode allowlist includes ``"none"``. Treat explicit verification opt-outs and unverified claims reads as review candidates.

Skip unused or log-only claims and scopes with another decode that leaves verification enabled, as in issuer-based key selection.
Header-only reads stay quiet because they do not expose decoded claims.
"""

import ast
import re
from collections.abc import Mapping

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
    is_false_constant,
    qualified_call_name,
    scope_bound_names,
    scopes_with_imports,
)

_DECODE_CALLS = frozenset({"jwt.decode", "jwt.decode_complete", "jwt.api_jwt.decode", "jose.jwt.decode"})
_UNVERIFIED_CLAIMS_CALLS = frozenset({"jose.jwt.get_unverified_claims"})
_JOSE_DECODE = "jose.jwt.decode"
_VERIFIED = "verified"
_UNSIGNED = "unsigned"
_UNVERIFIED = "unverified"
# First words of logging call names, so info, log_event and exception count and login does not.
_LOG_WORDS = frozenset({"critical", "debug", "error", "exception", "fatal", "info", "log", "print", "trace", "warn", "warning"})
_NAME_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_REMEDIATION = (
    "Decode with the issuer's key and an explicit list of signing algorithms, such as "
    '`jwt.decode(token, key, algorithms=["RS256"])`; read unverified claims only to choose that key or to log them.'
)


class JwtVerifyBypassRule(Rule):
    """Flag unsigned algorithm entries and uses of potentially unverified JWT claims."""

    ID = "security.jwt-verify-bypass"

    def definition(self) -> RuleDefinition:
        """Describe the JWT verification-bypass rule as a medium-confidence warning.

        Returns:
            Definition for the rule under the security pillar, enabled by default.
        """
        return RuleDefinition(
            id=self.ID,
            name="JWT signature not verified",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.WARNING,
            confidence=Confidence.MEDIUM,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Report unsigned algorithm entries and unverified claims used beyond logging.

        Check each module, class and function separately so another function's decode cannot silence a finding here.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            One finding per reported call; empty when the file has no syntax tree or never mentions jwt.
        """
        if unit.tree is None or "jwt" not in unit.source:
            return []
        definition = self.definition()
        findings: list[Finding] = []
        for _, nodes, aliases in scopes_with_imports(unit.tree):
            decodes = [(node, *decode) for node in nodes if isinstance(node, ast.Call) and (decode := _classify_decode(node, aliases))]
            has_verifying_decode = any(kind == _VERIFIED for _, kind, _, _ in decodes)
            for call, kind, target, api in decodes:
                if kind == _UNSIGNED or (kind == _UNVERIFIED and not has_verifying_decode and not _claims_reach_only_logging(call, nodes)):
                    findings.append(_build_finding(definition, unit, call, kind, target, api))
        return findings


def _classify_decode(call: ast.Call, aliases: Mapping[str, str]) -> tuple[str, str, str] | None:
    """Classify a JWT call from its explicit algorithm and verification options.

    Args:
        call: Call to classify.
        aliases: Imported names with the dotted paths they import.

    Returns:
        The kind, qualified target and API spelling for a recognized decode or claims read. None for other calls.
    """
    target = qualified_call_name(call, aliases)
    if target in _UNVERIFIED_CLAIMS_CALLS:
        return _UNVERIFIED, target, "get_unverified_claims()"
    if target is None or target not in _DECODE_CALLS:
        return None
    algorithms = _decode_argument(call, "algorithms", 2)
    if algorithms is not None and _allows_none_algorithm(algorithms):
        return _UNSIGNED, target, "algorithms=['none']"
    if _disables_signature_check(_decode_argument(call, "options", 3)):
        return _UNVERIFIED, target, 'options={"verify_signature": False}'
    verify = _decode_argument(call, "verify", 4) if target != _JOSE_DECODE else None
    if verify is not None and is_false_constant(verify):
        return _UNVERIFIED, target, "verify=False"
    return _VERIFIED, target, "decode()"


def _decode_argument(call: ast.Call, name: str, position: int) -> ast.expr | None:
    """Read an explicit decode argument by keyword or its position.

    Args:
        call: Recognized decoder invocation.
        name: Name of the parameter from the decoder signature.
        position: Zero-based position of the parameter.

    Returns:
        The argument expression if supplied directly. Unpacking can make its position ambiguous.
    """
    keyword = call_keyword(call, name)
    if keyword is not None:
        return keyword
    if len(call.args) > position and all(not isinstance(argument, ast.Starred) for argument in call.args[: position + 1]):
        return call.args[position]
    return None


def _allows_none_algorithm(algorithms: ast.expr) -> bool:
    """Return whether an algorithms value names the unsigned ``none`` algorithm.

    Args:
        algorithms: The decode call's algorithms value.

    Returns:
        True for the literal ``"none"``, in any case, alone or in a list, tuple or set literal.
    """
    values = algorithms.elts if isinstance(algorithms, ast.List | ast.Tuple | ast.Set) else [algorithms]
    return any(isinstance(value, ast.Constant) and isinstance(value.value, str) and value.value.lower() == "none" for value in values)


def _disables_signature_check(options: ast.expr | None) -> bool:
    """Return whether a decode's options turn the signature check off.

    Args:
        options: The decode call's options value, if any.

    Returns:
        True for a dict literal or ``dict(...)`` call that sets ``verify_signature`` to a false constant.
    """
    if isinstance(options, ast.Dict):
        pairs = zip(options.keys, options.values, strict=True)
        for key, item_value in reversed(tuple(pairs)):
            # An unpacked mapping or dynamic key later in the dictionary can override an earlier setting.
            if not isinstance(key, ast.Constant):
                return False
            if key.value == "verify_signature":
                return is_false_constant(item_value)
    if isinstance(options, ast.Call) and isinstance(options.func, ast.Name) and options.func.id == "dict":
        value = call_keyword(options, "verify_signature")
        return value is not None and is_false_constant(value)
    return False


def _claims_reach_only_logging(call: ast.Call, nodes: list[ast.AST]) -> bool:
    """Return whether the claims an unverified decode returns are only passed to logging calls in its scope.

    Args:
        call: The unverified decode.
        nodes: Nodes of the decode's scope.

    Returns:
        True when the call itself is a logging argument, its result is discarded, or it is assigned to a name that is read
        only inside logging-call arguments, or never read. False when its result is used any other way, including by a
        function or class nested in the scope.
    """
    logged = _logged_node_ids(nodes)
    # A decode written as its own statement returns claims that nothing reads.
    if id(call) in logged or any(isinstance(node, ast.Expr) and node.value is call for node in nodes):
        return True
    names: list[str] = []
    for node in nodes:
        if isinstance(node, ast.Assign) and node.value is call:
            names.extend(target.id for target in node.targets if isinstance(target, ast.Name))
        elif isinstance(node, ast.AnnAssign | ast.NamedExpr) and node.value is call and isinstance(node.target, ast.Name):
            names.append(node.target.id)
    if not names:
        return False
    reads = [node for node in nodes if isinstance(node, ast.Name) and node.id in names and isinstance(node.ctx, ast.Load)]
    if not all(id(read) in logged for read in reads):
        return False
    nested_scopes = (node for node in nodes if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef))
    return not any(_nested_scope_uses(nested, names) for nested in nested_scopes)


def _nested_scope_uses(scope: ast.AST, names: list[str]) -> bool:
    """Return whether a nested function or class reads the enclosing scope's claims outside a logging call.

    Args:
        scope: Function or class defined in the scope that decoded the claims.
        names: Names the claims were assigned to in that enclosing scope.

    Returns:
        True for a read such as ``return claims["sub"]`` in a closure. False when every read is a logging argument, or when
        the nested code binds the name itself, as a parameter called ``claims`` does.
    """
    inner = [node for node in walk_subtree(scope) if node is not scope]
    shadowed = scope_bound_names(inner)
    logged = _logged_node_ids(inner)
    return any(
        isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in names and node.id not in shadowed and id(node) not in logged
        for node in inner
    )


def _logged_node_ids(nodes: list[ast.AST]) -> set[int]:
    """Collect the identities of every node inside the arguments of a logging call in one scope.

    Args:
        nodes: Nodes of one scope.

    Returns:
        Node identities, so a read can be matched to the exact node rather than to an equal-looking one.
    """
    logged: set[int] = set()
    for node in nodes:
        if isinstance(node, ast.Call) and _is_log_call(node):
            for argument in (*node.args, *(keyword.value for keyword in node.keywords)):
                logged.update(id(inner) for inner in walk_subtree(argument))
    return logged


def _is_log_call(call: ast.Call) -> bool:
    """Return whether a call's own name starts with a logging word, as ``logger.info`` and ``print`` do.

    Args:
        call: Call to judge.

    Returns:
        True when the first word of the called name or method is a logging word.
    """
    function = call.func
    name = function.id if isinstance(function, ast.Name) else function.attr if isinstance(function, ast.Attribute) else ""
    words = _NAME_WORD.findall(name)
    return bool(words) and words[0].lower() in _LOG_WORDS


def _build_finding(definition: RuleDefinition, unit: AnalysisUnit, call: ast.Call, kind: str, target: str, api: str) -> Finding:
    """Build the finding for an unsigned decode or an unverified claims read.

    Args:
        definition: Rule metadata supplying identity and classification.
        unit: Source unit supplying the displayed file path.
        call: Reported call.
        kind: Unsigned or unverified.
        target: Qualified call target shown in the message.
        api: API spelling stored in the metadata.

    Returns:
        A finding whose message names the call and what it skips.
    """
    if kind == _UNSIGNED:
        message = f"`{target}(...)` lists the unsigned `none` algorithm. Keep the allowlist to algorithms that verify a signature."
    elif api == "verify=False":
        message = f"`{target}(...)` uses `verify=False`, which disables signature checks on PyJWT 1.x and is ignored on newer releases."
    else:
        message = f"`{target}(...)` reads JWT claims without verifying the signature, and this code uses them beyond logging."
    return Finding(
        rule_id=definition.id,
        message=message,
        file_path=unit.file.display_path,
        line=call.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=call.end_lineno,
        remediation=_REMEDIATION,
        secondary_pillars=definition.secondary_pillars,
        metadata={"api": api},
    )
