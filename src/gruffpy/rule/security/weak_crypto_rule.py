"""Show weak or unsuitable fast-hash findings in security-sensitive code.

Users see MD5/SHA1 warnings when arguments or surrounding names suggest
passwords, tokens, signatures, or similar material. A literal
``usedforsecurity=False`` marks only those weak-hash calls as non-security use.
A weak hash over fresh random bytes, such as an HTTP Digest client nonce, stays
quiet unless password material reaches it.
Fast SHA-256/SHA-512 password storage remains visible and requires a KDF.
"""

import ast
from collections.abc import Callable

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.node_index import child_nodes, walk_subtree
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.rule import Rule
from gruffpy.rule.security._digest_extension import skipped_digest_calls
from gruffpy.rule.security._security_metadata import finding_security_metadata
from gruffpy.rule.security._security_node_helper import (
    call_keyword,
    call_target_name,
    calls_to,
    feeds_security_name,
    has_security_smell,
    scopes_with_imports,
)

_WEAK_ALGORITHMS: frozenset[str] = frozenset({"md5", "sha1"})
_FAST_PASSWORD_HASH_ALGORITHMS: frozenset[str] = frozenset({"sha256", "sha512"})
# A bare name counts as well, for a file that reaches hashlib through its own module.
_HASH_TARGETS: frozenset[str] = frozenset(
    {"hashlib.new"} | {f"{prefix}{name}" for prefix in ("hashlib.", "") for name in _WEAK_ALGORITHMS | _FAST_PASSWORD_HASH_ALGORITHMS}
)
_SOURCE_NEEDLES: tuple[str, ...] = ("hashlib", "md5", "sha1", "sha256", "sha512")
_PASSWORD_HASH_TOKENS: frozenset[str] = frozenset({"password", "passwd", "passphrase"})
_FRESH_RANDOM_BYTE_SOURCES: frozenset[str] = frozenset({"os.urandom", "secrets.token_bytes", "secrets.token_hex", "secrets.token_urlsafe"})


class WeakCryptoRule(Rule):
    """Turn security-sensitive hash choices into focused user warnings.

    The scanner reaches this rule after parsing calls and their parent context.
    Users receive its findings in the same CLI and report flows as other rules.
    """

    ID = "security.weak-crypto"

    def definition(self) -> RuleDefinition:
        """Describe the weak-crypto rule as a high-confidence warning.

        Name-based context checks suppress calls without security cues; recognized targets include qualified and bare hash names.

        Returns:
            Definition for the weak-crypto rule under the security pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Weak cryptographic hash",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.WARNING,
            confidence=Confidence.HIGH,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag MD5/SHA1 in inferred security contexts and SHA256/SHA512 in inferred password contexts.

        For MD5 and SHA1, either a literal usedforsecurity=False or reading digest_size on an argument-free constructor suppresses the finding.

        Args:
            unit: Parsed source file to inspect (with parent links).
            context: Rule execution context (unused - no thresholds).

        Returns:
            One finding per matched hash call; empty when none match or the unit has no parsed tree.
        """
        if unit.tree is None or not any(needle in unit.source for needle in _SOURCE_NEEDLES):
            return []
        definition = self.definition()
        findings: list[Finding] = []
        skipped_calls = skipped_digest_calls(unit.tree)
        for _, nodes, aliases in scopes_with_imports(unit.tree):
            for call, target in calls_to(_HASH_TARGETS, nodes, aliases):
                algorithm = _hash_algorithm(call, target)
                source_label = _weak_hash_source(call, algorithm)
                if source_label is not None and call not in skipped_calls:
                    findings.append(_finding_for_call(definition, unit.file.display_path, call, algorithm, source_label))
        return findings


def _hash_algorithm(call: ast.Call, target: str) -> str:
    """Name the algorithm a hash call uses.

    Args:
        call: Call to a hash constructor.
        target: Dotted name of that constructor.

    Returns:
        Lowercase name such as ``md5``, read from the first argument of ``hashlib.new("md5")``. Empty when that argument is not a literal string.
    """
    if target != "hashlib.new":
        return target.rsplit(".", 1)[-1]
    name = call.args[0] if call.args else call_keyword(call, "name")
    return name.value.lower() if isinstance(name, ast.Constant) and isinstance(name.value, str) else ""


def _weak_hash_source(call: ast.Call, algorithm: str) -> str | None:
    """Decide whether a hash call meets the rule's security-context heuristics.

    Args:
        call: Hash call with parent links.
        algorithm: Lowercase algorithm name.

    Returns:
        Source label for the finding, or None when the call is outside the detection scope or explicitly exempted.
    """
    # MD5/SHA1 have the standard-library opt-out; no other candidate uses it.
    if algorithm in _WEAK_ALGORITHMS:
        parent = getattr(call, "parent", None)
        # Reading an empty constructor's digest size does not hash security material.
        if not call.args and not call.keywords and isinstance(parent, ast.Attribute) and parent.attr == "digest_size":
            return None
        # A literal False tells the user-facing rule this hash is intentionally non-security.
        if _has_literal_usedforsecurity_opt_out(call):
            return None
        if not _has_security_context_smell(call):
            return None
        # Another digest adds no entropy to a nonce whose unpredictability comes from fresh random bytes.
        if _hashes_fresh_random_bytes(call) and not _has_password_hashing_context_smell(call):
            return None
        return "security-sensitive-material"
    if algorithm in _FAST_PASSWORD_HASH_ALGORITHMS and _has_password_hashing_context_smell(call):
        return "password-material"
    return None


def _has_literal_usedforsecurity_opt_out(hash_call: ast.Call) -> bool:
    """Recognise only the user's explicit boolean ``usedforsecurity=False``.

    Args:
        hash_call: MD5/SHA1 call whose keyword arguments are being checked.

    Returns:
        True only for literal False; other values return False and leave the remaining warning checks in force.
    """
    non_security_value = call_keyword(hash_call, "usedforsecurity")
    # An omitted keyword or **mapping gives the scanner no literal opt-out evidence.
    if non_security_value is None:
        return False
    return isinstance(non_security_value, ast.Constant) and non_security_value.value is False


def _hashes_fresh_random_bytes(hash_call: ast.Call) -> bool:
    """Decide whether fresh random bytes reach a weak hash's positional input without password material.

    Names count when an earlier assignment or augmented assignment in the same function binds them to random bytes;
    a later plain assignment replaces that state.

    Args:
        hash_call: MD5/SHA1 call whose positional arguments are inspected.

    Returns:
        True when a recognized random-byte call or random-bound name reaches the arguments and no password-bound name does.
    """
    random_names, password_names = _random_and_password_bindings(hash_call)
    reaches_random_bytes = False
    for arg in hash_call.args:
        for node in walk_subtree(arg):
            if isinstance(node, ast.Name) and node.id in password_names:
                return False
            if _is_fresh_random_byte_call(node) or (isinstance(node, ast.Name) and node.id in random_names):
                reaches_random_bytes = True
    return reaches_random_bytes


def _random_and_password_bindings(hash_call: ast.Call) -> tuple[set[str], set[str]]:
    """Follow preceding name bindings and require a straight-line assignment to prove randomness.

    Args:
        hash_call: Call whose enclosing function or module supplies the bindings.

    Returns:
        Names bound to fresh random bytes, and names bound to password material, just before the call.
    """
    scope: ast.AST | None = getattr(hash_call, "parent", None)
    while scope is not None and not isinstance(scope, ast.FunctionDef | ast.AsyncFunctionDef | ast.Module):
        scope = getattr(scope, "parent", None)
    random_names: set[str] = set()
    password_names: set[str] = set()
    if scope is None:
        return random_names, password_names
    for statement in _bindings_before(scope, hash_call):
        value = statement.value
        if value is None:
            continue
        names = _target_names(statement.targets if isinstance(statement, ast.Assign) else [statement.target])
        has_password = _value_reaches(value, password_names, _is_password_material_node)
        # A nested write may replace random bytes or introduce a password on another path.
        if getattr(statement, "parent", None) is not scope:
            random_names.difference_update(names)
            if has_password:
                password_names.update(names)
            continue
        has_random = _value_reaches(value, random_names, _is_fresh_random_byte_call)
        for name in names:
            # A direct assignment replaces the earlier value. An augmented assignment keeps it.
            if not isinstance(statement, ast.AugAssign):
                random_names.discard(name)
                password_names.discard(name)
            if has_random:
                random_names.add(name)
            if has_password:
                password_names.add(name)
    return random_names, password_names


def _bindings_before(scope: ast.AST, hash_call: ast.Call) -> list[ast.Assign | ast.AnnAssign | ast.AugAssign]:
    """Collect the scope's assignments that end before the hash call starts.

    Args:
        scope: Function or module whose statements are searched; nested functions, lambdas and classes are skipped.
        hash_call: Call whose start position bounds the search.

    Returns:
        Assignments in source order.
    """
    found: list[ast.Assign | ast.AnnAssign | ast.AugAssign] = []
    pending = list(child_nodes(scope))
    while pending:
        node = pending.pop()
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda):
            continue
        if isinstance(node, ast.Assign | ast.AnnAssign | ast.AugAssign) and (node.end_lineno or node.lineno, node.end_col_offset or 0) <= (
            hash_call.lineno,
            hash_call.col_offset,
        ):
            found.append(node)
        pending.extend(child_nodes(node))
    return sorted(found, key=lambda statement: (statement.lineno, statement.col_offset))


def _target_names(targets: list[ast.expr]) -> list[str]:
    """List plain names assigned by direct targets, without unpacking tuples or reading attributes.

    Args:
        targets: Assignment targets to inspect.

    Returns:
        Identifiers of the direct name targets.
    """
    return [target.id for target in targets if isinstance(target, ast.Name)]


def _value_reaches(value: ast.expr, bound_names: set[str], matches_node: Callable[[ast.AST], bool]) -> bool:
    """Check whether an assigned value contains a matching node or a name already bound to one.

    Args:
        value: Assigned expression to walk.
        bound_names: Names that already carry the property.
        matches_node: Test for a node that introduces the property directly.

    Returns:
        True when any node in the value matches or names a bound variable.
    """
    return any(matches_node(node) or (isinstance(node, ast.Name) and node.id in bound_names) for node in walk_subtree(value))


def _is_fresh_random_byte_call(node: ast.AST) -> bool:
    """Recognize qualified standard-library calls that return fresh random bytes or text.

    Args:
        node: Expression node to test.

    Returns:
        True for ``os.urandom`` and the ``secrets.token_*`` helpers.
    """
    return isinstance(node, ast.Call) and call_target_name(node) in _FRESH_RANDOM_BYTE_SOURCES


def _is_password_material_node(node: ast.AST) -> bool:
    """Recognize a name or attribute leaf that contains a password-material token.

    Args:
        node: Expression node to test.

    Returns:
        True when the node's name contains a configured password-material token.
    """
    name = _security_name(node)
    return name is not None and _has_password_hashing_smell(name)


def _finding_for_call(
    definition: RuleDefinition,
    file_path: str,
    call: ast.Call,
    algorithm: str,
    source_label: str,
) -> Finding:
    """Build a weak-hash finding with remediation selected for the algorithm group.

    Args:
        definition: Rule metadata supplying identity and classification.
        file_path: Displayed source path for the finding.
        call: Matched hash call supplying its source range.
        algorithm: Recognized hash name; configured fast password hashes select password-storage remediation.
        source_label: Security-source classification passed into the finding metadata.

    Returns:
        A finding recording the algorithm, supplied source classification and fast-hash sink.
    """
    password_hashing = algorithm in _FAST_PASSWORD_HASH_ALGORITHMS
    remediation = (
        "Use ``hashlib.scrypt`` / ``argon2`` / ``bcrypt`` for password storage."
        if password_hashing
        else ("Use ``hashlib.sha256``/``sha512`` for content hashing or ``hashlib.scrypt`` / ``argon2`` / ``bcrypt`` for password storage.")
    )
    problem = (
        "hashes a password with a fast algorithm - use a password-hashing KDF"
        if password_hashing
        else "used in a security-smelling context - prefer SHA-256+ or a password-hashing KDF"
    )
    return Finding(
        rule_id=definition.id,
        message=f"`hashlib.{algorithm}` {problem}.",
        file_path=file_path,
        line=call.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=call.end_lineno,
        remediation=remediation,
        secondary_pillars=definition.secondary_pillars,
        metadata={
            "algorithm": algorithm,
            **finding_security_metadata(
                definition.id,
                source_label=source_label,
                sink_label="fast-hash",
            ),
        },
    )


def _has_security_context_smell(call: ast.Call) -> bool:
    """Find security-smelling names in positional arguments or the nearest relevant parent.

    Args:
        call: Hash call whose argument names and attached parent chain are inspected.

    Returns:
        True when an argument name or the first enclosing plain assignment or function matches the security-name heuristic.
    """
    return _has_security_smelling_argument(call) or feeds_security_name(call)


def _has_security_smelling_argument(call: ast.Call) -> bool:
    """Look for security-smelling name nodes within positional arguments.

    Args:
        call: Call whose positional argument subtrees are walked.

    Returns:
        True when a Name identifier in a positional subtree matches the security heuristic; attribute names and the outer call's keyword arguments are
        excluded.
    """
    for arg in call.args:
        for node in walk_subtree(arg):
            if isinstance(node, ast.Name) and (has_security_smell(node.id) or _has_password_hashing_smell(node.id)):
                return True
    return False


def _has_password_hashing_context_smell(call: ast.Call) -> bool:
    """Look for password-material names in positional arguments or the nearest relevant parent.

    Args:
        call: Hash call whose argument subtrees and attached parent chain are inspected.

    Returns:
        True when either the argument or parent-name heuristic finds password-related text.
    """
    return _has_password_hashing_argument(call) or _has_password_hashing_parent(call)


def _has_password_hashing_argument(call: ast.Call) -> bool:
    """Look for password-material names and attribute leaves in positional arguments.

    Args:
        call: Call whose positional argument subtrees are walked.

    Returns:
        True when any visited name or attribute leaf contains a configured password-material token.
    """
    for arg in call.args:
        for node in walk_subtree(arg):
            name = _security_name(node)
            if name is not None and _has_password_hashing_smell(name):
                return True
    return False


def _has_password_hashing_parent(call: ast.Call) -> bool:
    """Check the nearest enclosing plain assignment or function for a password-material name.

    Stop at the first plain assignment or function even when its names do not match; other enclosing node types are skipped.

    Args:
        call: Call with optional parent links to traverse toward enclosing syntax.

    Returns:
        The first plain assignment or function's name-test result, or False when no such parent is found.
    """
    parent = getattr(call, "parent", None)
    while parent is not None:
        if isinstance(parent, ast.Assign):
            return _has_password_hashing_target(parent.targets)
        if isinstance(parent, ast.FunctionDef | ast.AsyncFunctionDef):
            return bool(_has_password_hashing_smell(parent.name))
        parent = getattr(parent, "parent", None)
    return False


def _has_password_hashing_target(targets: list[ast.expr]) -> bool:
    """Check direct assignment names and attribute leaves for password-material text.

    Args:
        targets: Assignment target expressions to inspect without unpacking tuple or list targets.

    Returns:
        True when any supported target name contains a configured password-material token.
    """
    return any(name is not None and _has_password_hashing_smell(name) for target in targets for name in [_target_security_name(target)])


def _target_security_name(target: ast.expr) -> str | None:
    """Extract the direct name or attribute leaf from an assignment target.

    Args:
        target: Assignment target expression to classify without descending into it.

    Returns:
        The identifier or terminal attribute name, or None for unsupported target shapes.
    """
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return None


def _security_name(node: ast.AST) -> str | None:
    """Extract a name identifier or attribute leaf from an expression.

    Args:
        node: AST node to inspect without traversing its children.

    Returns:
        The identifier or terminal attribute name, or None for other node types.
    """
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _has_password_hashing_smell(name: str) -> bool:
    """Match configured password-material tokens within a lowercased name.

    Args:
        name: Identifier or attribute spelling to search case-insensitively.

    Returns:
        True when the lowercased name contains any configured password-material token.
    """
    lowered = name.lower()
    return any(token in lowered for token in _PASSWORD_HASH_TOKENS)
