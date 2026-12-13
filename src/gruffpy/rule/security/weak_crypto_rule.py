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
from gruffpy.parser.node_index import walk_nodes
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.rule import Rule
from gruffpy.rule.security._digest_extension import skipped_digest_calls
from gruffpy.rule.security._security_metadata import finding_security_metadata
from gruffpy.rule.security._security_node_helper import (
    call_keyword,
    call_target_name,
    has_security_smell,
)

_WEAK_ALGORITHMS: frozenset[str] = frozenset({"md5", "sha1"})
_FAST_PASSWORD_HASH_ALGORITHMS: frozenset[str] = frozenset({"sha256", "sha512"})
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
        for node in walk_nodes(unit.tree):
            candidate = _weak_crypto_call(node)
            if candidate is None:
                continue
            call, algorithm, source_label = candidate
            if call in skipped_calls:
                continue
            findings.append(_finding_for_call(definition, unit.file.display_path, call, algorithm, source_label))
        return findings


def _weak_crypto_call(node: ast.AST) -> tuple[ast.Call, str, str] | None:
    """Identify weak or fast hash calls that meet the rule's security-context heuristics.

    Args:
        node: Parsed user syntax; non-call nodes cannot become hash findings.

    Returns:
        Call, algorithm, and source label, or None when the call is outside the detection scope or explicitly exempted.
    """
    if not isinstance(node, ast.Call):
        return None
    call_target = call_target_name(node)
    # Dynamic targets have no stable algorithm name for a high-confidence finding.
    if call_target is None:
        return None
    weak_algorithm = _weak_algorithm(call_target)
    # MD5/SHA1 have the standard-library opt-out; no other candidate uses it.
    if weak_algorithm is not None:
        parent = getattr(node, "parent", None)
        # Reading an empty constructor's digest size does not hash security material.
        if not node.args and not node.keywords and isinstance(parent, ast.Attribute) and parent.attr == "digest_size":
            return None
        # A literal False tells the user-facing rule this hash is intentionally non-security.
        if _has_literal_usedforsecurity_opt_out(node):
            return None
        if not _has_security_context_smell(node):
            return None
        # Another digest adds no entropy to a nonce whose unpredictability comes from fresh random bytes.
        if _hashes_fresh_random_bytes(node) and not _has_password_hashing_context_smell(node):
            return None
        return node, weak_algorithm, "security-sensitive-material"
    fast_password_algorithm = _fast_password_hash_algorithm(call_target)
    if fast_password_algorithm is None or not _has_password_hashing_context_smell(node):
        return None
    return node, fast_password_algorithm, "password-material"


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
        for node in ast.walk(arg):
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
    pending = list(ast.iter_child_nodes(scope))
    while pending:
        node = pending.pop()
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda):
            continue
        if isinstance(node, ast.Assign | ast.AnnAssign | ast.AugAssign) and (node.end_lineno or node.lineno, node.end_col_offset or 0) <= (
            hash_call.lineno,
            hash_call.col_offset,
        ):
            found.append(node)
        pending.extend(ast.iter_child_nodes(node))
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
    return any(matches_node(node) or (isinstance(node, ast.Name) and node.id in bound_names) for node in ast.walk(value))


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
    return Finding(
        rule_id=definition.id,
        message=(f"`hashlib.{algorithm}` used in a security-smelling context - prefer SHA-256+ or a password-hashing KDF."),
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


def _weak_algorithm(target: str) -> str | None:
    """Recognize the bare and hashlib-qualified spellings of MD5 and SHA1.

    Args:
        target: Dotted or bare call-target spelling to compare with the weak-hash names.

    Returns:
        The matched weak algorithm name, or None when the spelling is not recognized.
    """
    if target in {"hashlib.md5", "hashlib.sha1"}:
        return target.split(".")[-1]
    if target in _WEAK_ALGORITHMS:
        # A hash imported by its original name from hashlib can be called without the module prefix.
        return target
    return None


def _fast_password_hash_algorithm(target: str) -> str | None:
    """Recognize bare or hashlib-qualified SHA-256 and SHA-512 calls for the password-hashing check.

    Args:
        target: Dotted or bare call-target spelling to compare with the fast password-hash names.

    Returns:
        The matched fast hash algorithm name, or None when the spelling is not recognized.
    """
    if target in {"hashlib.sha256", "hashlib.sha512"}:
        return target.split(".")[-1]
    if target in _FAST_PASSWORD_HASH_ALGORITHMS:
        return target
    return None


def _has_security_context_smell(call: ast.Call) -> bool:
    """Find security-smelling names in positional arguments or the nearest relevant parent.

    Args:
        call: Hash call whose argument names and attached parent chain are inspected.

    Returns:
        True when an argument name or the first enclosing plain assignment or function matches the security-name heuristic.
    """
    return _has_security_smelling_argument(call) or _has_security_smelling_parent(call)


def _has_security_smelling_argument(call: ast.Call) -> bool:
    """Look for security-smelling name nodes within positional arguments.

    Args:
        call: Call whose positional argument subtrees are walked.

    Returns:
        True when a Name identifier in a positional subtree matches the security heuristic; attribute names and the outer call's keyword arguments are
        excluded.
    """
    for arg in call.args:
        for node in ast.walk(arg):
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
        for node in ast.walk(arg):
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


def _has_security_smelling_parent(call: ast.Call) -> bool:
    """Check the nearest enclosing plain assignment or function for a security-smelling name.

    Stop at the first plain assignment or function even when its names do not match; other enclosing node types are skipped.

    Args:
        call: Call with optional parent links to traverse toward enclosing syntax.

    Returns:
        The first plain assignment or function's name-test result, or False when no such parent is found.
    """
    parent = getattr(call, "parent", None)
    while parent is not None:
        if isinstance(parent, ast.Assign):
            return _has_security_smelling_target(parent.targets)
        if isinstance(parent, ast.FunctionDef | ast.AsyncFunctionDef):
            return bool(has_security_smell(parent.name))
        parent = getattr(parent, "parent", None)
    return False


def _has_security_smelling_target(targets: list[ast.expr]) -> bool:
    """Check direct assignment names and attribute leaves for security-related text.

    Args:
        targets: Assignment target expressions to inspect without unpacking tuple or list targets.

    Returns:
        True when any supported target name matches the security-name heuristic.
    """
    return any(name is not None and has_security_smell(name) for target in targets for name in [_target_security_name(target)])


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
