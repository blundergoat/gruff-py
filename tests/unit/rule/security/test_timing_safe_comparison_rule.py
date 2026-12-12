"""Pin when ``security.timing-safe-comparison`` reports a secret digest compared with ``==`` or ``!=``."""

import pytest

from gruffpy.rule.security.timing_safe_comparison_rule import TimingSafeComparisonRule
from tests.unit.rule.security._helpers import default_ctx, make_unit

_HEADER = "import base64\nimport hashlib\nimport hmac\nfrom hashlib import sha256\n\nSECRET = b'k'\nEMPTY = ''\n\n\n"

_REPORTED = (
    (
        "concatenated-webhook-hmac",
        "def check(body, signature):\n"
        "    expected = 'sha256=' + hmac.new(SECRET, body, hashlib.sha256).hexdigest()\n"
        "    return expected != signature\n",
        "hmac",
        "!=",
    ),
    (
        "hmac-object-updated-then-read",
        "def check(body, header):\n    mac = hmac.new(SECRET, digestmod=hashlib.sha256)\n"
        "    mac.update(body)\n    return mac.hexdigest() == header\n",
        "hmac",
        "==",
    ),
    (
        "same-module-helper-returns-encoded-hmac",
        "def make_mac(body):\n    return base64.b64encode(hmac.digest(SECRET, body, 'sha256')).decode()\n\n\n"
        "def check(body, header):\n    return make_mac(body) == header\n",
        "hmac",
        "==",
    ),
    (
        "helper-import-is-local",
        "def make_mac(body):\n    import hmac as algorithm\n    return algorithm.digest(SECRET, body, 'sha256')\n"
        "\n\ndef check(body, header):\n    return make_mac(body) == header\n"
        "\n\ndef read(text):\n    import json as algorithm\n    return algorithm.loads(text)\n",
        "hmac",
        "==",
    ),
    (
        "password-derived-key",
        "def check(password, salt, stored):\n    return hashlib.pbkdf2_hmac('sha256', password, salt, 1000) == stored\n",
        "hmac",
        "==",
    ),
    (
        "hash-beside-password-name",
        "def check(user, given):\n    return sha256(given.encode()).hexdigest() == user.password_hash\n",
        "hash",
        "==",
    ),
    (
        "hash-hex-beside-session-name",
        "def check(data, session_value):\n    return hashlib.sha256(data).digest().hex() == session_value\n",
        "hash",
        "==",
    ),
    (
        "submitted-password-compared-with-stored-hash",
        "def check(request, users):\n"
        "    username = request.POST['username']\n"
        "    password = request.POST['password']\n"
        "    password = hashlib.sha256(password.encode()).hexdigest()\n"
        "    return users[username]['password'] == password\n",
        "hash",
        "==",
    ),
    (
        "session-text-hash-key-with-credential-name",
        "def check(data, session):\n    return sha256(data).hexdigest() == str(session.get('password_text_hash', ''))\n",
        "hash",
        "==",
    ),
    (
        "session-text-hash-key-with-secret-fallback",
        "def check(data, session, password):\n    return sha256(data).hexdigest() == str(session.get('last_response_text_hash', password))\n",
        "hash",
        "==",
    ),
    (
        "mac-compared-with-session-text-hash-key",
        "def check(data, session):\n    return hmac.new(SECRET, data, 'sha256').hexdigest() == str(session.get('last_response_text_hash', ''))\n",
        "hmac",
        "==",
    ),
    (
        "parameter-reassigned-a-literal-is-not-constant",
        "def check(body, signature):\n    if signature is None:\n        signature = ''\n"
        "    return hmac.new(SECRET, body, hashlib.sha256).hexdigest() == signature\n",
        "hmac",
        "==",
    ),
    (
        "literal-default-rebound-by-unpacking-is-not-constant",
        "def check(body, header):\n    expected = ''\n    if '=' in header:\n        _, expected = header.split('=', 1)\n"
        "    return hmac.new(SECRET, body, hashlib.sha256).hexdigest() == expected\n",
        "hmac",
        "==",
    ),
    (
        "literal-default-rebound-by-a-loop-is-not-constant",
        "def check(body, headers):\n    expected = ''\n    for expected in headers:\n        pass\n"
        "    return hmac.new(SECRET, body, hashlib.sha256).hexdigest() == expected\n",
        "hmac",
        "==",
    ),
    (
        "method-scope",
        "class Hook:\n    def check(self, body, header):\n        return hmac.new(SECRET, body, 'sha256').hexdigest() == header\n",
        "hmac",
        "==",
    ),
    (
        "module-scope",
        "import sys\n\nif hmac.new(SECRET, b'x', 'sha256').hexdigest() == sys.argv[1]:\n    print('ok')\n",
        "hmac",
        "==",
    ),
)

_QUIET = (
    (
        "compare-digest",
        "def check(body, signature):\n    expected = hmac.new(SECRET, body, hashlib.sha256).hexdigest()\n"
        "    return hmac.compare_digest(expected, signature)\n",
    ),
    ("hash-of-public-content", "def check(path, expected):\n    return hashlib.sha256(open(path, 'rb').read()).hexdigest() == expected\n"),
    (
        "session-response-text-fingerprint",
        "def text_hash(text):\n    return hashlib.sha256(text.encode()).hexdigest()\n\n\n"
        "def is_duplicate(session, response, text):\n"
        "    state = str(response.get('state', ''))\n"
        "    fingerprint = text_hash(text)\n"
        "    duplicate = (state == str(session.get('last_response_state', ''))\n"
        "                 and fingerprint == str(session.get('last_final_response_text_hash', '')))\n"
        "    session['last_final_response_text_hash'] = fingerprint\n"
        "    return duplicate\n",
    ),
    ("literal-in-header-is-not-a-name", "def check(data, headers):\n    return hashlib.sha256(data).hexdigest() == headers['X-Signature']\n"),
    ("module-constant", "def check(body):\n    return hmac.new(SECRET, body, 'sha256').hexdigest() == EMPTY\n"),
    ("none-literal", "def check(body):\n    return hmac.digest(SECRET, body, 'sha256') != None\n"),
    ("local-literal", "def check(body):\n    expected = ''\n    return hmac.new(SECRET, body, 'sha256').hexdigest() == expected\n"),
    ("secret-name-without-digest", "def check(signature_hash, other):\n    return signature_hash == other\n"),
    ("parameter-shadows-hmac", "def check(hmac, header):\n    return hmac.digest() == header\n"),
    ("helper-without-digest", "def make(body):\n    return body.upper()\n\n\ndef check(body, signature):\n    return make(body) == signature\n"),
    (
        "helpers-do-not-chain",
        "def inner(body):\n    return hmac.digest(SECRET, body, 'sha256')\n\n\ndef outer(body):\n    return inner(body)\n\n\n"
        "def check(body, signature):\n    return outer(body) == signature\n",
    ),
    ("ordering-comparison", "def check(body, signature):\n    return hmac.new(SECRET, body, 'sha256').hexdigest() < signature\n"),
)


@pytest.mark.parametrize(("source", "digest", "operator"), [case[1:] for case in _REPORTED], ids=[case[0] for case in _REPORTED])
def test_secret_digest_comparison_reports(source: str, digest: str, operator: str) -> None:
    """Report one finding, with the digest kind and operator, for a secret digest compared without constant time.

    Args:
        source: Function body appended to the shared imports.
        digest: Expected digest kind in the finding metadata.
        operator: Expected comparison operator in the finding metadata.

    Returns:
        None. Checks the single finding and its metadata.
    """
    findings = TimingSafeComparisonRule().analyse(make_unit(_HEADER + source), default_ctx())

    assert [(finding.metadata["digest"], finding.metadata["comparison"]) for finding in findings] == [(digest, operator)]


@pytest.mark.parametrize("source", [case[1] for case in _QUIET], ids=[case[0] for case in _QUIET])
def test_safe_or_public_comparison_stays_quiet(source: str) -> None:
    """Report nothing for a constant-time comparison, a public hash, a constant, or a value with no computed digest.

    Args:
        source: Function body appended to the shared imports.

    Returns:
        None. Checks that no finding is reported.
    """
    assert TimingSafeComparisonRule().analyse(make_unit(_HEADER + source), default_ctx()) == []


def test_assignment_chain_past_the_recursion_limit_does_not_stop_the_rule() -> None:
    """Skip a comparison whose digest passes through thousands of assignments and still report a later function.

    The chain is several times longer than the depth where a fresh process first overflows, because that depth moves.

    Returns:
        None. Checks that only the short function's comparison is reported.
    """
    chain = "".join(f"    v{index} = v{index - 1}\n" for index in range(1, 3000))
    source = (
        "def long_chain(body, signature):\n    v0 = hmac.digest(SECRET, body, 'sha256')\n" + chain + "    return v2999 == signature\n\n\n"
        "def short(body, signature):\n    return hmac.digest(SECRET, body, 'sha256') == signature\n"
    )

    lines = (_HEADER + source).splitlines()
    short_line = lines.index("    return hmac.digest(SECRET, body, 'sha256') == signature") + 1

    findings = TimingSafeComparisonRule().analyse(make_unit(_HEADER + source), default_ctx())

    assert [finding.line for finding in findings] == [short_line]


def test_file_without_hash_modules_is_skipped() -> None:
    """Report nothing for a file that never names hashlib or hmac, even when it compares a secret-named value.

    Returns:
        None. Checks that no finding is reported.
    """
    source = "def check(signature, expected):\n    return signature == expected\n"

    assert TimingSafeComparisonRule().analyse(make_unit(source), default_ctx()) == []
