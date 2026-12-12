"""Check findings for unsigned algorithm entries and uses of unverified JWT claims.

The fixtures pin the warning's API label and keep verified decodes and log-only claims quiet.
"""

import pytest

from gruffpy.rule.security.jwt_verify_bypass_rule import JwtVerifyBypassRule
from tests.unit.rule.security._helpers import default_ctx, make_unit

_HEADER = "import logging\n\nimport jwt\nfrom jose import jwt as jose_jwt\n\nlogger = logging.getLogger(__name__)\n\n\n"

_REPORTED = (
    ("none-algorithm-keyword", "def read(token):\n    return jwt.decode(token, 'k', algorithms=['none'])\n", "algorithms=['none']"),
    ("none-algorithm-positional", "def read(token, key):\n    return jwt.decode(token, key, ('HS256', 'NONE'))\n", "algorithms=['none']"),
    (
        "verify-signature-option-used",
        "def read(token):\n    claims = jwt.decode(token, options={'verify_signature': False})\n    return claims['sub']\n",
        'options={"verify_signature": False}',
    ),
    (
        "dict-call-option-used",
        "def read(token):\n    return jwt.decode(token, options=dict(verify_signature=False))['sub']\n",
        'options={"verify_signature": False}',
    ),
    (
        "pyjwt-positional-options",
        "def read(token, key):\n    return jwt.decode(token, key, ['RS256'], {'verify_signature': False})\n",
        'options={"verify_signature": False}',
    ),
    (
        "jose-positional-options",
        "def read(token, key):\n    return jose_jwt.decode(token, key, ['RS256'], {'verify_signature': False})\n",
        'options={"verify_signature": False}',
    ),
    (
        "separate-local-imports",
        "def read(token):\n    import jwt as codec\n    return codec.decode(token, options={'verify_signature': False})\n"
        "\n\ndef read_json(text):\n    import json as codec\n    return codec.loads(text)\n",
        'options={"verify_signature": False}',
    ),
    (
        "claims-read-in-a-nested-function",
        "def read(token):\n    claims = jwt.decode(token, options={'verify_signature': False})\n\n"
        "    def subject():\n        return claims['sub']\n\n    return subject()\n",
        'options={"verify_signature": False}',
    ),
    ("legacy-verify-flag", "def read(token):\n    data = jwt.decode(token, verify=False)\n    return data['admin']\n", "verify=False"),
    ("jose-unverified-claims", "def read(token):\n    return jose_jwt.get_unverified_claims(token)['role']\n", "get_unverified_claims()"),
    (
        "claims-logged-and-used",
        "def read(token):\n    claims = jwt.decode(token, options={'verify_signature': False})\n"
        "    logger.info('sub %s', claims['sub'])\n    return claims['role']\n",
        'options={"verify_signature": False}',
    ),
    (
        "imported-decode-function",
        "from jwt import decode\n\n\ndef read(token):\n    return decode(token, options={'verify_signature': False})['sub']\n",
        'options={"verify_signature": False}',
    ),
)

_QUIET = (
    (
        "unverified-issuer-chooses-verifying-key",
        "def read(token, keys):\n    unverified = jwt.decode(token, options={'verify_signature': False})\n"
        "    return jwt.decode(token, keys[unverified['iss']], algorithms=['RS256'])\n",
    ),
    (
        "claims-only-logged",
        "def read(token):\n    claims = jwt.decode(token, options={'verify_signature': False})\n"
        "    logger.warning('rejected %s', claims.get('sub'))\n",
    ),
    ("claims-never-read", "def read(token):\n    claims = jwt.decode(token, options={'verify_signature': False})\n    return None\n"),
    ("decode-result-discarded", "def read(token):\n    jwt.decode(token, options={'verify_signature': False})\n"),
    (
        "nested-function-shadows-the-claims-name",
        "def read(token):\n    claims = jwt.decode(token, options={'verify_signature': False})\n\n"
        "    def subject(claims):\n        return claims['sub']\n\n    return subject\n",
    ),
    ("decode-inside-log-call", "def read(token):\n    print(jwt.decode(token, options={'verify_signature': False}))\n"),
    ("header-only", "def read(token):\n    return jwt.get_unverified_header(token)['kid']\n"),
    ("verified-decode", "def read(token, key):\n    return jwt.decode(token, key, algorithms=['HS256'])\n"),
    ("other-checks-off", "def read(token, key):\n    return jwt.decode(token, key, algorithms=['HS256'], options={'verify_exp': False})\n"),
    ("not-a-jwt-library", "import codec\n\n\ndef read(token):\n    return codec.decode(token, options={'verify_signature': False})['sub']\n"),
    ("parameter-shadows-import", "def read(jwt, token):\n    return jwt.decode(token, options={'verify_signature': False})\n"),
    (
        "effective-dict-option",
        "def read(token, key):\n    return jwt.decode(token, key, ['RS256'], options={'verify_signature': False, 'verify_signature': True})\n",
    ),
)


@pytest.mark.parametrize(("source", "api"), [case[1:] for case in _REPORTED], ids=[case[0] for case in _REPORTED])
def test_unsigned_or_unverified_use_reports(source: str, api: str) -> None:
    """Report one finding naming the unsigned algorithm entry or the API that reads unverified claims.

    Args:
        source: Function appended to the shared imports.
        api: Expected API spelling in the finding metadata.

    Returns:
        None. Checks the single finding's API.
    """
    findings = JwtVerifyBypassRule().analyse(make_unit(_HEADER + source), default_ctx())

    assert [finding.metadata["api"] for finding in findings] == [api]
    if api == "algorithms=['none']":
        assert "lists the unsigned `none` algorithm" in findings[0].message
    if api == "verify=False":
        assert "on PyJWT 1.x" in findings[0].message


@pytest.mark.parametrize("source", [case[1] for case in _QUIET], ids=[case[0] for case in _QUIET])
def test_verified_or_logged_use_stays_quiet(source: str) -> None:
    """Report nothing when the scope verifies a token, the claims are only logged or unread, or no JWT library is called.

    Args:
        source: Function appended to the shared imports.

    Returns:
        None. Checks that no finding is reported.
    """
    assert JwtVerifyBypassRule().analyse(make_unit(_HEADER + source), default_ctx()) == []
