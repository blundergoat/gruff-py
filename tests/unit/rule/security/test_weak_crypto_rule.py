"""User-visible decisions for weak and fast password-hash findings.

Scanner users see warnings for security-sensitive MD5/SHA1 and fast password
hashes. These tests pin the standard-library non-security opt-out without
letting false-like or dynamic values hide findings or alter password policy.
"""

import pytest

from gruffpy.rule.security.weak_crypto_rule import WeakCryptoRule
from tests.unit.rule.security._helpers import default_ctx, make_unit

_WEAK_HASH_CALL_SHAPES = (
    ("import hashlib", "hashlib.md5"),
    ("from hashlib import sha1", "sha1"),
)

_USEDFORSECURITY_ARGUMENT_CASES = (
    ("", "", 1),
    (", usedforsecurity=False", "", 0),
    (", usedforsecurity=True", "", 1),
    (", usedforsecurity=0", "", 1),
    (", usedforsecurity=None", "", 1),
    (", usedforsecurity=security_use_flag", "security_use_flag = False\n", 1),
)


def test_md5_on_password_emits():
    """Report one finding, with algorithm md5, for an MD5 hash of a password.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = "import hashlib\npassword_hash = hashlib.md5(password.encode())\n"
    findings = WeakCryptoRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].metadata["algorithm"] == "md5"


def test_md5_used_for_passphrase_key_derivation_reports_at_the_hash() -> None:
    """Report the hash that supplies the key for newly written encrypted output.

    Returns:
        None. Checks the algorithm and line of the key derivation.
    """
    source = (
        "import hashlib\n"
        "def encrypt(data, passphrase_bytes, iv):\n"
        "    key = hashlib.md5(passphrase_bytes + iv[0:8]).digest()\n"
        "    return encrypt_data(key, data, iv)\n"
    )
    findings = WeakCryptoRule().analyse(make_unit(source), default_ctx())

    assert [(finding.line, finding.metadata["algorithm"]) for finding in findings] == [(3, "md5")]


@pytest.mark.parametrize(
    ("bound", "expected_lines"),
    (("16", [5, 9]), ("32", [5, 7, 9]), ("required_size", [5, 7, 9])),
    ids=("satisfied-writer", "longer-key", "variable-reader"),
)
def test_digest_extension_reports_only_reachable_hashes(bound: str, expected_lines: list[int]) -> None:
    """Pin the writer's initial hash, the reader's extension, and the reachable loop else.

    Args:
        bound: Required key length in the caller's source.
        expected_lines: Reachable hash locations in source order.

    Returns:
        None. Checks the lines reported by the rule.
    """
    source = (
        "import hashlib\n"
        "def derive(passphrase, required_size):\n"
        f"    key_length = {bound}\n"
        "    passphrase_bytes = passphrase.encode()\n"
        "    key = hashlib.md5(passphrase_bytes).digest()\n"
        "    while key_length > len(key):\n"
        "        key += hashlib.md5(key + passphrase_bytes).digest()\n"
        "    else:\n"
        "        return hashlib.md5(passphrase_bytes + key).digest()\n"
    )
    findings = WeakCryptoRule().analyse(make_unit(source), default_ctx())
    assert sorted(finding.line for finding in findings if finding.line is not None) == expected_lines


@pytest.mark.parametrize(
    ("module_setup", "length_setup", "initial_digest", "comparison"),
    (
        ("from provider import hashlib", "", "digest()", "> len(key)"),
        ("import hashlib\nlen = custom_len", "", "digest()", "> len(key)"),
        ("import hashlib\nhashlib.md5 = custom_hash", "", "digest()", "> len(key)"),
        ('import hashlib\npatch("hashlib.md5", custom_hash).start()', "", "digest()", "> len(key)"),
        ("import hashlib\nconfigure(hashlib.__dict__)", "", "digest()", "> len(key)"),
        ("import hashlib", "global key_length", "digest()", "> len(key)"),
        ("import hashlib", "", "digest()\n    key_length = required_size", "> len(key)"),
        ("import hashlib", "", "digest()[:8]", "> len(key)"),
        ("import hashlib", "", "digest()", ">= len(key)"),
        ("import hashlib", "", "digest()", "> len(other_key)"),
        ("import hashlib", "", "digest()", "> len(key[:8])"),
    ),
    ids=(
        "custom-module",
        "shadowed-len",
        "replaced-md5",
        "patched-md5",
        "exposed-module",
        "shared-bound",
        "rebound-limit",
        "short-digest",
        "equality",
        "other-buffer",
        "slice",
    ),
)
def test_uncertain_digest_lengths_preserve_extension_warning(module_setup: str, length_setup: str, initial_digest: str, comparison: str) -> None:
    """Report the extension whenever an observed name or value can have different length semantics.

    Args:
        module_setup: Source bindings for the hash constructor and length function.
        length_setup: Optional declaration for the required size.
        initial_digest: Operation that produces the initial buffer.
        comparison: Loop guard after the size name.

    Returns:
        None. Requires the extension warning at its own occurrence.
    """
    source = (
        f"{module_setup}\n"
        "def derive(passphrase):\n"
        f"    {length_setup}\n"
        "    key_length = 16\n"
        f"    key = hashlib.md5(passphrase).{initial_digest}\n"
        f"    while key_length {comparison}:\n"
        "        key += hashlib.md5(passphrase + key).digest()\n"
    )
    findings = WeakCryptoRule().analyse(make_unit(source), default_ctx())
    assert source.count("\n") in [finding.line for finding in findings]


def test_sha1_in_security_function_emits():
    """Report one finding for SHA-1 inside a function named sign_token.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = "import hashlib\ndef sign_token(payload):\n    return hashlib.sha1(payload).hexdigest()\n"
    findings = WeakCryptoRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_md5_for_cache_key_skipped():
    """Report nothing for MD5 used for a cache key.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = "import hashlib\ncache_key = hashlib.md5(content).hexdigest()\n"
    assert WeakCryptoRule().analyse(make_unit(src), default_ctx()) == []


def test_sha256_signature_not_flagged():
    """Report nothing for a SHA-256 digest assigned to signature.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = "import hashlib\nsignature = hashlib.sha256(payload).hexdigest()\n"
    assert WeakCryptoRule().analyse(make_unit(src), default_ctx()) == []


def test_sha256_on_password_emits_with_kdf_metadata():
    """Report one finding for SHA-256 on a password, with the sha256 algorithm, password-material source and fast-hash sink.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = "import hashlib\npassword_hash = hashlib.sha256(password.encode()).hexdigest()\n"
    findings = WeakCryptoRule().analyse(make_unit(src), default_ctx())

    assert len(findings) == 1
    # The code already uses SHA-256, so advising SHA-256 would not help.
    assert findings[0].message == "`hashlib.sha256` hashes a password with a fast algorithm - use a password-hashing KDF."
    assert findings[0].metadata["algorithm"] == "sha256"
    assert findings[0].metadata["sourceLabel"] == "password-material"
    assert findings[0].metadata["sinkLabel"] == "fast-hash"


def test_sha512_in_password_function_emits():
    """Report one finding for SHA-512 inside a password-hashing function.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = "import hashlib\ndef hash_password(value):\n    return hashlib.sha512(value).hexdigest()\n"
    findings = WeakCryptoRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_sha256_for_generic_content_skipped():
    """Report nothing for SHA-256 over generic file content.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = "import hashlib\ncontent_digest = hashlib.sha256(file_bytes).hexdigest()\n"
    assert WeakCryptoRule().analyse(make_unit(src), default_ctx()) == []


@pytest.mark.parametrize(
    "definition",
    (
        "def normalize_signing_key(secret_key):\n    return hashlib.sha256(secret_key).digest()\n",
        "def hash_token(token):\n    return hashlib.sha256(token.encode()).hexdigest()\n",
        "def protect_secret_key(public_key):\n    return hashlib.sha256(public_key).digest()\n",
    ),
    ids=("signing-key", "bearer-token", "public-key-binding"),
)
def test_fast_hash_requires_password_specific_evidence(definition: str) -> None:
    """Keep the password-storage finding quiet for other cryptographic roles.

    Args:
        definition: Function with a fast hash of a key or non-password token.

    Returns:
        None. Checks that the rule emits no finding for the supplied function.
    """
    assert WeakCryptoRule().analyse(make_unit("import hashlib\n" + definition), default_ctx()) == []


@pytest.mark.parametrize(
    ("hash_import", "hash_call_target"),
    _WEAK_HASH_CALL_SHAPES,
    ids=("hashlib-md5", "direct-sha1"),
)
@pytest.mark.parametrize(
    ("usedforsecurity_argument", "case_setup", "expected_finding_count"),
    _USEDFORSECURITY_ARGUMENT_CASES,
    ids=("absent", "false", "true", "zero", "none", "variable"),
)
def test_usedforsecurity_weak_hash_matrix(
    hash_import: str,
    hash_call_target: str,
    usedforsecurity_argument: str,
    case_setup: str,
    expected_finding_count: int,
) -> None:
    """Show weak-hash findings unless the user supplies literal false.

    Args:
        hash_import: Qualified or direct hashlib import written by the user.
        hash_call_target: MD5/SHA1 call target reached by candidate selection.
        usedforsecurity_argument: Keyword suffix; empty means the user omitted it.
        case_setup: Optional dynamic flag setup; empty means no setup is needed.
        expected_finding_count: Zero only for the literal-false opt-out.

    Returns:
        None. Successful completion means the assertions passed.
    """
    source = f"{hash_import}\n{case_setup}password_hash = {hash_call_target}(password{usedforsecurity_argument}).hexdigest()\n"
    findings = WeakCryptoRule().analyse(make_unit(source), default_ctx())
    assert len(findings) == expected_finding_count


def test_usedforsecurity_false_keeps_fast_password_hash_finding() -> None:
    """Report one SHA-256 password-material finding even with usedforsecurity=False.

    Returns:
        None. Successful completion means the assertions passed.
    """
    source = "import hashlib\npassword_hash = hashlib.sha256(password, usedforsecurity=False).hexdigest()\n"
    findings = WeakCryptoRule().analyse(make_unit(source), default_ctx())

    assert len(findings) == 1
    assert findings[0].metadata["algorithm"] == "sha256"
    assert findings[0].metadata["sourceLabel"] == "password-material"


@pytest.mark.parametrize(
    ("source", "expected_finding_count"),
    (
        ("import os\nfrom hashlib import sha1\nsalt = os.urandom(sha1().digest_size)\n", 0),
        ("from hashlib import sha1\npassword_hash = sha1()\npassword_hash.update(password)\n", 1),
    ),
    ids=("digest-size", "incremental-password"),
)
def test_empty_hash_constructor_size_query_vs_incremental(source: str, expected_finding_count: int) -> None:
    """Keep size queries quiet without hiding an incremental password hasher.

    Args:
        source: Caller code that either reads the size or retains the hash for later input.
        expected_finding_count: Zero for the size query; one for the retained password hasher.

    Returns:
        None. Successful completion means the assertions passed.
    """
    findings = WeakCryptoRule().analyse(make_unit(source), default_ctx())

    assert len(findings) == expected_finding_count


_CLIENT_NONCE_SHAPES = (
    "import hashlib, os, time\n"
    "def build(count, nonce_bytes):\n"
    "    cnonce = hashlib.sha1(\n"
    '        b"".join([str(count).encode(), nonce_bytes, time.ctime().encode(), os.urandom(8)])\n'
    "    ).hexdigest()[:16]\n"
    "    return cnonce\n",
    "import hashlib, os, time\n"
    "def _get_client_nonce(nonce_count, nonce):\n"
    "    s = str(nonce_count).encode()\n"
    "    s += nonce\n"
    "    s += time.ctime().encode()\n"
    "    s += os.urandom(8)\n"
    "    return hashlib.sha1(s).hexdigest()[:16].encode()\n",
)

_RANDOM_INPUT_CONTROLS = (
    "import hashlib, os\ndef store(password):\n    salt = os.urandom(16)\n    password_hash = hashlib.md5(salt + password.encode())\n",
    "import hashlib, os\ndef sign_nonce(password):\n    s = os.urandom(8)\n    s += password.encode()\n    return hashlib.sha1(s).hexdigest()\n",
    "import hashlib, os\ndef sign_nonce(user_id):\n    s = os.urandom(8)\n    s = user_id.encode()\n    return hashlib.sha1(s).hexdigest()\n",
    "import hashlib, os\ndef sign_nonce(user_id):\n    def later():\n        s = os.urandom(8)\n"
    "    s = user_id.encode()\n    return hashlib.sha1(s).hexdigest()\n",
    "import hashlib, os\ndef sign_nonce(password, use_password):\n"
    "    if use_password:\n        material = password.encode()\n"
    "    else:\n        material = os.urandom(8)\n"
    "    return hashlib.sha1(material).hexdigest()\n",
    "import hashlib, os\ndef sign_nonce(password):\n    material = os.urandom(8)\n"
    "    material: bytes = password.encode()\n    return hashlib.sha1(material).hexdigest()\n",
)


@pytest.mark.parametrize("source", _CLIENT_NONCE_SHAPES, ids=("inline-random-bytes", "accumulated-random-bytes"))
def test_weak_hash_of_fresh_random_bytes_stays_quiet(source: str) -> None:
    """Keep HTTP Digest client nonces quiet when fresh random bytes supply their unpredictability.

    Args:
        source: Client-nonce construction recorded at a judged production site.

    Returns:
        None. Checks that the rule emits no finding for the supplied function.
    """
    assert WeakCryptoRule().analyse(make_unit(source), default_ctx()) == []


@pytest.mark.parametrize(
    "source",
    _RANDOM_INPUT_CONTROLS,
    ids=(
        "salted-password",
        "password-added-to-random",
        "random-value-replaced",
        "nested-function-binding",
        "alternate-password-assignment",
        "annotated-password-overwrite",
    ),
)
def test_random_input_keeps_password_and_replaced_value_warnings(source: str) -> None:
    """Report a weak hash when password material joins the random bytes or the random value is gone.

    Args:
        source: Weak hash whose input mixes in a password, or whose random binding was replaced or never reached it.

    Returns:
        None. Checks that the rule emits exactly one finding.
    """
    assert len(WeakCryptoRule().analyse(make_unit(source), default_ctx())) == 1


@pytest.mark.parametrize(
    ("source", "reported"),
    [
        pytest.param("from hashlib import md5 as digest_of\npassword_hash = digest_of(value).hexdigest()\n", 1, id="renamed-import"),
        pytest.param("import hashlib\npassword_hash = hashlib.new('MD5', value).hexdigest()\n", 1, id="new-weak"),
        pytest.param("import hashlib\npassword_salt = hashlib.new('sha3_256', value).hexdigest()\n", 0, id="new-strong"),
        pytest.param("import hashlib\npassword_salt = hashlib.new(algorithm, value).hexdigest()\n", 0, id="new-unknown"),
        pytest.param("import hashlib\nauthor_id = hashlib.md5(name).hexdigest()\n", 0, id="author-is-not-auth"),
    ],
)
def test_hash_spelling_does_not_change_the_result(source, reported):
    """Report weak hashes of security data however the constructor is written.

    Args:
        source: Code to scan; the cases cover import aliases, hashlib.new and a harmless author name.
        reported: Number of findings expected.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    assert len(WeakCryptoRule().analyse(make_unit(source), default_ctx())) == reported
