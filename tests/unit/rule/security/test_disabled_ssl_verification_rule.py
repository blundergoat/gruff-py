import pytest

from gruffpy.rule.security.disabled_ssl_verification_rule import DisabledSslVerificationRule
from tests.unit.rule.security._helpers import default_ctx, make_unit


def test_requests_verify_false_emits():
    """Report one finding for requests.get with verify=False.

    Returns:
        None after the assertions pass.
    """
    src = "import requests\nrequests.get('https://x', verify=False)\n"
    findings = DisabledSslVerificationRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_requests_verify_true_skipped():
    """Report nothing for requests.get with verify=True.

    Returns:
        None after the assertions pass.
    """
    src = "import requests\nrequests.get('https://x', verify=True)\n"
    assert DisabledSslVerificationRule().analyse(make_unit(src), default_ctx()) == []


def test_requests_no_verify_kw_skipped():
    """Report nothing for requests.get without a verify argument.

    Returns:
        None after the assertions pass.
    """
    src = "import requests\nrequests.get('https://x')\n"
    assert DisabledSslVerificationRule().analyse(make_unit(src), default_ctx()) == []


def test_create_unverified_context_emits():
    """Report one finding for ssl._create_unverified_context().

    Returns:
        None after the assertions pass.
    """
    src = "import ssl\nctx = ssl._create_unverified_context()\n"
    findings = DisabledSslVerificationRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_urllib3_disable_warnings_emits():
    """Report urllib3.disable_warnings() for what it does: it hides warnings and leaves certificate checks as they are.

    Returns:
        None after the assertions pass.
    """
    src = "import urllib3\nurllib3.disable_warnings()\n"
    findings = DisabledSslVerificationRule().analyse(make_unit(src), default_ctx())
    assert [finding.message for finding in findings] == ["`urllib3.disable_warnings()` hides the warnings about requests without certificate checks."]


def test_requests_post_verify_zero_emits():
    """Report one finding for requests.post with verify=0.

    Returns:
        None after the assertions pass.
    """
    src = "import requests\nrequests.post('https://x', verify=0)\n"
    findings = DisabledSslVerificationRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_requests_verify_false_same_scope_alias_emits():
    """Report one finding when verify takes a same-scope alias of False.

    The finding carries the literal-false-origin source and tls-verification sink labels.

    Returns:
        None after the assertions pass.
    """
    src = "import requests\nverify = False\nrequests.get('https://x', verify=verify)\n"
    findings = DisabledSslVerificationRule().analyse(make_unit(src), default_ctx())

    assert len(findings) == 1
    assert findings[0].metadata["sourceLabel"] == "literal-false-origin"
    assert findings[0].metadata["sinkLabel"] == "tls-verification"


def test_requests_verify_zero_same_scope_alias_emits():
    """Report one finding when verify takes a same-scope alias of 0.

    Returns:
        None after the assertions pass.
    """
    src = "import requests\nverify_cert = 0\nrequests.post('https://x', verify=verify_cert)\n"
    findings = DisabledSslVerificationRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_requests_verify_dynamic_alias_skipped():
    """Report nothing when verify takes an alias of a config value.

    Returns:
        None after the assertions pass.
    """
    src = "import requests\nverify = config.verify_tls\nrequests.get('https://x', verify=verify)\n"
    assert DisabledSslVerificationRule().analyse(make_unit(src), default_ctx()) == []


def test_requests_verify_reassigned_alias_skipped():
    """Report nothing when the False alias is reassigned to a config value before the call.

    Returns:
        None after the assertions pass.
    """
    src = "import requests\nverify = False\nverify = config.verify_tls\nrequests.get('https://x', verify=verify)\n"
    assert DisabledSslVerificationRule().analyse(make_unit(src), default_ctx()) == []


def test_requests_verify_outer_scope_alias_skipped_inside_function():
    """Report nothing when a function passes a module-level False alias as verify.

    Returns:
        None after the assertions pass.
    """
    src = "import requests\nverify = False\ndef fetch(url):\n    requests.get(url, verify=verify)\n"
    assert DisabledSslVerificationRule().analyse(make_unit(src), default_ctx()) == []


@pytest.mark.parametrize(
    ("source", "reported"),
    [
        pytest.param("from requests import get\nget(url, verify=False)\n", 1, id="imported-function"),
        pytest.param("import requests\nsession = requests.Session()\nsession.post(url, verify=False)\n", 1, id="session-method"),
        pytest.param("import requests\nrequests.Session().get(url, verify=False)\n", 1, id="unnamed-session"),
        pytest.param(
            "import requests\nclass Api:\n    def __init__(self):\n        self.session = requests.Session()\n        self.session.verify = False\n",
            1,
            id="session-attribute",
        ),
        pytest.param("import requests\nwith requests.Session() as session:\n    session.verify = False\n", 1, id="session-in-with"),
        pytest.param("import requests\noptions.verify = False\n", 0, id="other-verify-attribute"),
        pytest.param("import httpx\nclient = httpx.AsyncClient(verify=False)\n", 1, id="httpx-client"),
        pytest.param("import aiohttp\nconnector = aiohttp.TCPConnector(ssl=False)\n", 1, id="aiohttp-connector"),
        pytest.param("requests.get(url, verify=False)\n", 1, id="client-without-an-import"),
        pytest.param("store.get(key, verify=False)\n", 0, id="verify-without-a-client"),
        pytest.param("import aiohttp, asyncpg\nasyncpg.connect(dsn, ssl=False)\n", 0, id="database-without-tls"),
        pytest.param(
            "import ssl\ncontext = ssl.create_default_context()\ncontext.check_hostname = False\ncontext.verify_mode = ssl.CERT_NONE\n",
            1,
            id="unchecked-context",
        ),
        pytest.param(
            "import ssl\ncontext = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\ncontext.verify_mode = ssl.CERT_NONE\n",
            0,
            id="server-context",
        ),
        pytest.param(
            "import ssl\n"
            "def build(verify):\n"
            "    context = ssl.create_default_context()\n"
            "    if not verify:\n"
            "        context.check_hostname = False\n"
            "        context.verify_mode = ssl.CERT_NONE\n"
            "    return context\n",
            0,
            id="context-follows-the-caller",
        ),
        pytest.param("import urllib3\npool = urllib3.PoolManager(cert_reqs='CERT_NONE')\n", 1, id="connection-pool"),
        pytest.param("import ssl\nssl.wrap_socket(sock, cert_reqs=ssl.CERT_NONE)\n", 1, id="wrapped-socket"),
        pytest.param("import urllib3\npool = urllib3.PoolManager(cert_reqs='CERT_REQUIRED')\n", 0, id="checked-pool"),
        pytest.param("import ssl\nssl._create_default_https_context = ssl._create_unverified_context\n", 1, id="process-wide-opt-out"),
        pytest.param("import requests\n(" + "{1: " * 195 + "1" + "}" * 195 + ").verify = False\n", 0, id="deeply-nested-value"),
        pytest.param("import aiohttp, redis\nredis.Client(ssl=False)\n", 0, id="other-library-without-tls"),
        pytest.param("import aiohttp\nasync def load(session):\n    return await session.get(url, ssl=False)\n", 1, id="aiohttp-session"),
        pytest.param(
            "import requests\ndef read(cache, key):\n    return cache.get(key, verify=False)\n",
            0,
            id="cache-in-a-file-with-a-client",
        ),
        pytest.param(
            "import requests\n"
            "def configure(shared):\n"
            "    shared.verify = False\n"
            "def fetch():\n"
            "    shared = requests.Session()\n"
            "    return shared.get(url)\n",
            0,
            id="session-name-from-another-function",
        ),
        pytest.param(
            "from myapp.requests import load\ndef read(store, key):\n    load(key)\n    return store.get(key, verify=False)\n",
            0,
            id="own-module-named-after-a-client",
        ),
        pytest.param(
            "import ssl\nssl.wrap_socket(sock, server_side=True, cert_reqs=ssl.CERT_NONE)\n",
            0,
            id="server-side-socket",
        ),
        pytest.param(
            "import requests\n"
            "from shop import cache\n"
            "common = requests.Session()\n"
            "def load(url):\n"
            "    cache.get(url, verify=False)\n"
            "    common.verify = False\n"
            "    return common.get(url, verify=False)\n",
            2,
            id="module-session-next-to-a-cache",
        ),
        pytest.param(
            "import requests\ndef load(url):\n    with requests.Session() as s:\n        return s.get(url, verify=False)\n",
            1,
            id="session-with-a-short-name",
        ),
        pytest.param(
            "import requests\ndef load(session, url):\n    return session.get(url, verify=False)\n",
            1,
            id="session-parameter",
        ),
    ],
)
def test_each_way_to_skip_certificate_checks_reports_once(source, reported):
    """Report every way to switch certificate checks off, and leave a caller's choice and other uses of the same names alone.

    Args:
        source: Code to scan; the cases cover HTTP clients, sessions, ssl contexts, connection pools and names that only look like a client.
        reported: Number of findings expected.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    assert len(DisabledSslVerificationRule().analyse(make_unit(source), default_ctx())) == reported
