"""Pin when ``security.plaintext-transport-literal`` reports an ``http://`` URL naming a remote host sent by an HTTP client."""

import pytest

from gruffpy.rule.security.plaintext_transport_literal_rule import PlaintextTransportLiteralRule
from tests.unit.rule.security._helpers import default_ctx, make_unit

_HEADER = (
    "import urllib.request\nfrom urllib.request import Request\n\nimport aiohttp\nimport httpx\nimport requests\n\n"
    "API = 'http://api.example.com/v1'\nLOCAL = 'http://localhost:8080'\n\n\n"
)

_REPORTED = (
    ("literal", "def send():\n    requests.get('http://example.com/data')\n", "example.com", "requests.get"),
    ("module-constant-with-path", "def send():\n    requests.get(API + '/items')\n", "api.example.com", "requests.get"),
    ("host-ended-before-concatenation", "def send(path):\n    requests.get('http://example.com/' + path)\n", "example.com", "requests.get"),
    ("url-keyword", "def send(body):\n    httpx.post(url='http://example.com', json=body)\n", "example.com", "httpx.post"),
    ("method-then-url", "def send():\n    requests.request('GET', 'http://example.com')\n", "example.com", "requests.request"),
    (
        "session-object",
        "def send():\n    session = requests.Session()\n    session.get('http://example.net/a')\n",
        "example.net",
        "requests.Session().get",
    ),
    (
        "client-context-manager",
        "def send():\n    with httpx.Client() as client:\n        client.get('http://example.net/a')\n",
        "example.net",
        "httpx.Client().get",
    ),
    ("base-url", "def make():\n    return httpx.AsyncClient(base_url='http://example.io')\n", "example.io", "httpx.AsyncClient"),
    (
        "aiohttp-session",
        "async def send():\n    async with aiohttp.ClientSession() as session:\n        await session.get('http://example.dev/x')\n",
        "example.dev",
        "aiohttp.ClientSession().get",
    ),
    ("urlopen", "def send():\n    urllib.request.urlopen('http://example.org')\n", "example.org", "urllib.request.urlopen"),
    ("request-object", "def send():\n    return Request('http://example.org/x')\n", "example.org", "urllib.request.Request"),
    ("percent-format", "def send(path):\n    requests.get('http://example.com/%s' % path)\n", "example.com", "requests.get"),
    ("format-method", "def send(path):\n    requests.get('http://example.com/{}'.format(path))\n", "example.com", "requests.get"),
    ("user-info-and-port", "def send():\n    requests.get('http://user:pw@example.com:8080/x')\n", "example.com", "requests.get"),
    (
        "interpolated-credentials-before-a-remote-host",
        "def send(pw):\n    requests.get(f'http://user:{pw}@example.com/x')\n",
        "example.com",
        "requests.get",
    ),
    ("interpolated-port", "def send(port):\n    requests.get(f'http://example.com:{port}/x')\n", "example.com", "requests.get"),
    ("upper-case-scheme", "def send():\n    requests.get('HTTP://Example.COM/x')\n", "example.com", "requests.get"),
    (
        "later-https-reassignment",
        "def send():\n    url = 'http://example.com'\n    requests.get(url)\n    url = 'https://example.net'\n    requests.get(url)\n",
        "example.com",
        "requests.get",
    ),
    (
        "later-http-reassignment",
        "def send():\n    url = 'https://example.net'\n    requests.get(url)\n    url = 'http://example.com'\n    requests.get(url)\n",
        "example.com",
        "requests.get",
    ),
    ("numeric-dns-prefix", "def send():\n    requests.get('http://127.service.example')\n", "127.service.example", "requests.get"),
    (
        "assigned-and-used-in-one-branch",
        "def send(enabled):\n    if enabled:\n        url = 'http://example.com'\n        requests.get(url)\n",
        "example.com",
        "requests.get",
    ),
)

_QUIET = (
    ("https", "def send():\n    requests.get('https://example.com/data')\n"),
    ("localhost-constant", "def send():\n    requests.get(LOCAL + '/health')\n"),
    ("loopback-address", "def send():\n    requests.get('http://127.0.0.1:5000/x')\n"),
    ("loopback-ipv6", "def send():\n    requests.get('http://[::1]:5000/x')\n"),
    ("any-address", "def send():\n    requests.get('http://0.0.0.0:5000/x')\n"),
    ("localhost-subdomain", "def send():\n    requests.get('http://app.localhost/x')\n"),
    ("link-local-metadata", "def send():\n    requests.get('http://169.254.169.254/latest/meta-data/')\n"),
    ("link-local-ipv6", "def send():\n    requests.get('http://[fe80::1]/health')\n"),
    ("cloud-metadata-name", "def send():\n    requests.get('http://metadata.google.internal/computeMetadata/v1/')\n"),
    ("host-from-variable", "def send(host):\n    requests.get('http://' + host + '/x')\n"),
    ("host-from-f-string", "def send(host):\n    requests.post(f'http://{host}/x')\n"),
    ("host-cut-short-by-f-string", "def send(domain):\n    requests.get(f'http://api.{domain}/x')\n"),
    ("interpolated-password-before-localhost", "def send(pw):\n    requests.get(f'http://admin:{pw}@localhost/api')\n"),
    ("concatenated-password-before-localhost", "def send(pw):\n    requests.get('http://admin:' + pw + '@localhost/api')\n"),
    ("host-continued-by-a-variable", "def send(suffix):\n    requests.get('http://example.com' + suffix)\n"),
    ("not-sent", "def show():\n    print('http://example.com is a page')\n"),
    ("unknown-receiver", "def send(other):\n    other.get('http://example.com')\n"),
    ("parameter-shadows-url", "def send(API):\n    requests.get(API)\n"),
    (
        "sibling-branch-value",
        "def send(enabled, url):\n    if enabled:\n        url = 'http://example.com'\n    else:\n        requests.get(url)\n",
    ),
    (
        "receiver-rebound",
        "def send(make_client):\n    client = requests.Session()\n    client = make_client()\n    client.get('http://example.com')\n",
    ),
)


@pytest.mark.parametrize(("source", "host", "sink"), [case[1:] for case in _REPORTED], ids=[case[0] for case in _REPORTED])
def test_remote_plaintext_request_reports(source: str, host: str, sink: str) -> None:
    """Report one finding, with the host and the client call, for an http:// URL naming a remote host.

    Args:
        source: Function appended to the shared imports and constants.
        host: Expected host in the finding metadata.
        sink: Expected client call spelling in the finding metadata.

    Returns:
        None. Checks the single finding's host and sink.
    """
    findings = PlaintextTransportLiteralRule().analyse(make_unit(_HEADER + source), default_ctx())

    assert [(finding.metadata["host"], finding.metadata["sink"]) for finding in findings] == [(host, sink)]


@pytest.mark.parametrize("source", [case[1] for case in _QUIET], ids=[case[0] for case in _QUIET])
def test_encrypted_local_or_unknown_request_stays_quiet(source: str) -> None:
    """Report nothing for https, local-only hosts, hosts not written in the literal, or URLs no client sends.

    Args:
        source: Function appended to the shared imports and constants.

    Returns:
        None. Checks that no finding is reported.
    """
    assert PlaintextTransportLiteralRule().analyse(make_unit(_HEADER + source), default_ctx()) == []


def test_concatenation_past_the_recursion_limit_is_still_read() -> None:
    """Report a URL built through three names of 400 concatenated terms each, which together nest deeper than the recursion limit.

    Returns:
        None. Checks that the remote host at the start of the first literal is reported.
    """
    terms = " + p" * 400
    chain = "".join(f"    u{index} = u{index - 1}{terms}\n" for index in range(1, 3))
    source = f"def send(p):\n    u0 = 'http://example.com/'{terms}\n{chain}    requests.get(u2)\n"

    findings = PlaintextTransportLiteralRule().analyse(make_unit(_HEADER + source), default_ctx())

    assert [(finding.metadata["host"], finding.metadata["sink"]) for finding in findings] == [("example.com", "requests.get")]
