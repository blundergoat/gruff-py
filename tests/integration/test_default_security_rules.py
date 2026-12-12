"""Pin that the rules turned on or added in 0.7.0 report as ordinary findings in a default scan and in ``hook``.

The fixture project gives each rule one firing file under ``app/`` and keeps each rule's documented safe shape quiet.
A copy under ``tests/`` shows the built-in test-path skip. A generated baseline covers the security rules like any other,
while the private-key finding stays visible because sensitive-data findings cannot be baselined. Every output format keeps
the fixture's secret values out.
"""

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from gruffpy.cli import main

_KEY_BODY = "MIIEow" + "IBAAKCAQEAq7Zx9fT2Lm4Rk8Wp3Vd" + "Hs6Jq1Ye5Nc0Ub9Xa2Gt7Kr4Mf8Lw"
_FRAMEWORK_SECRET = "fixture-" + "framework-secret-value-7781"
_FIRING_FILES: dict[str, str] = {
    "app/settings.py": f"from flask import Flask\n\nSECRET_KEY = '{_FRAMEWORK_SECRET}'\napp = Flask(__name__)\n",
    "app/xml_reader.py": "import xml.etree.ElementTree as ET\n\n\ndef read(path):\n    return ET.parse(path)\n",
    "app/report.py": "def save(data):\n    with open('/tmp/report.txt', 'w') as handle:\n        handle.write(data)\n",
    "app/cache.py": "import pickle\n\nfrom flask import request\n\n\ndef load():\n    return pickle.loads(request.data)\n",
    "app/runner.py": "import subprocess\n\n\ndef run(command):\n    subprocess.run(command, shell=True)\n",
    "app/deploy_key.py": ("KEY = '''\n-----BEGIN RSA " + "PRIVATE KEY-----\n" + _KEY_BODY + "\n-----END RSA " + "PRIVATE KEY-----\n'''\n"),
    "app/webhook.py": (
        "import hashlib\nimport hmac\n\n\ndef verify(secret, body, signature):\n"
        "    return hmac.new(secret, body, hashlib.sha256).hexdigest() == signature\n"
    ),
    "app/tokens.py": "import jwt\n\n\ndef role(token):\n    return jwt.decode(token, options={'verify_signature': False})['role']\n",
    "app/client.py": "import requests\n\n\ndef fetch():\n    return requests.get('http://example.com/data')\n",
}
_SAFE_FILES: dict[str, str] = {
    "app/safe_settings.py": "import os\n\nfrom django.conf import settings\n\nSECRET_KEY = os.environ['SECRET_KEY']\n",
    "app/safe_xml.py": "import defusedxml.ElementTree as ET\n\n\ndef read(path):\n    return ET.parse(path)\n",
    "app/safe_report.py": "import tempfile\n\n\ndef save():\n    return tempfile.mkstemp()\n",
    "app/safe_cache.py": "import pickle\n\nDEFAULT = pickle.loads(b'N.')\n",
    "app/safe_runner.py": "import subprocess\n\n\ndef run(path):\n    subprocess.run(['ls', path], check=True)\n",
    "app/safe_markers.py": "BEGIN = '-----BEGIN RSA " + "PRIVATE KEY-----'\nEND = '-----END RSA " + "PRIVATE KEY-----'\n",
    "app/safe_webhook.py": (
        "import hashlib\nimport hmac\n\n\ndef verify(secret, body, signature):\n"
        "    return hmac.compare_digest(hmac.new(secret, body, hashlib.sha256).hexdigest(), signature)\n"
    ),
    "app/safe_tokens.py": "import jwt\n\n\ndef role(token, key):\n    return jwt.decode(token, key, algorithms=['HS256'])['role']\n",
    "app/safe_client.py": "import requests\n\n\ndef fetch():\n    return requests.get('http://localhost:8000/data')\n",
}
_RULE_FILES: dict[str, str] = {
    "security.hardcoded-framework-secret-key": "app/settings.py",
    "security.xxe": "app/xml_reader.py",
    "security.insecure-temp-file": "app/report.py",
    "security.unsafe-pickle": "app/cache.py",
    "security.shell-injection": "app/runner.py",
    "sensitive-data.private-key": "app/deploy_key.py",
    "security.timing-safe-comparison": "app/webhook.py",
    "security.jwt-verify-bypass": "app/tokens.py",
    "security.plaintext-transport-literal": "app/client.py",
}


def _write_project(root: Path, *, with_test_copies: bool = False) -> None:
    """Write the firing and safe fixture files, and optionally a copy of each firing file under ``tests/``.

    Args:
        root: Project root to write into.
        with_test_copies: Whether to copy every firing file to ``tests/`` as well.

    Returns:
        None. Files are written under root.
    """
    files = {**_FIRING_FILES, **_SAFE_FILES}
    if with_test_copies:
        files.update({path.replace("app/", "tests/", 1): text for path, text in _FIRING_FILES.items()})
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def _analyse(*args: str) -> dict[str, Any]:
    """Run ``analyse`` with JSON output and no project config, and parse the report.

    Args:
        args: Paths and extra flags.

    Returns:
        The parsed JSON report.
    """
    result = CliRunner().invoke(main, ["analyse", "--no-config", "--format", "json", *args])
    assert result.exit_code in {0, 1}, result.output
    return json.loads(result.output)


def _rule_files(report: dict[str, Any]) -> list[tuple[str, str]]:
    """List the (rule, file) pairs a report gives for the rules under test.

    Args:
        report: Parsed analyse or hook report.

    Returns:
        Sorted pairs, one per finding of a rule under test.
    """
    return sorted((finding["ruleId"], finding["file"]) for finding in report["findings"] if finding["ruleId"] in _RULE_FILES)


def test_default_scan_reports_each_rule_once_and_leaves_safe_shapes_quiet(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Report each turned-on or added rule once on its firing file and never on a safe file, with no configuration.

    Args:
        tmp_path: Project root holding the fixture files.
        monkeypatch: Changes into the project so reported paths are relative to it.

    Returns:
        None. Compares the reported rule and file pairs with the expected ones.
    """
    monkeypatch.chdir(tmp_path)
    _write_project(tmp_path)

    report = _analyse("app")

    assert _rule_files(report) == sorted(_RULE_FILES.items())


def test_hook_reports_the_rules_under_its_contract_and_exit_rules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Return each rule's finding from ``hook`` under ``gruff.hook.v2``, exit 0 by default and 1 with ``--fail-on warning``.

    Args:
        tmp_path: Project root holding the fixture files.
        monkeypatch: Changes into the project so the hook reads relative paths.

    Returns:
        None. Checks the contract version, the findings and both exit codes.
    """
    monkeypatch.chdir(tmp_path)
    _write_project(tmp_path)
    firing = sorted(_FIRING_FILES)

    default = CliRunner().invoke(main, ["hook", "--no-config", *firing])
    gated = CliRunner().invoke(main, ["hook", "--no-config", "--fail-on", "warning", *firing])
    payload = json.loads(default.output)

    assert payload["contractVersion"] == "gruff.hook.v2"
    assert _rule_files(payload) == sorted(_RULE_FILES.items())
    assert (default.exit_code, gated.exit_code) == (0, 1)


def test_test_path_copies_are_skipped_and_counted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Skip each rule's copy under ``tests/`` and record it as a built-in suppression row.

    Args:
        tmp_path: Project root holding the fixture files and their test copies.
        monkeypatch: Changes into the project so reported paths are relative to it.

    Returns:
        None. Checks that findings stay on app files and that each rule has a built-in suppression row.
    """
    monkeypatch.chdir(tmp_path)
    _write_project(tmp_path, with_test_copies=True)

    report = _analyse("app", "tests")
    skipped = {row["rule"] for row in report["suppressions"] if row["source"] == "built-in"}

    assert _rule_files(report) == sorted(_RULE_FILES.items())
    assert set(_RULE_FILES) <= skipped


def test_generated_baseline_and_exclusion_cover_the_rules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Check baseline matching and rule exclusion for the default-on findings in the fixture.

    The baseline counts private-key findings under ``sensitive`` without covering them. They stay visible until excluded.

    Args:
        tmp_path: Project root holding the fixture files and the generated baseline.
        monkeypatch: Changes into the project so the baseline paths are relative to it.

    Returns:
        None. Checks what the baselined and the excluded runs report and what the baseline counts.
    """
    monkeypatch.chdir(tmp_path)
    _write_project(tmp_path)
    baseline = tmp_path / "baseline.json"

    generated = CliRunner().invoke(main, ["analyse", "--no-config", "--generate-baseline", str(baseline), "app"])
    baselined = _analyse("--baseline", str(baseline), "app")
    excluded = _analyse("--exclude-rule", ",".join(_RULE_FILES), "app")

    assert generated.exit_code in {0, 1}, generated.output
    assert _rule_files(baselined) == [("sensitive-data.private-key", "app/deploy_key.py")]
    assert json.loads(baseline.read_text())["sensitive"]["counts"]["byRule"] == {"sensitive-data.private-key": 1}
    assert _rule_files(excluded) == []


@pytest.mark.parametrize("output_format", ["json", "text", "sarif"])
def test_reports_keep_fixture_secrets_out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output_format: str) -> None:
    """Keep the private-key body and the framework secret out of every report format.

    Args:
        tmp_path: Project root holding the fixture files.
        monkeypatch: Changes into the project so the scan reads relative paths.
        output_format: Report format to render.

    Returns:
        None. Checks that the report names both secret rules and that neither secret value appears in it.
    """
    monkeypatch.chdir(tmp_path)
    _write_project(tmp_path)

    result = CliRunner().invoke(main, ["analyse", "--no-config", "--format", output_format, "app"])

    assert result.exit_code == 1, result.output
    # The report must hold both findings, or the two absence checks below would pass on an empty report.
    assert "sensitive-data.private-key" in result.output
    assert "security.hardcoded-framework-secret-key" in result.output
    assert _KEY_BODY not in result.output
    assert _FRAMEWORK_SECRET not in result.output
