import pytest

from gruffpy.rule.security.paramiko_no_host_key_check_rule import ParamikoNoHostKeyCheckRule
from tests.unit.rule.security._helpers import default_ctx, make_unit


def test_paramiko_autoaddpolicy_emits():
    """Report one finding, with policy AutoAddPolicy, for a client given paramiko.AutoAddPolicy().

    Returns:
        None. Checks the finding count and the recorded AutoAddPolicy name.
    """
    src = "import paramiko\nclient = paramiko.SSHClient()\nclient.set_missing_host_key_policy(paramiko.AutoAddPolicy())\n"
    findings = ParamikoNoHostKeyCheckRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].metadata["policy"] == "AutoAddPolicy"


def test_paramiko_warningpolicy_emits():
    """Report one finding, with policy WarningPolicy, for a client given paramiko.WarningPolicy().

    Returns:
        None. Checks the finding count and the recorded WarningPolicy name.
    """
    src = "import paramiko\nclient = paramiko.SSHClient()\nclient.set_missing_host_key_policy(paramiko.WarningPolicy())\n"
    findings = ParamikoNoHostKeyCheckRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].metadata["policy"] == "WarningPolicy"


def test_paramiko_rejectpolicy_skipped():
    """Report nothing for a client given paramiko.RejectPolicy().

    Returns:
        None. Asserts that using RejectPolicy produces no findings.
    """
    src = "import paramiko\nclient = paramiko.SSHClient()\nclient.set_missing_host_key_policy(paramiko.RejectPolicy())\n"
    assert ParamikoNoHostKeyCheckRule().analyse(make_unit(src), default_ctx()) == []


def test_aliased_paramiko_import_emits():
    """Report one finding for AutoAddPolicy reached through an aliased paramiko import.

    Returns:
        None. Asserts that calling AutoAddPolicy through the module alias produces one finding.
    """
    src = "import paramiko as p\nclient = p.SSHClient()\nclient.set_missing_host_key_policy(p.AutoAddPolicy())\n"
    findings = ParamikoNoHostKeyCheckRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_bare_import_autoaddpolicy_emits():
    """Report one finding, with policy AutoAddPolicy, for AutoAddPolicy imported from paramiko.

    Returns:
        None. Checks the finding count and policy name for the directly imported AutoAddPolicy.
    """
    src = "from paramiko import SSHClient, AutoAddPolicy\nclient = SSHClient()\nclient.set_missing_host_key_policy(AutoAddPolicy())\n"
    findings = ParamikoNoHostKeyCheckRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].metadata["policy"] == "AutoAddPolicy"


def test_bare_import_autoaddpolicy_with_alias_emits():
    """Report one finding, with policy ``AutoAddPolicy``, for ``AutoAddPolicy`` imported under another name.

    Returns:
        None after the assertions pass.
    """
    src = "from paramiko import AutoAddPolicy as YOLO\nclient.set_missing_host_key_policy(YOLO())\n"
    findings = ParamikoNoHostKeyCheckRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].metadata["policy"] == "AutoAddPolicy"


def test_non_paramiko_autoaddpolicy_skipped():
    """A class named AutoAddPolicy in an unrelated module must not fire.

    Returns:
        None after the assertions pass.
    """
    src = "from other_lib import AutoAddPolicy\npolicy = AutoAddPolicy()\n"
    assert ParamikoNoHostKeyCheckRule().analyse(make_unit(src), default_ctx()) == []


def test_carries_security_metadata():
    """Label an ``AutoAddPolicy`` finding with the ``ssh-host-key-policy`` sink and ``ssh-handshake`` source.

    Returns:
        None after the assertions pass.
    """
    src = "import paramiko\npolicy = paramiko.AutoAddPolicy()\n"
    finding = ParamikoNoHostKeyCheckRule().analyse(make_unit(src), default_ctx())[0]
    assert finding.metadata["sinkLabel"] == "ssh-host-key-policy"
    assert finding.metadata["sourceLabel"] == "ssh-handshake"


@pytest.mark.parametrize(
    ("source", "reported"),
    [
        pytest.param(
            "import paramiko\nclient = paramiko.SSHClient()\nclient.set_missing_host_key_policy(paramiko.AutoAddPolicy)\n",
            1,
            id="class-argument",
        ),
        pytest.param(
            "import paramiko\nclient = paramiko.SSHClient()\nclient.set_missing_host_key_policy(paramiko.WarningPolicy())\n",
            1,
            id="instance-argument-reports-once",
        ),
        pytest.param(
            "from paramiko.client import AutoAddPolicy\nclient.set_missing_host_key_policy(AutoAddPolicy)\n",
            1,
            id="submodule-import",
        ),
        pytest.param(
            "def connect(client):\n    import paramiko\n    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())\n",
            1,
            id="function-import",
        ),
        pytest.param("import paramiko\nclient.set_missing_host_key_policy(paramiko.RejectPolicy)\n", 0, id="safe-class"),
    ],
)
def test_policy_reports_as_class_or_instance(source, reported):
    """Report an unsafe policy that Paramiko receives as a class and policies imported from its submodule or inside a function.

    Args:
        source: Code to scan; the cases cover class arguments, import places and safe policies.
        reported: Number of findings expected.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    assert len(ParamikoNoHostKeyCheckRule().analyse(make_unit(source), default_ctx())) == reported
