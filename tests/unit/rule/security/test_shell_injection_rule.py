import time

import pytest

from gruffpy.rule.security.shell_injection_rule import ShellInjectionRule
from tests.unit.rule.security._helpers import default_ctx, make_unit


def test_subprocess_run_shell_true_with_dynamic_command_emits():
    """Report one finding for subprocess.run with shell=True on an f-string command.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    src = "import subprocess\nsubprocess.run(f'rm {target}', shell=True)\n"
    findings = ShellInjectionRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_subprocess_run_shell_false_skipped():
    """Report nothing for subprocess.run with an argument list and no shell.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    src = "import subprocess\nsubprocess.run(['ls', target])\n"
    assert ShellInjectionRule().analyse(make_unit(src), default_ctx()) == []


def test_subprocess_run_shell_true_static_skipped():
    """Report nothing for subprocess.run with shell=True on a literal command.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    src = "import subprocess\nsubprocess.run('ls -la', shell=True)\n"
    assert ShellInjectionRule().analyse(make_unit(src), default_ctx()) == []


def test_os_system_dynamic_emits():
    """Report one finding for os.system on an f-string command.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    src = "import os\nos.system(f'rm {target}')\n"
    findings = ShellInjectionRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_os_system_static_skipped():
    """Report nothing for os.system on a literal command.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    src = "import os\nos.system('ls')\n"
    assert ShellInjectionRule().analyse(make_unit(src), default_ctx()) == []


@pytest.mark.parametrize(
    ("source", "reported"),
    [
        pytest.param("from subprocess import run\nrun(f'git diff {path}', shell=True)\n", 1, id="imported-run"),
        pytest.param("import subprocess as sp\nsp.run(args=command, shell=True)\n", 1, id="module-alias"),
        pytest.param("from gevent import subprocess\nsubprocess.run(command, shell=True)\n", 1, id="drop-in-module"),
        pytest.param("def run(command, shell): ...\nrun(command, shell=True)\n", 0, id="own-run-function"),
        pytest.param("import subprocess\nsubprocess.getoutput('git log ' + branch)\n", 1, id="getoutput-always-uses-a-shell"),
        pytest.param("import subprocess\nsubprocess.getoutput('git log')\n", 0, id="getoutput-literal"),
        pytest.param(
            "import asyncio\nasync def main(command):\n    await asyncio.create_subprocess_shell(command)\n",
            1,
            id="asyncio-shell",
        ),
        pytest.param(
            "import os\ndef clear(windows):\n    command = 'clear'\n    if windows:\n        command = 'cls'\n    os.system(command)\n",
            0,
            id="literal-choice",
        ),
        pytest.param(
            "import subprocess\nfor name in ('npx.cmd', 'npx'):\n    subprocess.run([name, '--version'], shell=True)\n",
            0,
            id="literal-loop",
        ),
        pytest.param("import os\ncommand = 'ls '\ncommand += folder\nos.system(command)\n", 1, id="literal-until-extended"),
        pytest.param("import os\ndef show(command='ls'):\n    os.system(command)\n", 1, id="literal-default-parameter"),
        pytest.param("import os, shlex\nos.system('ping ' + shlex.quote(host))\n", 0, id="quoted"),
        pytest.param(
            "import os\nfrom shlex import quote\ndef ping(host):\n    safe = quote(host)\n    os.system(f'ping {safe}')\n",
            0,
            id="quoted-through-a-name",
        ),
        pytest.param("import os, shlex\nos.system(' '.join(shlex.quote(part) for part in parts))\n", 0, id="quoted-join"),
        pytest.param("import os, shlex\nos.system(f'ping {shlex.quote(host)} {options}')\n", 1, id="one-part-not-quoted"),
        pytest.param("import os, shlex\nos.system(f'echo \"{shlex.quote(name)}\"')\n", 1, id="quoted-inside-quotes"),
        pytest.param("import os, shlex\nos.system('echo \"' + shlex.quote(name) + '\"')\n", 1, id="quoted-inside-joined-quotes"),
        pytest.param("import os, shlex\nos.system(f'echo \"$HOME\" {shlex.quote(name)}')\n", 0, id="quoted-after-closed-quotes"),
        pytest.param("import os\nos.system(f'echo {1:{width}}')\n", 1, id="width-from-a-variable"),
        pytest.param(
            "import shlex, subprocess\ndef run(name):\n    part = shlex.quote(name)\n    subprocess.run(f\"sh -c 'echo {part}'\", shell=True)\n",
            1,
            id="quoted-name-inside-quotes",
        ),
        pytest.param(
            "import shlex, subprocess\n"
            "def run(name):\n"
            "    part = shlex.quote(name) if name else 'none'\n"
            "    subprocess.run(f\"sh -c 'echo {part}'\", shell=True)\n",
            1,
            id="quoted-choice-inside-quotes",
        ),
        pytest.param(
            "import shlex, subprocess\n"
            "def run(name):\n"
            "    quoted = shlex.quote(name)\n"
            "    part = quoted\n"
            "    subprocess.run(f\"sh -c 'echo {part}'\", shell=True)\n",
            1,
            id="quoted-through-two-names-inside-quotes",
        ),
        pytest.param(
            "import shlex, subprocess\n"
            "def run(name):\n"
            "    if (part := shlex.quote(name)):\n"
            "        subprocess.run(f\"sh -c 'echo {part}'\", shell=True)\n",
            1,
            id="quoted-in-a-condition-inside-quotes",
        ),
        pytest.param(
            "import shlex, subprocess\n"
            "def run(name):\n"
            "    part = shlex.quote(name)\n"
            "    other = part\n"
            "    part = other\n"
            "    subprocess.run(f\"sh -c 'echo {part}'\", shell=True)\n",
            1,
            id="names-that-refer-to-each-other",
        ),
    ],
)
def test_command_parts_decide_whether_a_shell_call_reports(source, reported):
    """Report a shell command only when some part of it is neither a literal nor quoted.

    Args:
        source: Code to scan; the cases cover import names, always-shell calls, literal names and shlex quoting.
        reported: Number of findings expected.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    assert len(ShellInjectionRule().analyse(make_unit(source), default_ctx())) == reported


def test_many_commands_built_from_each_other_are_read_quickly():
    """Returns no value. Verify that long chains of names and thousands of commands in one function do not stall the rule."""
    chain = "".join(f"    x{number} = x{number - 1} + 'a'\n" for number in range(1, 2_000))
    source = "import subprocess\n\ndef run(name):\n    x0 = name\n" + chain + "    subprocess.run(x1999, shell=True)\n" * 2_000
    started = time.monotonic()
    assert len(ShellInjectionRule().analyse(make_unit(source), default_ctx())) == 2_000
    assert time.monotonic() - started < 5
