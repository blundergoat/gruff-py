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
        pytest.param("import os, shlex\nos.system('echo \"' + shlex.join([name]) + '\"')\n", 1, id="shlex-join-inside-quotes"),
        pytest.param("import os, shlex\nos.system('echo ' + shlex.join(['a', name]))\n", 0, id="shlex-join-outside-quotes"),
        pytest.param("import os, shlex\nos.system(f'echo {shlex.quote(name)!r}')\n", 1, id="quoted-then-repr"),
        pytest.param("import os, shlex\nos.system('echo {!r}'.format(shlex.quote(name)))\n", 1, id="quoted-then-format-repr"),
        pytest.param("import os, shlex\nos.system('echo %r' % shlex.quote(name))\n", 1, id="quoted-then-percent-repr"),
        pytest.param("import os, shlex\nos.system(f'echo {shlex.quote(name)!s}')\n", 0, id="quoted-then-str"),
        pytest.param("import os, shlex\nos.system(f'echo \"$HOME\" {shlex.quote(name)}')\n", 0, id="quoted-after-closed-quotes"),
        pytest.param("import os, shlex\nos.system('echo \"' + 'to ' + shlex.quote(name) + '\"')\n", 1, id="quote-opened-two-parts-earlier"),
        pytest.param("import os, shlex\nos.system('echo \"' + 'to\" ' + shlex.quote(name))\n", 0, id="quote-closed-one-part-earlier"),
        pytest.param("import os, shlex\nos.system('echo \"' + f'{shlex.quote(name)}' + '\"')\n", 1, id="quote-around-an-f-string"),
        pytest.param("import os, shlex\nos.system(f'echo \"{1}' + shlex.quote(name) + '\"')\n", 1, id="quote-opened-in-an-f-string"),
        pytest.param("import os, shlex\nos.system('echo \"' + '%s' % shlex.quote(name) + '\"')\n", 1, id="quote-around-a-percent-template"),
        pytest.param("import os, shlex\nos.system('echo \"%s\" %s' % ('a', shlex.quote(name)))\n", 0, id="percent-value-after-closed-quotes"),
        pytest.param("import os, shlex\nos.system('echo %s \"%s\"' % ('a', shlex.quote(name)))\n", 1, id="percent-value-inside-quotes"),
        pytest.param("import os, shlex\nos.system('echo \"{}\"'.format(shlex.quote(name)))\n", 1, id="format-value-inside-quotes"),
        pytest.param("import os, shlex\nos.system('echo \"{who}\"'.format(who=shlex.quote(name)))\n", 1, id="format-keyword-inside-quotes"),
        pytest.param(
            "import os, shlex\nos.system('echo \"{0}\" {who}'.format('a', who=shlex.quote(name)))\n", 0, id="format-keyword-after-closed-quotes"
        ),
        pytest.param(
            "import os, shlex\ndef greet(name):\n    who = shlex.quote(name)\n    os.system('echo \"{who}\"'.format(who=who))\n",
            1,
            id="format-keyword-through-a-name",
        ),
        pytest.param(
            "import os, shlex\nos.system('awk \"{{print}}\" {}'.format(shlex.quote(name)))\n",
            0,
            id="format-value-after-escaped-braces",
        ),
        pytest.param(
            "import os, shlex\nos.system('echo \"{}\"'.format(*[shlex.quote(part) for part in parts]))\n",
            1,
            id="format-unpacked-values-inside-quotes",
        ),
        pytest.param(
            "import os, shlex\nos.system('echo \"' + ' '.join(shlex.quote(part) for part in parts) + '\"')\n", 1, id="quoted-join-inside-quotes"
        ),
        pytest.param("import os, shlex\nos.system(f'echo \"{shlex.quote(name) if name else 1}\"')\n", 1, id="quoted-choice-written-inside-quotes"),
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


@pytest.mark.parametrize(
    ("setup", "command", "reported"),
    [
        ("TEXT = \"echo '{}'\"", "TEXT.format(shlex.quote(name))", 1),
        ("TEXT = \"echo '{who}'\"", "TEXT.format(who=shlex.quote(name))", 1),
        ("TEXT = \"echo '$HOME' {}\"", "TEXT.format(shlex.quote(name))", 0),
        ("TEXT = 'echo {}'", "TEXT.format(shlex.quote(name))", 0),
        ("TEXT = \"echo '%s'\"", "TEXT % shlex.quote(name)", 1),
        ("TEXT = 'echo %s'", "TEXT % shlex.quote(name)", 0),
        ('TEXT = "echo \'"', 'TEXT + shlex.quote(name) + "\'"', 1),
        ('TEXT = "echo \'"', 'f"{TEXT}{shlex.quote(name)}\'"', 1),
        ("TEXT = 'echo '", "TEXT + shlex.quote(name)", 0),
        ("TEXT = \"echo '$HOME' \"", "TEXT + shlex.quote(name)", 0),
        ('TEXT = "to\' "', '"echo \'" + TEXT + shlex.quote(name)', 0),
        ("MARK = \"'\"\nTEXT = 'echo ' + MARK", "TEXT + shlex.quote(name) + MARK", 1),
        ("MARK = \"'\"\nTEXT = 'echo ' + MARK + '{}' + MARK", "TEXT.format(shlex.quote(name))", 1),
        ("TEXT = 'echo {}' if QUIET else \"echo '{}'\"", "TEXT.format(shlex.quote(name))", 1),
        ("TEXT = 'echo ' if QUIET else \"echo '\"", "TEXT + shlex.quote(name)", 1),
        ("TEXT = 'echo {}' if QUIET else 'say {}'", "TEXT.format(shlex.quote(name))", 0),
        ("", "('echo {}' if QUIET else \"echo '{}'\").format(shlex.quote(name))", 1),
    ],
)
@pytest.mark.parametrize("is_local", [False, True])
def test_quotes_are_followed_through_named_text(setup, command, reported, is_local):
    """Report a quoted value whose surrounding quotes come from text that has a name.

    Args:
        setup: Assignments of the named text.
        command: Command built from that text and a quoted value.
        reported: Number of findings expected.
        is_local: Whether the assignments are inside the function instead of at the top of the file.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    indented = "".join(f"    {line}\n" for line in setup.splitlines())
    head = "import os, shlex\n" + ("" if is_local else setup + "\n")
    source = f"{head}def run(name):\n{indented if is_local else ''}    os.system({command})\n"
    assert len(ShellInjectionRule().analyse(make_unit(source), default_ctx())) == reported


@pytest.mark.parametrize(
    "body",
    [
        "    text = 'echo '\n    if name:\n        text = \"echo '\"\n    os.system(text + shlex.quote(name))\n",
        "    for text in ('echo {}', \"echo '{}'\"):\n        os.system(text.format(shlex.quote(name)))\n",
        "    for part in (shlex.quote(name), 'none'):\n        os.system(f\"sh -c 'echo {part}'\")\n",
    ],
)
def test_one_of_several_named_texts_can_open_a_quote(body):
    """Report a command when any text that the name can hold puts the value inside quotes.

    Args:
        body: Function body that builds and runs the command.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    assert len(ShellInjectionRule().analyse(make_unit("import os, shlex\ndef run(name):\n" + body), default_ctx())) == 1


@pytest.mark.parametrize(
    ("message", "command", "reported"),
    [
        ('print(f"Can\'t open {part}")', "'ls ' + part", 0),
        ('print("Can\'t open " + part)', "'ls ' + part", 0),
        ('print("Can\'t open %s" % part)', "'ls ' + part", 0),
        ('print("Can\'t open {file}".format(file=part))', "'ls ' + part", 0),
        ('text = "Can\'t open {}"; print(text.format(part))', "'ls ' + part", 0),
        ("command = 'ls ' + part; print(\"Can't run \" + command)", "command", 0),
        ('print(f"Can\'t open {part}")', "f\"sh -c 'ls {part}'\"", 1),
        ('command = f"sh -c \'ls {part}\'"; print("Can\'t run " + command)', "command", 1),
        ("command = ' '.join(['sh', '-c', f\"'ls {part}'\"])", "command", 1),
        ("pass", "' '.join([\"echo '\", part, \"'\"])", 1),
        ("pass", '"\' \'".join(("echo \'a", part, "b\'"))', 1),
        ("pass", "\"' '\".join(('echo', part, 'b'))", 0),
        ("pass", "' '.join(['ls', part, \"| grep 'a b'\"])", 0),
    ],
)
def test_only_quotes_in_the_command_count(message, command, reported):
    """Ignore an apostrophe in a message, and still report a quoted value that the command itself puts inside quotes.

    Args:
        message: Statement beside the shell call that uses the quoted value.
        command: Command that runs.
        reported: Number of findings expected.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    source = f"import os, shlex\ndef run(name):\n    part = shlex.quote(name)\n    {message}\n    os.system({command})\n"
    assert len(ShellInjectionRule().analyse(make_unit(source), default_ctx())) == reported


@pytest.mark.parametrize(
    ("start", "command", "reported"),
    [
        ("'echo '", "TAIL + shlex.quote(name)", 0),
        ('"echo \'"', "TAIL + shlex.quote(name)", 1),
        ("'echo {}'", "TAIL.format(shlex.quote(name))", 0),
        ("\"echo '{}'\"", "TAIL.format(shlex.quote(name))", 1),
    ],
)
def test_long_sums_behind_names_do_not_end_the_scan(start, command, reported):
    """Read two named sums of 300 texts, whose levels together are more than Python's call limit allows.

    Args:
        start: First text of the first sum.
        command: Command built from the second sum and a quoted value.
        reported: Number of findings expected.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    more = " + 'x'" * 300
    source = f"import os, shlex\nHEAD = {start}{more}\nTAIL = HEAD{more}\ndef run(name):\n    os.system({command})\n"
    assert len(ShellInjectionRule().analyse(make_unit(source), default_ctx())) == reported


def test_quoting_does_not_count_in_text_nested_too_deeply_to_follow():
    """Returns no value. Verify that choices which go on for hundreds of levels behind several names give a finding instead of an error."""
    levels = "".join(f"    x{number} = " + "'x' if name else " * 300 + f"x{number - 1}\n" for number in range(1, 5))
    source = f"import os, shlex\ndef run(name):\n    x0 = 'echo '\n{levels}    os.system(x4 + shlex.quote(name))\n    os.system('ls')\n"
    findings = ShellInjectionRule().analyse(make_unit(source), default_ctx())
    assert [finding.line for finding in findings] == [8]


@pytest.mark.parametrize("is_reversed", [False, True])
def test_named_texts_that_double_are_read_quickly(is_reversed):
    """Verify that text which doubles with every name does not stall the rule, in either order of the assignments.

    Args:
        is_reversed: Whether each name is assigned before the names it is built from.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    lines = ["    x0 = \"echo '{}' \"\n", *(f"    x{number} = x{number - 1} + x{number - 1}\n" for number in range(1, 400))]
    source = "import os, shlex\ndef run(name):\n" + "".join(reversed(lines) if is_reversed else lines)
    source += "    os.system(x399.format(shlex.quote(name)))\n    os.system(x399 + shlex.quote(name))\n    os.system(x0.format(shlex.quote(name)))\n"
    started = time.monotonic()
    findings = ShellInjectionRule().analyse(make_unit(source), default_ctx())
    assert time.monotonic() - started < 5
    assert findings[-1].line == source.count("\n")


def test_many_commands_built_from_each_other_are_read_quickly():
    """Returns no value. Verify that long chains of names and thousands of commands in one function do not stall the rule."""
    chain = "".join(f"    x{number} = x{number - 1} + 'a'\n" for number in range(1, 2_000))
    source = "import subprocess\n\ndef run(name):\n    x0 = name\n" + chain + "    subprocess.run(x1999, shell=True)\n" * 2_000
    started = time.monotonic()
    assert len(ShellInjectionRule().analyse(make_unit(source), default_ctx())) == 2_000
    assert time.monotonic() - started < 5
