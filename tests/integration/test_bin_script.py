import subprocess
import sys
from pathlib import Path

import pytest

from gruffpy.version import VERSION


@pytest.mark.skipif(sys.platform == "win32", reason="Direct execution of a POSIX shell launcher requires Unix")
def test_bin_gruff_py_launches_current_package() -> None:
    """Run the repository's ``bin/gruff-py --help`` and get exit 0, this package's version banner and the ``Available commands:`` heading.

    Returns:
        None; the assertions check the process result and help output.
    """
    repo_root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        [str(repo_root / "bin" / "gruff-py"), "--help"],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith(f"gruff-py {VERSION}")
    assert "Available commands:" in result.stdout


@pytest.mark.skipif(sys.platform == "win32", reason="Uses shell stubs to model the Windows layout on Unix")
@pytest.mark.parametrize("inherited_path", ["/existing path:/other", "C:/existing path;D:/other"])
def test_checkout_selects_windows_interpreter(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, inherited_path: str) -> None:
    """Check the interpreter, search path, arguments and cwd with a Windows-layout checkout.

    Args:
        tmp_path: Directory for the checkout and tool stubs.
        monkeypatch: Fixture for setting the child process environment.
        inherited_path: Existing search paths in Unix or Windows notation.

    Returns:
        None; the assertions compare the values seen by the selected interpreter.
    """
    checkout = tmp_path / "checkout space"
    tools = tmp_path / "tools"
    launcher = checkout / "bin" / "gruff-py"
    interpreter = checkout / ".venv" / "Scripts" / "python.exe"
    launcher.parent.mkdir(parents=True)
    interpreter.parent.mkdir(parents=True)
    tools.mkdir()
    launcher.write_bytes((Path(__file__).resolve().parents[2] / "bin" / "gruff-py").read_bytes())
    interpreter.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$PWD" "$PYTHONPATH" "$@"\n',
        encoding="utf-8",
    )
    interpreter.chmod(0o755)
    cygpath = tools / "cygpath"
    cygpath.write_text(
        '#!/bin/sh\ncase "$1" in\n'
        '  -aw) printf "%s\\n" "C:/checkout space/src" ;;\n'
        '  -wp) printf "%s\\n" "C:/existing path;D:/other" ;;\n'
        "  *) exit 2 ;;\nesac\n",
        encoding="utf-8",
    )
    cygpath.chmod(0o755)
    monkeypatch.setenv("PATH", str(tools), prepend=":")
    monkeypatch.setenv("PYTHON", str(tmp_path / "missing-interpreter"))
    monkeypatch.setenv("PYTHONPATH", inherited_path)

    result = subprocess.run(
        ["sh", str(launcher), "analyse", "target with spaces.py"],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        str(tmp_path),
        "C:/checkout space/src;C:/existing path;D:/other",
        "-m",
        "gruffpy",
        "analyse",
        "target with spaces.py",
    ]
