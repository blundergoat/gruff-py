"""Check the status and the complete hook report on the same project, including one in the middle of a merge."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from click.testing import CliRunner

from gruffpy.cli import main


def test_terminal_status_and_hook(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Retain valid findings on partial scans and apply reviewed counts in both commands.

    Args:
        tmp_path: Empty project for this run.
        monkeypatch: Switches the CLI to the project directory.

    Returns:
        None. Checks command results in place.
    """
    monkeypatch.chdir(tmp_path)

    def scan(expected: int, *args: str) -> str:
        """Run the CLI with empty standard input and check its exit.

        Args:
            expected: Required command exit code.
            args: Command and options.

        Returns:
            Captured terminal or machine output.
        """
        result = CliRunner().invoke(main, list(args), input="")
        assert result.exit_code == expected, result.output
        return result.output

    assert "Empty patch: no files checked." in scan(0, "analyse", "--diff", "-")
    assert "Status: empty selection" in scan(0, "summary", ".")
    broken = tmp_path / "broken.py"
    broken.write_text("def broken(:\n")
    for command in ("analyse", "summary"):
        failed = scan(2, command, ".")
        assert "Composite: n/a" in failed and "Status: failed" in failed, command
    (tmp_path / "valid.py").write_text("".join(f"def example_{index}(value):\n    return value\n\n" for index in range(11)))
    for command in ("analyse", "summary"):
        partial = scan(2, command, ".")
        assert "Status: partial" in partial and "docs.missing-function-docstring" in partial, command
    broken.unlink()
    hook = json.loads(scan(0, "hook", "."))
    assert sum(finding["ruleId"] == "docs.missing-function-docstring" for finding in hook["findings"]) == 11
    assert "Omitted: docs.missing-function-docstring · 1 more" in scan(1, "analyse", ".")
    scan(0, "analyse", "--generate-baseline")
    for command in ("analyse", "summary"):
        reviewed = scan(0, command, ".")
        assert "Status: complete" in reviewed, command
        assert re.search(r"Review: 0 active · (\d+) baselined \(grade excludes \1 ", reviewed), command
    baseline = tmp_path / "gruff-baseline.json"
    assert "0 baselined" in scan(0, "summary", "--no-baseline", ".")
    baseline.rename(tmp_path / "reviews.json")
    assert "grade excludes" in scan(0, "summary", "--baseline", "reviews.json", ".")
    baseline.write_text('{"schemaVersion":"gruff.baseline.v1"}')
    scan(2, "summary", ".")


@pytest.mark.skipif(shutil.which("git") is None, reason="git is required for a merge conflict")
@pytest.mark.parametrize("command", ["hook", "analyse"])
def test_conflicted_file_is_checked_whole_or_refused_by_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str) -> None:
    """Check a conflicted file in full with ``--diff unstaged`` and refuse it with ``--diff staged``.

    Both sides of the merge match the committed file, so Git's own patch for it says nothing about the new problem.
    A project in a subfolder has no conflict of its own, so its staged edit is checked. Git 2.43 used to crash there when no path was given.

    Args:
        tmp_path: Git project with one conflicted file and a second project in a subfolder.
        monkeypatch: Runs the command inside each project.
        command: Command that reads the changes.

    Returns:
        None. Each new problem is reported, and the refusal has exit 2, no findings and one diagnostic that names the file.
    """
    monkeypatch.chdir(tmp_path)
    _git("init")
    settled = '"""Settled."""\n\nSETTLED = 1\n'
    inner = tmp_path / "pkg" / "inner.py"
    inner.parent.mkdir()
    (inner.parent / "pyproject.toml").write_text('[project]\nname = "inner"\n')
    for path in (tmp_path / "app.py", tmp_path / "other.py", inner):
        path.write_text(settled)
    _git("add", ".")
    _git("-c", "user.name=Test", "-c", "user.email=test@example.test", "commit", "-m", "settled")
    blob = _git("rev-parse", "HEAD:app.py")
    stages = f"0 {'0' * len(blob)}\tapp.py\n" + "".join(f"100644 {blob} {stage}\tapp.py\n" for stage in (1, 2, 3))
    _git("update-index", "--index-info", stdin=stages)
    edited = settled + "\n\ndef extend(values=[]):\n    return values\n"
    (tmp_path / "app.py").write_text(edited)

    options = [command, "--no-config", "--format", "json", "--diff"]
    unstaged = CliRunner().invoke(main, [*options, "unstaged", "--fail-on", "none"])
    assert unstaged.exit_code == 0, unstaged.output
    assert "app.py" in {row["file"] for row in json.loads(unstaged.stdout)["findings"]}
    staged = CliRunner().invoke(main, [*options, "staged"])
    refusal = json.loads(staged.stdout)
    assert (staged.exit_code, refusal["findings"], len(refusal["diagnostics"])) == (2, [], 1)
    assert "merge conflicts remain in app.py;" in refusal["diagnostics"][0]["message"]

    inner.write_text(edited)
    _git("add", "pkg/inner.py")
    monkeypatch.chdir(inner.parent)
    nested = CliRunner().invoke(main, [*options, "staged", "--fail-on", "none"])
    assert nested.exit_code == 0, nested.output
    assert "inner.py" in {row["file"] for row in json.loads(nested.stdout)["findings"]}


@pytest.mark.skipif(shutil.which("git") is None, reason="git is required for size comparisons")
def test_same_named_functions_are_compared_only_when_both_versions_hold_as_many(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Report growth into the upper band among same-named functions, and nothing when one of them was added or removed.

    The short function has no finding of its own, so the test also proves that the comparison counts it.

    Args:
        tmp_path: Git project with two functions of one name.
        monkeypatch: Runs the hook inside that project.

    Returns:
        None. Checks the lines of the reported crossings for each version of the file.
    """

    def grow(lines: int) -> str:
        """Build one version of the function.

        Args:
            lines: Length of the function, including its signature and its return statement.

        Returns:
            Source that ends with a newline.
        """
        return "def grow(value: int) -> int:\n" + "    value += 1\n" * (lines - 2) + "    return value\n"

    monkeypatch.chdir(tmp_path)
    _git("init")
    sample = tmp_path / "growth.py"
    sample.write_text(grow(5) + grow(112))
    _git("add", "growth.py")
    _git("-c", "user.name=Test", "-c", "user.email=test@example.test", "commit", "-m", "two of a name")
    for source, expected in [(grow(5) + grow(150), [6]), (grow(150), []), (grow(5) + grow(150) + grow(5), [])]:
        sample.write_text(source)
        result = CliRunner().invoke(main, ["hook", "--report-size-crossings", "--diff", "working-tree", "growth.py"])
        rows = json.loads(result.stdout)["findings"]
        assert [row["line"] for row in rows if row["ruleId"] == "size.function-length"] == expected


def test_piped_patch_reports_the_length_of_a_file_it_adds_or_renames(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Show whole-file findings on new files and rename destinations, and keep hiding them on an edited file.

    A piped patch has no earlier version to compare, so an edited file may have been long already.

    Args:
        tmp_path: Directory outside Git with one long file.
        monkeypatch: Runs the hook inside that directory.

    Returns:
        None. Checks the number of file-length findings for each kind of patch.
    """
    monkeypatch.chdir(tmp_path)
    source = "\n".join(f"VALUE_{index} = {index}" for index in range(1006)) + "\n"
    (tmp_path / "long.py").write_text(source)
    rename = "diff --git a/old.py b/long.py\nsimilarity index 90%\nrename from old.py\nrename to long.py\n"
    edit = "@@ -500 +500 @@\n-BEFORE = 1\n+VALUE_499 = 499\n"
    patches = {
        "added": (
            "diff --git a/long.py b/long.py\nnew file mode 100644\n--- /dev/null\n+++ b/long.py\n@@ -0,0 +1,1006 @@\n+"
            + source[:-1].replace("\n", "\n+")
            + "\n",
            1,
        ),
        "renamed": (rename.replace("90%", "100%"), 1),
        "renamed and edited": (f"{rename}--- a/old.py\n+++ b/long.py\n{edit}", 1),
        "edited": (f"diff --git a/long.py b/long.py\n--- a/long.py\n+++ b/long.py\n{edit}", 0),
    }
    for name, (patch, expected) in patches.items():
        result = CliRunner().invoke(main, ["hook", "--no-config", "--diff", "-"], input=patch)
        assert result.exit_code == 0, (name, result.output)
        rows = json.loads(result.stdout)["findings"]
        assert sum(row["ruleId"] == "size.file-length" for row in rows) == expected, name


def _git(*args: str, stdin: str = "") -> str:
    """Run Git in the test project.

    Args:
        args: Git subcommand and its arguments.
        stdin: Text that Git reads from standard input.

    Returns:
        Standard output without surrounding whitespace.
    """
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True, input=stdin).stdout.strip()
