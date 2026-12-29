import pytest

from gruffpy.rule.security.insecure_temp_file_rule import InsecureTempFileRule
from tests.unit.rule.security._helpers import default_ctx, make_unit


def test_tempfile_mktemp_emits():
    """Report one finding, with shape mktemp, for tempfile.mktemp().

    Returns:
        None. Checks the finding count and the shape metadata for the tempfile.mktemp call.
    """
    src = "import tempfile\npath = tempfile.mktemp()\n"
    findings = InsecureTempFileRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].metadata["shape"] == "mktemp"


def test_bare_mktemp_emits():
    """Report one finding for mktemp imported from tempfile.

    Returns:
        None. Asserts that calling mktemp after a direct import produces one finding.
    """
    src = "from tempfile import mktemp\npath = mktemp()\n"
    findings = InsecureTempFileRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_tempfile_mkstemp_skipped():
    """Report nothing for tempfile.mkstemp().

    Returns:
        None. Asserts that the tempfile.mkstemp call produces no findings.
    """
    src = "import tempfile\nfd, path = tempfile.mkstemp()\n"
    assert InsecureTempFileRule().analyse(make_unit(src), default_ctx()) == []


def test_tempfile_namedtempfile_skipped():
    """Report nothing for tempfile.NamedTemporaryFile().

    Returns:
        None. Asserts that the tempfile.NamedTemporaryFile call produces no findings.
    """
    src = "import tempfile\nf = tempfile.NamedTemporaryFile()\n"
    assert InsecureTempFileRule().analyse(make_unit(src), default_ctx()) == []


def test_open_hardcoded_tmp_emits():
    """Report one finding, naming the path, for open on a hard-coded file under /tmp.

    Returns:
        None. Checks that the rule produces one finding and records the path /tmp/state.json.
    """
    src = "with open('/tmp/state.json', 'w') as f:\n    f.write('x')\n"
    findings = InsecureTempFileRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].metadata["path"] == "/tmp/state.json"


def test_path_hardcoded_tmp_emits():
    """Report one finding for Path on a hard-coded file under /tmp.

    Returns:
        None. Asserts that the Path call with a literal under /tmp produces one finding.
    """
    src = "from pathlib import Path\np = Path('/tmp/lock')\n"
    findings = InsecureTempFileRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_var_tmp_prefix_emits():
    """Report one finding for open on a hard-coded file under /var/tmp.

    Returns:
        None. Asserts that opening a literal path under /var/tmp produces one finding.
    """
    src = "with open('/var/tmp/cache.bin', 'wb') as f:\n    f.write(b'')\n"
    findings = InsecureTempFileRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_shutil_copy_hardcoded_tmp_emits():
    """Report one finding for shutil.copyfile to a hard-coded file under /tmp.

    Returns:
        None. Asserts that the copy to a literal destination under /tmp produces one finding.
    """
    src = "import shutil\nshutil.copyfile(src, '/tmp/out.bin')\n"
    findings = InsecureTempFileRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_open_non_tmp_path_skipped():
    """Report nothing for open on a path outside the temp folders.

    Returns:
        None. Asserts that opening /etc/config.json produces no findings.
    """
    src = "with open('/etc/config.json', 'r') as f:\n    f.read()\n"
    assert InsecureTempFileRule().analyse(make_unit(src), default_ctx()) == []


def test_open_dynamic_path_skipped():
    """Report nothing for open on a path built from tempfile.gettempdir().

    Returns:
        None. Asserts that opening a path built from tempfile.gettempdir() produces no findings.
    """
    src = "import tempfile\npath = tempfile.gettempdir() + '/x'\nopen(path)\n"
    assert InsecureTempFileRule().analyse(make_unit(src), default_ctx()) == []


def test_open_tmp_prefix_only_match_does_not_fire():
    """A literal that begins with /tmp but is not under /tmp/ (e.g. /tmpfoo) skipped.

    Returns:
        None. Asserts that opening /tmpfoo produces no findings.
    """
    src = "open('/tmpfoo')\n"
    assert InsecureTempFileRule().analyse(make_unit(src), default_ctx()) == []


def test_carries_security_metadata():
    """Label the mktemp finding with the temp-file-creation sink and filesystem source.

    Returns:
        None. Checks both security labels on the first finding from the mktemp call.
    """
    src = "import tempfile\npath = tempfile.mktemp()\n"
    finding = InsecureTempFileRule().analyse(make_unit(src), default_ctx())[0]
    assert finding.metadata["sinkLabel"] == "temp-file-creation"
    assert finding.metadata["sourceLabel"] == "filesystem"


@pytest.mark.parametrize(
    ("source", "reported"),
    [
        pytest.param("import tempfile as tf\npath = tf.mktemp()\n", 1, id="renamed-module"),
        pytest.param("from tempfile import mktemp as temp_name\npath = temp_name()\n", 1, id="renamed-function"),
        pytest.param("def build():\n    from tempfile import mktemp\n    return mktemp()\n", 1, id="inside-a-function"),
        pytest.param("def mktemp(): ...\npath = mktemp()\n", 0, id="own-function"),
        pytest.param("tempfile.mktemp()\n", 1, id="written-out-without-an-import"),
        pytest.param("def make(tmp_path_factory):\n    return tmp_path_factory.mktemp('data')\n", 0, id="pytest-factory"),
    ],
)
def test_only_the_standard_mktemp_reports(source, reported):
    """Report the standard library's mktemp under any imported name and leave other mktemp functions alone.

    Args:
        source: Code to scan; the cases cover aliases, a function-level import and a project's own mktemp.
        reported: Number of findings expected.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    assert len(InsecureTempFileRule().analyse(make_unit(source), default_ctx())) == reported
