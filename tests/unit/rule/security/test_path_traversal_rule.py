import pytest

from gruffpy.rule.security.path_traversal_rule import PathTraversalRule
from tests.unit.rule.security._helpers import default_ctx, make_unit


def test_open_tainted_path_emits():
    """Report one finding for ``open`` on a filename read from Flask request arguments.

    Returns:
        None after the assertions pass.
    """
    src = "from flask import request\ndef view():\n    name = request.args['file']\n    open(name).read()\n"
    findings = PathTraversalRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_open_module_qualified_request_path_emits():
    """Flag the module-qualified Flask idiom reaching a filesystem sink.

    Returns:
        None after the assertions pass.
    """
    src = "import flask\ndef view():\n    name = flask.request.args['file']\n    open(name).read()\n"
    findings = PathTraversalRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_open_application_object_request_path_skipped():
    """Report no finding when open uses other.request.args despite the Flask request import.

    Returns:
        None. Asserts that opening a path from other.request.args yields no findings despite the Flask request import.
    """
    src = "from flask import request\ndef view(other):\n    name = other.request.args['file']\n    open(name).read()\n"
    assert PathTraversalRule().analyse(make_unit(src), default_ctx()) == []


def test_open_literal_path_skipped():
    """Report nothing for ``open`` on a literal path.

    Returns:
        None after the assertions pass.
    """
    src = "from flask import request\ndef view():\n    open('/etc/config.json').read()\n"
    assert PathTraversalRule().analyse(make_unit(src), default_ctx()) == []


def test_open_secure_filename_sanitised_skipped():
    """Report no finding when open receives the result of calling secure_filename on a request filename.

    Returns:
        None. Asserts that opening the filename returned by secure_filename yields no findings.
    """
    src = (
        "from flask import request\n"
        "from werkzeug.utils import secure_filename\n"
        "def view():\n"
        "    name = request.args['file']\n"
        "    open(secure_filename(name)).read()\n"
    )
    assert PathTraversalRule().analyse(make_unit(src), default_ctx()) == []


def test_basename_sanitised_skipped():
    """Report no finding when open receives the result of calling os.path.basename on a request filename.

    Returns:
        None. Asserts that opening the filename returned by os.path.basename yields no findings.
    """
    src = "import os\nfrom flask import request\ndef view():\n    name = request.args['file']\n    open(os.path.basename(name)).read()\n"
    assert PathTraversalRule().analyse(make_unit(src), default_ctx()) == []


def test_path_chained_read_text_emits():
    """Report one finding for ``Path(...).read_text()`` on a request filename.

    Returns:
        None after the assertions pass.
    """
    src = "from pathlib import Path\nfrom flask import request\ndef view():\n    name = request.args['file']\n    Path(name).read_text()\n"
    findings = PathTraversalRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_path_chained_write_bytes_emits():
    """Report one finding for ``Path(...).write_bytes()`` on a request filename.

    Returns:
        None after the assertions pass.
    """
    src = "from pathlib import Path\nfrom flask import request\ndef view():\n    name = request.args['file']\n    Path(name).write_bytes(b'')\n"
    findings = PathTraversalRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_path_chained_literal_skipped():
    """Report nothing for ``Path(...).read_text()`` on a literal path.

    Returns:
        None after the assertions pass.
    """
    src = "from pathlib import Path\nfrom flask import request\ndef view():\n    Path('/etc/config.json').read_text()\n"
    assert PathTraversalRule().analyse(make_unit(src), default_ctx()) == []


def test_shutil_copyfile_tainted_src_emits():
    """Report one finding for ``shutil.copyfile`` from a request filename.

    Returns:
        None after the assertions pass.
    """
    src = "import shutil\nfrom flask import request\ndef view():\n    name = request.args['file']\n    shutil.copyfile(name, '/safe/dest')\n"
    findings = PathTraversalRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_os_remove_tainted_emits():
    """Report one finding for ``os.remove`` on a request filename.

    Returns:
        None after the assertions pass.
    """
    src = "import os\nfrom flask import request\ndef view():\n    name = request.args['file']\n    os.remove(name)\n"
    findings = PathTraversalRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_fstring_path_emits():
    """Report one finding for ``open`` on an f-string path holding a request filename.

    Returns:
        None after the assertions pass.
    """
    src = "from flask import request\ndef view():\n    name = request.args['file']\n    open(f'/uploads/{name}').read()\n"
    findings = PathTraversalRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_non_web_file_skipped():
    """Report no findings for a file without a web-framework import.

    Returns:
        None after the assertions pass.
    """
    src = "def view(user_input):\n    open(user_input).read()\n"
    assert PathTraversalRule().analyse(make_unit(src), default_ctx()) == []


def test_fastapi_query_parameter_emits():
    """Report one finding for ``open`` on a FastAPI ``Query`` parameter.

    Returns:
        None after the assertions pass.
    """
    src = "from fastapi import FastAPI, Query\napp = FastAPI()\n@app.get('/')\ndef view(name: str = Query(...)):\n    open(name).read()\n"
    findings = PathTraversalRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_carries_security_metadata():
    """Label the request-path finding with the ``filesystem`` sink and ``user-controlled-path`` source.

    Returns:
        None after the assertions pass.
    """
    src = "from flask import request\ndef view():\n    open(request.args['file']).read()\n"
    finding = PathTraversalRule().analyse(make_unit(src), default_ctx())[0]
    assert finding.metadata["sinkLabel"] == "filesystem"
    assert finding.metadata["sourceLabel"] == "user-controlled-path"


@pytest.mark.parametrize(
    ("source", "reported"),
    [
        pytest.param(
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    name = request.args['name']\n"
            "    return open(os.path.join('/srv', name)).read()\n",
            1,
            id="joined",
        ),
        pytest.param(
            "from os.path import join as j\n"
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    name = request.args['name']\n"
            "    return open(j('/srv', name)).read()\n",
            1,
            id="joined-by-imported-name",
        ),
        pytest.param(
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    name = request.args['name']\n"
            "    return open(BASE / name).read()\n",
            1,
            id="slash",
        ),
        pytest.param(
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    name = request.args['name']\n"
            "    return (BASE / name).read_text()\n",
            1,
            id="slash-then-read",
        ),
        pytest.param(
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    name = request.args['name']\n"
            "    return Path('/srv', name).read_text()\n",
            1,
            id="second-part-of-path",
        ),
        pytest.param(
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    return open(request.args.get('name') or 'index.html').read()\n",
            1,
            id="fallback",
        ),
        pytest.param(
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    with lock:\n"
            "        name = request.args['name']\n"
            "        return open(name).read()\n",
            1,
            id="inside-with",
        ),
        pytest.param(
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    name = request.args['name']\n"
            "    with lock:\n"
            "        name = 'a.txt'\n"
            "        return open(name).read()\n",
            0,
            id="replaced-inside-with",
        ),
        pytest.param(
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    for name in request.form.getlist('names'):\n"
            "        os.remove(name)\n",
            1,
            id="loop-over-names",
        ),
        pytest.param(
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    name = request.args['name']\n"
            "    for name in ALLOWED:\n"
            "        os.remove(name)\n",
            0,
            id="loop-reuses-the-name",
        ),
        pytest.param(
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    if request.method == 'POST':\n"
            "        name = request.form['name']\n"
            "    else:\n"
            "        return ''\n"
            "    return open(name).read()\n",
            1,
            id="other-branch-returns",
        ),
        pytest.param(
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    try:\n"
            "        name = request.args['name']\n"
            "    except KeyError:\n"
            "        abort(400)\n"
            "    return open(name).read()\n",
            1,
            id="handler-aborts",
        ),
        pytest.param(
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    try:\n"
            "        name = request.args['name']\n"
            "    except KeyError:\n"
            "        name = 'a.txt'\n"
            "    return open(name).read()\n",
            0,
            id="handler-replaces",
        ),
        pytest.param(
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    name = request.args['name']\n"
            "    if name not in ALLOWED:\n"
            "        abort(404)\n"
            "    return open(os.path.join('/srv', name)).read()\n",
            0,
            id="allowed-names",
        ),
        pytest.param(
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    name = request.args['name']\n"
            "    if name not in ALLOWED:\n"
            "        log(name)\n"
            "    return open(name).read()\n",
            1,
            id="check-without-exit",
        ),
        pytest.param(
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    name = request.args['name']\n"
            "    if name not in ALLOWED:\n"
            "        abort(404)\n"
            "    name = request.args['other']\n"
            "    return open(name).read()\n",
            1,
            id="replaced-after-the-check",
        ),
        pytest.param(
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    name = request.args['name']\n"
            "    if name == request.args['other']:\n"
            "        return open(name).read()\n",
            1,
            id="compared-with-request-data",
        ),
        pytest.param(
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    path = os.path.join('/srv', request.args['name'])\n"
            "    if not os.path.realpath(path).startswith('/srv/'):\n"
            "        return ''\n"
            "    return open(path).read()\n",
            0,
            id="resolved-path-checked",
        ),
        pytest.param(
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    name = request.args['name']\n"
            "    if '..' in name:\n"
            "        abort(400)\n"
            "    return open(os.path.join('/srv', name)).read()\n",
            1,
            id="dots-refused-only",
        ),
        pytest.param(
            "import os\n"
            "from pathlib import Path\n"
            "from flask import abort, request\n"
            "BASE = Path('/srv')\n"
            "ALLOWED = {'a.txt'}\n"
            "def show():\n"
            "    upload = request.files['file']\n"
            "    return open(os.path.join('/srv', upload.filename), 'wb')\n",
            1,
            id="flask-upload-name",
        ),
        pytest.param(
            "import os\n"
            "from django.http import HttpResponse\n"
            "def save(request):\n"
            "    upload = request.FILES['file']\n"
            "    return open(os.path.join('/srv', upload.name), 'wb')\n",
            0,
            id="django-upload-name",
        ),
        pytest.param(
            "import os, re\n"
            "from flask import abort, request\n"
            "def show(tx):\n"
            "    name = request.args['name']\n"
            "    if os.path.exists(os.path.abspath(name)):\n"
            "        return open(name).read()\n",
            1,
            id="path-only-tested-for-existence",
        ),
        pytest.param(
            "import os, re\n"
            "from flask import abort, request\n"
            "def show(tx):\n"
            "    name = request.args['name']\n"
            "    if os.path.realpath(name).startswith('/srv/'):\n"
            "        return ''\n"
            "    return open(name).read()\n",
            1,
            id="wrong-side-of-the-path-check",
        ),
        pytest.param(
            "import os, re\n"
            "from flask import abort, request\n"
            "_ANY = re.compile('.*')\n"
            "def show(tx):\n"
            "    name = request.args['name']\n"
            "    if _ANY.fullmatch(name):\n"
            "        return open(name).read()\n",
            1,
            id="compiled-pattern-that-allows-any-text",
        ),
        pytest.param(
            "import os, re\n"
            "from flask import abort, request\n"
            "def show(tx):\n"
            "    name = request.args['name']\n"
            "    if re.fullmatch('[a-z./]+', name):\n"
            "        return open(name).read()\n",
            1,
            id="pattern-with-a-slash",
        ),
        pytest.param(
            "import os, re\n"
            "from flask import abort, request\n"
            "def show(tx):\n"
            "    name = request.args['name']\n"
            "    if not name.isalnum():\n"
            "        tx.abort()\n"
            "    return open(name).read()\n",
            1,
            id="another-abort-does-not-leave",
        ),
        pytest.param(
            "import os, re\n"
            "from flask import abort, request\n"
            "def show(tx):\n"
            "    name = request.args['name']\n"
            "    if not name.isalnum():\n"
            "        return ''\n"
            "    if tx:\n"
            "        name = request.args['other']\n"
            "    return open(name).read()\n",
            1,
            id="new-value-in-one-branch",
        ),
        pytest.param(
            "import os, re\n"
            "from flask import abort, request\n"
            "def show(tx):\n"
            "    name = request.args['name']\n"
            "    if not name.isalnum():\n"
            "        return ''\n"
            "    while tx.next():\n"
            "        open(name)\n"
            "        name = request.args['other']\n",
            1,
            id="new-value-for-the-next-round",
        ),
        pytest.param(
            "import os, re\n"
            "from flask import abort, request\n"
            "def show(tx):\n"
            "    name = request.args['name']\n"
            "    if name.isalnum():\n"
            "        with tx:\n"
            "            return open(name).read()\n",
            0,
            id="checked-name-inside-a-block",
        ),
        pytest.param(
            "import os\n"
            "from flask import request\n"
            "from werkzeug.utils import secure_filename\n"
            "def show():\n"
            "    name = request.args['name']\n"
            "    if os.path.realpath(name) == name:\n"
            "        return open(name)\n",
            1,
            id="compared-with-its-own-full-path",
        ),
        pytest.param(
            "import os\n"
            "from flask import request\n"
            "from werkzeug.utils import secure_filename\n"
            "def show():\n"
            "    name = request.args['name']\n"
            "    if name == name.strip():\n"
            "        return open('/srv/' + name)\n",
            1,
            id="compared-with-itself",
        ),
        pytest.param(
            "import os\n"
            "from flask import request\n"
            "from werkzeug.utils import secure_filename\n"
            "def show():\n"
            "    name = request.args['name']\n"
            "    if name in [request.args['other']]:\n"
            "        return open('/srv/' + name)\n",
            1,
            id="compared-with-another-request-value",
        ),
        pytest.param(
            "import os\n"
            "from flask import request\n"
            "from werkzeug.utils import secure_filename\n"
            "def show():\n"
            "    name = request.args['name']\n"
            "    if name not in ('a', 'b'):\n"
            "        return ''\n"
            "    name += request.args['rest']\n"
            "    return open('/srv/' + name)\n",
            1,
            id="extended-after-the-check",
        ),
        pytest.param(
            "import os\n"
            "from flask import request\n"
            "from werkzeug.utils import secure_filename\n"
            "def show():\n"
            "    name = request.args['name']\n"
            "    if name not in ('a', 'b'):\n"
            "        return ''\n"
            "    name += '.txt'\n"
            "    return open('/srv/' + name)\n",
            0,
            id="fixed-ending-after-the-check",
        ),
        pytest.param(
            "import os\n"
            "from flask import request\n"
            "from werkzeug.utils import secure_filename\n"
            "def show():\n"
            "    name = request.args['name']\n"
            "    if name != secure_filename(name):\n"
            "        return ''\n"
            "    return open('/srv/' + name)\n",
            0,
            id="compared-with-its-cleaned-form",
        ),
        pytest.param(
            "import os\n"
            "from flask import request\n"
            "from werkzeug.utils import secure_filename\n"
            "def show():\n"
            "    name = request.args['name']\n"
            "    path = os.path.join('/srv', name)\n"
            "    if os.path.commonpath(['/srv', os.path.realpath(path)]) != '/srv':\n"
            "        return ''\n"
            "    return open(path)\n",
            0,
            id="folder-compared-with-the-base",
        ),
    ],
)
def test_request_data_followed_through_joins_and_checks(source, reported):
    """Follow request data through path joins, loops and early exits, and stop where a check proved it harmless.

    Args:
        source: Code to scan; the cases cover joined paths, fallbacks, blocks, early exits, checks and upload names.
        reported: Number of findings expected.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    assert len(PathTraversalRule().analyse(make_unit(source), default_ctx())) == reported
