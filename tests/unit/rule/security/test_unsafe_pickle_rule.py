import pytest

from gruffpy.rule.registry import RuleRegistry
from gruffpy.rule.security.unsafe_pickle_rule import UnsafePickleRule
from tests.unit.rule.security._helpers import ctx_enabling, default_ctx, make_unit

# Each shape sends web request data to a pickle-family loader in the same function.
_REQUEST_DATA_SHAPES = (
    pytest.param(
        "import base64\nimport pickle\nfrom flask import request\n\n\n"
        "def deserialize_data():\n"
        "    serialized_data = request.form.get('serialized_data', '')\n"
        "    decoded_data = base64.b64decode(serialized_data)\n"
        "    return pickle.loads(decoded_data)\n",
        id="form-base64",
    ),
    pytest.param(
        "import base64\nimport pickle\n\n\n"
        "def insec_des_lab(request):\n"
        "    token = request.COOKIES.get('token')\n"
        "    if token is None:\n"
        "        token = DEFAULT_TOKEN\n"
        "    else:\n"
        "        token = base64.b64decode(token)\n"
        "        admin = pickle.loads(token)\n"
        "        return admin\n",
        id="cookie-base64",
    ),
    pytest.param("import dill\nfrom flask import request\n\n\ndef load():\n    return dill.loads(request.data)\n", id="dill"),
    pytest.param("import marshal\nfrom flask import request\n\n\ndef load():\n    return marshal.loads(request.data)\n", id="marshal"),
    pytest.param("import shelve\nfrom flask import request\n\n\ndef load():\n    return shelve.open(request.args['db'])\n", id="shelve"),
    pytest.param(
        "import jsonpickle\nfrom flask import request\n\n\ndef load():\n    return jsonpickle.decode(request.form['state'])\n",
        id="jsonpickle",
    ),
    pytest.param(
        "import pickle\nfrom flask import request\n\n\ndef load():\n    payload = request.data\n    return pickle.Unpickler(payload).load()\n",
        id="unpickler-chain",
    ),
    pytest.param("import pickle\n\n\ndef load(request):\n    return pickle.loads(request.body)\n", id="django-body"),
    pytest.param("import pickle\nfrom flask import request\n\n\ndef load():\n    return pickle.loads(request.get_data())\n", id="flask-get-data"),
    pytest.param("import pickle\n\n\nasync def load(request):\n    return pickle.loads(await request.body())\n", id="starlette-await-body"),
    pytest.param(
        "import pickle\nfrom base64 import b64decode\nfrom flask import request\n\n\n"
        "def load():\n    return pickle.loads(b64decode(request.form['state']))\n",
        id="from-import-base64",
    ),
)

# Each shape follows a recorded wrong or unresolved finding whose bytes come from a cache, file, store or caller.
_OTHER_WRITER_SHAPES = (
    pytest.param(
        "import pickle\n\n\ndef read(cache_file):\n    with cache_file.open('rb') as fobj:\n        return pickle.load(fobj)\n",
        id="cache-file",
    ),
    pytest.param("import pickle\n\n\nclass Grammar:\n    def loads(self, pkl):\n        self._update(pickle.loads(pkl))\n", id="caller-bytes"),
    pytest.param(
        "import base64\nimport pickle\n\n\ndef get_many(connection, value):\n"
        "    value = connection.ops.process_clob(value)\n"
        "    return pickle.loads(base64.b64decode(value.encode(), validate=True))\n",
        id="database-row-base64",
    ),
    pytest.param(
        "import pickle\nimport zlib\n\n\ndef get(fname):\n    with open(fname, 'rb') as f:\n        return pickle.loads(zlib.decompress(f.read()))\n",
        id="compressed-file",
    ),
    pytest.param(
        "import pickle\n\n\nclass LocMemCache:\n    def get(self, key):\n        pickled = self._cache[key]\n        return pickle.loads(pickled)\n",
        id="in-memory-cache",
    ),
    pytest.param("import marshal\n\n\ndef _read_pyc(fp):\n    co = marshal.load(fp)\n    return co\n", id="bytecode-file"),
    pytest.param(
        "import pickle\nfrom base64 import b64decode\n\n\ndef persistent_load(args):\n    return pickle.loads(b64decode(args))\n",
        id="serialized-token",
    ),
)


@pytest.mark.parametrize("source", _REQUEST_DATA_SHAPES)
def test_request_data_reaching_a_pickle_loader_reports(source: str) -> None:
    """Report one finding when request data reaches a pickle-family loader in the same function.

    Args:
        source: Module sending request data to one loader.

    Returns:
        None. Fails the test unless the loader produces exactly one finding.
    """
    findings = UnsafePickleRule().analyse(make_unit(source), default_ctx())
    assert len(findings) == 1


@pytest.mark.parametrize("source", _OTHER_WRITER_SHAPES)
def test_bytes_from_another_writer_stay_quiet(source: str) -> None:
    """Report nothing when the loaded bytes come from a cache, file, store or caller.

    Args:
        source: Module loading bytes that no request accessor in the function supplied.

    Returns:
        None. Fails the test if the loader produces a finding.
    """
    assert UnsafePickleRule().analyse(make_unit(source), default_ctx()) == []


def test_pickle_loads_bytes_literal_skipped() -> None:
    """Report nothing for pickle.loads on a bytes literal.

    Returns:
        None. Fails the test if the bytes-literal call produces a finding.
    """
    src = "import pickle\npickle.loads(b'\\x80\\x04')\n"
    assert UnsafePickleRule().analyse(make_unit(src), default_ctx()) == []


def test_json_loads_not_flagged() -> None:
    """Report nothing for json.loads on request data.

    Returns:
        None. Fails the test if the unsafe-pickle rule flags the json.loads call.
    """
    src = "import json\nfrom flask import request\n\n\ndef load():\n    return json.loads(request.data)\n"
    assert UnsafePickleRule().analyse(make_unit(src), default_ctx()) == []


def test_default_scan_and_explicit_enable_use_the_same_detector() -> None:
    """Verify that the rule is on by default and reports the same one finding with or without an explicit enable.

    Returns:
        None. Fails the test if the rule's default setting or either registry result differs from that contract.
    """
    registry = RuleRegistry.defaults()
    unit = make_unit("import pickle\nfrom flask import request\n\n\ndef load():\n    return pickle.loads(request.data)\n")
    assert UnsafePickleRule().definition().default_enabled
    default = [finding for finding in registry.analyse([unit], default_ctx()) if finding.rule_id == UnsafePickleRule.ID]
    enabled = [finding for finding in registry.analyse([unit], ctx_enabling(UnsafePickleRule.ID)) if finding.rule_id == UnsafePickleRule.ID]
    assert len(default) == 1
    assert enabled == default


@pytest.mark.parametrize(
    ("source", "reported"),
    [
        pytest.param(
            "import pickle as p\nfrom flask import request\ndef load():\n    return p.loads(request.data)\n",
            1,
            id="renamed-module",
        ),
        pytest.param(
            "from pickle import loads\nfrom flask import request\ndef load():\n    return loads(request.data)\n",
            1,
            id="imported-function",
        ),
        pytest.param(
            "import pandas as pd\nfrom flask import request\ndef load():\n    return pd.read_pickle(request.files['frame'])\n",
            1,
            id="dataframe",
        ),
        pytest.param(
            "import joblib\nfrom flask import request\ndef load():\n    return joblib.load(request.files['model'])\n",
            1,
            id="model",
        ),
        pytest.param("import joblib\ndef load():\n    return joblib.load('model.bin')\n", 0, id="local-file"),
        pytest.param("from flask import request\ndef loads(data): ...\ndef load():\n    return loads(request.data)\n", 0, id="own-loads"),
        pytest.param(
            "import pickle\nfrom base64 import b64decode\nfrom flask import request\nfrom settings import *\n"
            "def label(b64decode=False):\n    return b64decode\n"
            "def load():\n    return pickle.loads(b64decode(request.form['x']))\n",
            1,
            id="decoder-name-used-elsewhere",
        ),
    ],
)
def test_loader_family_reports_request_data(source, reported):
    """Report every pickle-based loader that reads request data, whatever name it was imported under.

    Args:
        source: Code to scan; the cases cover import aliases and loaders built on pickle.
        reported: Number of findings expected.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    assert len(UnsafePickleRule().analyse(make_unit(source), default_ctx())) == reported
