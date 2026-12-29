"""User-source propagation tests for the intra-procedural taint helper.

Security rules consult this helper after parsing a user's web endpoint.
These tests pin the finite request vocabulary, bounded accessor calls,
sanitiser precedence, reassignment kills, branch joins, and scope resets.
Generic collection methods stay untainted so findings remain actionable.
"""

import ast

import pytest

from gruffpy.rule.security._security_taint_helper import TaintAnalyser

_REQUEST_ACCESSOR_SOURCE_EXPRESSIONS = (
    pytest.param("request.args.get('url')", id="flask-args-get"),
    pytest.param("request.form.get('url')", id="flask-form-get"),
    pytest.param("request.values.get('url')", id="flask-values-get"),
    pytest.param("request.get_json()", id="flask-get-json"),
    pytest.param("request.GET.get('url')", id="django-get-get"),
    pytest.param("request.GET.getlist('url')", id="django-get-getlist"),
    pytest.param("request.POST.get('url')", id="django-post-get"),
    pytest.param("request.POST.getlist('url')", id="django-post-getlist"),
    pytest.param("request.data.get('url')", id="drf-data-get"),
    pytest.param("request.query_params.get('url')", id="starlette-query-params-get"),
    pytest.param("request.COOKIES.get('token')", id="django-cookies-get"),
    pytest.param("request.cookies.get('token')", id="flask-cookies-get"),
    pytest.param("request.FILES.get('upload')", id="django-files-get"),
    pytest.param("request.files.get('upload')", id="flask-files-get"),
    pytest.param("request.files['upload'].read()", id="flask-files-read"),
    pytest.param("request.FILES['upload'].read()", id="django-files-read"),
    pytest.param("request.body", id="django-body"),
    pytest.param("request.get_data()", id="flask-get-data"),
    pytest.param("await request.body()", id="starlette-await-body"),
)

_DECODED_REQUEST_EXPRESSIONS = (
    pytest.param("base64.b64decode(request.form['blob'])", id="b64decode"),
    pytest.param("base64.standard_b64decode(request.form['blob'])", id="standard-b64decode"),
    pytest.param("base64.urlsafe_b64decode(request.form['blob'])", id="urlsafe-b64decode"),
)

_ACCESSOR_COLLISION_EXPRESSIONS = (
    pytest.param("mapping.get('url')", id="mapping-get"),
    pytest.param("cache.get('url')", id="cache-get"),
    pytest.param("object.data.get('url')", id="object-data-get"),
    pytest.param("request.args.pop('url')", id="tainted-receiver-pop"),
    pytest.param("open(request.args['path']).read()", id="file-opened-from-tainted-path-read"),
    pytest.param("handle.read()", id="untainted-receiver-read"),
    pytest.param("response.body", id="response-body"),
    pytest.param("message.get_data()", id="message-get-data"),
    pytest.param("await request.json()", id="await-unlisted-request-method"),
)

_ALIASED_DECODER_SOURCES = (
    pytest.param(
        "from base64 import b64decode\nfrom flask import request\ndef view():\n    sink(b64decode(request.form['blob']))\n",
        id="from-import",
    ),
    pytest.param(
        "from base64 import urlsafe_b64decode as decode\nfrom flask import request\ndef view():\n    sink(decode(request.form['blob']))\n",
        id="from-import-alias",
    ),
    pytest.param(
        "import base64 as b64\nfrom flask import request\ndef view():\n    sink(b64.b64decode(request.form['blob']))\n",
        id="module-alias",
    ),
)


def _find_call(tree: ast.AST, target_name: str) -> ast.Call:
    """Return the first call, in ``ast.walk`` order, whose unparsed function ends with target_name.

    Args:
        tree: Parsed module to search.
        target_name: Text the call's function must end with.

    Returns:
        That call node.

    Raises:
        AssertionError: No call's function ends with target_name.
    """
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and ast.unparse(node.func).endswith(target_name):
            return node
    raise AssertionError(f"call ending with {target_name} not found")


def _analyse(src: str, sanitisers: frozenset[str] = frozenset()) -> tuple[ast.AST, "TaintAnalyser"]:
    """Parse src and build a taint analyser for it, without running the analysis.

    Args:
        src: Python source to parse.
        sanitisers: Function names the analyser treats as sanitisers; defaults to none.

    Returns:
        The parsed tree and the analyser, as a pair.
    """
    tree = ast.parse(src)
    analyser = TaintAnalyser(sanitisers=sanitisers)
    return tree, analyser


def test_request_attr_is_a_source():
    """Mark request.json passed straight to the sink as tainted.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    src = "from flask import request\ndef view():\n    sink(request.json)\n"
    tree, analyser = _analyse(src)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert taint_map.is_tainted(sink.args[0])


def test_assignment_propagates_taint():
    """Carry taint from ``request.json`` through an assignment to the sink.

    Returns:
        None after the assertions pass.
    """
    src = "from flask import request\ndef view():\n    x = request.json\n    sink(x)\n"
    tree, analyser = _analyse(src)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert taint_map.is_tainted(sink.args[0])


def test_subscript_of_tainted_is_tainted():
    """Mark a subscript of a tainted value as tainted.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    src = "from flask import request\ndef view():\n    body = request.json\n    sink(body['url'])\n"
    tree, analyser = _analyse(src)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert taint_map.is_tainted(sink.args[0])


def test_attribute_of_tainted_is_tainted():
    """Mark an attribute of a tainted value as tainted.

    Returns:
        None after the assertions pass.
    """
    src = "from flask import request\ndef view():\n    user = request.json\n    sink(user.name)\n"
    tree, analyser = _analyse(src)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert taint_map.is_tainted(sink.args[0])


def test_fstring_with_tainted_is_tainted():
    """Mark an f-string holding a tainted value as tainted.

    Returns:
        None after the assertions pass.
    """
    src = "from flask import request\ndef view():\n    x = request.args['q']\n    sink(f'http://example.com/{x}')\n"
    tree, analyser = _analyse(src)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert taint_map.is_tainted(sink.args[0])


def test_string_concat_with_tainted_is_tainted():
    """Mark a concatenation with a tainted value as tainted.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    src = "from flask import request\ndef view():\n    x = request.args['q']\n    sink('prefix' + x)\n"
    tree, analyser = _analyse(src)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert taint_map.is_tainted(sink.args[0])


def test_percent_format_with_tainted_is_tainted():
    """Mark percent formatting with a tainted value as tainted.

    Returns:
        None after the assertions pass.
    """
    src = "from flask import request\ndef view():\n    x = request.args['q']\n    sink('hello %s' % x)\n"
    tree, analyser = _analyse(src)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert taint_map.is_tainted(sink.args[0])


def test_format_call_with_tainted_arg_is_tainted():
    """Mark ``str.format`` with a tainted argument as tainted.

    Returns:
        None after the assertions pass.
    """
    src = "from flask import request\ndef view():\n    x = request.args['q']\n    sink('hello {}'.format(x))\n"
    tree, analyser = _analyse(src)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert taint_map.is_tainted(sink.args[0])


@pytest.mark.parametrize("decoded_expression", _DECODED_REQUEST_EXPRESSIONS)
def test_base64_decode_of_request_text_stays_tainted(decoded_expression: str) -> None:
    """Keep request text tainted through a standard base64 decoder.

    Args:
        decoded_expression: Decoder call on request text inserted as the sink argument.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    src = f"import base64\nfrom flask import request\ndef view():\n    sink({decoded_expression})\n"
    tree, analyser = _analyse(src)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert taint_map.is_tainted(sink.args[0])


@pytest.mark.parametrize("source", _ALIASED_DECODER_SOURCES)
def test_base64_decoder_imported_under_another_name_keeps_taint(source: str) -> None:
    """Keep request text tainted through a decoder bound by a same-file base64 import.

    Args:
        source: Module that imports a base64 decoder under a local name and decodes request text.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    tree, analyser = _analyse(source)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert taint_map.is_tainted(sink.args[0])


def test_alphabet_check_applies_to_encoded_text_and_not_the_decoded_bytes() -> None:
    """Keep provenance on a decoded argument and preserve the original text's character check.

    Returns:
        None. The synthetic collectors only inspect the analyzer's AST classifications.
    """
    source = (
        "import base64\nfrom flask import request\ndef view():\n"
        "    text = request.form['label']\n    if text.isalnum():\n"
        "        decoded(base64.b64decode(s=text))\n        encoded(text)\n"
    )
    tree, analyser = _analyse(source)
    taint = analyser.analyse_tree(tree)
    assert taint.is_tainted(_find_call(tree, "decoded").args[0])
    assert not taint.is_tainted(_find_call(tree, "encoded").args[0])


def test_local_function_named_like_a_decoder_stays_untainted() -> None:
    """Leave a local helper's result untainted when it only shares a base64 decoder's name.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    src = "from flask import request\ndef b64decode(value):\n    return value\ndef view():\n    sink(b64decode(request.form['blob']))\n"
    tree, analyser = _analyse(src)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert not taint_map.is_tainted(sink.args[0])


def test_base64_decode_of_stored_text_stays_untainted() -> None:
    """Leave a base64 decode of a non-request value untainted.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    src = "import base64\ndef get(value):\n    sink(base64.b64decode(value.encode()))\n"
    tree, analyser = _analyse(src)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert not taint_map.is_tainted(sink.args[0])


def test_unknown_call_returns_untainted():
    """Treat the result of an unknown helper called on a tainted value as untainted.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    src = "from flask import request\ndef view():\n    x = request.args['q']\n    y = unknown_helper(x)\n    sink(y)\n"
    tree, analyser = _analyse(src)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert not taint_map.is_tainted(sink.args[0])


def test_sanitiser_in_allowlist_returns_untainted():
    """Treat the result of an allowlisted sanitiser as untainted.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    src = "from flask import request\ndef view():\n    x = request.args['q']\n    sink(secure_filename(x))\n"
    tree, analyser = _analyse(src, sanitisers=frozenset({"secure_filename"}))
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert not taint_map.is_tainted(sink.args[0])


def test_reassignment_to_literal_kills_taint():
    """Clear taint when the variable is reassigned to a literal.

    Returns:
        None after the assertions pass.
    """
    src = "from flask import request\ndef view():\n    x = request.args['q']\n    x = 'literal'\n    sink(x)\n"
    tree, analyser = _analyse(src)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert not taint_map.is_tainted(sink.args[0])


def test_branch_join_is_conservative():
    """Treat a variable as untainted after a branch that may reassign it to a literal.

    Returns:
        None after the assertions pass.
    """
    src = "from flask import request\ndef view(flag):\n    x = request.args['q']\n    if flag:\n        x = 'literal'\n    sink(x)\n"
    tree, analyser = _analyse(src)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert not taint_map.is_tainted(sink.args[0])


def test_branch_where_both_keep_tainted_remains_tainted():
    """Keep a variable tainted when both paths through a branch leave it tainted.

    Returns:
        None after the assertions pass.
    """
    src = "from flask import request\ndef view(flag):\n    x = request.args['q']\n    if flag:\n        x = request.args['p']\n    sink(x)\n"
    tree, analyser = _analyse(src)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert taint_map.is_tainted(sink.args[0])


def test_nested_function_resets_scope():
    """Treat an outer function's tainted variable as untainted inside a nested function.

    Returns:
        None after the assertions pass.
    """
    src = (
        "from flask import request\n"
        "def outer():\n"
        "    x = request.args['q']\n"
        "    def inner():\n"
        "        sink(x)\n"  # different scope: x is not a known taint here
        "    inner()\n"
    )
    tree, analyser = _analyse(src)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert not taint_map.is_tainted(sink.args[0])


def test_fastapi_query_default_marks_parameter_as_source():
    """Mark a FastAPI parameter that defaults to ``Query`` as tainted.

    Returns:
        None after the assertions pass.
    """
    src = "from fastapi import FastAPI, Query\napp = FastAPI()\n@app.get('/')\ndef search(q: str = Query(None)):\n    sink(q)\n"
    tree, analyser = _analyse(src)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert taint_map.is_tainted(sink.args[0])


def test_module_scope_request_attr_propagates():
    """Carry taint from ``request.json`` through a module-level assignment to the sink.

    Returns:
        None after the assertions pass.
    """
    src = "from flask import request\nx = request.json\nsink(x)\n"
    tree, analyser = _analyse(src)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert taint_map.is_tainted(sink.args[0])


def test_self_request_attr_recognised_as_source():
    """Recognise self.request.json as a taint source by receiver shape.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    src = "class View:\n    def get(self):\n        sink(self.request.json)\n"
    tree, analyser = _analyse(src)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert taint_map.is_tainted(sink.args[0])


def test_unrelated_request_attribute_is_not_a_framework_source() -> None:
    """Keep an application object's request-shaped attribute outside the source set.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    source = "def view(other):\n    sink(other.request.json)\n"
    tree, analyser = _analyse(source)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")

    assert not taint_map.is_tainted(sink.args[0])


@pytest.mark.parametrize(
    "module_qualified_source",
    (
        pytest.param("import flask", id="module-import"),
        pytest.param("import flask as flask", id="aliased-import"),
    ),
)
def test_module_qualified_request_receiver_is_a_source(module_qualified_source: str) -> None:
    """Seed taint for the module-qualified proxy a Flask user reads without a name import.

    Args:
        module_qualified_source: Import statement binding the framework module.

    Returns:
        None after the assertions pass.
    """
    source = f"{module_qualified_source}\ndef view():\n    sink(flask.request.args['url'])\n"
    tree, analyser = _analyse(source)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")

    assert taint_map.is_tainted(sink.args[0])


def test_module_qualified_request_receiver_without_an_import_stays_quiet() -> None:
    """Keep a request-shaped receiver quiet when no import binds the module name.

    Returns:
        None after the assertions pass.
    """
    source = "def view(flask):\n    sink(flask.request.args['url'])\n"
    tree, analyser = _analyse(source)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")

    assert not taint_map.is_tainted(sink.args[0])


def test_module_qualified_get_json_is_a_direct_source() -> None:
    """Recognise flask.request.get_json() as a direct taint source.

    Returns:
        None. Asserts that the sink argument from flask.request.get_json() is tainted.
    """
    source = "import flask\ndef view():\n    sink(flask.request.get_json())\n"
    tree, analyser = _analyse(source)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")

    assert taint_map.is_tainted(sink.args[0])


@pytest.mark.parametrize("request_value_expression", _REQUEST_ACCESSOR_SOURCE_EXPRESSIONS)
def test_request_accessor_framework_shape_is_tainted(request_value_expression: str) -> None:
    """Classify the tested framework request accessor expressions as tainted.

    Args:
        request_value_expression: Framework accessor expression inserted as the sink argument.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    source = f"def view():\n    sink({request_value_expression})\n"
    tree, analyser = _analyse(source)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert taint_map.is_tainted(sink.args[0])


def test_request_accessor_assigned_get_json_container_preserves_taint() -> None:
    """Keep JSON request data tainted when a user reads a key after assignment.

    Returns:
        None after the assertions pass.
    """
    source = "from flask import request\ndef view():\n    payload = request.get_json()\n    sink(payload.get('url'))\n"
    tree, analyser = _analyse(source)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert taint_map.is_tainted(sink.args[0])


@pytest.mark.parametrize("unrelated_accessor_expression", _ACCESSOR_COLLISION_EXPRESSIONS)
def test_request_accessor_collision_stays_untainted(
    unrelated_accessor_expression: str,
) -> None:
    """Classify the tested generic accessors and unsupported methods as untainted.

    Args:
        unrelated_accessor_expression: Collection call that must not become a source.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    source = f"def view(mapping, cache, object, request):\n    sink({unrelated_accessor_expression})\n"
    tree, analyser = _analyse(source)
    taint_map = analyser.analyse_tree(tree)
    sink = _find_call(tree, "sink")
    assert not taint_map.is_tainted(sink.args[0])


def test_request_accessor_sanitiser_precedence_returns_untainted() -> None:
    """Let a consumer-approved accessor sanitiser override request propagation.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    source = "from flask import request\ndef view():\n    sink(request.args.get('file'))\n"
    tree, default_analyser = _analyse(source)
    sink = _find_call(tree, "sink")
    unsanitised_taint_map = default_analyser.analyse_tree(tree)
    assert unsanitised_taint_map.is_tainted(sink.args[0])

    sanitising_analyser = TaintAnalyser(sanitisers=frozenset({"get"}))
    sanitised_taint_map = sanitising_analyser.analyse_tree(tree)
    assert not sanitised_taint_map.is_tainted(sink.args[0])
