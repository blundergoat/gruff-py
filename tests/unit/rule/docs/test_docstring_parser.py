import time

import pytest

from gruffpy.rule.docs._docstring_parser import DocstringStyle, parse_docstring


def test_empty_returns_none():
    """Parse an empty docstring to None.

    Returns:
        None. Asserts that the parser returns None for empty input.
    """
    assert parse_docstring("") is None


def test_whitespace_only_returns_none():
    """Parse a whitespace-only docstring to None.

    Returns:
        None. Checks that the parser yields no result for whitespace-only input.
    """
    assert parse_docstring("   \n\t\n  ") is None


def test_plain_summary_only():
    """Parse a one-line docstring to its summary with no parameters, return or raises.

    Returns:
        None. Checks that parsing preserves the summary and leaves the structured fields absent.
    """
    parsed = parse_docstring("Just a one-liner.")
    assert parsed is not None
    assert parsed.summary == "Just a one-liner."
    assert parsed.params == ()
    assert parsed.returns is None
    assert parsed.raises == ()


_GOOGLE_TEXT = (
    "Summary line.\n\n"
    "Args:\n"
    "    x (int): The x value.\n"
    "    y: The y value.\n\n"
    "Returns:\n"
    "    str: A description.\n\n"
    "Raises:\n"
    "    ValueError: When x is negative.\n"
)


def test_google_style_detected():
    """Detect the Google style and its summary line.

    Returns:
        None. Checks the detected style and extracted summary.
    """
    parsed = parse_docstring(_GOOGLE_TEXT)
    assert parsed is not None
    assert (parsed.style, parsed.summary) == (DocstringStyle.GOOGLE, "Summary line.")


def test_google_style_extracts_params():
    """Read both Google Args entries in order, with a type hint only where one is given.

    Returns:
        None. Asserts both parameter names, optional type hints and descriptions in order.
    """
    parsed = parse_docstring(_GOOGLE_TEXT)
    assert parsed is not None
    assert [(p.name, p.type_hint, p.description) for p in parsed.params] == [
        ("x", "int", "The x value."),
        ("y", None, "The y value."),
    ]


def test_google_style_extracts_returns():
    """Read the type hint and description from a Google Returns section.

    Returns:
        None. Asserts the expected type hint and description in the parsed return entry.
    """
    parsed = parse_docstring(_GOOGLE_TEXT)
    assert parsed is not None
    assert parsed.returns is not None
    assert (parsed.returns.type_hint, parsed.returns.description) == ("str", "A description.")


def test_google_style_extracts_raises():
    """Read the exception name and description from a Google Raises section.

    Returns:
        None. Asserts one parsed exception entry with the expected ValueError name and description.
    """
    parsed = parse_docstring(_GOOGLE_TEXT)
    assert parsed is not None
    assert [(r.name, r.description) for r in parsed.raises] == [
        ("ValueError", "When x is negative."),
    ]


_NUMPY_TEXT = "Summary.\n\nParameters\n----------\nx : int\n    The x value.\ny\n    The y value.\n\nReturns\n-------\nstr\n    A description.\n"


def test_numpy_style_detected():
    """Detect the NumPy style and its summary line.

    Returns:
        None. Checks the detected style and extracted summary.
    """
    parsed = parse_docstring(_NUMPY_TEXT)
    assert parsed is not None
    assert (parsed.style, parsed.summary) == (DocstringStyle.NUMPY, "Summary.")


def test_grouped_numpy_parameters_share_type_and_description():
    """Returns no value. Verify that each grouped name retains the original field details."""
    parsed = parse_docstring("Blend.\n\nParameters\n----------\nx1, x2 : float\n    Coordinates.\n")
    assert parsed is not None
    assert [(p.name, p.type_hint, p.description) for p in parsed.params] == [
        ("x1", "float", "Coordinates."),
        ("x2", "float", "Coordinates."),
    ]


def test_google_entry_can_name_several_parameters():
    """Returns no value. Verify that a grouped entry documents each name and keeps the stars of variadic ones."""
    parsed = parse_docstring("Match.\n\nArgs:\n    u, v: Matched vertices.\n    *args, **kwargs: Passed on.\n")
    assert parsed is not None
    assert [(p.name, p.description) for p in parsed.params] == [
        ("u", "Matched vertices."),
        ("v", "Matched vertices."),
        ("*args", "Passed on."),
        ("**kwargs", "Passed on."),
    ]


@pytest.mark.parametrize(
    ("text", "names"),
    [
        ("Draw.\n\nArgs:\n    path: Output file.\n    See https://example.com for the format.\n", ["path"]),
        ("Check.\n\n:param payload(dict): The payload.\n", ["payload"]),
        ("Group.\n\nArgs:\n    skip (:attr:`.Skip`): Lorem ipsum.\n", ["skip"]),
        ("Vary.\n\nParameters\n----------\nG : graph\n    The graph.\n\nOther parameters\n----------------\nn : int\n    The size.\n", ["G", "n"]),
    ],
    ids=["prose line", "type after the name", "type with a colon", "unknown heading"],
)
def test_only_python_names_are_read_as_parameters(text: str, names: list[str]) -> None:
    """Drop prose, headings and types that the parsing library reads as part of a parameter name.

    Args:
        text: Docstring whose entries are read.
        names: Parameters it documents.

    Returns:
        None. Checks the names in order.
    """
    parsed = parse_docstring(text)
    assert parsed is not None and [param.name for param in parsed.params] == names


def test_prose_that_opens_with_a_role_leaves_the_sections_readable():
    """Returns no value. Verify that a line starting with a Sphinx role does not hide a Google section."""
    parsed = parse_docstring("Register the plugin.\n\nAttaches a\n:class:`Plugin` to the instance.\n\nArgs:\n    session: The session object.\n")
    assert parsed is not None and parsed.style is DocstringStyle.GOOGLE
    assert [param.name for param in parsed.params] == ["session"]


def test_typed_sphinx_parameter_preserves_spaces_and_result():
    """Returns no value. Verify that a multiword inline type leaves later Sphinx fields intact."""
    text = "Merge.\n\n:param dict[str, int] keys: Wanted keys.\n:returns: Result.\n"
    parsed = parse_docstring(text)
    assert parsed is not None and parsed.style is DocstringStyle.SPHINX
    assert [(p.name, p.type_hint, p.description) for p in parsed.params] == [("keys", "dict[str, int]", "Wanted keys.")]
    assert parsed.returns is not None and parsed.returns.description == "Result."
    assert parse_docstring(text.replace(":param ", ":param\t")) == parsed


def test_many_spaces_after_a_sphinx_field_do_not_stall_the_scan():
    """Returns no value. Verify that a field with 2,000 spaces and no name is given up on quickly."""
    started = time.monotonic()
    assert parse_docstring("Merge.\n\n:param" + " " * 2_000) is not None
    assert time.monotonic() - started < 2


def test_sphinx_escaped_variadic_names_match_signature_names():
    """Returns no value. Verify both variadic forms independently of inline type parsing."""
    parsed = parse_docstring("Merge.\n\n:param \\*args: Inputs.\n:param \\*\\*kwargs: Options.")
    assert parsed is not None and [p.name for p in parsed.params] == ["args", "kwargs"]


def test_numpy_style_extracts_params_and_returns():
    """Read both NumPy Parameters names in order and the Returns description.

    Returns:
        None. Asserts the order of x and y and the expected return description.
    """
    parsed = parse_docstring(_NUMPY_TEXT)
    assert parsed is not None
    assert [p.name for p in parsed.params] == ["x", "y"]
    assert parsed.returns is not None
    assert parsed.returns.description == "A description."


_SPHINX_TEXT = (
    "Summary.\n\n"
    ":param x: The x value.\n"
    ":type x: int\n"
    ":param y: The y value.\n"
    ":returns: A description.\n"
    ":rtype: str\n"
    ":raises ValueError: When x is negative.\n"
)


def test_sphinx_rest_style_detected():
    """Detect the Sphinx field-list style.

    Returns:
        None. Checks that parsing classifies the fixture as Sphinx.
    """
    parsed = parse_docstring(_SPHINX_TEXT)
    assert parsed is not None
    assert parsed.style is DocstringStyle.SPHINX


def test_sphinx_rest_style_extracts_params_returns_and_raises():
    """Read both Sphinx parameters, the return description and a ValueError raise.

    Returns:
        None. Asserts the parameter name set, the return description and the presence of a ValueError entry.
    """
    parsed = parse_docstring(_SPHINX_TEXT)
    assert parsed is not None
    assert {p.name for p in parsed.params} == {"x", "y"}
    assert parsed.returns is not None
    assert parsed.returns.description == "A description."
    assert any(r.name == "ValueError" for r in parsed.raises)


def test_long_description_captured():
    """Keep the summary apart and capture text from the following prose paragraph in the description.

    Returns:
        None. Checks the summary and a phrase from the separate description.
    """
    text = "Summary.\n\nThis is a longer prose paragraph that should\nbe captured in the description field.\n\nArgs:\n    x: a value\n"
    parsed = parse_docstring(text)
    assert parsed is not None
    assert parsed.summary == "Summary."
    assert parsed.description is not None
    assert "longer prose paragraph" in parsed.description


def test_returns_without_type():
    """Read a Google Returns description that has no type.

    Returns:
        None. Asserts that the parser preserves the untyped return description.
    """
    text = "Summary.\n\nReturns:\n    Just a description without a type.\n"
    parsed = parse_docstring(text)
    assert parsed is not None
    assert parsed.returns is not None
    assert parsed.returns.description == "Just a description without a type."


def test_google_style_minimal():
    """Detect the Google style from one Args entry and read its name.

    Returns:
        None. Asserts that the parser identifies Google style and reads x as the sole parameter name.
    """
    parsed = parse_docstring("Sum two values.\n\nArgs:\n    x: a value.\n")
    assert parsed is not None
    assert parsed.style is DocstringStyle.GOOGLE
    assert [p.name for p in parsed.params] == ["x"]


def test_google_style_with_descriptions_only():
    """Detect the Google style when Args entries carry descriptions but no types, reading both names.

    Returns:
        None. Asserts that the parser identifies Google style and reads items and weight as the parameter names.
    """
    text = "Compute the total.\n\nArgs:\n    items: the inputs.\n    weight: the scaling factor.\n"
    parsed = parse_docstring(text)
    assert parsed is not None
    assert parsed.style is DocstringStyle.GOOGLE
    assert {p.name for p in parsed.params} == {"items", "weight"}


def test_numpy_style_with_returns_only():
    """Detect the NumPy style from a lone Returns section and read its type.

    Returns:
        None. Asserts that the parser identifies NumPy style and reads int as the return type hint.
    """
    text = "Summary.\n\nReturns\n-------\nint\n    The result.\n"
    parsed = parse_docstring(text)
    assert parsed is not None
    assert parsed.style is DocstringStyle.NUMPY
    assert parsed.returns is not None
    assert parsed.returns.type_hint == "int"


def test_numpy_style_raises_section():
    """Detect the NumPy style from a lone Raises section and read its ValueError.

    Returns:
        None. Asserts that the parser identifies NumPy style and lists ValueError among the documented exceptions.
    """
    text = "Summary.\n\nRaises\n------\nValueError\n    When inputs are out of range.\n"
    parsed = parse_docstring(text)
    assert parsed is not None
    assert parsed.style is DocstringStyle.NUMPY
    assert any(r.name == "ValueError" for r in parsed.raises)


def test_sphinx_style_returns_only():
    """Detect the Sphinx style from a return field and its type field, and read the description.

    Returns:
        None. Checks the detected style and extracted return description.
    """
    parsed = parse_docstring("Summary.\n\n:returns: the count.\n:rtype: int\n")
    assert parsed is not None
    assert parsed.style is DocstringStyle.SPHINX
    assert parsed.returns is not None
    assert parsed.returns.description == "the count."


def test_sphinx_style_multiple_raises():
    """Read both exception names from two Sphinx raises fields.

    Returns:
        None. Checks the detected style and the set of exception names.
    """
    text = "Summary.\n\n:raises ValueError: when input is bad.\n:raises RuntimeError: when state is bad.\n"
    parsed = parse_docstring(text)
    assert parsed is not None
    assert parsed.style is DocstringStyle.SPHINX
    assert {r.name for r in parsed.raises} == {"ValueError", "RuntimeError"}


def test_extract_docstring_round_trip():
    """Extract a function's one-line docstring text from its AST node.

    Returns:
        None. Asserts that extraction returns the exact docstring text from the function node.
    """
    import ast

    from gruffpy.rule.docs._docstring_parser import extract_docstring

    src = '''
def f(x):
    """The docstring."""
    return x
'''
    module = ast.parse(src)
    fn = module.body[0]
    assert isinstance(fn, ast.FunctionDef)
    assert extract_docstring(fn) == "The docstring."


def test_extract_docstring_returns_none_when_absent():
    """Extract None from a function without a docstring.

    Returns:
        None. Asserts that extraction returns None for a function node without a docstring.
    """
    import ast

    from gruffpy.rule.docs._docstring_parser import extract_docstring

    src = "def f(x):\n    return x\n"
    module = ast.parse(src)
    fn = module.body[0]
    assert isinstance(fn, ast.FunctionDef)
    assert extract_docstring(fn) is None


def test_parameter_names_lose_their_markup():
    """Read a parameter name without its escape, default value or list bullet, so that it matches the signature.

    Returns:
        None. Checks one Sphinx docstring and one Google docstring.
    """
    sphinx = parse_docstring("Cast.\n\n:param class\\_: the class.\n:param as_uuid=True: return UUIDs.\n")
    google = parse_docstring("Compile.\n\nArgs:\n    * compiler: the compiler.\n    * connection: the connection.\n")
    assert sphinx is not None and google is not None
    assert [param.name for param in sphinx.params] == ["class_", "as_uuid"]
    assert [param.name for param in google.params] == ["compiler", "connection"]
