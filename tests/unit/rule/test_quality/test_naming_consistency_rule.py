from gruffpy.rule.naming.test_naming_consistency_rule import TestNamingConsistencyRule as FunctionNamingRule
from gruffpy.rule.test_quality.naming_consistency_rule import NamingConsistencyRule
from tests.unit.rule.test_quality._helpers import default_ctx, make_unit


def test_consistent_snake_case_skipped():
    """Report nothing for a test file whose two test functions are both snake case.

    Returns:
        None. Checks that the naming rule returns no findings when both test functions use snake case.
    """
    src = "def test_foo():\n    pass\ndef test_bar():\n    pass\n"
    assert NamingConsistencyRule().analyse(make_unit(src), default_ctx()) == []


def test_class_and_function_can_coexist():
    """Accept a test module containing a function and a class with a method.

    Returns:
        None. Neither rule should ask the user to rename any test.
    """
    unit = make_unit("def test_total(): pass\nclass TestOrder:\n    def test_tax(self): pass\n")
    assert NamingConsistencyRule().analyse(unit, default_ctx()) == []
    assert FunctionNamingRule().analyse(unit, default_ctx()) == []


def test_mixed_function_names_have_one_owner():
    """Keep one warning when the functions have mixed styles and the file also contains a class.

    Returns:
        None. Only the rule for functions and methods reports the mismatch.
    """
    src = "def test_foo():\n    pass\ndef testCamel():\n    pass\nclass TestThings:\n    pass\n"
    unit = make_unit(src)
    assert NamingConsistencyRule().analyse(unit, default_ctx()) == []
    assert len(FunctionNamingRule().analyse(unit, default_ctx())) == 1


def test_mixed_conventions_emits():
    """Report class prefixes mixed with suffixes.

    Returns:
        None. One finding names both class conventions.
    """
    src = "class TestOrder:\n    def test_tax(self): pass\nclass OtherTest:\n    def test_total(self): pass\n"
    findings = NamingConsistencyRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].metadata["conventions"] == ["SuffixTest", "TestPrefix"]


def test_non_test_file_skipped():
    """Report nothing for mixed test names in src/main.py.

    Returns:
        None. Checks that the naming rule returns no findings for the mixed names at the non-test path.
    """
    src = "class TestOrder: pass\nclass OtherTest: pass\n"
    findings = NamingConsistencyRule().analyse(make_unit(src, "src/main.py"), default_ctx())
    assert findings == []


def test_model_with_a_test_like_name_is_not_a_test_class():
    """Ignore a model or mixin such as TestPoint, which has a test-like name but holds no tests.

    Returns:
        None. Checks that the file's only test class sets the convention.
    """
    src = "class TestPoint(Model):\n    x = Field()\nclass GeometryTests(TestCase):\n    def test_area(self): pass\n"
    assert NamingConsistencyRule().analyse(make_unit(src), default_ctx()) == []
