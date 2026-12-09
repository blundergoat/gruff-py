from gruffpy.rule.security.dangerous_function_call_rule import DangerousFunctionCallRule
from tests.unit.rule.security._helpers import default_ctx, make_unit


def test_builtin_import_of_literal_loop_values_stays_quiet() -> None:
    """Accept the fixed package list used by a compatibility import.

    Returns:
        None. Checks that direct imports from the literal tuple produce no finding.
    """
    source = "for package in ('urllib3', 'idna'):\n    locals()[package] = __import__(package)\n"

    assert DangerousFunctionCallRule().analyse(make_unit(source), default_ctx()) == []


def test_discarded_compile_result_stays_quiet() -> None:
    """Keep syntax validation quiet while reporting compilation whose result is executed.

    Returns:
        None. Checks the unused result and the executed result in the same file.
    """
    source = 'compile(source, "", "eval")\ncompiled = compile(source, "", "exec")\nexec(compiled)\n'
    results = DangerousFunctionCallRule().analyse(make_unit(source), default_ctx())

    assert [(finding.line, finding.metadata["target"]) for finding in results] == [(2, "compile"), (3, "exec")]


def test_eval_emits():
    """Report one finding, with target eval, for eval on user input.

    Returns:
        None after the assertions pass.
    """
    src = "eval(user_input)\n"
    findings = DangerousFunctionCallRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].metadata["target"] == "eval"


def test_exec_emits():
    """Report one finding for an exec call on a literal.

    Returns:
        None after the assertions pass.
    """
    src = "exec('print(1)')\n"
    findings = DangerousFunctionCallRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_compile_with_retained_result_emits():
    """Report one finding when a compile call on literals returns code used by the caller.

    Returns:
        None after checking that the retained result yields a finding.
    """
    src = "compiled = compile('x = 1', '<str>', 'exec')\n"
    findings = DangerousFunctionCallRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_static_import_skipped():
    """Report nothing for __import__ of a string literal.

    Returns:
        None after the assertions pass.
    """
    src = "__import__('os')\n"
    assert DangerousFunctionCallRule().analyse(make_unit(src), default_ctx()) == []


def test_dynamic_import_emits():
    """Report one finding, with target __import__, for an import of a request-derived name.

    Returns:
        None after the assertions pass.
    """
    src = "name = request.args['mod']\n__import__(name)\n"
    findings = DangerousFunctionCallRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].metadata["target"] == "__import__"


def test_method_named_eval_not_flagged():
    """Report nothing for a method that happens to be named eval.

    Returns:
        None after the assertions pass.
    """
    src = "obj.eval(x)\n"
    assert DangerousFunctionCallRule().analyse(make_unit(src), default_ctx()) == []
