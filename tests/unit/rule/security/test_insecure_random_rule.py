import pytest

from gruffpy.rule.security.insecure_random_rule import InsecureRandomRule
from tests.unit.rule.security._helpers import default_ctx, make_unit


def test_random_for_token_emits():
    """Report one finding for assigning the result of random.randint to token.

    Returns:
        None. Checks that assigning the result of random.randint to token yields one finding.
    """
    src = "import random\ntoken = random.randint(0, 1_000_000)\n"
    findings = InsecureRandomRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_random_in_password_function_emits():
    """Report one finding for random.choice inside a password-generating function.

    Returns:
        None when all assertions pass.
    """
    src = "import random\ndef generate_password():\n    return random.choice('abcdef')\n"
    findings = InsecureRandomRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_random_for_game_skipped():
    """Report nothing for random.randint assigned to dice.

    Returns:
        None. Asserts that the dice assignment produces no findings.
    """
    src = "import random\ndice = random.randint(1, 6)\n"
    assert InsecureRandomRule().analyse(make_unit(src), default_ctx()) == []


def test_secrets_module_not_flagged():
    """Report nothing for secrets.token_hex.

    Returns:
        None. Asserts that the secrets.token_hex call produces no findings.
    """
    src = "import secrets\ntoken = secrets.token_hex(32)\n"
    assert InsecureRandomRule().analyse(make_unit(src), default_ctx()) == []


@pytest.mark.parametrize(
    ("source", "reported"),
    [
        pytest.param("from random import randint\notpN = randint(100, 999)\n", 1, id="imported-function"),
        pytest.param("import random as rnd\nsession_token = rnd.random()\n", 1, id="module-alias"),
        pytest.param(
            "import random\nclass Login:\n    def start(self):\n        self.token = random.random()\n",
            1,
            id="attribute-target",
        ),
        pytest.param("import random\nnonce: int = random.getrandbits(64)\n", 1, id="annotated-target"),
        pytest.param("import random\nauthor = random.choice(authors)\n", 0, id="author-is-not-auth"),
        pytest.param("import random\nrootpath = random.choice(paths)\n", 0, id="root-path-is-not-otp"),
        pytest.param("def choice(items): ...\ntoken = choice(items)\n", 0, id="own-choice-function"),
    ],
)
def test_names_and_imports_decide_whether_random_reports(source, reported):
    """Report random numbers that feed a security name, whatever name the function was imported under.

    Args:
        source: Code to scan; the cases cover imports, attribute and annotated targets, and words that only contain a security word.
        reported: Number of findings expected.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    assert len(InsecureRandomRule().analyse(make_unit(source), default_ctx())) == reported
