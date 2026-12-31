from grammarguard.ambiguity import exponentially_ambiguous
from grammarguard.redos import lint
from grammarguard.regex_ast import parse


def test_dense_loop_gives_up_and_keeps_the_shape_rules():
    node = parse("(?:" + "|".join(["a"] * 100) + ")*")
    assert exponentially_ambiguous(node) is None
    assert "overlapping-alternatives" in [f["rule"] for f in lint(node)]
