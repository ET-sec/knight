"""scripts/livemods.py marker rules on small sources: which module level names are lab markers, and which test
functions run only with the lab switch set."""

import ast
import sys
import textwrap
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import livemods  # noqa: E402

LAB_OFF = 'os.environ.get("KNIGHT_LAB_TESTS") != "1"'


def _tree(source):
    return ast.parse(textwrap.dedent(source))


def _live(source, switch=livemods.LAB):
    return [f.name for f in livemods.live_functions(_tree(source), switch)]


def test_a_skipif_assigned_to_any_name_is_a_marker_and_marks_only_its_functions():
    source = f"""
        lab = pytest.mark.skipif({LAB_OFF}, reason="lab")

        @lab
        def test_marked(): pass

        def test_plain(): pass

        @lab
        async def test_marked_async(): pass
    """
    assert livemods.live_markers(_tree(source)) == {"lab"}
    assert _live(source) == ["test_marked", "test_marked_async"]


def test_a_module_pytestmark_marks_every_test_function():
    source = f"""
        pytestmark = pytest.mark.skipif({LAB_OFF}, reason="lab")

        def test_one(): pass

        async def test_two(): pass

        def helper(): pass
    """
    assert livemods.live_markers(_tree(source)) == {"pytestmark"}
    assert _live(source) == ["test_one", "test_two"]


def test_an_annotated_assignment_is_a_marker():
    source = f"""
        live: pytest.MarkDecorator = pytest.mark.skipif({LAB_OFF}, reason="lab")

        @live
        def test_marked(): pass
    """
    assert livemods.live_markers(_tree(source)) == {"live"}
    assert _live(source) == ["test_marked"]


def test_the_switch_is_found_inside_a_larger_condition():
    source = f"""
        live = pytest.mark.skipif(shutil.which("docker") is None or {LAB_OFF}, reason="lab")
    """
    assert livemods.live_markers(_tree(source)) == {"live"}


def test_a_skipif_on_another_switch_is_no_lab_marker():
    source = """
        live = pytest.mark.skipif(os.environ.get("KNIGHT_LIVE_DNS") != "1", reason="dns")

        @live
        def test_dns(): pass
    """
    assert livemods.live_markers(_tree(source)) == set()
    assert _live(source) == []
    assert livemods.live_markers(_tree(source), "KNIGHT_LIVE_DNS") == {"live"}
    assert _live(source, "KNIGHT_LIVE_DNS") == ["test_dns"]


def test_a_condition_that_skips_when_the_switch_is_set_is_no_marker():
    source = """
        live = pytest.mark.skipif(os.environ.get("KNIGHT_LAB_TESTS") == "1", reason="offline only")

        @live
        def test_offline(): pass
    """
    assert livemods.live_markers(_tree(source)) == set()
    assert _live(source) == []


def test_a_call_other_than_skipif_is_no_marker():
    source = f"""
        live = pytest.mark.xfail({LAB_OFF}, reason="lab")
        other = make({LAB_OFF})

        @live
        def test_marked(): pass
    """
    assert livemods.live_markers(_tree(source)) == set()
    assert _live(source) == []


def test_a_marker_assigned_inside_a_function_or_class_does_not_count():
    source = f"""
        def build():
            live = pytest.mark.skipif({LAB_OFF}, reason="lab")
            return live

        class Holder:
            pytestmark = pytest.mark.skipif({LAB_OFF}, reason="lab")

            def test_method(self): pass

        def test_top(): pass
    """
    assert livemods.live_markers(_tree(source)) == set()
    assert _live(source) == []
