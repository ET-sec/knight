"""The parser sandbox's in-process stand-in, which every test gets unless it asks for `real_sandbox` (tests/conftest.py).

`backend` answers `none`, the answer of a platform with no sandbox written, so knight.sandbox.parse runs the
registry parser in the test's own process, as the run loop did before the parser sandbox was built. The parse,
dispatcher and injection tests then start no child per call, read the same records on every platform, and see a
run record that says `parser_sandbox: none`. It lives under tests/ and no environment variable selects it, so
nothing Knight ships can reach it.
"""

NAME = "none"


def backend() -> str:
    """What knight.sandbox.backend answers in a test: no sandbox, so each parse runs in this process."""
    return NAME
