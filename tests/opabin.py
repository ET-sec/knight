"""The one marker for a test that runs the real OPA: `needs_opa`.

tests/conftest.py finds a release binary for the session: the one
`KNIGHT_TEST_OPA` names, alone, when it is set, and otherwise the first of
`~/.knight/bin/opa-<VERSION>` and PATH. It checks the binary's SHA-256
against src/knight/opa.py's table and its version, and copies it owner-only
into a session folder; every test's `opa.path` points at that copy. A test
marked `needs_opa` skips when no such binary was found, and fails instead
when the `CI` variable is set, so CI can never pass by skipping the gate.
"""

import pytest

# The fixture tests/conftest.py `verified_opa` skips or fails the test; the marker only asks for it.
needs_opa = pytest.mark.usefixtures("verified_opa")
