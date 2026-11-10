"""The two steps of .github/workflows/ci.yml that run scripts/locked_policy.py, in one place for the tests that hold
the workflow to them: tests/test_locked_policy.py, which checks where each step sits, and tests/test_limitations.py,
which checks that these two are the only ones.
"""
from __future__ import annotations

# The policy job's step, right after its opa test step.
RUNTIME_STEP = {"name": "The locked policy tests pass with the files the gate loads and an empty environment",
                "run": 'python3 scripts/locked_policy.py --runtime-view --opa "$(command -v opa)"'}
# The secrets job's step, right after its checkout.
SINCE_STEP = {"name": "No pull request changes a locked policy test and the rule it covers together",
              "run": "python3 scripts/locked_policy.py --since refs/remotes/origin/main"}
