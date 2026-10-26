"""The property suite's Hypothesis profile: the same examples on every run, nothing stored between runs, no deadline.

A failure then names an example anyone can run again, CI and a laptop see the
same cases, and the time one batched `opa eval` takes never fails a test.
"""

from hypothesis import settings

settings.register_profile("knight-property", derandomize=True, database=None, deadline=None)
settings.load_profile("knight-property")
