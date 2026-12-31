"""Load a script of an image folder into this process, with the modules it imports from beside it.

In the image a script and its siblings lie in one folder, so `import tlspipe` finds the one beside it. Here each sibling is
loaded fresh and stands in sys.modules only while the script loads, so a test that changes it changes no other test's.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType


def _module(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def load(script: Path, *beside: str) -> ModuleType:
    """`script` as a fresh module, `beside` naming the modules of its folder it imports, each before those that import it."""
    name = f"{script.stem}_under_test"
    # No __pycache__ in the build folder: the image hash leaves it out, and the binding refuses a folder that holds one.
    before, saved = sys.dont_write_bytecode, {each: sys.modules.get(each) for each in (*beside, name)}
    sys.dont_write_bytecode = True
    try:
        for each in beside:
            _module(each, script.with_name(f"{each}.py"))
        return _module(name, script)
    finally:
        sys.dont_write_bytecode = before
        for each, module in saved.items():
            if module is None:
                sys.modules.pop(each, None)
            else:
                sys.modules[each] = module
