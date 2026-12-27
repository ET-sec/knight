"""A docker command that starts nothing, for tests/test_installed.py: it writes down what it was asked and, for a build
or a compose call, what lies in the folders it was handed, and answers as a daemon that holds no image would.

The test makes it executable under the name docker, as the only program on an installed copy's PATH, and names the file
to write to in KNIGHT_STANDIN_LOG: one line of JSON per call."""
import json
import os
import re
import resource
import sys
from pathlib import Path

LOOK = 0o777


def held(folder: Path) -> dict[str, str]:
    """Each file under `folder` with its mode, and the folder's own."""
    found = {path.relative_to(folder).as_posix(): oct(path.lstat().st_mode & LOOK) for path in folder.rglob("*")}
    return {".": oct(folder.stat().st_mode & LOOK), **found}


def main() -> int:
    words = sys.argv[1:]
    while words[:1] and words[0].startswith("-"):   # the options that name the daemon, ahead of the command
        words = words[1:] if "=" in words[0] else words[2:]
    note: dict[str, object] = {"words": words}
    said, code = "", 0
    if words[:2] == ["context", "inspect"]:
        said = json.dumps({"Name": "default", "Endpoints": {"docker": {"Host": "unix:///knight-test/none.sock"}}})
    elif words[:1] == ["info"]:
        said = json.dumps({"ServerVersion": "29.0.0", "KernelVersion": "6.8.0", "SecurityOptions": ["name=seccomp,profile=builtin"]})
    elif words[:2] == ["image", "inspect"]:
        code = 1
    elif words[:1] == ["build"]:
        note["context"] = held(Path(words[-1]))
    elif words[:1] == ["compose"]:
        files = [Path(words[at + 1]) for at, word in enumerate(words) if word == "-f"]
        builds = sorted({name for file in files for name in re.findall(r"(?m)^\s+(?:build|context): (\S+)$", file.read_text())})
        note["files"] = {str(file): file.is_file() for file in files}
        note["builds"] = {name: (files[0].parent / name / "Dockerfile").is_file() for name in builds}
        note["modes"] = held(files[0].parent)
    # The real daemon writes to its own disk: a full one here (tests/test_installed.py `ask`) is Knight's alone.
    hard = resource.getrlimit(resource.RLIMIT_FSIZE)[1]
    resource.setrlimit(resource.RLIMIT_FSIZE, (hard, hard))
    with open(os.environ["KNIGHT_STANDIN_LOG"], "a") as log:
        log.write(json.dumps(note) + "\n")
    print(said, end="")
    return code


if __name__ == "__main__":
    sys.exit(main())
