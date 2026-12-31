"""A written process check, sealed as an engagement's evidence.

An adversary profile may hold a step Knight never runs against people, such as a call to the client's help desk that
asks for a password reset. A profile in format `knight-actor/2` names a written check in its place
(`substitute: process_check:<id>`, actors.py): the operator fills in a template from the kit
(`templates/process-check-<id>.md`) with what the client's procedure says, and `knight evidence record-check` keeps the
filled file as the engagement's evidence.

The file is read once, checked, and handed whole to `records.store_stream`, which seals it under the engagement's key
and returns the SHA-256 of the bytes it kept. Only then is one audit chain entry appended, naming the template and that
hash, and nothing of the file's text. A store that raises leaves no entry. The entry's kind, `process_check`, is not in
`decision.NO_FACT`, so like any kind it does not list it counts as a fact: a plan recorded before it is stale and is
recorded again. That is the safe side; listing it there is an edit to a boundary module and is not made here.
"""

from __future__ import annotations

import errno
import html
import os
import re
import stat
from pathlib import Path
from typing import Any

from knight import audit, evidence, records

KIND = "process_check"

# Each template id the command takes, and the first line its file must keep. tests/test_evidence.py holds each
# template in templates/ to its line here.
TEMPLATES = {
    "helpdesk": "# Process check: help desk identity verification",
}

# The prompt each template opens with: its answer is the engagement the check was filled in for.
ENGAGEMENT = "**Engagement id:**"

# Each template's prompts below its rule, in the template's order: a filled check holds every one, in that order, each
# on a line of its own with an answer after it. tests/test_evidence.py holds each list to its template's blank lines.
PROMPTS = {
    "helpdesk": (
        ENGAGEMENT,
        "**Tester:**",
        "**Help desk lead interviewed (name and title):**",
        "**Date of the walk-through:**",
        "**Written procedure followed (title and version):**",
        "1. How does the help desk confirm the caller is the employee they claim to be?",
        "2. Which of those checks could a caller pass with facts found in public sources?",
        "3. Is the reset sent to a channel the employee already owns, never one the caller names?",
        "1. What does the help desk ask for before it enrolls a new device?",
        "2. Is the employee's manager or the employee's existing device told of the change?",
        "3. Can a caller who fails a check ask again, on another line or later the same day?",
        "1. What does the procedure say when the caller names an executive or a deadline?",
        "2. Who may grant an exception, and is each exception logged?",
        "**Would the step in the profile have succeeded, in the tester's judgment?**",
        "**Gaps found, each with the procedure's line it concerns:**",
        "**Recommended changes:**",
        "Signed by the tester:",
    ),
}

# What an answer is: a letter or a digit, once comments and tags are taken out and entities are read as what they show.
ANSWERED = re.compile(r"[^\W_]")
# A comment left open hides the rest of the file, so it runs to the end.
COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.DOTALL)
# A tag, such as a line break, shows nothing by itself. An address in angle brackets is no tag.
TAG = re.compile(r"</?[A-Za-z][A-Za-z0-9]*(?:\s[^<>]*)?/?>")
# What stands where an answer is still to come: one of these words alone, or one pair of square brackets and what is in it.
FILLERS = frozenset({"tbd", "tba", "todo"})
BRACKETED = re.compile(r"\[[^\[\]]*\]")
# A Markdown heading: one to six marks and then a space or the line's end, so "#1" or "#4521" opens no heading.
HEADING = re.compile(r"#{1,6}(\s|$)")

# The kit marks each answer still to give with a blank of underscores; a file holding one is not filled in.
BLANK = re.compile(r"_{4,}")

# A filled check is a page or two of text; a file past this is refused before any of it is sealed.
MAX_BYTES = 1024 * 1024


class ProcessCheckError(Exception):
    """A process check that cannot be recorded: an unknown template, or a file that is empty, too big, not text, not
    the template's, not filled in, or filled in for another engagement."""


def _read_once(path: Path) -> bytes:
    """The file's bytes, read once: opened without following a link and without blocking, so a link, a folder, a pipe
    or a device in its place is refused, as `knight input add` refuses one, and at most MAX_BYTES plus one read."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError as exc:
        why = "is not a regular file" if exc.errno == errno.ELOOP else f"cannot be read: {exc.strerror}"
        raise ProcessCheckError(f"{path} {why}") from exc
    try:
        # The type is read from the descriptor before a file object is made, since one refuses a folder in words of its own.
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ProcessCheckError(f"{path} is not a regular file")
        if info.st_size > MAX_BYTES:
            raise ProcessCheckError(f"{path} is over {MAX_BYTES} bytes, more than a filled process check holds")
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with fh:
        data = fh.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ProcessCheckError(f"{path} grew past {MAX_BYTES} bytes while it was read")
    return data


def _checked(engagement: str, template: str, path: Path) -> bytes:
    if template not in TEMPLATES:
        raise ProcessCheckError(f"no process check template is named {template!r}; the templates are {', '.join(sorted(TEMPLATES))}")
    data = _read_once(path)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProcessCheckError(f"{path} is not UTF-8 text") from exc
    body = text.lstrip("\ufeff")
    if not body.strip():
        raise ProcessCheckError(f"{path} is empty")
    if body.splitlines()[0].rstrip() != TEMPLATES[template]:
        raise ProcessCheckError(f"{path} is not the {template} process check: its first line must be {TEMPLATES[template]!r}, as the template's is")
    lines = body.splitlines()
    held = [_plain(line) for line in lines]
    own = _own_id(engagement, template, held)
    blanks = [n for n, line in enumerate(lines, 1) if BLANK.search(line) and n - 1 not in own]
    if blanks:
        raise ProcessCheckError(f"{path} is not filled in: {len(blanks)} lines still hold a blank, the first at line {blanks[0]}")
    # The form names people and the holes in one client's procedure, so it is sealed for that client alone. What it says in
    # the id's place is never repeated: it may be another client's.
    _answered(template, path, held, own)
    if not own:
        raise ProcessCheckError(f"{path} is filled in for another engagement: after {ENGAGEMENT!r} it must hold the id the command names, and nothing else")
    # Only the first form was held to the id, so a second one behind it, or a piece of one, quoted or not, could be anybody's:
    # no line of the form may stand twice.
    if any(sum(mark in line for line in held) > 1 for mark in (TEMPLATES[template], *PROMPTS[template])):
        raise ProcessCheckError(f"{path} holds more than one process check: record each from a file of its own")
    return data


def _plain(line: str) -> str:
    """A line as a prompt is matched against it: stripped, with an editor's curly apostrophes read as the template's."""
    return line.strip().replace("\u2018", "'").replace("\u2019", "'")


def _own_id(engagement: str, template: str, plain: list[str]) -> range:
    """The lines that answer the engagement question, when they hold `engagement` and nothing else; else none.

    They run to the template's next question, through any heading or rule, and are read as they are written: a comment or
    a tag beside the id could name another client. Emphasis and code marks around the id are left out. An id may look like
    a blank or a filler (`acme____1`, `tbd`), so the lines found here are not asked for either."""
    first = next((n for n in range(1, len(plain)) if plain[n].startswith(ENGAGEMENT)), len(plain))
    end = next((n for n in range(first + 1, len(plain)) if plain[n].startswith(PROMPTS[template][1])), first)
    said = "\n".join([line.removeprefix(ENGAGEMENT) for line in plain[first:first + 1]] + plain[first + 1:end])
    return range(first, end) if said.strip(" \t\n\u00a0`*") == engagement and ANSWERED.search(engagement) else range(0)


def _shown(text: str) -> str:
    """What an answer shows on a page: comments and tags taken out, entities read."""
    return html.unescape(TAG.sub("", COMMENT.sub("", text))).strip()


def _filler(answer: str) -> bool:
    core = answer.strip(" \t\n`*_.:-")
    return core.casefold() in FILLERS or BRACKETED.fullmatch(core) is not None


def _answered(template: str, path: Path, plain: list[str], own: range) -> None:
    """Refuse a check that lacks any of the template's prompts, holds them out of order, or leaves one unanswered: a
    title alone, or the template with its blanks deleted, is not a filled check.

    A prompt's answer is the rest of its line and the lines after it, up to the next prompt, heading or rule. It must
    show a letter or a digit (_shown), so punctuation, emphasis marks, a comment, a tag, a zero-width space or another
    prompt is no answer; neither is a word that stands where one is still to come (_filler). The lines in `own` hold the
    engagement's id, which is an answer whatever it looks like.
    """
    prompts = PROMPTS[template]

    def ends(line: str) -> bool:
        return HEADING.match(line) is not None or line == "---" or any(line.startswith(p) for p in prompts)

    at = 1
    for prompt in prompts:
        for n in range(at, len(plain)):
            if plain[n].startswith(prompt):
                break
        else:
            raise ProcessCheckError(f"{path} is not filled in: it has no {prompt!r} after line {at}, where the template's order puts one; keep each prompt word for word")
        at = n + 1
        if n in own:
            continue
        rest = [plain[n][len(prompt):].strip()]
        for line in plain[n + 1:]:
            if ends(line):
                break
            rest.append(line)
        answer = _shown("\n".join(rest))
        if any(answer.startswith(p) for p in prompts) or not ANSWERED.search(answer) or _filler(answer):
            raise ProcessCheckError(f"{path} is not filled in: it has no answer to {prompt!r} at line {n + 1}")


def record(engagement: str, template: str, path: Path) -> dict[str, Any]:
    """Seal the filled check at `path` as `engagement`'s evidence and append its one chain entry, which is returned.

    The bytes checked are the bytes sealed: the file is read once. The entry's hash is the one the store returned.
    """
    # A chain that does not verify, or a closed engagement, takes no entry, so it is asked before the file is read and
    # sealed: else a sealed file would stay that no entry names. The append asks again under the chain's lock.
    text = audit.read_text(engagement)
    shut = audit.not_closed(engagement)(audit.verified_entries(text, engagement) if text is not None else [])
    if shut is not None:
        raise audit.AuditError(shut)
    data = _checked(engagement, template, path)
    digest = records.store_stream(engagement, (data[at:at + evidence.CHUNK] for at in range(0, len(data), evidence.CHUNK)))
    return audit.append(engagement, KIND, {"template": template, "evidence_sha256": digest}, audit.not_closed(engagement))
