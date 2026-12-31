
from markdown_it import MarkdownIt

from knight import cli, output, run
from knight.output import terminal

# CommonMark plus the GitHub Flavored Markdown table rule, the way a reader's viewer parses the report.
GFM = MarkdownIt("commonmark").enable("table")

# Values a target can choose: a link, a remote image, HTML, emphasis, and runs of backticks meant to close the span.
HOSTILE = [
    "[click](javascript:alert(1))",
    "![i](http://evil.example/t.png)",
    "<img src=x onerror=alert(1)>",
    "*em* __strong__ <b>bold</b>",
    "a```b`` [x](http://evil.example/)",
    "`starts with a backtick",
    "ends with a backtick`",
    "``",
    " padded ",
]


def _inline(rendered):
    """The inline tokens of a one paragraph document."""
    tokens = GFM.parse(rendered)
    assert [t.type for t in tokens] == ["paragraph_open", "inline", "paragraph_close"], rendered
    return tokens[1].children


def test_escape_sequences_and_overrides_become_visible():
    assert terminal("ok\x1b[2Jgone") == "ok\\x1b[2Jgone"
    assert terminal("line\roverwrite") == "line\\x0doverwrite"
    assert terminal("abc‮dcba") == "abc\\u202edcba"
    assert terminal("plain text, ünïcode") == "plain text, ünïcode"
    assert terminal(None) == ""


def test_hostile_target_names_print_inert(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    hostile = "evil\x1b]0;pwned\x07.lab.test"
    monkeypatch.setattr(run, "assets", lambda engagement, run_id: [{
        "target": hostile, "address": "10.0.0.1", "port": 80, "protocol": "tcp", "state": "open",
        "service": "http", "product": "nginx‮", "version": None, "basis": {"service": "derived"},
    }])
    monkeypatch.setattr(run, "script_results", lambda engagement, run_id: [])  # the command's other read, of nmap's scripts
    assert cli.main(["assets", "lab-001", "r1"]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out and "‮" not in out
    assert "evil\\x1b]0;pwned\\x07.lab.test" in out


def test_markdown_renders_a_hostile_value_as_one_inert_code_span():
    for value in HOSTILE:
        rendered = output.markdown_code(value)
        children = _inline(rendered)
        assert [t.type for t in children] == ["code_inline"], (value, rendered)
        assert children[0].content == value
        html = GFM.render(rendered)
        for tag in ("<a", "<img", "<em>", "<strong>", "<b>"):
            assert tag not in html, (value, html)
        longest = max((len(r) for r in "".join(c if c == "`" else " " for c in value).split()), default=0)
        assert rendered.startswith("`" * (longest + 1)) and not rendered.startswith("`" * (longest + 2))
    assert output.markdown_code("") == "(empty)"
    assert output.markdown_code(None) == "(empty)"
    assert _inline(output.markdown_code("(empty)"))[0].type == "code_inline"


def test_a_pipe_in_a_table_cell_keeps_the_column_count():
    for value in ["a|b", "|", "||lead and trail||", "a\\|b", "x\\", "`|`", *HOSTILE]:
        table = f"| value | b | c |\n|---|---|---|\n| {output.markdown_cell(value)} | x | y |\n"
        tokens = GFM.parse(table)
        body = tokens[[t.type for t in tokens].index("tbody_open"):]
        cells = [i for i, t in enumerate(body) if t.type == "td_open"]
        # markdown-it pads or cuts a row to the header's width, so a split shows as a shifted cell.
        assert len(cells) == 3, (value, table)
        assert [body[i + 1].content for i in cells[1:]] == ["x", "y"], (value, table)
        inline = body[cells[0] + 1].children
        assert [t.type for t in inline] == ["code_inline"], (value, table)
        assert inline[0].content == value


def test_markdown_escapes_every_character_terminal_escapes():
    unsafe = "".join(chr(c) for c in range(0x110000) if output.UNSAFE.match(chr(c)))
    assert "\x1b" in unsafe and "\u202e" in unsafe and "\n" in unsafe
    value = f"a{unsafe}b"
    for render in (output.markdown_code, output.markdown_cell, output.markdown_text):
        rendered = render(value)
        assert not output.UNSAFE.search(rendered), render.__name__
    assert terminal(value) in output.markdown_code(value)
    assert terminal(value) in output.markdown_cell(value)
    for ch in unsafe:
        assert output.markdown_code(ch) == output.markdown_code(terminal(ch))


def test_markdown_text_escapes_the_punctuation_that_would_format():
    fixed = "# not a heading, [no link](x) *no emphasis* <b>no tag</b> `no code` | no cell"
    rendered = output.markdown_text(fixed)
    assert [t.type for t in _inline(rendered)] == ["text"]
    assert _inline(rendered)[0].content == fixed
