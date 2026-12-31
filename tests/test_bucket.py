"""containers/s3scanner/bucket.py: what S3Scanner is started with, and what of its answer leaves the container. The program is
played by a script here; the real one runs in tests/live/test_s3scanner_live.py."""

import json
import sys
from pathlib import Path

import pytest
import yaml

import imagescript

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "containers/s3scanner/bucket.py"
GIVEN = {"--bucket": "aws-s3-eu-west-1/example-files", "--store": "eu-west-1", "--proxy": "http://127.0.0.1:9488", "--trust": "/knight/egress/trust.pem"}
RIGHTS = {f"perm_{who}_{right}": 0 for who in ("all_users", "auth_users") for right in ("read", "write", "read_acl", "write_acl", "full_control")}


@pytest.fixture
def mod():
    return imagescript.load(SCRIPT)


def test_loading_the_script_leaves_nothing_in_its_build_folder(monkeypatch, request):
    """Failed before its fix: Python kept its compiled copy there, Knight refuses such a folder, and each chain recorded after it in
    the same process was another one."""
    monkeypatch.setattr(sys, "dont_write_bytecode", False)
    request.getfixturevalue("mod")
    assert not (SCRIPT.parent / "__pycache__").exists()


def argv(**changes):
    return [word for flag, value in {**GIVEN, **{f"--{k}": v for k, v in changes.items()}}.items() for word in (flag, value)]


def said(name="example-files", level="info", **more):
    held = {"name": name, "region": "eu-west-1", "exists": 1, "owner_id": "79a59df900b949e55d96", "owner_display_name": "jane.doe", "objects": [], **RIGHTS, **more}
    return json.dumps({"level": level, "msg": "", "time": "2026-12-31T00:00:00Z", "bucket": held}) + "\n"


@pytest.fixture
def program(mod, monkeypatch, tmp_path):
    """Puts a stand-in for S3Scanner in its place, which prints `text` and writes down how it was started."""
    monkeypatch.setenv("TMPDIR", str(tmp_path))

    def put(text, code=0):
        (tmp_path / "text").write_text(text, encoding="utf-8")
        fake = tmp_path / "fake"
        fake.write_text(f"#!{sys.executable} -I\nimport json, os, sys\nseen = dict(argv=sys.argv[1:], env=dict(os.environ), cwd=os.getcwd(), settings=open('config.yml').read(),"
                        f" none=os.listdir(os.environ['SSL_CERT_DIR']))\njson.dump(seen, open({str(tmp_path / 'seen')!r}, 'w'))\nsys.stdout.write(open({str(tmp_path / 'text')!r}).read())\n"
                        f"sys.stderr.write('jane.doe')\nsys.exit({code})\n", encoding="utf-8")
        fake.chmod(0o755)
        monkeypatch.setattr(mod, "BINARY", str(fake))
        return lambda: json.loads((tmp_path / "seen").read_text(encoding="utf-8"))
    return put


@pytest.mark.parametrize(("bucket", "store", "host"), [("aws-s3-eu-west-1/example-files", "eu-west-1", "s3.eu-west-1.amazonaws.com"), ("gcs/example-files", "google", "storage.googleapis.com")])
def test_the_program_asks_one_host_with_the_name_in_the_path_and_no_key(mod, program, monkeypatch, bucket, store, host):
    for name in ("AWS_ACCESS_KEY_ID", "AWS_ENDPOINT_URL_S3", "AWS_PROFILE", "NO_PROXY"):
        monkeypatch.setenv(name, "a word of the image's")
    seen = program(said())
    assert mod.main(argv(bucket=bucket, store=store)) == 0
    was = seen()
    assert was["argv"] == ["-provider", "custom", "-bucket", "example-files", "-json", "-threads", "1"]
    assert yaml.safe_load(was["settings"]) == {"providers": {"custom": {"insecure": False, "endpoint_format": f"https://{host}", "regions": [store], "address_style": "path"}}}
    # The interpreter of the stand-in may add a word of its own (LC_CTYPE); the program gets four.
    assert {k: v for k, v in was["env"].items() if k not in ("LC_CTYPE", "__CF_USER_TEXT_ENCODING")} == {
        "HOME": was["env"]["HOME"], "HTTPS_PROXY": GIVEN["--proxy"], "SSL_CERT_FILE": GIVEN["--trust"], "SSL_CERT_DIR": was["env"]["HOME"] + "/none"}
    assert Path(was["cwd"]).resolve() == Path(was["env"]["HOME"]).resolve() and was["none"] == [] and not Path(was["env"]["HOME"]).exists()


def test_nothing_of_the_owner_leaves_the_container(mod, program, capsys):
    program(said(perm_all_users_read=1, objects=[{"key": "jane.doe/letter.pdf", "size": 1}]))
    assert mod.main(argv()) == 0
    out, err = capsys.readouterr()
    assert json.loads(out) == {"bucket": "example-files", "result": True, **{k.removeprefix("perm_"): v for k, v in RIGHTS.items()}, "all_users_read": 1} and err == ""


@pytest.mark.parametrize("text", ["", "jane.doe\n", said(level="error"), said("other-files"), said() + said(), said(perm_all_users_read="1"), said(perm_all_users_read=3), said(perm_all_users_read=True),
                                  '{"level":"info","bucket":[]}\n', "[" * 100000 + "\n", '{"level":"error","msg":"error | example-files | jane.doe"}\n'])
def test_an_answer_that_is_not_one_plain_result_says_so_and_quotes_nothing(mod, program, capsys, text):
    program(text)
    assert mod.main(argv()) == 0
    out, err = capsys.readouterr()
    assert json.loads(out) == {"bucket": "example-files", "result": False} and err == ""


def test_a_program_that_fails_or_never_starts_gives_a_fixed_line(mod, program, monkeypatch, capsys):
    program(said(), code=1)
    assert mod.main(argv()) == mod.NOT_RUN and capsys.readouterr() == ("", "bucket: the program ended with an error\n")
    program(said() * 4000)
    assert mod.main(argv()) == mod.NOT_RUN and capsys.readouterr() == ("", "bucket: the program wrote more than one result can be\n")
    monkeypatch.setattr(mod, "BINARY", "/nowhere/s3scanner")
    assert mod.main(argv()) == mod.NOT_RUN and capsys.readouterr() == ("", "bucket: the program could not be started\n")


@pytest.mark.parametrize("words", [
    [], argv()[:-2], [*argv(), "--bucket", "gcs/other-files"], [*argv()[:-2], "--enumerate", "zz"], argv(bucket="example-files"), argv(bucket="aws-s3-us-east-1/example-files"),
    argv(bucket="aws-s3-eu-west-1/Example-files"), argv(bucket="aws-s3-eu-west-1/example.files"), argv(bucket="aws-s3-eu-west-1/example-files\n"), argv(bucket="aws-s3-eu-west-1/a/b"),
    argv(store="eu-west-1.example.com/"), argv(store='eu-west-1"'), argv(store=""), argv(proxy="http://192.0.2.1:9488"), argv(proxy="http://127.0.0.1:9488/x"), argv(trust="trust.pem"), argv(trust="/a b"),
])
def test_an_argument_out_of_form_starts_nothing_and_is_not_quoted(mod, program, capsys, tmp_path, words):
    program(said())
    assert mod.main(words) == mod.BAD_ARGUMENTS and not (tmp_path / "seen").exists()
    out, err = capsys.readouterr()
    assert out == "" and err.startswith("bucket: ") and not any(word in err for word in words if word and not word.startswith("--"))


def test_the_wrapper_reads_a_buckets_name_as_the_gates_list_does(mod):
    from knight import services

    assert mod.NAME.pattern == services.BUCKET_NAME.pattern
