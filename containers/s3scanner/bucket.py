#!/usr/local/bin/python -I
"""Knight's S3Scanner wrapper, the entrypoint of the s3scanner image.

Knight's profile (profiles/osint/s3scanner.yaml) hands this script four flags, each exactly once and each as two arguments,
in any order:

    --bucket  the bucket as the scope lists it: the service that is asked, a slash and the bucket's name
    --store   the word for that service in its catalog row: a region of Amazon's, or google
    --proxy   the call's egress proxy on the loopback address
    --trust   the file that holds the call's own certificate authority, the only one the program is to trust

Each value is checked before anything runs, and any other argument ends the run with one fixed line on standard error that
quotes no value.

S3Scanner's own provider for one store, `custom`, is used: it asks the one host it is given, with the bucket's name in the
path, so no name server and no handshake shows the name, and it signs nothing. The program looks for its settings in its
working folder first, so the file is written into a new folder that is the program's working folder and its home at once.
Its environment holds the names HOME, HTTPS_PROXY, SSL_CERT_FILE and SSL_CERT_DIR, an empty folder, since Go reads the
image's own authorities beside the file otherwise. No key of anybody's is in it.

What it prints is read here. Its line holds the id and the shown name of the bucket's owner, who can be a person: neither
leaves this container. Standard output gets one line: the bucket's name, whether the program printed a result, and what
the bucket's permission list, where a stranger may read it, says of the two groups of strangers. Whether the bucket is open or
closed is not read from it: the program says `exists` after an error too, so Knight reads that from its egress proxy.
"""

import json
import os
import re
import subprocess
import sys
import tempfile

BINARY = "/opt/knight/bin/s3scanner"
FLAGS = ("--bucket", "--store", "--proxy", "--trust")
NAME = re.compile(r"(?!xn--)(?!.*(?:-s3alias|--ol-s3|--x-s3|--table-s3)\Z)[a-z0-9][a-z0-9-]{1,61}[a-z0-9]")
REGION = re.compile(r"[a-z]{2}(-[a-z]{2,12}){1,2}-[1-9]")
PROXY = re.compile(r"http://127\.0\.0\.1:[1-9][0-9]{3,4}")
TRUST = re.compile(r"/[a-z0-9./_-]{1,200}")
RIGHTS = ("read", "write", "read_acl", "write_acl", "full_control")
OUTPUT_MAX = 1 << 20
BAD_ARGUMENTS, NOT_RUN = 2, 3


class Refused(Exception):
    """A fixed line about an argument or the program, with no value in it."""


def parse(argv: list[str]) -> dict[str, str]:
    if len(argv) != 2 * len(FLAGS) or sorted(argv[0::2]) != sorted(FLAGS):
        raise Refused("each of --bucket, --store, --proxy and --trust is given once, with its value after it")
    given = dict(zip(argv[0::2], argv[1::2], strict=True))
    service, _, name = given["--bucket"].partition("/")
    store = given["--store"]
    if NAME.fullmatch(name) is None:
        raise Refused("--bucket is no service, slash and plain bucket name")
    if store == "google":
        host, right = "storage.googleapis.com", "gcs"
    elif REGION.fullmatch(store):
        host, right = f"s3.{store}.amazonaws.com", f"aws-s3-{store}"
    else:
        raise Refused("--store is neither a region nor google")
    if service != right:
        raise Refused("--bucket is another store's than --store")
    if PROXY.fullmatch(given["--proxy"]) is None or TRUST.fullmatch(given["--trust"]) is None:
        raise Refused("--proxy is no port of the loopback address, or --trust no plain path")
    return {"name": name, "store": store, "host": host, "proxy": given["--proxy"], "trust": given["--trust"]}


def settings(call: dict[str, str]) -> str:
    """The program's settings file. Every value was checked above and holds no quote."""
    return ("providers:\n  custom:\n    insecure: false\n"
            f'    endpoint_format: "https://{call["host"]}"\n    regions:\n      - "{call["store"]}"\n    address_style: "path"\n')


def run(call: dict[str, str]) -> bytes:
    with tempfile.TemporaryDirectory(prefix="s3scanner-", dir=os.environ.get("TMPDIR", "/tmp")) as home:
        with open(os.path.join(home, "config.yml"), "x", encoding="ascii") as out:
            out.write(settings(call))
        none = os.path.join(home, "none")
        os.mkdir(none)
        env = {"HOME": home, "HTTPS_PROXY": call["proxy"], "SSL_CERT_FILE": call["trust"], "SSL_CERT_DIR": none}
        with open(os.path.join(home, "said"), "w+b") as said:
            try:
                code = subprocess.run([BINARY, "-provider", "custom", "-bucket", call["name"], "-json", "-threads", "1"],
                                      cwd=home, env=env, stdin=subprocess.DEVNULL, stdout=said, stderr=subprocess.DEVNULL, check=False).returncode
            except OSError:
                raise Refused("the program could not be started") from None
            if code:
                raise Refused("the program ended with an error")
            said.seek(0)
            text = said.read(OUTPUT_MAX + 1)
    if len(text) > OUTPUT_MAX:
        raise Refused("the program wrote more than one result can be")
    return text


def result(text: bytes, name: str) -> dict[str, object]:
    """What the program's one result says, with nothing of the owner in it."""
    found = []
    for line in text.splitlines():
        try:
            doc = json.loads(line)
        except (ValueError, RecursionError):
            continue
        held = doc.get("bucket") if isinstance(doc, dict) else None
        if isinstance(held, dict) and doc.get("level") == "info" and held.get("name") == name:
            found.append(held)
    if len(found) != 1:
        return {"bucket": name, "result": False}
    rights = {f"{who}_{right}": found[0].get(f"perm_{who}_{right}") for who in ("all_users", "auth_users") for right in RIGHTS}
    if not all(type(v) is int and v in (0, 1, 2) for v in rights.values()):
        return {"bucket": name, "result": False}
    return {"bucket": name, "result": True, **rights}


def main(argv: list[str]) -> int:
    try:
        call = parse(argv)
    except Refused as exc:
        print(f"bucket: {exc}", file=sys.stderr)
        return BAD_ARGUMENTS
    try:
        text = run(call)
    except Refused as exc:
        print(f"bucket: {exc}", file=sys.stderr)
        return NOT_RUN
    print(json.dumps(result(text, call["name"]), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
