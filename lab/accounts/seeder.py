#!/usr/local/bin/python
"""The lab's one-shot account seeder.

lab.up(accounts=True) runs it once under the compose profile `accounts`, on the internal lab network. It waits for
Juice Shop to answer the path the lab's own healthcheck reads, then registers two users through the shop's own sign-up
endpoint, POST /api/Users: a customer by the plain sign-up, and an administrator by the same sign-up with the shop's
role field set to admin, the shop's own admin registration weakness.
The reply to each sign-up must name the role asked for, or the seeder fails.

Each address is made here when the seeder runs, knight-<role>-<16 hex>@lab.test, and each password is 32 bytes drawn
from printable ASCII 0x21 to 0x7E without the nine bytes Knight's key store refuses (records.check_key), so the store
takes `<address>:<password>` as it is. Both come from the random source handed in: the system's own when it runs.

Once both sign-ups went through it prints, in one write, one line per account and nothing else on its standard output,
the customer first:

    account <role> <address>:<password>

It writes no file, reads no environment value and takes nothing on its command line. On a failure it prints one line on
its standard error that names the step and never an address or a password, prints nothing on its standard output, and
exits 1.

Standard library only.
"""

from __future__ import annotations

import http.client
import json
import random
import sys
import time

SHOP_HOST = "juice-shop.lab.test"
SHOP_PORT = 3000
# The path the lab's healthcheck for Juice Shop reads (lab/compose.yaml).
HEALTH_PATH = "/rest/admin/application-version"
SIGNUP_PATH = "/api/Users"
DOMAIN = "lab.test"
PASSWORD_BYTES = 32
# The bytes records.check_key refuses in a sealed key (records.TOOL_KEY_REFUSED).
REFUSED = b"\"&'+<>[\\]"
ALPHABET = bytes(b for b in range(0x21, 0x7F) if b not in REFUSED)
# Each account: Knight's word for its role, as a scope's accounts entry names it, and the value of the shop's sign-up
# role field, None for the plain sign-up.
ROLES: tuple[tuple[str, str | None], ...] = (("customer", None), ("administrator", "admin"))
# The role the shop gives a plain sign-up.
SHOP_DEFAULT_ROLE = "customer"
WAIT_SECONDS = 120
STEP_SECONDS = 2
REQUEST_SECONDS = 10
REPLY_MAX = 64 * 1024


class SeedError(Exception):
    """A step failed. Its words name the step and never an address or a password."""


def make_address(role: str, rng: random.Random) -> str:
    """A fresh lab address for `role`: knight-<role>-<16 hexadecimal digits from `rng`>@lab.test."""
    return f"knight-{role}-{rng.getrandbits(64):016x}@{DOMAIN}"


def make_password(rng: random.Random) -> str:
    """A fresh password of PASSWORD_BYTES bytes, each drawn from ALPHABET by `rng`."""
    return "".join(chr(rng.choice(ALPHABET)) for _ in range(PASSWORD_BYTES))


def signup_body(address: str, password: str, shop_role: str | None) -> bytes:
    """The JSON body of one sign-up: the address, the password twice, and the role field only when `shop_role` names one."""
    body = {"email": address, "password": password, "passwordRepeat": password}
    if shop_role is not None:
        body["role"] = shop_role
    return json.dumps(body).encode("ascii")


def line(role: str, address: str, password: str) -> str:
    """The one line the seeder prints for an account, without its line feed."""
    return f"account {role} {address}:{password}"


def _request(host: str, port: int, method: str, path: str, body: bytes | None = None) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=REQUEST_SECONDS)
    try:
        headers = {"Content-Type": "application/json"} if body is not None else {}
        conn.request(method, path, body=body, headers=headers)
        reply = conn.getresponse()
        return reply.status, reply.read(REPLY_MAX + 1)
    finally:
        conn.close()


def wait_healthy(host: str, port: int, seconds: int = WAIT_SECONDS) -> None:
    """Return once the shop answers HEALTH_PATH with 200; raise SeedError when it has not within `seconds`."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            status, _ = _request(host, port, "GET", HEALTH_PATH)
        except (OSError, http.client.HTTPException):
            status = 0
        if status == 200:
            return
        if time.monotonic() + STEP_SECONDS > deadline:
            raise SeedError(f"Juice Shop did not answer {HEALTH_PATH} within {seconds} seconds")
        time.sleep(STEP_SECONDS)


def register(host: str, port: int, role: str, address: str, password: str, shop_role: str | None) -> None:
    """Sign one user up through SIGNUP_PATH and check that the shop's reply names the role asked for."""
    try:
        status, raw = _request(host, port, "POST", SIGNUP_PATH, signup_body(address, password, shop_role))
    except (OSError, http.client.HTTPException) as exc:
        raise SeedError(f"the {role} sign-up did not complete: {type(exc).__name__}") from None
    if status not in (200, 201):
        raise SeedError(f"the shop answered the {role} sign-up with HTTP status {status}")
    if len(raw) > REPLY_MAX:
        raise SeedError(f"the shop's reply to the {role} sign-up is larger than {REPLY_MAX} bytes")
    try:
        given = json.loads(raw)["data"]["role"]
    except (ValueError, KeyError, TypeError):
        raise SeedError(f"the shop's reply to the {role} sign-up names no role") from None
    wanted = shop_role or SHOP_DEFAULT_ROLE
    if given != wanted:
        raise SeedError(f"the shop made the {role} account with a role other than {wanted}")


def seed(host: str, port: int, rng: random.Random) -> list[str]:
    """Wait for the shop, register each account of ROLES in order, and return the line of each."""
    wait_healthy(host, port)
    lines = []
    for role, shop_role in ROLES:
        address, password = make_address(role, rng), make_password(rng)
        register(host, port, role, address, password, shop_role)
        lines.append(line(role, address, password))
    return lines


def main() -> int:
    try:
        lines = seed(SHOP_HOST, SHOP_PORT, random.SystemRandom())
    except SeedError as exc:
        print(f"seeder: {exc}", file=sys.stderr, flush=True)
        return 1
    # Any other failure is named by its type alone, so no value of it reaches the output.
    except Exception as exc:  # noqa: BLE001
        print(f"seeder: failed with {type(exc).__name__}", file=sys.stderr, flush=True)
        return 1
    sys.stdout.write("".join(f"{one}\n" for one in lines))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
