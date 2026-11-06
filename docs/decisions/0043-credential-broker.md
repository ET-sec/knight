# 0043: A source's API key goes to a broker of Knight's own in the call's guard network namespace, which adds it to the exact requests the profile names

Status: proposed, 2026-11-06. GA-297 pull request 1 built, with Censys as the first keyed source; pull request 2 carries the tails named under Consequences.

Acronyms: architecture decision record (ADR), application programming interface (API), open source intelligence (OSINT), network namespace (netns), Hypertext Transfer Protocol (HTTP), Transport Layer Security (TLS), user ID (UID), JavaScript Object Notation (JSON), HMAC-based key derivation function (HKDF), Advanced Encryption Standard in Galois/Counter Mode (AES-GCM), command line interface (CLI), security information and event management (SIEM).

## Context

Owner decision 6 of [decision 0018](0018-osint-lane.md) allows Censys and Shodan with the operator's own key, off by default. Until GA-297 Knight had no path for a key: the OSINT fetcher sent no key to any source, and nothing in the store, the CLI or the harness could hold one. A key is the operator's own account credential, so it must reach the upstream request without reaching the tool's container, its arguments, its environment, its labels or its logs, and without reaching the audit chain, a query entry, a call document or a log line of Knight's.

Every OSINT lookup runs its fetcher in a container that shares the network namespace of the call's egress guard, which opens one gate-approved address on port 443 and accepts loopback ([decision 0018](0018-osint-lane.md), notes of 2026-10-24 and 2026-10-26). The guard runs as root with `NET_ADMIN`, since it writes the firewall. Owner question 1 of the GA-297 plan asked where the broker that adds the key should run.

## Decision

1. **The broker is a program of Knight's own, in a container of its own, inside the call's guard network namespace.** `broker/serve.py` uses the Python standard library only, and its image is built from `broker/` as the other harness images are. The harness (`src/knight/broker.py`) starts it with `--network container:<guard>`, as the tool is started, under UID 65533:65533, which no tool image runs as, with every capability dropped, `no-new-privileges`, a read-only root, the log driver `none`, `--ulimit core=0`, `--memory 64m` with `--memory-swap` equal so none of its memory reaches swap, and `--pids-limit 16`. Before it reads the key it turns off core dumps and its dumpable flag (`PR_SET_DUMPABLE`), and it stops when it cannot. It listens on `http://127.0.0.1:9480` in that namespace, which the tool reaches over the loopback the guard already accepts, and it reaches the destination address on port 443 through the guard's existing rule. A broker that does not say it is ready within 15 seconds is killed by name and the call is refused before its tool starts.
2. **The key is handed over once, on standard input, and the pipe stays the call's live channel.** The harness opens the sealed key in memory only after the call's `call_started` entry is written, starts the broker with `docker run -i`, writes one frame (a 4-byte big-endian length, then the key) with `os.write` through a memoryview, and zeroes its own buffer. The pipe stays open for the call. End of file on it stops the broker: the harness's close, or the docker client's end, since `docker run -i` without `-d` sets StdinOnce. The broker also stops at `--until`, the guard's own deadline. The harness refuses to start a broker whose arguments, labels or environment hold the key, and a credential's repr names its key id alone and is never pickled or copied.
3. **The broker forwards exact requests only, and builds each one itself.** It forwards a request only when its method is the profile's and its target is byte for byte one of the paths the harness computed from the profile's `broker` map and the subject, query included, and it takes no body. It builds the upstream request from fixed parts: its own Host, the profile's Accept, `Authorization: Bearer <key>`, identity encoding and `Connection: close`. It connects only to the gate-approved destination address on port 443, with TLS 1.2 or later and the certificate checked against the endpoint's name; it resolves no name and follows no redirect. It refuses requests past the profile's `max_requests` (at most 32), reads at most the reply cap, and scrubs the key from the reply raw, percent-encoded and in base64. A refusal is answered HTTP 421 with `X-Knight-Broker: <code>` and sends nothing upstream; an upstream failure is answered 502 with the code `upstream`.
4. **Its counts go into the chain.** The broker writes fixed JSON lines on its standard output and nothing else. The harness reads them into a report, and each query entry of a brokered lookup carries the `key_id`, `broker_requests` and `broker_refused` (its refusals by code), or `broker_report: "lost"` with both counts null when the report was incomplete or the fetch ended in a run error.
5. **A key is sealed per engagement and source, under a key the writer card derives.** `knight osint key add` reads a key from a terminal with echo off, or from the descriptor `--key-fd` names, and from nowhere else. `records.seal_tool_key` seals it with AES-GCM under a key HKDF derives from the writer card's name key under the label `tool-key`, with associated data that binds the engagement, the source and the key id, and `records.write_tool_key` keeps it as `engagements/<engagement>.noindex/toolkeys/<source>.key`. The chain gains a `tool_key` entry naming the source and the key id for each key added or removed. The key id is random, 16 hexadecimal digits, and nothing in it is derived from the key. A lookup uses a key only when the file's id is the one the chain's last entry for the source names; a brokered lookup with none is refused `tool_key_missing`, class `operator`, before the source's lock. Close removes the folder with the sealed store, after it has shredded the card.
6. **Censys is the first keyed source.** `censys` is a current, in-house catalog entry whose profile, `profiles/osint/censys.yaml`, names a broker map for `GET https://api.platform.censys.io/v3/global/asset/host/{subject}` with `max_requests: 1`. A lookup asks about one address, written with no prefix length. Its facts carry the basis `inferred`. A Censys reply of HTTP 422, which Censys's reference lists as `422 Missing Organization ID`, fails the lookup class `operator`. A brokered profile's `exec_sha256` covers its broker map and the broker's image, so a change to either makes a recorded plan or approval for it stale.

## Editions

One codebase, three setup modes ([decision 0011](0011-editions-one-package-three-modes.md)). Solo is the only mode with code; team and enterprise are design only, not built.

| Mode | Where a source's key is kept and how it reaches the broker |
|---|---|
| Solo (built in GA-297 pull request 1) | The key is sealed under the engagement's writer card in the `toolkeys/` folder; `knight osint key add` takes it on a pipe or at a prompt that does not echo |
| Team (design only, not built) | The broker, its container, its path list and its counts are unchanged. The key store becomes HashiCorp Vault behind the same key-on-a-pipe contract. A team member whose Keycloak role allows it (decision 0011) runs `knight osint key add`, and a new `key_opened` chain row, which solo does not write, names the member who opened the key. Design only, not built. |
| Enterprise (design only, not built) | The team shape on Kubernetes (decision 0011). The key may come from the client's own secrets manager behind the same contract (owner direction, 2026-11-06; decision 0011 names none for enterprise); the broker and the chain stay as in team. Design only, not built. |

Every secrets manager, security information and event management (SIEM) system and tool is a category with a contract, never a named product in source (owner direction, 2026-11-06).

## Alternatives considered

**Inside the guard container**, the literal reading of a broker in the guard. Why not: the guard runs as root with `NET_ADMIN` and `NET_RAW` to write the firewall, and the broker parses requests the tool writes. One parser bug there could rewrite the firewall that holds the call to one address.

**In the Knight process**, so the key never leaves it. Why not: the tool would need a path from its container's network namespace to the host, which rootless Docker blocks by default and Docker Desktop routes another way, and the keyed request would leave the machine outside the guard, where the gate's address check does not hold it.

**Give the key to the tool** in its environment, a file or an argument. Why not: the tool's own code, its logs and `docker inspect` would hold the key, and a tool that misbehaves could send it to anything the guard opens.

**Seal tool keys under a key derived from the wrapped root, handed over at a terminal.** Why not now: it needs a change to `keystore.py` and a passphrase for every session, and `knightd` runs unattended. Owner answer 2 keeps the writer card's reach, which the queued call documents already have, and a Known gaps row says so.

## Owner answers

Each answer is the GA-297 plan's default, taken so the build did not wait; an owner's decision that differs is added here as a note.

- Owner answer 1: the broker runs in its own container joining the call's guard netns, holding the key in memory for the call (option A), with the risk that the plaintext key leaves Knight's process for a container's memory, which a Known gaps row names.
- Owner answer 2: the writer card's derived key seals a tool key, so any process of the operator's user that reads the card opens it, until ES9's separate Knight user ([07](../research/07-editions-and-security.md)).
- Owner answer 3: `censys` enters the catalog as `current`, through every step of attaching a tool, with the maintainer running one lookup with his own Free account token before merge.
- Owner answer 4: the key id is random, and pull request 1 sends no Censys organization id, so a Free account works and a paid one runs with Free permissions. An organization id can follow as a profile input.

## Consequences

- A key typed at a terminal passes through the string `getpass` returns, which Python cannot zero; a key read from `--key-fd` stays in a buffer Knight zeroes. The broker's own copies, and the copies Python makes as it builds a request, cannot all be zeroed either (Known gaps).
- The docker command line Knight starts holds the key as it copies it. The Docker daemon carries the key once, on the broker's attach stream. Under rootless Docker, `dockerd`, `containerd` and the shim run as the operator's user.
- The guard still lets the tool itself out to the destination address on port 443, without the key, until GA-297 pull request 2 commit 1 lets only the broker's user out.
- The broker forwards `GET` with a bearer header only. A key carried as a query parameter, as Shodan takes it, and a tool that takes its key on standard input are GA-297 pull request 2 commits 3 and 4. Requests within a call keep no interval in the broker, and no budget is kept across calls, until pull request 2 commit 2.
- The broker's counts are its own word: a broker the tool compromised could undercount. The guard's rule and the per-call cap bound what it could send.
- Every brokered lookup starts one more container, and a recorded plan or approval for `osint/censys` goes stale when its profile or the broker's image changes.
