# capture lane

**Knight records no network traffic on a client's network today.** `knight run` refuses every call in this lane. This page names the tools chosen for it and what to mind when you capture traffic yourself.

The lane is meant to answer what an active scan cannot: which passwords and tokens cross a network unencrypted, and which hosts talk to each other.

| Tool | What it is for | Risk class | Why it does not run |
|------|----------------|------------|---------------------|
| [tshark](https://www.wireshark.org) | Records packets to a file | capture | Knight has no profile for it |
| [Zeek](https://zeek.org) | Turns a recording into logs of connections, names and web requests | analyze | Knight has no profile for it |

The policy gate already has the rule for this lane: a capture needs an approval, and its target must match a segment the signed scope lists under `capture:`. [The roadmap](../roadmap.md) has the tools in milestone M6.

## What Knight does today

Knight's own test jobs record the traffic of the practice lab, to check from outside that a tool sent packets only where the gate let it. [witness.md](../witness.md) tells how. That runs in those test jobs, never on a client's network.

## If you capture traffic yourself

- **Recording traffic can break the law.** Wiretap, interception and workplace monitoring laws can ask for the consent of the network's owner, and in some places of the people on it. Have capture named in the authorization letter, and ask a lawyer who knows the place.
- **A recording is personal data.** It can hold passwords, mail and private messages. Encrypt it, keep only packet headers where they are enough, and destroy it when the agreed time is over.
- **A container sees its own traffic alone.** To see a network you need a mirror port or a network tap, set up by the client's network team.
- **TLS 1.3 hides the server's certificate.** A recording cannot show a weak certificate there; connect to the server to see it.

To add a tool to the lane, follow [the steps in maintenance.md](../maintenance.md#attaching-a-tool).
