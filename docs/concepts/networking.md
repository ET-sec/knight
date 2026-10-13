# Networking

## What this layer is and why an attacker cares

The network is how one computer finds another and exchanges bytes with it. Every other layer in these pages (web, identity, artificial intelligence (AI), and the Model Context Protocol (MCP)) rides on top of it. Before an attacker can test a login page or a chatbot, they need to know which machines exist, which addresses they answer on, and which services listen there.

An attacker cares about the network for three reasons. It is the map: addresses, names and open ports show what is exposed. It is the first set of weaknesses: old services, forgotten test servers and unencrypted protocols. And it is the boundary: what can reach what decides how far an attacker can move once they are inside.

## IP addresses

An Internet Protocol (IP) address identifies a network interface, much like a street address identifies a building. Packets carry a source address and a destination address, and routers forward them hop by hop toward the destination.

### IPv4

IPv4 addresses are 32 bits long, written as four decimal numbers from 0 to 255 separated by dots, for example `203.0.113.10`. There are about 4.3 billion of them, which is not enough for every device on earth. That shortage is why private ranges and Network Address Translation (NAT, covered below) exist.

### IPv6

IPv6 addresses are 128 bits long, written as eight groups of four hexadecimal digits separated by colons, for example `2001:db8:0:0:0:0:0:1`. Leading zeros in a group can be dropped, and one run of all-zero groups can be replaced by `::`, so that address is usually written `2001:db8::1`.

IPv6 matters to an attacker because it is often forgotten. A server may have a firewall rule for its IPv4 address and none for its IPv6 address. A typical IPv6 subnet (a `/64`) holds 2^64 addresses, so scanning it address by address is not practical; IPv6 hosts are usually found through the Domain Name System (DNS), logs, certificates and neighbor discovery instead.

### Special ranges

Some ranges are reserved for particular uses. The ones a tester meets most often:

| Range | Purpose | Why it matters |
|-------|---------|----------------|
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | Private IPv4, defined in Request for Comments (RFC) 1918. Not routed on the public internet | Internal networks use these. Seeing one in a public response is an information leak |
| `127.0.0.0/8`, `::1` | Loopback: the machine itself | A server tricked into calling `127.0.0.1` reaches services meant only for itself |
| `169.254.0.0/16`, `fe80::/10` | Link-local, valid only on the local segment | Cloud providers serve instance metadata, sometimes including credentials, at `169.254.169.254` |
| `100.64.0.0/10` | Carrier-grade NAT shared space (RFC 6598) | Seen behind mobile and some home internet service providers (ISPs) |
| `fc00::/7` | IPv6 unique local addresses (RFC 4193), the IPv6 cousin of private ranges | Internal IPv6 networks |
| `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32` | Documentation only (RFC 5737, RFC 3849) | Used in every example on these pages |

> **In Knight:** The scope file lists targets as addresses, ranges and hostnames, and the policy gate refuses any call to anything else; scope matching by address range and hostname shipped in roadmap milestone M0. Loopback, link-local and private ranges are exactly what server-side request forgery aims for, which is why the web lane checks for it; see [web-and-apis.md](web-and-apis.md).

## CIDR notation

Classless Inter-Domain Routing (CIDR) notation writes a range of addresses as a starting address, a slash, and a prefix length: `203.0.113.64/27`. The prefix length says how many leading bits are fixed. The remaining bits can vary, and each combination is one address in the range.

### Worked example: `203.0.113.64/27`

1. An IPv4 address has 32 bits. The prefix fixes 27 of them, which leaves 32 minus 27 = 5 host bits.
2. Five bits give 2^5 = 32 combinations, so the range holds 32 addresses.
3. The mask has 27 ones followed by 5 zeros. The last byte is `11100000`, which is 224, so the mask is `255.255.255.224`.
4. Ranges of size 32 start on multiples of 32 in the last byte: 0, 32, 64, 96 and so on. The last byte here is 64, which is a multiple of 32, so the range is `203.0.113.64` through `203.0.113.95`.
5. On a classic subnet the first address (`.64`) names the network and the last (`.95`) is the broadcast address, so hosts use `.65` to `.94`: 30 usable addresses.

Checking membership: `203.0.113.90` is inside the range, because 90 is between 64 and 95. `203.0.113.100` is outside it.

Bit by bit, for the last byte:

```
address  .90  = 0101 1010
mask     .224 = 1110 0000
AND           = 0100 0000 = 64   -> matches the network address, so .90 is in range
address  .100 = 0110 0100
AND           = 0110 0000 = 96   -> does not match 64, so .100 is out of range
```

Quick reference:

| Prefix | Addresses | Common use |
|--------|-----------|-----------|
| `/32` | 1 | A single IPv4 host |
| `/24` | 256 | A typical small subnet |
| `/16` | 65,536 | A large internal network |
| `/8` | 16,777,216 | All of `10.0.0.0/8` |
| `/64` (IPv6) | 2^64 | One IPv6 subnet |
| `/128` (IPv6) | 1 | A single IPv6 host |

A one-character typo in a CIDR range can widen a scope by thousands of addresses. Writing `/16` where `/26` was meant turns 64 addresses into 65,536.

> **In Knight:** CIDR ranges in the scope file are matched by the gate, and exclusions are matched the same way, so an excluded `/32` inside an allowed `/24` is still refused. The same ranges are compiled into the runner firewall (nftables) so a hijacked lane cannot reach anything the gate would have refused. See architecture.md sections 4 and 8.

## Ports

One machine can run many network services at once. A port number, from 0 to 65535, tells the operating system which program should receive a packet. An address plus a port, such as `203.0.113.10:443`, names one service on one machine.

The Internet Assigned Numbers Authority (IANA) divides ports into three ranges: well-known (0 to 1023), registered (1024 to 49151) and dynamic or ephemeral (49152 to 65535). Clients usually pick an ephemeral port for their side of a connection.

Common ports a tester sees. The second column names the transport protocol, Transmission Control Protocol (TCP) or User Datagram Protocol (UDP), both explained in the next section:

| Port | Protocol | Service |
|------|----------|---------|
| 22 | TCP | Secure Shell (SSH) |
| 25 | TCP | Mail transfer (Simple Mail Transfer Protocol, SMTP) |
| 53 | UDP and TCP | Domain Name System (DNS) |
| 80, 443 | TCP (443 also UDP for HTTP/3) | Web (Hypertext Transfer Protocol, HTTP, and HTTPS, which is HTTP over TLS) |
| 389, 636 | TCP | Directory (Lightweight Directory Access Protocol, LDAP, and LDAP over Transport Layer Security, TLS) |
| 445 | TCP | Windows file sharing (Server Message Block, SMB) |
| 3389 | TCP | Windows Remote Desktop Protocol (RDP) |
| 5432, 3306 | TCP | PostgreSQL, MySQL |
| 6379 | TCP | Redis |

A port number is only a convention. Anything can listen anywhere, which is why scanners connect and read the service's reply (its banner) rather than trusting the number.

> **In Knight:** The scout lane finds open ports with nmap. The model never writes nmap flags; it picks a port list and a profile name, and the harness fills a fixed command template (architecture.md section 3). A banner is target data, so a version read from one is recorded with confidence "inferred" (0.5) in the priority formula ([how-knight-decides.md](../how-knight-decides.md)).

## TCP and UDP

The two main transport protocols make different promises.

| Property | Transmission Control Protocol (TCP) | User Datagram Protocol (UDP) |
|---|---|---|
| Connection | Set up with a handshake before data flows | None; each datagram stands alone |
| Delivery | Reliable and in order; lost data is resent | Best effort; datagrams can be lost or reordered |
| Overhead | Higher | Lower |
| Typical uses | Web, SSH, email, databases | DNS queries, time sync (Network Time Protocol, NTP), voice calls, video, QUIC (HTTP/3) |
| Scanning | Clear answers: open, closed or filtered | Ambiguous: silence can mean open or filtered |

UDP scanning is slow and uncertain. A closed UDP port usually answers with an Internet Control Message Protocol (ICMP) "port unreachable" message, but an open port often says nothing unless the probe is a valid request for that service, and many systems rate limit ICMP replies. Scanners therefore report many UDP ports as "open or filtered".

> **In Knight:** HTTP traffic from the web, identity, ai and mcp lanes passes through the egress proxy, which can see and record it. Raw TCP and UDP from the scout and infra lanes cannot be seen by an HTTP proxy, so the runner firewall enforces the same allowlist at the packet level (architecture.md section 8, "Proxies").

## The TCP handshake and why SYN scans need raw sockets

Every TCP connection opens with a three-step handshake, using packets flagged synchronize (SYN), acknowledge (ACK) and, to abort, reset (RST):

```
client                         server
  |  ---- SYN ------------------> |   "I want to talk; my starting number is X"
  |  <--- SYN-ACK --------------- |   "OK; mine is Y, and I got X"
  |  ---- ACK ------------------> |   "Got Y." Connection is open
```

How a port answers the first SYN tells a scanner its state:

| Reply to SYN | Meaning |
|--------------|---------|
| SYN-ACK | Open: something is listening |
| RST (reset) | Closed: the host is up but nothing listens there |
| Nothing, or an ICMP unreachable message | Filtered: a firewall dropped or rejected the probe |

There are two common ways to scan TCP ports.

A **connect scan** asks the operating system to open a normal connection with the standard `connect()` call. The kernel does the full handshake. It works for any user and inside any container, but it completes every connection, which is slower and leaves entries in the target's application logs.

A **SYN scan**, sometimes called a half-open scan, sends only the SYN, reads the reply, and never sends the final ACK. The normal socket interface cannot do this, because the kernel insists on managing the handshake itself. The scanner must build the packets by hand and read raw replies through a **raw socket**. Operating systems restrict raw sockets to privileged users because they can forge any packet. On Linux that means root or the `CAP_NET_RAW` capability.

> **In Knight:** Lane containers drop all Linux capabilities. Only the scout and capture lanes may receive `NET_RAW` (and `NET_ADMIN` for capture): scout only when the scope allows raw scans, capture only on segments listed under `capture:`. Under rootless user-mode networking `NET_RAW` has no effect on traffic leaving the host, so raw scan profiles run only on a runner that uses host networking (architecture.md section 24). On macOS, containers run inside a virtual machine, so raw SYN and Address Resolution Protocol (ARP) scans cannot see the local network; Knight falls back to connect scans or a Linux runner (architecture.md section 12).

## DNS

The Domain Name System (DNS) turns names like `www.example.com` into addresses. A client asks a recursive resolver, which walks the hierarchy (the root servers, then the servers for `.com`, then the authoritative servers for `example.com`) and caches the answer for the time-to-live (TTL) the record specifies.

Common record types:

| Type | Holds | Example |
|------|-------|---------|
| A | IPv4 address | `www.example.com -> 203.0.113.10` |
| AAAA | IPv6 address | `www.example.com -> 2001:db8::10` |
| CNAME | An alias to another name | `shop.example.com -> example.shopvendor.net` |
| MX | Mail servers for the domain | `example.com -> mail.example.com` |
| TXT | Free text, often email policy (Sender Policy Framework, SPF, and Domain-based Message Authentication, Reporting and Conformance, DMARC) and ownership proofs | `v=spf1 include:... -all` |
| NS | The authoritative name servers | `example.com -> ns1.example.net` |
| PTR | Reverse lookup, address to name | `10.113.0.203.in-addr.arpa -> www.example.com` |

Why an attacker cares:

- **Subdomain discovery.** Names like `vpn.`, `staging.` or `jenkins.` point to forgotten or internal-facing systems. Tools find them through public sources, including Certificate Transparency logs, which publish every certificate a public authority issues.
- **Dangling records.** A CNAME that points at a deleted cloud resource can sometimes be claimed by anyone, who then serves content under the victim's name (subdomain takeover).
- **Zone transfers.** A misconfigured name server may hand its whole zone to anyone who asks.
- **DNS rebinding.** A name can resolve to a public address on the first lookup and to `127.0.0.1` on the next, which tricks a browser into talking to services on the user's own machine. This is why local MCP servers must check the `Origin` header; see [mcp.md](mcp.md).

> **In Knight:** The scout lane uses subfinder for passive subdomain discovery and dnsx to resolve names. A name discovered on the target is tainted: it cannot become a new target unless the scope already includes it (glossary, "Taint"; architecture.md section 4, layer 3). Every web address (URL) the web lane's browser opens must resolve to an in-scope target, and all of its traffic passes through the egress proxy (architecture.md section 10).

## NAT

Network Address Translation (NAT) lets many devices share one public address. A router rewrites the source address and port of outgoing packets to its own public address and a port it chooses, and keeps a table so it can send replies back to the right inside device. Port forwarding is the reverse: the router sends traffic for one public port to a fixed inside host.

What NAT means for testing:

- From outside, a whole office can look like one address. Scanning that address shows only what the router forwards.
- Behind a load balancer or content delivery network, one public address can front many servers, and different requests may land on different machines.
- NAT is not a firewall, but it often behaves like one, because unsolicited inbound packets have no table entry and are dropped.
- Container platforms use NAT too. A container's traffic usually leaves through its host's address.

> **In Knight:** The defender needs to recognize the tester's traffic, so the egress proxy gives every run fixed, announced source addresses for white cell deconfliction (architecture.md section 8; see [red-team-methodology.md](red-team-methodology.md)). Runners pull jobs over outbound connections and expose no listening ports, so NAT in front of a runner never needs a forwarding rule (architecture.md section 2).

## Layers: OSI and TCP/IP

Network protocols are described in layers. Each layer uses the one below it and serves the one above. The seven-layer Open Systems Interconnection (OSI) model is the teaching model; the four-layer TCP/IP model is what the internet actually implements.

| OSI layer | TCP/IP layer | Examples | Knight lanes and controls that act here |
|-----------|-------------|----------|------------------------------------------|
| 7 Application | Application | HTTP, DNS, SSH, LDAP, OAuth, MCP | web, identity, ai, mcp, cicd, cloud-audit; the egress proxy (Envoy in team mode, Knight's forward proxy in solo mode) |
| 6 Presentation | Application | TLS encryption, character encoding, serialization | scout (testssl.sh); mutual TLS between Knight's own parts |
| 5 Session | Application | Session setup and teardown | Folded into the application in practice |
| 4 Transport | Transport | TCP, UDP, ports | scout (nmap), infra (nuclei); the runner firewall |
| 3 Network | Internet | IPv4, IPv6, ICMP, routing | scout (host discovery); scope matching by CIDR; the runner firewall |
| 2 Data link | Link | Ethernet, Wi-Fi, ARP, media access control (MAC) addresses | Out of reach on macOS runners; no lane targets it by default |
| 1 Physical | Link | Cables, radio | Out of scope |

The model is a simplification. TLS, for example, sits between TCP and HTTP and does not fit neatly in one row. Its value is in asking the right question: "at which layer does this control act, and what can pass beneath it?" An HTTP proxy cannot see raw TCP, and a packet firewall cannot read a URL.

> **In Knight:** Knight puts a control at more than one layer on purpose. The policy gate decides at the application level, the egress proxy enforces rules on HTTP traffic, and the runner firewall enforces rules on packets. Each layer is meant to hold if the one above it fails (architecture.md section 4).

## TLS basics

Transport Layer Security (TLS) encrypts a connection and lets the client check it is talking to the right server. HTTPS is HTTP over TLS. The current version is TLS 1.3 (RFC 8446); TLS 1.2 is still common; anything older is considered broken.

A simplified TLS 1.3 handshake:

1. The client sends a hello: supported versions and cipher suites, a key share, and the **Server Name Indication (SNI)**, the hostname it wants. SNI lets one address host many sites. In most connections today it is sent unencrypted.
2. The server replies with its key share. Both sides now derive handshake keys, and everything after this point is encrypted, including the server's **certificate**: a document that binds a public key to one or more names, signed by a certificate authority (CA).
3. The client checks that the certificate chain leads to a CA it trusts, that the certificate is in date, and that its names include the hostname it asked for.
4. Both sides derive the application keys and the connection carries data.

What a tester learns from TLS:

- **Names.** A certificate's Subject Alternative Name (SAN) list often reveals other hostnames on the same system.
- **Configuration weaknesses.** Old protocol versions, weak ciphers, expired or self-signed certificates, and missing HTTP Strict Transport Security (HSTS).
- **Application protocol.** Application-Layer Protocol Negotiation (ALPN) shows whether a server speaks HTTP/2 or HTTP/1.1.
- **What a passive observer misses.** A passive observer sees certificates only in TLS 1.2 and older. For TLS 1.3 a tester must connect to the server to read its certificate.

**Mutual TLS (mTLS)** adds a client certificate, so the server also checks who the client is. It is common between services inside a system.

> **In Knight:** The scout lane runs testssl.sh to grade TLS configuration. Knight's own components talk to each other only over mTLS with short-lived certificates, and runners pull jobs over mTLS (architecture.md section 17, "Workload identity"; glossary, "mTLS").

## Sources

- RFC 791, Internet Protocol (IPv4): https://www.rfc-editor.org/rfc/rfc791
- RFC 8200, Internet Protocol, Version 6 (IPv6): https://www.rfc-editor.org/rfc/rfc8200
- RFC 5952, A Recommendation for IPv6 Address Text Representation: https://www.rfc-editor.org/rfc/rfc5952
- RFC 1918, Address Allocation for Private Internets: https://www.rfc-editor.org/rfc/rfc1918
- RFC 4632, Classless Inter-domain Routing (CIDR): https://www.rfc-editor.org/rfc/rfc4632
- RFC 6598, IANA-Reserved IPv4 Prefix for Shared Address Space: https://www.rfc-editor.org/rfc/rfc6598
- RFC 4193, Unique Local IPv6 Unicast Addresses: https://www.rfc-editor.org/rfc/rfc4193
- RFC 5737, IPv4 Address Blocks Reserved for Documentation: https://www.rfc-editor.org/rfc/rfc5737
- RFC 3849, IPv6 Address Prefix Reserved for Documentation: https://www.rfc-editor.org/rfc/rfc3849
- IANA (Internet Assigned Numbers Authority) IPv4 and IPv6 Special-Purpose Address Registries: https://www.iana.org/assignments/iana-ipv4-special-registry/ and https://www.iana.org/assignments/iana-ipv6-special-registry/
- RFC 6335, IANA Procedures for Service Name and Transport Protocol Port Number Registry: https://www.rfc-editor.org/rfc/rfc6335
- RFC 9293, Transmission Control Protocol (TCP): https://www.rfc-editor.org/rfc/rfc9293
- RFC 768, User Datagram Protocol: https://www.rfc-editor.org/rfc/rfc768
- RFC 1034 and RFC 1035, Domain Names: https://www.rfc-editor.org/rfc/rfc1034 and https://www.rfc-editor.org/rfc/rfc1035
- RFC 3022, Traditional IP Network Address Translator: https://www.rfc-editor.org/rfc/rfc3022
- RFC 8446, The Transport Layer Security (TLS) Protocol Version 1.3: https://www.rfc-editor.org/rfc/rfc8446
- RFC 6962, Certificate Transparency: https://www.rfc-editor.org/rfc/rfc6962
- Nmap Reference Guide, Port Scanning Techniques: https://nmap.org/book/man-port-scanning-techniques.html
- Linux `capabilities(7)` manual page (CAP_NET_RAW): https://man7.org/linux/man-pages/man7/capabilities.7.html
- International Organization for Standardization (ISO) and International Electrotechnical Commission (IEC) 7498-1, the OSI Basic Reference Model: https://www.iso.org/standard/20269.html
