# Attested addresses

Status: built, [decision 0014](../decisions/0014-proof-of-authorization.md) item 9 and its as-built section.

Acronyms: Internet Protocol (IP), Registration Data Access Protocol (RDAP), Domain Name System (DNS), Network Address Translation between IPv6 and IPv4 (NAT64), Request for Comments (RFC).

## What it is

An IP address has no DNS record of its own to check, and a hostname can point at anyone's server. So in `letter` mode, for a bare address target and for the address behind every hostname, Knight asks the regional internet registry over RDAP who holds the address block, and the operator attests in the scope that the client's letter names that owner. For a cloud address the registry names the cloud provider, so the scope also names the client's cloud account.

## How Knight verifies it

The attested range must sit inside the block the registry returns and be no wider than the size cap; the owner named in the scope must match the registry's network or registrant name as whole words. A short list of private ranges (such as 10.0.0.0/8 and 192.168.0.0/16) stands on the attestation alone, because no registry records owners there. Ranges that carry or translate other addresses, such as 6to4 and NAT64 prefixes, are refused. The exact rules are in the decision's as-built section.

## Modes and default

Required in `letter` mode for bare address targets and for the resolved address of each hostname.

## What leaves the machine

RDAP queries to the registries for the attested ranges.

## What it stops, and what it does not

- It stops a proven domain from being pointed at someone else's server.
- It is attested by a person and checked against the registry. It is never recorded as proven, and reports say so.

## Sources

- [Decision 0014](../decisions/0014-proof-of-authorization.md) (RFC 9083, RDAP responses) and [scope.md](../scope.md).
