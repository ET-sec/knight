# zap-active

Knight's ZAP active image, the second image built around the ZAP tool the
catalog names (`extra_builds` on the `zap` entry in `catalog/tools.yaml`).
Knight builds it locally and tags it `knight-zap-active:<first 16
hexadecimal characters>` of a hash over every file in this folder together
with `../zap/harden.py`, which is staged into the copy Docker builds from;
the full hash goes in the image label `knight.src`.

| Part | Origin |
|------|--------|
| ZAP 2.17.0 | Third party: [zaproxy/zaproxy](https://github.com/zaproxy/zaproxy), Apache-2.0; the same base image as `../zap/`, whose `tool.lock` locks it |
| `active.py` | In house: the entrypoint. It scopes ZAP to one origin as `../zap/baseline.py` does, sets the rate limit, opens each path with its query the call names as a seed (`--seeds`, on this origin alone), runs the spider (never a POST form) and the passive scanner, then turns every active rule off, turns on only the rules of one named policy (`lab-1`: Structured Query Language (SQL) injection, rule 40018), reads them back, runs the active scanner on the query strings of GET requests alone, and writes ZAP's report holding only the alerts of the policy's rules. Run as `active.py --self-check`, the build's last step, it starts ZAP offline and fails the build unless ZAP has loaded every rule id of every policy |
| `harden.py` | In house, held in `../zap/` and staged here at build time: run as `strip active` and `check active`. The active mode keeps the baseline's add-on files plus `ascanrules` release 84 and the one add-on it declares that the baseline lacks, `oast`, as `oast-beta-0.26.0.zap`, each pinned by its Secure Hash Algorithm 256 (SHA-256) digest, lets only `ascanrules` declare active scan rules, names any add-on on its keep-out list, and names a file of `oast` that is not the pinned one |

`oast` is the out-of-band application security testing (OAST) callback
add-on. It is in this image as a dependency alone (`ACTIVE_DEPENDENCIES`
in `../zap/harden.py`), since ZAP loads no rule of `ascanrules` without
it, and `../zap/`'s baseline image does not keep it. `active.py` holds it
inert on every run and fails the call with no report when a check fails:
ZAP starts with the callback listener on the loopback address and no
service for scan rules; before the first request to the target the
wrapper reads the kernel's TCP socket tables and refuses if any TCP socket
in the container listens on an address that is not loopback
(`/proc/net/tcp` and `tcp6`), reads back that scan rules have no
service, and reads back that ZAP keeps its statistics in memory, so an
empty answer from the read of oast's counters after the scan means no
counter moved, not that counting was off;
after the scan, before the report, it reads the TCP socket tables again
and refuses on such a listener, since one could open while the rules
ran, and reads oast's counters of payloads issued and callbacks received
and refuses if any is above zero. Turning any oast service on belongs to the OAST server
pull request, which needs its own decision.

An Internet Protocol version 6 (IPv6) call waits until Knight's ZAP image takes IPv6. Through
Knight, every family 6 ZAP call the gate allows is recorded untested as
a policy refusal, before the claim and before any container starts
(`src/knight/run.py` `family_refusal`), because neither ZAP profile
names `family_args`. That holds for baseline and active, by an IPv6
literal or by a name answering with an IPv6 address record (AAAA). A
call the gate refuses first, by address family or by scope, comes back
as a gate refusal. The wrapper's literal refusal is a second
layer. It first reads an IPv4-mapped `--host` (`::ffff:a.b.c.d`), in
any case, with or without the one trailing dot the gate takes off, as
its IPv4 address, as Knight reads it (`src/knight/run.py` `call_family`
and the gate's `call_family`), so ZAP's context, spider, active scan and
rate rule name that IPv4 address. It reads the bracketed spelling the
same way, though the gate refuses a bracketed target.
6to4, Network Address Translation from IPv6 to IPv4 (NAT64) and Teredo
spellings are not rewritten, since the gate reads them as translated
ranges, and stay refused. Then `active.py` refuses, before ZAP
starts, a `--host` that is an IPv6 literal, bracketed or bare, a zone id
included, and exits with code 2, so the run fails with no report: ZAP
2.17.0's spider and accessUrl escape a literal's brackets
(`http://%5B::1%5D:8000/`), and its network add-on then cannot reach the
host, so Knight refuses the literal. ZAP itself reaches an IPv6 target by
a name: in a local run, the live rate test's `rate6.lab.test` parameter,
a name the wrapper's hosts file maps to `::1` alone, holds the scope's
rate over IPv6 on the container's loopback with no network
(`--network none`). This is proven in a local run. The continuous
integration lab job runs that parameter on every pull request, and it
stays held as a local result until that job is first seen to pass. `zap/baseline.py` refuses no literal: it takes an IPv6 literal into the
same spider call, with the same bracket escaping, and its change comes when the ZAP lanes serve family 6
(family_args for both ZAP profiles, the IPv6 path and guard for them, the literal fix, and a live
lab test over IPv6).

This folder holds no `tool.lock` and no `harden.py` of its own, and its
`Dockerfile` builds from the line `../zap/tool.lock` locks;
`scripts/check_repo.py` fails on any of the three. To move to a new ZAP
release, follow `../zap/README.md`: both `FROM` lines move together.
