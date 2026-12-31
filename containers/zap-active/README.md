# zap-active

Knight's ZAP active image, the second image built around the ZAP tool the
catalog names (`extra_builds` on the `zap` entry in `catalog/tools.yaml`).
Knight builds it locally and tags it `knight-zap-active:<first 16
hexadecimal characters>` of a hash over every file in this folder together
with `../zap/harden.py` and the in-image wrapper's tree, `../../sandbox/wrapper/`,
both staged into the copy Docker builds from; the full hash goes in the
image label `knight.src`.

| Part | Origin |
|------|--------|
| ZAP 2.17.1 | Third party: [zaproxy/zaproxy](https://github.com/zaproxy/zaproxy), Apache-2.0; the same base image as `../zap/`, whose `tool.lock` locks it |
| `active.py` | In house: the entrypoint. It scopes ZAP to one origin as `../zap/baseline.py` does, sets the rate limit, opens each path with its query the call names as a seed (`--seeds`, on this origin alone: the wrapper holds each seed's URL to the scope pattern before ZAP opens any, and the egress guard holds the rest, since ZAP's protected mode does not hold `accessUrl`), runs the spider (never a POST form) and the passive scanner, then turns every active rule off, turns on only the rules of one named policy (one family of ZAP's attack rules, listed with what each sends in `POLICIES`: `lab-1`, Structured Query Language (SQL) injection, when the call names none; for an OAST call `lab-oast-1` alone, server-side request forgery, rule 40046), at the threshold and strength the call names, reads them back, runs the active scanner, and writes ZAP's report holding only the alerts of the policy's rules. Run as `active.py --self-check`, the build's last step, it starts ZAP offline and fails the build unless ZAP has loaded every rule id of every policy |
| `knight-wrapper` | In house: the in-image wrapper (`../../sandbox/wrapper/`), built from source in a stage of the Go builder `../nmap/Dockerfile` pins and copied to `/usr/local/bin/knight-wrapper`, a path `harden.py`'s active mode allows for that program alone. Knight starts it as the first process of a `zap.api` call, the one profile of this image that declares an output manifest; it hands `active.py` the API definition on standard input and frames what it writes. A `zap.active` call runs `active.py` unwrapped, as before |
| PyYAML 6.0.4 | Third party: [yaml/pyyaml](https://github.com/yaml/pyyaml), under the `MIT` license; 16 of the 17 Python files of `yaml/` the pinned base ships, all but `cyaml.py`, which needs the compiled libyaml, copied with no mode from a stage of that same base to `/opt/knight/pyyaml/yaml` after the harden check, which strips the base's own copy with its compiled libyaml. A build step run as user 65534, the scan's user, fails unless `/opt/knight/pyyaml` holds `yaml/` alone and `yaml/` those 16 files alone, each matching the SHA-256 the `Dockerfile` pins, and they import as 6.0.4 with libyaml off. `active.py` reads an API definition in YAML with its parser alone; `tests/test_zap.py` holds the pins to the release `requirements-dev.txt` pins |
| `harden.py` | In house, held in `../zap/` and staged here at build time: run as `strip active` and `check active`. The active mode keeps the baseline's add-on files plus `ascanrules` release 84, the beta rule add-on `ascanrulesBeta` release 67, whose rules a policy names one by one (`ACTIVE_BETA_RULES` in `active.py`), which this folder's Dockerfile fetches from the maker's release and checks against its pinned digest, and the one add-on they declare that the baseline lacks, `oast`, as `oast-beta-0.26.0.zap`, each pinned by its Secure Hash Algorithm 256 (SHA-256) digest, lets only `ascanrules` and `ascanrulesBeta` declare active scan rules, names any add-on on its keep-out list, and names a file of `oast` that is not the pinned one |

`oast` is the out-of-band application security testing (OAST) callback
add-on. It is in this image as a dependency alone (`ACTIVE_DEPENDENCIES`
in `../zap/harden.py`), since ZAP loads no rule of `ascanrules` without
it, and `../zap/`'s baseline image does not keep it. `active.py` holds it
inert on every run that is not an OAST call and fails the call with no
report when a check fails:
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
and refuses if any is above zero. For an OAST call (`--oast-listener`),
the one run that points oast at Knight's callback
listener on the lab network, these settings and checks invert toward that
listener: the start line points the callback at the listener and turns on
Knight's self-hosted callback service, and the checks refuse any
active-scan service that is not Knight's, any non-loopback listener that
is not Knight's listener, and any counter above zero on a service other
than Knight's callback. The listener shares the lab network, `knight-lab`,
so there is no callback network of its own. The per-call guard keeps the
scan to its approved target alone: the scan never dials the listener, it
only plants the listener's address, and the callback comes from the
target. The gate proves the planted address is Knight's recorded
listener. The build's own check (`oast_build_check` in `active.py`, run
by `--self-check`) refuses any public OAST server it lists, a BOAST or
interactsh instance or a delegated host among them, and at run time the
wrapper refuses a listener address that is not loopback, the listener's
name or a private address, the lab's or any other, so the wrapper never
points oast at a public address. Whether a private address is the lab
listener is for the gate alone. The
run loop wires it for an OAST call: it reads Knight's started callback
listener on the lab network and passes its recorded address to the
wrapper as `--oast-listener`, held outside the approval's argument hash
as the resolved address is, so a call carries the listener only when the
catalog lists its profile under oast and its typed `oast` input is set,
and a call with the listener not up is refused rather than scanned.

ZAP raises no alert of its own for the callback rule on such a call: its
callback handler listens on loopback, and the address the rule plants is
Knight's listener, so the callback never reaches ZAP. For an OAST call
only, the wrapper therefore reads what the scan sent from ZAP's own
message history after the scan, through the loopback API, sending the
target nothing more (`callback_probes` in `active.py`). It keeps one
record for each query value the active scan itself changed to the whole
of `http://<listener>:<port>/<token>`, the listener and port the call's
own and the token a lowercase UUID in its one shape: the method, the URL
without its query, the parameter's name and the token, under
`knightCallbackProbes` in the report, beside ZAP's own keys and never
among ZAP's alerts. The listener's address is in no record. A token
found in the request line of any request in the history that is not the
active scan's own is one the scan did not make, wherever it sat there:
the line is searched as raw text, and with its percent escapes undone
once, and never parsed. So a link the target planted makes no record,
on the path and parameter it was served at or on any other, and neither
does a value that differs from the whole form in any way. A request that
is not the scan's own and has no request line to read fails the call
with no report, since what it held cannot be told from what the scan
sent. The read is capped by count and by size, and a cap passed, or an
answer that is not in ZAP's shape, fails the call with no report. A
record says only
that the scan sent the address; Knight counts it as a finding only when
its listener later records a request carrying that token. A plain active
scan makes none of these reads, and its report is as it was.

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
stays held as a local result until that job is first seen to pass. `containers/zap/baseline.py` refuses no literal: it takes an IPv6 literal into the
same spider call, with the same bracket escaping, and its change comes when the ZAP lanes serve family 6
(family_args for both ZAP profiles, the IPv6 path and guard for them, the literal fix, and a live
lab test over IPv6).

This folder holds no `tool.lock` and no `harden.py` of its own, and its
`Dockerfile` builds from the line `../zap/tool.lock` locks;
`scripts/check_repo.py` fails on any of the three. Its last `FROM` is
that base, and its two named stages build from that base (`pyyaml`) and
from the Go builder `../nmap/Dockerfile` pins (`wrapper`); `check_repo`
fails on a stage from any other image. To move to a new ZAP release,
follow `../zap/README.md`: every `FROM` line that names the base moves
together, in `../zap/Dockerfile` and here, and the PyYAML pins move with
the release the new base ships.
