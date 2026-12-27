# The oast profile: Knight's callback listener and a blind fixture

The out-of-band application security testing (OAST) profile holds two services
on the one lab network, `knight-lab`, started together by `knight lab up --oast`.
A plain `knight lab up` starts neither.

## The two services

`oast-listener` is Knight's own callback listener at `knight-oast.lab.test:8888`.
It is the exact `containers/oast/listener.py` from the repository root, which this folder
copies in as `listener.py`, so what the lab records is byte for byte what the
parser (`src/knight/parse.py` callback_v1) and the verifier read. It answers
every request it records with a fixed empty 200 and writes one closed record
line per interaction (a request line that is not three words, or a request its
deadline or a close cut short, or a method outside the seven it answers, gets no line), keeping the raw bytes under their own hash. It never reaches out.
It writes those bytes to its own writable layer and nowhere else, so, alone
among the lab services, it runs without a read-only root; it drops every
capability and keeps no-new-privileges like the rest. The record lines go to a
log file beside the raw bytes, `/tmp/oast/interactions.jsonl`, never to standard
output; Knight copies that file out with `docker cp` under its own cap and seals
it as evidence and never copies the raw bytes out, and
`knight lab down` removes them, so the hash in a line is the listener's own
figure for bytes Knight does not keep.

`beacon` is the blind fixture at `beacon.lab.test:8080`. It stands for an
application with two blind weaknesses. The first is a command-callback: input
posted to `/lookup` is passed unsanitized to a fixed out-of-band audit endpoint,
so any call token the input carries rides out to the listener. The second is a
server-side request forgery, in its smallest form: a GET of `/fetch?url=` reads
the host and the token in its `url` parameter, and only when that host is
Knight's listener, by its name or the address the name resolves to, and the
value carries a token does it send `GET /<token>` to the listener at
`knight-oast.lab.test:8888`. The address in the parameter is never fetched as
written. For any other host it sends nothing, and it answers 200 all the same.
The page at `/` links to `/fetch`, so a spider finds it. Either way the callback is a GET whose
path is the token, a universally unique identifier (UUID) of 8-4-4-4-12
lowercase hexadecimal characters, the shape the listener reads. Every other
path, and either weakness path with no token, calls back to nothing. The
fixture reaches no address but the listener's, and only while it answers a
request at a weakness path. It keeps no state on disk and holds no token of its
own.

## One network

In this milestone the listener and the fixture share the one lab network,
`knight-lab`. An OAST scan plants the listener's address and never dials it,
so its per-call guard opens the approved target alone, and the gate's
listener-identity rule proves the planted address. Those two, not a network of
the listener's own, keep the scan off everything else ([decision
0023](../../docs/decisions/0023-network-modes.md)); a callback network of its own
is a later slice. The run loop points an OAST call at this listener
(`src/knight/run.py`), and `tests/live/test_oast_live.py` scans the fixture's
`/fetch` path and confirms the finding by its callback.

## The image

One image, built locally and tagged `knight-lab-oast:local`, two roles picked by
the command: `listener` runs the copied `listener.py`, `beacon` runs the blind
fixture (`server.py`). Standard library only, so nothing is installed. The base
is pinned by digest, the same base the lure uses, so the lab images move to a new
base together. pip, ensurepip and every shell are removed, and the build fails if
pip or ensurepip is left.
