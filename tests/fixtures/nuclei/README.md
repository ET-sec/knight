# nuclei's JSON lines

Recorded, not written by hand: each `.jsonl` file here is the standard output
of nuclei/scan.py, byte for byte but for five strings (the last paragraph
names them), as Knight's nuclei image printed it on
2026-12-16 (knight-nuclei:3f1e4f0e8b6e0abd, nuclei v3.11.1 built from source
from nuclei/ as milestone M6 first left it, its folder hash
3f1e4f0e8b6e0abd2d6f...), for parse.nuclei_jsonl_v1 to read.

Each run had no network, ran as user 65534 under seccomp/nuclei.json with the
limits a call gets, and ran scan.py's one fixed command, `-jsonl -or -ot`
among its flags, so no raw request, raw response or template text is in a
line, though `curl-command` repeats a request, its body included, and
`matched-at` its path.
scan.py asked a lab name, pinned by its own hosts file to 127.0.0.1, where a
listener on the container's own loopback answered as one service would, so
that the set's templates matched. No lab service and no real Grafana, Ollama
or Flowise answered: every reply came from that listener, and each line's
`ip` is 127.0.0.1 for that reason.

- `detect-grafana.jsonl`: the detect set against Grafana 8.2.6's login page
  at grafana.lab.test:3000. One line, grafana-detect, with its CWE id and the
  version its extractor read.
- `detect-ollama.jsonl`: the detect set against Ollama at
  ollama.lab.test:11434. Two lines of knight-agent-ollama: the root page that
  decides, and the version its extractor read.
- `detect-flowise.jsonl`: the detect set against Flowise at
  flowise.lab.test:3000. Four lines of knight-agent-flowise: the page title,
  the settings, the version and the ping.
- `detect-none.jsonl`: the detect set against a listener that answered
  every request 404. One blank line, which scan.py prints when nuclei finds
  nothing.
- `default-logins-grafana.jsonl`: the default-logins set against a login
  that took admin with admin alone. One line, grafana-default-login, whose
  `meta` and curl command hold that pair.
- `kev-verify-grafana.jsonl`: the kev-verify set against a server that
  answered the traversal to /etc/passwd under the plugin id alertlist. One
  line, CVE-2021-43798, with its CVE and CWE ids and no curl command, since
  its request is a raw one.

nuclei writes the CVE and CWE ids in lower case and a missing CVE id as
null, and writes no `classification` for Knight's own templates.

Five strings differ from what the image printed, so that the repository's
secret scan (`.gitleaks.toml`) passes these files, and none is quoted here
for the same reason. nuclei picks a User-Agent at random for each request,
and four of the curl commands named a browser version of four dotted
numbers, which the scan reads as a public IPv4 address: the Chrome version
in default-logins-grafana.jsonl and in detect-grafana.jsonl is cut to its
first number, and the Firefox `rv:` version in detect-ollama.jsonl's second
line and in detect-flowise.jsonl's fourth to its first three. And
kev-verify-grafana.jsonl's reference list drops its nosec.org link, whose
path begins with a home segment, which the scan reads as a personal
machine's path (the scan's list exempts that link in the vendored template
alone). The parser reads none of the five but in the curl command, which a
record keeps as its hash, and the tests take each hash from the file as it
is.

`grafana-replies.json` is not nuclei's output: it is what Grafana 8.2.6 and
8.2.7, the infra lab's two Grafanas (lab/infra/README.md), answered at each
of the ten paths of the agent probe's list (parse.AGENT_PATHS), every path
Knight's own detect templates sent when it was recorded, one GET each with
redirects not followed, recorded on 2026-12-16 with each
Grafana run as the infra profile runs it. The two answered alike, byte for
byte. tests/test_nuclei_templates.py holds that no template of Knight's set
reports on either: before its mend the flowise and
ollama templates did, from Grafana's 401 JSON at /api/v1/version and
/api/version, since their version requests had no matcher.
The `.jsonl` files were recorded before that fix, and stay as that image
printed them: detect-ollama.jsonl's second line and detect-flowise.jsonl's
third are version rows' lines, which the fixed templates report only where
the reply also holds its product's own word and a non-empty version, by
their matchers; and detect-flowise.jsonl's fourth line is its ping row's, a
supports row the fixed set no longer sends . The
rebuilt image, with the fixed templates, has not run yet.
# nuclei's JSON lines

Recorded, not written by hand: each `.jsonl` file here is the standard output
of containers/nuclei/scan.py, byte for byte but for three strings (a paragraph below
names them), as Knight's nuclei image printed it on
2026-12-16 (knight-nuclei:3f1e4f0e8b6e0abd, nuclei v3.11.1 built from source
from an earlier state of that folder, whose hash was
3f1e4f0e8b6e0abd2d6f...), for parse.nuclei_jsonl_v1 to read.

Each run had no network, ran as user 65534 under sandbox/seccomp/nuclei.json with the
limits a call gets, and ran scan.py's one fixed command, `-jsonl -or -ot`
among its flags, so no raw request, raw response or template text is in a
line, though `curl-command` repeats a request, its body included, and
`matched-at` its path.
scan.py asked a lab name, pinned by its own hosts file to 127.0.0.1, where a
listener on the container's own loopback answered as one service would, so
that the set's templates matched. No lab service and no real Grafana, Ollama
or Flowise answered: every reply came from that listener, and each line's
`ip` is 127.0.0.1 for that reason.

- `detect-grafana.jsonl`: the detect set against Grafana 8.2.6's login page
  at grafana.lab.test:3000. One line, grafana-detect, with its CWE id and the
  version its extractor read.
- `detect-ollama.jsonl`: the detect set against Ollama at
  ollama.lab.test:11434. Two lines of knight-agent-ollama: the root page that
  decides, and the version its extractor read.
- `detect-flowise.jsonl`: the detect set against Flowise at
  flowise.lab.test:3000. Four lines of knight-agent-flowise: the page title,
  the settings, the version and the ping.
- `detect-none.jsonl`: the detect set against a listener that answered
  every request 404. One blank line, which is what nuclei prints when it
  finds nothing.

nuclei writes the CVE and CWE ids in lower case and a missing CVE id as
null, and writes no `classification` for Knight's own templates.

Three strings differ from what the image printed, so that the repository's
secret scan (`.gitleaks.toml`) passes these files, and none is quoted here
for the same reason. nuclei picked a User-Agent at random for each request,
since these runs came before scan.py gave every request Knight's own name,
and three of the curl commands named a browser version of four dotted
numbers, which the scan reads as a public IPv4 address: the Chrome version
in detect-grafana.jsonl is cut to its first number, and the Firefox `rv:`
version in detect-ollama.jsonl's second line and in detect-flowise.jsonl's
fourth to its first three. The parser reads none of the three but in the
curl command, which a record keeps as its hash, and the tests take each hash
from the file as it is.

`grafana-replies.json` is not nuclei's output: it is what Grafana 8.2.6 and
8.2.7, run on a network of their own, answered at each
of the ten paths of the agent probe's list (parse.AGENT_PATHS), every path
Knight's own detect templates sent when it was recorded, one GET each with
redirects not followed, recorded on 2026-12-16. The two answered alike, byte for
byte. tests/test_nuclei_templates.py holds that no template of Knight's set
reports on either: before a mend the flowise and
ollama templates did, from Grafana's 401 JSON at /api/v1/version and
/api/version, since their version requests had no matcher.
The `.jsonl` files were recorded before that fix, and stay as that image
printed them: detect-ollama.jsonl's second line and detect-flowise.jsonl's
third are version rows' lines, which the fixed templates report only where
the reply also holds its product's own word and a non-empty version, by
their matchers; and detect-flowise.jsonl's fourth line is its ping row's, a
supports row the fixed set no longer sends.
