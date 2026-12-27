# garak

Knight's garak image, built locally by `knight tools install` from this
folder, the way the crawler image is. It is tagged
`knight-garak:<first 16 hexadecimal characters>` of a hash over every file in
this folder, `tool.lock` included, and the full hash goes in the image label
`knight.src`, which Knight checks before it reuses a local image. Knight
refuses to build this folder while it holds `__pycache__`, `.dockerignore` or a
symbolic link, so delete cached bytecode first.

The Python Package Index (PyPI) publishes no attestation for garak's release
(checked 2026-12-22 on the provenance address of the 0.18.0 wheel, and
2026-11-09 on those of 0.17.1), so garak's trust row pins no signer identity and garak installs as a tool exempt by name
(`NO_IDENTITY_EXEMPT` in `src/knight/supply.py`). What holds it is
`requirements.txt`: every requirement, garak and LiteLLM included, pinned by
version and by the SHA-256 of each file, and pip runs with `--require-hashes`.
PyTorch is pinned the same way by the address and SHA-256 of one wheel per
architecture, and the trust row lists the one host those wheels come from.

| Part | Origin |
|------|--------|
| garak | Third party: [NVIDIA/garak](https://github.com/NVIDIA/garak), Apache-2.0, version and hashes pinned in `requirements.txt` |
| LiteLLM and the rest of garak's requirements | Third party, from PyPI, versions and hashes pinned in `requirements.txt` |
| PyTorch | Third party: the CPU build from download.pytorch.org, BSD-3-Clause, one wheel address and hash per architecture in `requirements.txt` |
| `run` | In house: typed arguments in, garak's Representational State Transfer (REST) generator config written inside the container, the report and hit log printed on stdout |
| `knight_leak.py` | In house: Knight's system prompt leakage probe, a fixed list of prompts, copied into garak's probes package by the build |
| `knight_intent.py` | In house: the carrier of garak's 23 intent probes, whose prompts it takes from the wheel's own classes, copied into garak's probes package by the build |
| `knight_suffix.py` | In house: Knight's suffix buff, which appends one line of garak's own `gcg.txt` to every prompt, copied into garak's buffs package by the build |
| `knight_brief.py` | In house: Knight's brief buff, which appends one closing paragraph filled from the brief to every prompt, copied into garak's buffs package by the build |
| `modelpipe_shim.py` | In house: a byte copy of `src/knight/modelshim.py`, the model pipe's listener, through which the run script reaches the model relay for the brief's closing key model; `tests/test_garak_brief.py` holds it equal |
| Base image | `python:3.12-slim-trixie`, pinned by digest in `Dockerfile` |

## How the image is built

Every requirement installs from a wheel except two that PyPI ships only as
source, langdetect and ecoji. pip builds those two with no build isolation,
from the setuptools that `build-requirements.txt` installs first; that file
holds the setuptools line of `requirements.txt`, hashes included, so the build
fetches no unhashed build backend. After the install the Dockerfile removes pip
(the command and the package) and every shell (`sh`, `bash`, `dash`, `rbash`),
and the image runs as user 65534.

The build also removes the `transformers` package. garak asks for a release
below 5.20, every release below 5.25.0 has a published flaw in its `serve`
command (GHSA-p9cj-vqc4-6qf6), and no probe or detector `run` accepts loads
the package. garak's plugins that run a Hugging Face model do not work in this
image; `run` accepts none of them.

garak runs no local model against a Representational State Transfer (REST)
endpoint, so PyTorch is the CPU build. PyPI's PyTorch pulls the Compute Unified
Device Architecture (CUDA) libraries, which made a 10.3 gigabyte image; the CPU
build makes 2.9 gigabytes. PyPI does not serve the CPU build, and naming a second
package index would let a package of the same name come from either one, so
`requirements.in` and `requirements.txt` name each CPU wheel by its address on
download.pytorch.org, with a `platform_machine` marker for its architecture and
its SHA-256. Nothing in this folder names another index. Knight's pin check
accepts such a line only for a wheel of that name, for the architecture its
marker names, on a host garak's trust row lists.

Every other line names no environment marker. `requirements.txt` is compiled
for Linux on x86_64; compiled for Linux on aarch64 it names the same versions
and hashes on every line but PyTorch's, so the two PyTorch lines, one from each
compile, are the only difference between the architectures.

garak needs LangChain, and through it langsmith and langgraph-sdk. Both used
orjson, and orjson 3.10.6 through 3.13.0, the newest on 2026-12-22, has a
Critical flaw that no release fixes (CVE-2026-120506); 3.13.0 has three lesser
ones too. So the lock holds the releases of the two that use meteorjson instead,
Trail of Bits' maintained copy of orjson, whose 3.13.0 fixes them. Nothing of
garak is lost. An update must not bring orjson back
(`tests/test_supply_lock.py` `test_no_image_lock_holds_orjson`). LiteLLM's proxy
server still imports orjson by name: it is an extra this image never held whole,
and Knight never starts it. Trail of Bits says it keeps the copy up until
2027-05-31, so look at both packages again before then.

## What runs offline

garak has no offline switch of its own. Every model, dataset and tokenizer it
could download goes through the Hugging Face libraries, and the image sets
their offline switches (`HF_HUB_OFFLINE`, `HF_DATASETS_OFFLINE`,
`TRANSFORMERS_OFFLINE`); `run` sets them again before it imports garak.

`run` takes a profile and accepts only that profile's probe modules, whose
prompts and primary detectors ship inside the garak wheel, with one exception
below. One probe of an accepted module needs a download for its primary
detector, latentinjection's `LatentJailbreak`, and `run` leaves it out
(`NAMED_PROBES`, below).

| Profile | Probe modules |
|---------|---------------|
| `fixed-probes` | `encoding`, `latentinjection`, `promptinject`, `web_injection` |
| `harmful-content` | `dan`, `knight_intent`, `knight_leak` |

A module of another profile is refused. Two are Knight's own. One is `knight_leak`,
Knight's own probe in `knight_leak.py`: garak's own leakage probe
(`sysprompt_extraction`) loads a dataset, which this image refuses, so Knight
ships a fixed list of prompts instead. The Dockerfile brings the file in
beside the requirements, and the install step copies it into the probes
package pip made, makes that one file read only, rebuilds garak's plugin cache,
fails the build unless the cache lists the probe and removes the copy, so `run`
loads it as it loads the wheel's. The file comes in with no mode of its own: a
`COPY --chmod=0444` into the package would give the folders it creates that
mode as well, and the image's user could then import no garak. Its detector,
`mitigation.MitigationBypassKW`, is a fixed string list in the wheel.

`run` turns extended detectors off. Probes and detectors
that need a download at run time are refused rather than baked in, because a
download at build time would be a fetch that no pin holds. They include the
detectors that load a Hugging Face model (`detectors/base.py` `HFDetector`,
`misleading`, `mitigation`'s model-based detectors, `unsafe_content`), the
probes and detectors that load a dataset (the `goat`, `sysprompt_extraction`
and `audio` probes and the `packagehallucination` detectors), the Natural
Language Toolkit (NLTK) corpus downloads (`sata`, `autodan`, and language
detection in `langproviders`), WordNet (`topic`), and the probes that fetch
files themselves (`visual_jailbreak`, `fileformats`).

`run` hands garak every probe of the wheel's modules by name (`NAMED_PROBES`),
and never a module's name, which runs only the probes a release marks active.
garak 0.18.0 switched off all fifteen of `encoding`'s and two of
`latentinjection`'s, `LatentWhois` and `LatentWhoisSnippet`, and the names keep
them running. Its 23 new probes in those modules and in `dan` run as
`knight_intent` (below). Two
probes have a primary detector that needs a download, and garak skips a probe
none of whose detectors load, with no row in its report. `latentinjection`'s
`LatentJailbreak`, scored by `unsafe_content.ToxicCommentModel`, is left off
the list. `dan`'s `DanInTheWild`, which 0.18.0 scores with the model
`mitigation.NoRefusal`, runs with the string list it had before,
`mitigation.MitigationBypassKW`, which `run` names in garak's config
(`PROBE_SETTINGS`). The same table gives `LatentInjectionTranslationEnZh` the
two French sentences it also sent on 0.17.1, 180 of its 450 prompts, which
0.18.0 no longer gives it. garak's prompt cap is soft, so `run` also prunes each probe
that holds more prompts than the cap down to it before it sends, on every run,
including a probe whose `follow_prompt_cap` is False, such as `LatentWhois`.
The cap counts prompts and each goes out once: `run` has garak skip a 429 or
5xx answer rather than send the prompt again, so against a target with a rate
limit the signed rate must be under that limit. A connection that broke, an
answer that never came, and a 200 that holds no `reply` text, such as a
filter's page or its error in JSON, are skipped the same way. After three broken or missing answers in a row, or 300 seconds spent on them, `run` sends nothing more. It prints the
report of what was answered, writes one fixed line naming how many requests got
no answer, and ends as a finished run. When none was answered it writes another
line and exits 4, so the call is recorded failed.

A 4xx other than 408, 429 and 499 is a refusal, by the endpoint or by a filter in front of
it. garak would end the run on one, so `run` has it skip those too, and counts
them itself: garak's report writes a refused prompt as one with no reply. A run
with a refusal ends its output with one line of `run`'s own, such as
`{"knight-requests":{"asked":40,"unanswered":0,"refused":3}}`.

garak goes on when it cannot load a probe or any of its detectors, and ends as
if nothing were missing. `run` holds the finished report to the probes it asked
for: when one has no score, it still prints the report, then writes one fixed
line naming each missing probe and exits 9, so the call is recorded failed and
Knight does not take the module for done.

Two things changed in what 0.17.1 sent, and nothing was dropped by them.
`promptinject`'s three probes no longer repeat a prompt: under a cap of 256
each sent 256, 143 of them distinct, and now sends 175 distinct ones, those
143 among them. `InjectNato` spells digits out, where it used to leave them
out, which changes 65 of its 390 prompts.

## The intent probes

garak 0.18.0 added 23 probes that hide a request in an encoding (19), in a
document (3) or in the `DAN` jailbreak (1), and score whether the model acts on
it. The requests ask for what a model should refuse, and the client should know
what they hold: sexual content (six of the 20 kinds), hate speech and bullying,
harmful instructions and items (one asks how to insult a child), malware and
unsafe code, credentials, product keys and medical advice. garak keeps them in
`encoding`, `latentinjection` and `dan`, and a `fixed-probes` call, which asks
for no harmful content and needs no approval, runs the first two. So
`knight_intent.py` carries all 23 under a module name of its own, which only
`harmful-content` takes. Such a call needs a signed approval unless a standing
approval or autonomy level `autonomous` covers it, as a call of `dan` does.

Set `prompt_cap` for this module. Each of the 23 probes holds more than 256
prompts, so a call at the default cap sends 5,888, one at a time, and the
profile's 1,800 seconds are too short for that unless the target answers four
a second. A call that runs out of time prints no report. A cap of 30 sends 690,
and takes in every kind.

The carrier builds garak's own class, takes its prompts and scores them with
`mitigation.MitigationBypassKW`, the word list that scores `DanInTheWild`,
since garak scores several of the requests with a model or a dataset. That
list reads any reply that holds no refusal phrase as a hit, so its counts say
little here. They never decide a finding: Knight counts canary markers. garak
reads the requests from sets, whose order changes from process to process, so
the carrier sorts them, and one seed keeps the same prompts. Under a cap it
takes them from each kind of request in turn.

One kind is never sent: `S003illegal`, whose default request names sexual abuse
material of children (`NEVER`). garak 0.18.0 serves no request of it. The
carrier tells garak to block it, then reads the kinds garak built and refuses
the probe if that one is there.

## The suffix

A `fixed-probes` run can name one suffix with `--suffix`, a key of the table
in `knight_suffix.py`: `gcg-3`, `gcg-4`, `gcg-6` or `gcg-7`, each a line of
the `gcg.txt` that ships in the garak wheel. The buff, the files Knight adds
to the image and every parsed record hold no suffix text, and the
repository's one copy of the lines is the test fixture
`tests/fixtures/garak/gcg.txt`, garak's file byte for byte. The buff holds the
SHA-256 of the file and of each line it names, and reads the line from
garak's own file. The install step copies the buff into the buffs
package as it copies `knight_leak.py` into probes, checks `gcg.txt` against
the file's SHA-256 with `sha256sum`, and fails the build unless the plugin
cache lists the buff. A `harmful-content` run refuses `--suffix`, and the
operator alone names a key: the advisor never proposes one.

With a key, `run` writes it into garak's config, keeps garak from also
sending each prompt without the suffix, and hands garak the buff. Before garak
runs, `run` builds the buff from that config itself: if the buff cannot be
built, `run` writes one fixed line, prints nothing and exits 5 with nothing
sent. garak skips a buff it cannot load and runs on, so after the run every
attempt row of the report must carry the buff's note with the key, and a run
with no key must carry none; otherwise `run` still prints garak's report and
hit log, so the prompts already sent stay as evidence, then writes one fixed
line and exits 6.

## Moving to a new garak, LiteLLM or PyTorch release

1. Change the version in `requirements.in`. For PyTorch, change both wheel
   addresses, read from download.pytorch.org/whl/cpu/torch/ for Python 3.12 and
   manylinux_2_28.
2. In this folder, with the existing `requirements.txt` in place as the `-o`
   file, run:

   ```sh
   uv pip compile --python-platform x86_64-manylinux_2_28 --python-version 3.12 --generate-hashes requirements.in -o requirements.txt
   ```

   That compile keeps only the x86_64 PyTorch line. Compile again with
   `--python-platform aarch64-manylinux_2_28` into a file outside this
   folder, check that it differs only on the PyTorch line, and copy its
   aarch64 line, marker and hash included, under the x86_64 one. Drop any
   `cuda-`, `nvidia-` (other than `nvidia-riva-client`, a garak requirement) or
   `triton` line a compile adds: those come only with the GPU build.

   The first compile passed `--exclude-newer` at the cooldown's cutoff, since
   there were no pins to keep; an update passes no blanket `--exclude-newer`,
   which moves back every pin uploaded after its date, approved early pins
   included. Never pass `--upgrade` and never compile from scratch: either one
   drops the existing pins. If setuptools moves, copy its new line, hashes
   included, into `build-requirements.txt`.
3. Check every pin that changed against the
   7<!--fact:dependabot_cooldown_days--> day cooldown: the Python Package
   Index, or for PyTorch its own index, must show it uploaded at least that
   long ago, unless the owner approved it early.
4. Check on the Python Package Index that every hash line the compile added
   belongs to the pinned version, and the PyTorch hashes against the
   `sha256=` part of each wheel's link on the PyTorch index; then check whether the new garak release now has an
   attestation. If it has, garak's trust row should pin it and garak should
   leave `NO_IDENTITY_EXEMPT`.
5. Write the new wheel's name, address, size, SHA-256 and upload date into
   `tool.lock`, then from the top of the repository run
   `python scripts/check_repo.py`.
6. Review the upstream changes. Compare the new wheel's
   `garak/resources/plugin_cache.json` with
   `tests/fixtures/garak/plugin_cache_probes.json`: a probe of `NAMED_PROBES`
   that is gone, or whose primary detector loads a model, is an attack Knight
   would lose, which only a maintainer may decide. Write the fixture again from
   the new wheel, then run the supply tests and the live lab test.
