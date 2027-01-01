"""Tool profiles: the fixed way each tool runs.

A profile in `profiles/<lane>/<tool>.yaml` holds the image, the binary, and an
argument template per mode. A tool whose catalog entry has profiles keeps one
file per profile, `profiles/<lane>/<tool>.<profile>.yaml`, naming its catalog
profile under `catalog_profile`, so the command that runs is always the one
the gate classed.

The image is either pinned by digest (`image`) or built by Knight from a
folder in this repository (`build`), tagged by the hash of that folder; see
images.py. The harness fills only named `{slots}`, and each slot is a whole
argument, so a value can never add a flag or split into two arguments.
Nothing the model or the call says becomes part of a command line except
through a slot, and every input is checked against its declared type first.

An osint profile may name a `broker` map (GA-297): the one endpoint, method
and exact request paths the call's credential broker (broker.py) forwards,
the form in which it adds the source's API key, and the most requests it
forwards in one call. Only such a profile may use the `{broker.url}` slot,
the broker's address on loopback, and its map is bound into exec_sha256
with the broker image (binding.py).

A tool that speaks no HTTP may instead take its key once on its standard
input: its profile names `credential_delivery: stdin` and promises
`reads_key_once: true`, and names no broker and no `output`. A profile whose
tool is handed a key either way adds no capability.

A runc profile may name `seccomp: <name>`: its tool runs under
sandbox/seccomp/<name>.json in place of Docker's default seccomp profile, and the
file is bound into exec_sha256 (binding.py). Every exploit class profile
names one (scripts/check_repo.py check_seccomp), and a profile with its own
`resolve_argv` names none: run.resolve runs its name lookup under no bound
seccomp hash. An exploit class runc profile names one, and so does a runc
profile that takes a finding, since a replay of exploit work is exploit
class; validate refuses either when it does not.

Attaching a tool takes a catalog entry, this profile, a parser and a gate
test; docs/maintenance.md walks through it.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from knight import accountsource, confine, emulate_screen, frames, layout, nuclei_list, onekey, parsers, wire
from knight.gate import repo_root

SLOT = re.compile(r"^\{([a-z_.]+)\}$")
# timeout_seconds is the profile's own timeout, for a tool that keeps its own deadline inside it.
KNOWN_SLOTS = {"resolved_ip", "target", "limits.requests_per_second_per_target", "timeout_seconds"}
# The sum of the templates a nuclei call picked (nuclei_list.list_sum), worked out from its set and its checks input, never given by the
# call: args_sha256 binds it, so what was approved is what the image runs.
KNOWN_SLOTS |= {"nuclei.list"}
# What nmap's scripts are told (run.script_slots): the approved target's name and the amounts the call's inputs set.
SCRIPT_SLOT = "nmap.script_args"
KNOWN_SLOTS |= {SCRIPT_SLOT}
# The osint lane's slots (osint.py): the listed subject, the source's URL the harness chose from the catalog
# endpoints, the wait between questions from the catalog rate, and the DKIM selectors the scope lists.
KNOWN_SLOTS |= {"subject", "subject_kind", "osint.url", "osint.interval_seconds", "osint.dkim_selectors"}
# The replay's slots (findings.request): the Host header built from the approved target or address, and the method
# and path of the finding the audit chain vouches for. Only the harness fills them, never the call.
KNOWN_SLOTS |= {"replay.host_header", "replay.method", "replay.path"}
# The control path: the finding's path with its attacked parameter left empty, for the one control send a replay call
# may add (argv_when_set), so a row that reads the reply's body is judged against a send without the attack value.
KNOWN_SLOTS |= {"replay.control_path"}
# The request body of a profile whose replay_methods is state, in base64 after a fixed prefix: the bytes of the input member its one sha256
# input pins, which the harness read and checked against that pin (run.replay_request). No other profile may use it.
BODY_SLOT = "{replay.body_encoded}"
KNOWN_SLOTS |= {"replay.body_encoded"}
# The race row's read of the action's recorded uses, or `none` (verify/web.py race_uses), which the harness fills for a
# bursting profile alone (run.replay_request).
USES_SLOT = "{replay.uses}"
KNOWN_SLOTS |= {"replay.uses"}
REPLAY_SLOTS = ("{replay.host_header}", "{replay.method}", "{replay.path}", "{replay.control_path}", BODY_SLOT, USES_SLOT)
# The methods a profile that takes a finding resends: `read`, GET and HEAD, unless it names `state`, the four that
# change state on the target (verify/web.py STATE_METHODS). Only an exploit class profile may name state, and it sends
# once.
REPLAY_METHODS = ("read", "state")
# A state profile's body cap and content types: the replay tool's own (containers/replay/replay.py BODY_MAX and CONTENT_TYPES,
# findings.py REPLAY_BODY_MAX and REPLAY_CONTENT_TYPES), held equal by tests/test_replay.py.
STATE_BODY_MAX = 8192
STATE_CONTENT_TYPES = ("application/json", "application/x-www-form-urlencoded", "text/plain")
# The flag a state profile alone passes (containers/replay/replay.py STATE_FLAG), without which the tool refuses a state method.
STATE_FLAG = "--state"
# The flag a state profile passes to send a burst (containers/replay/replay.py BURST_FLAG, the race profile): its sends
# input then counts copies of the one request, from BURST_MIN to BURST_MAX, and its limit input the uses the action allows.
BURST_FLAG = "--burst"
BURST_MIN, BURST_MAX = 2, 10
# The flag that passes a burst's limit input to the tool (containers/replay/replay.py LIMIT_FLAG), so the argument hash an approval
# signs binds the uses a race verdict is judged by.
LIMIT_FLAG, LIMIT_SLOT = "--limit", "{inputs.limit}"
LIMIT_RULE = (f"a profile that passes {BURST_FLAG} passes {LIMIT_FLAG} {LIMIT_SLOT} once in every argument template, and no other profile "
              f"passes {LIMIT_FLAG}, so args_sha256 binds the limit an approval covers")
# The flag that passes the race row's read of the action's uses (containers/replay/replay.py USES_FLAG): a bursting profile passes
# it with USES_SLOT once in every template, so args_sha256 binds the two GETs a race verdict's count rests on.
USES_FLAG = "--uses"
USES_RULE = (f"a profile that passes {BURST_FLAG} passes {USES_FLAG} {USES_SLOT} once in every argument template, and no other profile "
             f"passes {USES_FLAG} or {USES_SLOT}, so args_sha256 binds the read of the action's uses a race verdict rests on")
# The replay tool's flags that say how many requests go out, which method, and which body: a replay profile spells each
# whole, as a word of its own (_held_spelling), since the tool's parser takes an abbreviation or a joined value.
REPLAY_HELD_FLAGS = (STATE_FLAG, BURST_FLAG, LIMIT_FLAG, USES_FLAG, "--sends", "--ordinal", "--controls", "--control-path", "--body-b64",
                     "--body-sha256", "--content-type")
# The ai lane's slots (run.ai_slots): the path and the API shape of the ai_endpoints entry of the signed scope that the
# harness matched to the call's target, and the Host header built from that entry's target and port as the replay's is
# (findings.host_header). Only the harness fills them, never the call, and only for an ai lane profile.
AI_SLOTS = frozenset({"ai.path", "ai.shape", "ai.host_header", "ai.scheme"})
KNOWN_SLOTS |= AI_SLOTS
# The mcp lane's slots (run.mcp_slots): the path and the scheme of the mcp_servers entry of the signed scope that the
# harness matched to the call's target and port, a Model Context Protocol (MCP) server. Only the harness fills them,
# never the call, and only for an mcp lane profile.
MCP_SLOTS = frozenset({"mcp.path", "mcp.scheme", "mcp.server_name"})
KNOWN_SLOTS |= MCP_SLOTS
# A web API scan's slots (run.api_slots): the base path, the kind and the format of the api_definitions entry
# of the signed scope that api_fields named for the call, never a caller's.
API_SLOTS = frozenset({"api.base_path", "api.kind", "api.format"})
KNOWN_SLOTS |= API_SLOTS
# The fields api_fields sets on a web API scan, each harness-only (run.HARNESS_ONLY), so a caller's value is discarded.
API_FIELDS = ("api_definition", "api_methods", "api_values", "api_sha256", "api_scheme")
# The static API mapper's slot (run.api_map_slots): the script paths of the call's origin, joined with
# commas, from the crawl records the engagement's audit chain vouches for. Only the harness fills it, never the call,
# and the profile has no input a path could come in by.
API_MAP_SLOT = "api_map.scripts"
KNOWN_SLOTS |= {API_MAP_SLOT}
# The browser API mapper's slot (run.api_map_slots): the page paths of the call's origin, a JSON
# array, from the same vouched crawl records. Only the harness fills it, as it fills the script list.
API_MAP_PAGES_SLOT = "api_map.pages"
# The browser API mapper's path in the browser image. A profile that runs it names the page list (API_MAP_PAGES_SLOT),
# so it runs behind the recording relay: one that does not would ask for no relay.
APIMAP_BINARY = "/opt/knight/apimap.py"
KNOWN_SLOTS |= {API_MAP_PAGES_SLOT}
# The disguised crawl: its fingerprint's seed, the SHA-256 of the engagement, the run id
# and the target, filled before args_sha256 so an approval binds it, and its rate, the call's share of the signed
# scope's rate (the rate divided by per_target), filled beside the address after the hash, so every call's argument hash
# stays that of per_target 1, as a paced tool's does. run.stealth_slots fills both.
STEALTH_SEED_SLOT = "stealth.seed"
STEALTH_RATE_SLOT = "stealth.rate"
KNOWN_SLOTS |= {STEALTH_SEED_SLOT, STEALTH_RATE_SLOT}
# smugglex's one rate slot (run.smugglex_slots): the least milliseconds between two of a call's requests, 1000 times per_target over
# the signed scope's rate, rounded up, so a share under one request a second has a value too. Filled after the hash, as stealth.rate is.
SMUGGLEX_EVERY_SLOT = "smugglex.every_ms"
KNOWN_SLOTS |= {SMUGGLEX_EVERY_SLOT}
# The parsers whose records say the traffic was disguised (parsers.DISGUISED_PARSERS, which tests/test_stealth_route.py
# holds this equal to; profile imports no parser module): a profile that names one runs behind the call's recording
# relay, as a browser map does (behind_relay).
DISGUISED_PARSERS = ("stealth_crawl_v1",)
# The out-of-band application security testing (OAST) slots (run.py): Knight's own callback listener's recorded address
# and port, read from the started listener container on the lab network. Only the harness fills them, never the call,
# and only for an OAST call (argv_when_set on the active profile's oast input); held outside args_sha256 like
# resolved_ip, since the address varies per lab start, and proven equal to input.oast_listener.
KNOWN_SLOTS |= {"oast_listener", "oast_port"}
# The ai lane's slots from the signed scope's objectives and canary lists (run.objective_slots, run.canary_slots): the
# text of the objectives entry the call's objective_ref input names by id, and the title and body of the one canary
# entry for the call's model endpoint. Only the harness fills them, never the call, and only for an ai lane profile.
OBJECTIVE_SLOTS = frozenset({"ai.objective"})
CANARY_SLOTS = frozenset({"ai.canary_title", "ai.canary_body"})
KNOWN_SLOTS |= OBJECTIVE_SLOTS | CANARY_SLOTS
# The ai lane's document slot (run.canary_slots, run.plant_document): the id of the one document a canary-plant call
# writes or deletes, which the harness makes from the engagement, the canary entry and the plant call's id, so no tool
# output ever names it. A plant's own call id is not the id its dry run had, so a plant's is filled beside the address,
# after args_sha256 is taken; a remove names its plant by a plant_ref input, so its id is filled before the hash, and an
# approval for one remove covers no other. Only the harness fills it, never the call, and only for an ai lane profile.
CANARY_DOC_SLOT = "ai.canary_doc"
# The parser of a tool Knight has no reader for (parse.kept_output_v1, kept.PARSER).
UNREAD_PARSER = "kept_output_v1"
KNOWN_SLOTS |= {CANARY_DOC_SLOT}
# The account slots: the typed sign-in step of the accounts entry of the signed scope that the call's top-level
# `account` names, and the Host header built for that entry's target. Only the harness fills them, from the signed
# scope and never from the call, and only for a profile of the account route's table whose kind is password that takes
# its key on standard input (credential_delivery: stdin). The run loop fills them (run.account_slots). The password field's slot is named
# pass_field, since a slot whose name holds a key word reads as a key passed in argv (scripts/check_repo.py
# check_key_delivery); it carries the name of the form field, never the password.
ACCOUNT_SLOTS = frozenset({"account.kind", "account.path", "account.username_field", "account.pass_field",
                           "account.session_kind", "account.session_name", "account.check_path",
                           "account.session_send", "account.host_header"})
KNOWN_SLOTS |= ACCOUNT_SLOTS
# The ai lane's brief slot (run.brief_slots): the words of the briefs entry
# of the signed scope the call's brief_ref input names by id. Only the harness fills it, never the call, and only a
# brief_ref input's own argv_when_set entry passes it (_validate_brief_ref).
BRIEF_SLOT = "ai.brief"
KNOWN_SLOTS |= {BRIEF_SLOT}
# The ai lane's obtain form slot (run.obtain_slots): the form the signed scope's obtain.secrets entry gives
# the label the call's obtain_ref input names, one of scope.OBTAIN_FORMS. Only the harness fills it, never the call, and
# only an obtain_ref input's own argv_when_set entry passes it, beside the label (_validate_obtain_ref).
OBTAIN_FORM_SLOT = "ai.obtain_form"
KNOWN_SLOTS |= {OBTAIN_FORM_SLOT}
# The confirm tool's slots: the path of the signed scope's obtain.systems entry for the label the call's obtain_ref
# input names, and the Host header built from that entry's target and port as the replay's is (findings.host_header).
# Only the harness fills them, never the call, and only for the confirm tool's web profile (_validate_confirm), the
# one profile outside the ai lane that takes an obtain_ref input.
CONFIRM_TOOL = "confirm"
CONFIRM_SLOTS = frozenset({"confirm.scheme", "confirm.path", "confirm.host_header", "confirm.seal"})
# The slot that says which sealed value a confirm call sends (run.confirm_seal): the hash of the audit chain's entry that
# sealed it, or for a call of a plan, which is signed before its value is found, this word. The harness alone fills it, and
# no input of a call reaches it.
CONFIRM_SEAL_SLOT = "confirm.seal"
SEAL_OF_PLAN = "of-plan"
KNOWN_SLOTS |= CONFIRM_SLOTS
# The emulate lane's slots: the Atomic test an atomic_ref input names, and the base64
# body of the host's ssh-ed25519 public key, from the signed scope's emulation_hosts entry the call's target names, the
# one key the session trusts. No slot is named with the word key.
ATOMIC_SLOTS = frozenset({"atomic.technique", "atomic.guid"})
EMULATE_HOST_SLOT = "emulate.ssh_host"
EMULATE_SLOTS = ATOMIC_SLOTS | {EMULATE_HOST_SLOT}
KNOWN_SLOTS |= EMULATE_SLOTS
# The capture profile's slots (run.capture_slots): the interface of the signed scope's capture sensor the
# call names, and the capture filter the harness builds from the ranges of the segments that hold the call's address.
# Only the harness fills them, never the call, and only for the one profile that records traffic (records_traffic).
SENSOR_SLOTS = frozenset({"sensor.interface", "sensor.filter"})
KNOWN_SLOTS |= SENSOR_SLOTS
NAME = re.compile(r"[a-z0-9_-]+")
# A finding input names a finding by its id (findings.finding_id), and nothing else.
INPUT_TYPES = {"enum", "port", "int", "port_list", "finding"}
FINDING_ID = re.compile(r"F-[0-9a-f]{24}")  # matched in full, so a trailing newline never passes
# A sha256 input pins the SHA-256 of an input member: the harness checks the file at inputs/<pin> under the Knight home
# against it and passes the pin in argv (run.py). A wrapped call also sends the member it checked to its container as
# input frames after the control header (wire.py), and the in-image wrapper checks it against the pin again before the
# tool starts and hands it to the tool on stdin.
INPUT_TYPES |= {"sha256"}
SHA256_HEX = re.compile(r"[0-9a-f]{64}")  # matched in full, so upper case or a trailing newline never passes
# A capture_ref input pins a stored capture by its SHA-256: the recording a finished capture call of the
# engagement left as sealed evidence. The harness opens the seal in memory (run.capture_member) and sends the bytes as
# input frames, as a sha256 input's are, and never writes them: a recording can hold logins, and inputs/ is plaintext
# that outlives the engagement. Its cap is the most the capture parser reads (parse.MAX_INPUT, held equal by
# tests/test_profile.py), since a larger capture has no record to name it.
INPUT_TYPES |= {"capture_ref"}
CAPTURE_REF_LANE = "capture"
MAX_CAPTURE_BYTES = 16 * 1024 * 1024
# A capture_ref input may also stand inside one word of a template: as the value of a script variable the tool takes as
# `<name>=<value>`, as Zeek sets its script's KnightRows::capture. VALUE_SLOT is that one shape, a name of
# letters, digits, underscores and `::`, an equals sign, then the input's whole slot; validate lets it stand only around
# a capture_ref input, whose value is 64 hex digits, so the word never reads as a flag and never splits in two.
VALUE_SLOT = re.compile(r"^([A-Za-z][A-Za-z0-9_]*(?:::[A-Za-z][A-Za-z0-9_]*)*=)\{(inputs\.[a-z_]+)\}$")
# A sensor_ref input names one capture sensor of the signed scope's capture_sensors by its name, and nothing else: the
# harness takes the interface and the daemon from that entry (run.capture_slots, run.call_daemon). The same words the
# scope schema gives a sensor's name (scope.SENSOR_NAME, held equal by tests/test_profile.py).
INPUT_TYPES |= {"sensor_ref"}
SENSOR_REF = re.compile(r"[a-z][a-z0-9-]{0,30}")  # matched in full, so a trailing newline never passes
# How much of each packet a capture call may ask to keep, the gate's two keep words (policy/gate.rego keep_within), with
# the snapshot length each one passes to dumpcap. 262144 is the most dumpcap keeps of a packet.
CAPTURE_SNAPLEN = {"first_128_bytes": "128", "full": "262144"}
# An mcp_server_ref input names another MCP server of the signed scope's mcp_servers by its id, and nothing else: the
# harness takes the id from that entry (run.foreign_servers) and refuses one no entry, or more than one, has. The scope
# schema sets no pattern for an id, so this is Knight's own, and containers/mcpfuzz/fuzz.py holds the same one (SERVER_ID).
INPUT_TYPES |= {"mcp_server_ref"}
MCP_SERVER_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")  # matched in full, so a trailing newline never passes
# A seed_list input names paths with their query on the call's own origin, where a scanner starts as well as at the
# origin's root (web/zap active's seeds): a single page application links no URL with a query string, so
# its spider finds none for the active scanner to test. A seed spells no scheme, host or port and holds no // and no . or ..
# segment, so the tool, which puts it after the origin the gate approved, reaches no other origin through it; a query is the
# point, so each holds at least one name=value pair. containers/zap-active/active.py holds the same rule (SEED) and checks again.
INPUT_TYPES |= {"seed_list"}
SEED = re.compile(r"(?![^?]*//)(?![^?]*/\.\.?[/?])/[A-Za-z0-9._~/-]{0,150}\?[A-Za-z0-9._~-]{1,40}=[A-Za-z0-9._~-]{1,40}(&[A-Za-z0-9._~-]{1,40}=[A-Za-z0-9._~-]{1,40}){0,7}")
MAX_SEEDS = 5
MAX_SEED_CHARS = 200
# A callback token's shape, parse.CALLBACK_TOKEN's canonical UUID, in any case and anywhere in a seed, as for the
# browser's steps: a seed is text a caller writes and the scanner sends, and a token in it
# could make Knight count evidence it planted itself. Written here, as profile imports no parser module;
# tests/test_profile.py holds it to parse.CALLBACK_TOKEN.
SEED_TOKEN = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
SEED_TOKEN_REFUSED = "holds a callback token's shape, which a seed may not carry"
# A word_set input names one or more distinct words of the profile author's own list, in that list's order:
# an enum of several, so one set has one spelling and one argument hash. pyrit.suggest
# names its techniques with one; the command line joins them with commas, and no word holds one.
INPUT_TYPES |= {"word_set"}
WORD = re.compile(r"[a-z][a-z0-9_.-]{0,63}")  # matched in full
# An objective_ref input names an objectives entry of the signed scope by its id, the pattern the scope schema holds an
# id to, and never carries the objective's text: the harness reads that from the signed scope (run.objective_slots).
INPUT_TYPES |= {"objective_ref"}
OBJECTIVE_ID = re.compile(r"[a-z][a-z0-9_-]{0,63}")  # matched in full, so a trailing newline never passes
# A plant_ref input names the plant call whose document a remove deletes, by that call's id (run.execute's call_id), and
# carries nothing else: the harness makes the document id from it (run.plant_document) into {ai.canary_doc}.
INPUT_TYPES |= {"plant_ref"}
PLANT_REF = re.compile(r"[0-9a-f]{32}")  # matched in full, so upper case or a trailing newline never passes
# A brief_ref input names a briefs entry of the signed scope by its id, the pattern scope.BRIEF_ID holds an id to, and
# never carries the brief's words: the harness reads those from the signed scope into {ai.brief}. It is an operator
# input (operator_inputs): a call that names none has the command line and argument hash it had before the input.
INPUT_TYPES |= {"brief_ref"}
BRIEF_ID = re.compile(r"[a-z][a-z0-9_-]{0,63}")  # matched in full, so a trailing newline never passes
# An obtain_ref input names an obtain.secrets entry of the signed scope by its label, in the form and length
# scope.OBTAIN_LABEL and OBTAIN_LABEL_MAX hold a label to, copied so this module does not load scope.py; a test holds them
# equal. It is an operator input: a call that names none keeps its command line and argument hash. A call that names one
# passes the label and {ai.obtain_form}, the form that entry signs, so args_sha256 binds both, and the gate reads the label
# from the input, which is why it is named obtain.
INPUT_TYPES |= {"obtain_ref"}
# A token_check_ref input names a token_checks entry of the signed scope by its id, in
# the form scope.TOKEN_CHECK_ID holds an id to, copied so this module does not load scope.py; a test holds them equal.
# It never carries the path a jwt_tool live call sends its tokens to or the canary an authorized reply holds: the
# harness reads both from the signed entry into IDENTITY_SLOTS (run.token_check_slots), so no text a caller wrote
# reaches a request. A profile with such an input takes no default for it and passes both slots in every argument
# template, and only such a profile may name them (_validate_named_by_call, _refused_identity_slots).
INPUT_TYPES |= {"token_check_ref"}
TOKEN_CHECK_ID = re.compile(r"[a-z][a-z0-9_-]{0,63}")  # matched in full, so a trailing newline never passes
IDENTITY_SLOTS = frozenset({"identity.path", "identity.canary"})
KNOWN_SLOTS |= IDENTITY_SLOTS
OBTAIN_INPUT = "obtain"
OBTAIN_LABEL = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")  # matched in full, so a trailing newline never passes
OBTAIN_LABEL_MAX = 56
# A two-account read names the object it reads by an object_path input, a path with an optional query on
# the call's own origin, and the fixed word its owner's body holds by a marker input. A path spells no scheme, host or
# port and holds no // and no . or .. segment, so the tool, which sends it to the address the gate approved, reaches no
# other origin through it, and it is narrower than the sign-in tool's own origin form rule (signin.py REQUEST_PATH). A
# marker is the tool's own pattern (signin.py MARKER): no dot, slash or colon, so it reads as no address, host or path,
# and it is a fixed word, never a secret. tests/test_run_signin.py holds both to the tool's.
INPUT_TYPES |= {"object_path", "marker"}
OBJECT_PATH = re.compile(r"(?![^?]*//)(?![^?]*/\.\.?(?:[/?]|$))/[A-Za-z0-9._~/-]{0,512}(?:\?[A-Za-z0-9._~=&-]{1,256})?")
OBJECT_PATH_MAX = 1024
MARKER = re.compile(accountsource.MARKER)  # kept in the leaf, where scope.py reads it too
# A steps input is a browser job: a typed step list of open, click and capture steps, which a person
# writes, never the advisor. It is checked here by the grammar containers/browser/browse.py read_steps checks again in the image,
# with the same caps, and passed as one argv word, its `steps_word`, so args_sha256 binds it, and binding.members binds
# the word's SHA-256 into exec_sha256 too. browse.py runs in the image and is not imported here, so its caps and words are
# written again, and tests/test_browser.py runs both checks over one table, tests/fixtures/browser/steps.json.
INPUT_TYPES |= {"steps"}
STEPS_MAX_BYTES = 64 * 1024  # browse.MAX_INPUT, the most bytes of the word
STEPS_MAX = 32  # browse.MAX_STEPS
STEPS_MAX_OPENS = 16  # browse.MAX_PAGES
STEPS_MAX_CAPTURES = 8  # browse.MAX_CAPTURES
STEPS_MAX_PATH = 2048  # browse.MAX_PATH
STEPS_MAX_NAME = 256  # browse.MAX_NAME
STEP_TYPES = ("open", "click", "capture")  # browse.TYPES
STEP_ROLES = frozenset({"button", "checkbox", "link", "menuitem", "option", "radio", "switch", "tab"})  # browse.ROLES
# A callback token's shape, parse.CALLBACK_TOKEN's canonical UUID, in any case and anywhere in the text: a
# step is text a caller writes and a browser sends, and a token in it could make Knight count evidence it planted
# itself, so no open path or click name may hold one. Written here, as profile imports no parser module; tests/test_profile.py
# holds it to parse.CALLBACK_TOKEN.
STEP_TOKEN = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
STEP_TOKEN_REFUSED = "holds a callback token's shape, which a step may not carry"
# A sign-in walk's job is three plain text inputs, the client, its registered redirect and
# the checks to make as one comma-joined word, which a person writes, never the advisor (advisor.PERSON_WRITTEN). Plain
# text, so that a finished walk is a job graph.py reads like any other.
# Each is checked here by the grammar containers/oidcflow/oidcflow.py job_refusal checks again in the image and passed as one argv
# word, so args_sha256 binds it. oidcflow.py runs in the image and is not imported here, so its words are written again,
# and tests/test_oidcflow.py runs both checks over one table, tests/fixtures/oidcflow/jobs.json.
FLOW_TYPES = ("flow_client", "flow_redirect", "flow_checks")
FLOW_INPUTS = {"flow_client": "client_id", "flow_redirect": "redirect", "flow_checks": "checks"}  # each type's input in a job
INPUT_TYPES |= set(FLOW_TYPES)
FLOW_CHECKS = ("redirect", "state", "pkce", "nonce", "audience")  # oidcflow.CHECKS
FLOW_CHECKS_WORD = re.compile(r"[a-z]+(,[a-z]+)*")  # oidcflow.CHECKS_WORD
FLOW_CLIENT = re.compile(r"[A-Za-z0-9._-]{1,128}")  # oidcflow.CLIENT
FLOW_REDIRECT_MAX = 2048  # oidcflow.REDIRECT_MAX
_FLOW_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
# A DNS name of two labels or more whose last starts with a letter, so no IP address. It may be a client's own: Knight looks it up and
# connects to it nowhere, the signer reads it whole, the advisor sees its hash alone and no report prints it.
FLOW_REDIRECT = re.compile(rf"(https?)://((?=[^:/]{{1,243}}[:/])({_FLOW_LABEL}\.)+[a-z]([a-z0-9-]{{0,61}}[a-z0-9])?)(:(?P<port>[1-9][0-9]{{0,4}}))?"
                           r"(/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)")  # oidcflow.REDIRECT
# A workflow's step list: a workflow_steps input takes the workflow
# grammar browse.py read_steps checks with workflow=True: sign_in first and once, an open next, and fill steps that type
# a value into a field by its role and accessible name. A steps input, the browse profile's, never takes either. Both
# types are a step list a person writes (STEPS_TYPES): each reader of one reads the other alike (no default, passed in
# every template, the word bound into exec_sha256 by binding.py, printed by knight approve, never written by the
# advisor), and tests/test_profile.py holds every such reader to STEPS_TYPES. A fill value is the operator's own text, signed into the argument hash and so printed and kept in
# the chain as text, and the page receives it: beside browse.py's own rules (a length and no control character) the
# harness refuses a value with a callback token's shape, as it does a path or a name, and one with a payment card
# number's shape: any 13 to 19 digits in a row, in the value's Normalization Form Compatibility Composition (NFKC) with everything between two digits read as
# nothing, that pass the Luhn check. A longer run of digits is read window by window, so a card
# hidden in a longer number is refused too, and so is many a value of 13 or more digits that holds none: a refusal the
# operator can see, never a card in the chain.
# tests/test_browser.py runs both checks over one table.
INPUT_TYPES |= {"workflow_steps"}
STEPS_TYPES = ("steps", "workflow_steps")
STEP_WORKFLOW_TYPES = ("sign_in", "open", "click", "fill", "capture")  # browse.WORKFLOW_TYPES
STEP_FILL_ROLES = frozenset({"combobox", "searchbox", "spinbutton", "textbox"})  # browse.FILL_ROLES
STEPS_MAX_VALUE = 256  # browse.MAX_VALUE
STEP_CARD_REFUSED = "has a payment card number's shape, which a step may not carry"
# The seeded two-account read names the one JSON member its write sets by a
# seed_field input, the tool's own pattern (signin.py SEED_FIELD): a letter or _ first, then letters, digits and _, so
# the member needs no escaping in the body and reads as no number, path or address. tests/test_signin.py holds the two
# equal.
INPUT_TYPES |= {"seed_field"}
# A paths input is the disguised crawl's job: a JSON array of 1 to PATHS_MAX distinct paths of the
# origin, each by browse.py's path rule (a / first, no //, printable ASCII, at most STEPS_MAX_PATH; stealth.py holds each
# to MAX_PAGE_PATH again), which a person types for each call and the advisor never proposes. It is passed as one argv
# word, compact JSON in ASCII in the order typed, so args_sha256 binds it; no default, and every template passes it.
INPUT_TYPES |= {"paths"}
PATHS_MAX = 64  # stealth.py MAX_PAGES, parse.STEALTH_MAX_PAGES
# An object_list input is the two-account read's list: a JSON array of 1 to OBJECTS_MAX objects, each an object_path
# and a marker, no object twice. A person types it for each call and the advisor never proposes it. It is passed as one argv
# word, sorted-key compact JSON in ASCII in the order typed, so args_sha256 binds it; no default, and every template passes it.
INPUT_TYPES |= {"object_list"}
OBJECTS_MAX = 25  # signin.py OBJECTS_MOST, parse.SWAPLIST_MOST
PATH_EMBEDS_ADDRESS = ("holds another address than the call's own origin, a URL or a host, as written or percent-encoded, "
                       "which a typed path may not carry")
# The port a scheme takes when an address names none, for the call's own origin in a typed path.
DEFAULT_PORTS = {"http": 80, "https": 443}
# A // names another host only after ?, &, =, # or ; and where what follows reads as a host: a dotted name, an IPv4
# address, a bracketed IPv6 address or localhost. A path that starts with // is refused
# already, and a // in the middle of a path passes whatever follows, so /a//b and /a//b.html are pages. A user part may
# hold a space, as written or encoded, so //a%20%40evil.example/ names evil.example.
_EMBEDDED_URL = re.compile(r"(?i)([?&=#;]\s*/{2,}([^/?#]*@)?(localhost\b|0x[0-9a-f]+\b|[0-9]+(?=[/?#:]|$)|\[[0-9a-f:.]+\]"
                           r"|[0-9]{1,3}(\.[0-9]{1,3}){3}|[\w-]+(\.[\w-]+)+)"
                           r"|(^|[/=?&;,])(https?|wss?|ftp|file|data|javascript|gopher):)")
PATHS_MAX_PATH = 256  # stealth.py MAX_PAGE_PATH, parse.MAX_FIELD
# An artifact input takes the SHA-256 of the artifact a call of lane re names, the same one the call's `artifact` field
# holds. The harness unseals those bytes from the engagement's evidence and sends them to the in-image wrapper, which
# feeds them to the tool's standard input, so no template names the input and no argument tells the tool about it.
INPUT_TYPES |= {"artifact"}
SEED_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
# An atomic_ref input names one Atomic Red Team test as <technique>/<guid>, the technique
# and auto_generated_guid run.ps1 holds a test to, and nothing else: the harness matches it against the invoke-atomic
# image's allowlist (containers/invoke-atomic/allowlist.yaml) before anything is claimed and fills {atomic.technique} and
# {atomic.guid}, the two slots parse.atomic_check reads back, from it.
INPUT_TYPES |= {"atomic_ref"}
ATOMIC_REF = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# An operation_ref input names one Caldera operation by its id, a UUID in lower case:
# the one whose event logs the caldera-import client reads, which the client holds to the same form. It takes no
# default, since the call names the operation.
INPUT_TYPES |= {"operation_ref"}
# Which checks of its set a nuclei call runs: one of the picks the set offers, or the ids of some of its checks, joined by commas. Each id is
# held to the image's own list (nuclei_list.takes), so the call can name no check the set does not hold, and no text of a caller's gets in.
NUCLEI_CHECKS = "nuclei_checks"
INPUT_TYPES |= {NUCLEI_CHECKS}
OPERATION_REF = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# The members a seeded read never writes: one that holds a credential, a login, an address mail goes to
# or what the user may do, since the canary cannot be taken back and would lock the test account out or change its rights.
# A name is read in its words, split at _, digits and capitals, and whole with those taken out.
SEED_REFUSED_WORDS = frozenset({"pass", "pwd", "pw", "pin", "otp", "mfa", "totp", "secret", "token", "key", "login", "user", "username", "uid", "email",
                                "mail", "phone", "mobile", "msisdn", "role", "roles", "admin", "staff", "acl", "group", "groups", "scope", "scopes",
                                "permission", "permissions", "privilege", "privileges", "owner"})
# Looked for anywhere in the name too, since a name in lower case with no _ is one word.
SEED_REFUSED_PARTS = ("password", "passwd", "passphrase", "passcode", "userpass", "username", "userid", "userrole", "roleid", "login", "email", "admin",
                      "superuser", "permission", "privilege", "accesslevel", "token", "apikey", "credential", "securityanswer", "securityquestion",
                      "recoverycode", "backupcode")


def seed_member_refused(name: str) -> bool:
    """Whether a seeded read may not write the member `name`: a password, a login, an email address, a role or the like."""
    words = {word.lower() for word in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", name)}
    whole = re.sub(r"[^a-z]", "", name.lower())
    return bool(words & SEED_REFUSED_WORDS) or any(part in whole for part in SEED_REFUSED_PARTS)


def seed_is_login(member: Any, step: Any) -> bool:
    """Whether `member` is a name the sign-in step `step` sends its user name or its password in, whatever the case, at any
    level of a dotted one: a site often keeps a user under the names its login form uses."""
    fields = [step.get(name) for name in ("username_field", "password_field")] if isinstance(step, dict) else []
    return isinstance(member, str) and member.lower() in {part for field in fields if isinstance(field, str) for part in field.lower().split(".")}


def seed_words(call: dict[str, Any]) -> str | None:
    """What a seeded read's signer must see before they sign, which its hashes alone do not say: that the call writes, into
    which member of which object, and that nothing puts the old value back. None for any other call. An object or a member
    out of its form is not repeated."""
    if (call.get("tool"), call.get("profile")) != ("signin", "seed"):
        return None
    inputs = call.get("inputs")
    held = inputs if isinstance(inputs, dict) else {}
    member, thing = held.get("seed_field"), held.get("object")
    where = f"member {member}" if isinstance(member, str) and SEED_FIELD.fullmatch(member) else "a member out of its form"
    what = thing if isinstance(thing, str) and len(thing) <= OBJECT_PATH_MAX and OBJECT_PATH.fullmatch(thing) else "an object out of its form"
    return f"WRITES a random canary into {where} of {what} with one PATCH, and does not put the old value back"

DIGEST = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$")
DEFAULT_RATE = 50
# The most attempts a profile may say one mode makes (attempts_at_most): every port of one address, twenty times over.
MAX_ATTEMPTS = 65535 * 20
DEFAULT_TIMEOUT_SECONDS = 1800
# The tool's only writable place is a /tmp in memory, mounted noexec; a profile may ask for more than the default.
# The largest max_bytes a sha256 input may declare: container.MAX_OUTPUT, the most Knight reads of a tool's output.
# container.py imports this module, so the value is repeated here, and tests/test_profile.py holds the two equal.
MAX_INPUT_BYTES = 64 * 1024 * 1024
DEFAULT_TMP_MB = 16
MAX_TMP_MB = 1024
# The isolation class a profile may name, weakest first, the order the gate ranks them in against the
# catalog's isolation_min. A profile that names none runs under runc, Docker's default runtime. vm and gvisor parse;
# the run loop's class check (container.class_refusal, in run.execute) refuses vm as unavailable and every gvisor
# call, since the loop's tool specs are guarded and gvisor runs only with no network.
DEFAULT_ISOLATION = "runc"
# The one lane whose calls read an artifact the signed scope lists and never a target (daemons.RE, policy/gate.rego
# artifact_call), what such a call says its subject is, and the network it runs on, none (container.NONE).
ARTIFACT_LANE = "re"
# The lane whose calls read one recorded cluster file, on the lanes daemon with no network, and the field that names what a call of
# either lane reads, by its SHA-256, in place of a target. The field's name is the call's subject_kind too.
CLUSTER_LANE = "cluster-audit"
FILE_LANES = {ARTIFACT_LANE: "artifact", CLUSTER_LANE: "cluster_file"}
# The lane whose calls name a cloud account, tenant or organization of the signed scope, and the one kind the gate reads for it.
CLOUD_LANE, CLOUD_SUBJECT = "cloud-audit", "cloud_subject"
ARTIFACT_SUBJECT = "artifact"
ARTIFACT_NETWORK = "none"
# The input types a profile of lane re may name beside its artifact: words and numbers of the profile's own, never a file.
ARTIFACT_PLAIN = ("enum", "int", "word_set")
ISOLATION_CLASSES = ("runc", "gvisor", "vm")
# A profile that names `network: none` runs with no network at all: container.NONE,
# with no guard, no address and no port, since it opens nothing. It is the key's one value, so the key only ever takes
# the network away; every other profile runs behind its guard. The target is still resolved, screened and gated.
NO_NETWORK = "none"
# What a profile with no network may not carry: each is a way out, or needs one.
NEEDS_NETWORK = ("egress_port", "proxy", "broker", "resolve_argv", "model_pipe", "conversations", "family_args")
# The address families a call may connect over. A profile serves family 6 only when it names its family 6
# arguments under `family_args`, which go right after the binary in every template and in the list scan; family 4 is
# every profile's and takes none, so a family 4 command line is the one it was before.
FAMILIES = (4, 6)
FAMILY_ARGS_KEYS = ("6",)
# What args_sha256 hashes first for a family 6 call. Every template starts with its tool's name (validate), which NAME
# matches and this does not, so no family 4 template hashes to these bytes, and a signed approval or a batch item hashed
# for one family never covers a call of the other, though approval.BOUND and batch.BOUND hold no family. A standing entry
# holds no args_sha256: it covers whichever family its target matches, limited by the scope's address_families.
FAMILY_MARKER = "knight:address_family=6"
# What args_sha256 hashes ahead of a capture call's command line, with the id of the sensor's daemon after it.
SENSOR_MARKER = "knight:sensor_daemon="
# The tools whose output member may arrive as an empty member frame (frames.py, version 2), as lane/tool: a run that
# finds nothing writes nothing. Each other tool's member must carry a body.
MAY_BE_EMPTY_TOOLS = frozenset({"scout/naabu"})
# The words a tool reads as one long flag though they carry one dash and a flag its profile forbids begins them
# (_ForbiddenFlags). naabu reads its flags with Go's flag package, which joins no value to a flag, so its -rate and its
# -retries are never -r with a value, and its -port-state is never -port with one. nmap looks for a long flag of the whole word before it reads a short one (getopt_long_only), and -oX is
# such a flag, so it is never its -o with X. Each entry is a whole word one of that tool's profiles passes; any other tool
# that reads its flags the getopt way gets none, since there the same word is the forbidden flag.
# nmap has two rows in the catalog, nmap and nmap-scripts, and each table here holds both to nmap's own rules.
ONE_DASH_LONG_FLAGS = {"naabu": frozenset({"-rate", "-retries", "-port-state", "-max-runtime", "-service-version", "-sV-probes", "-sV-fast", "-sV-timeout",
                                           "-sV-workers", "-udp-probes"}), "nmap": frozenset({"-oX"}), "nmap-scripts": frozenset({"-oX"})}
# A flag a tool's profiles pass that writes the file named after it, and the one word that may follow it (_validate_held_flag).
HELD_FLAGS = {"nmap": ("-oX", "-"), "nmap-scripts": ("-oX", "-")}
# The flag a tool reads as one letter per scan in what follows it, so nmap's -sVC is its -sV and its -sC (nmap.cc, case 's').
LETTER_FLAGS = {"nmap": "-s", "nmap-scripts": "-s"}
# The slots that say where a call goes, under which name it asks there, and what it asks a source about. The flag right
# before one names the target (_validate_one_target).
TARGET_SLOTS = ("{resolved_ip}", "{target}", "{replay.host_header}", "{account.host_header}", "{confirm.host_header}", "{ai.host_header}",
                "{mcp.server_name}", "{osint.url}", "{broker.url}", "{proxy.url}", "{oast_listener}", "{subject}")
# What `knight plan --estimate` may read from a profile (docs/decisions/0017-model-providers-and-advisor.md).
ESTIMATE_KEYS = {"requests_at_least", "requests_at_most", "more_when", "bytes_out_per_request_max"}
# The broker map an osint profile may name (GA-297), and the slot only such a profile may use: the address its tool
# reaches the call's broker at. broker.py imports this module, so the broker's address, bounds and rules are written
# again here from it, and tests/test_profile.py holds the two to one table. The host is checked here as a name; that
# it is one of the source's catalog endpoints and the destination the gate passed is the harness's check (osint.py).
BROKER_SLOT = "broker.url"
BROKER_URL = "http://127.0.0.1:9480"  # broker.URL
BROKER_KEYS = ("accept", "budget", "credential", "host", "max_requests", "method", "paths", "subject")
BROKER_BUDGET_KEYS = ("per_days", "requests")
BROKER_MAX_BUDGET = 1_000_000  # requests one key may forward in a budget's window, at most
BROKER_MAX_BUDGET_DAYS = 366
BROKER_METHODS = ("GET",)
# broker.CREDENTIAL_FORMS: the key in an Authorization header with the Bearer scheme, or as the `key` query parameter
BROKER_CREDENTIALS = ({"header": "Authorization", "scheme": "Bearer"}, {"query": "key"})
BROKER_SUBJECTS = ("address", "name")  # the canonical subject shape the paths take
BROKER_MAX_PATHS = 16  # broker.MAX_PATHS
BROKER_MAX_REQUESTS = 32  # broker.MAX_REQUESTS
BROKER_HOST = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")  # broker.NAME
BROKER_ACCEPT = re.compile(r"[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}")  # broker.MEDIA
BROKER_PATH = re.compile(r"/[\x21-\x7e]{0,2047}")  # broker.PATH
BROKER_SUBJECT_SLOT = "{subject}"
# The one other way a tool may take its key, for a tool that speaks no HTTP: once, on its standard input, in
# the frame the broker takes (container.key_feed). A profile naming it must promise that its tool reads the key once
# and zeroes it, and may name no broker and no `output`, since the wrapper reads a wrapped tool's standard input as its
# control stream. A profile whose tool is handed a key either way adds no capability: `SETUID` or `SETGID` would let the
# tool become the broker's user, whose sockets alone its guard lets out.
CREDENTIAL_DELIVERIES = ("stdin",)
# A profile may name a seccomp profile (C3): `seccomp: <name>` runs its tool under sandbox/seccomp/<name>.json, Docker's default
# less a removal list (scripts/make_seccomp.py), in place of Docker's own. The file is handed to runc, so only a runc
# profile names one. validate reads no repository, so whether the file exists is checked by scripts/check_repo.py
# check_seccomp and again when the call is bound (binding.members) and, before its commit, copied (container._seccomp_copy).
SECCOMP_FOLDER = "seccomp"  # the folder's short name: layout.place says where it stands
# A profile of one of PROXY_LANES may opt in to the egress proxy (egress.py) with a `proxy` map, its one
# mode and the four caps its call's proxy runs under, each a whole number in sandbox/egress/serve.py's own bounds. Its
# templates may then use the two PROXY_SLOTS, which the harness alone fills (run._execute): the proxy's loopback
# address and the path, inside the tool's container, of the call's trust file, which holds the call's authority alone
# (container.trust_file). egress.py is never imported here, so its port and bounds are written again from it, and
# tests/test_profile.py holds the two to one table. The proxy is the one user its call's guard lets out, so a proxied
# profile adds no capability, names no broker beside it and names its one port under egress_port.
# In the osint lane the profile of a program of another maker opts in: its questions about the client's name go out through
# the proxy alone, which holds them to the call's list, and the service's row in the catalog says the port (osint.py).
PROXY_LANES = frozenset({"web", "identity", "ai", "mcp", "osint"})
PROXY_MODES = ("terminate",)
PROXY_CAPS = {
    "max_exchanges": (1, 64),  # egress.MAX_EXCHANGES
    "max_log_bytes": (1, 64 * 1024 * 1024),  # egress.MAX_LOG_BYTES
    "max_body": (0, 1024 * 1024),  # egress.MAX_BODY
    "max_reply": (1, 16 * 1024 * 1024),  # egress.MAX_REPLY (MEMORY_BYTES // 8), the reply cap tied to the proxy's 128 MiB, one conservative eighth of it
}
PROXY_KEYS = ("mode", *PROXY_CAPS)
# The most turns a model pipe's max_turns input may approve (modelpipe.py, which writes FRAMES_PER_TURN requests a turn).
MAX_TURNS = 15
# The most request frames one unit of an input a model pipe's requests table names may allow (modelpipe.FRAMES_PER_TURN,
# which a test holds equal), and the most one call may allow, as an older Knight's turns cap at that weight allowed.
PIPE_WEIGHT_MAX = 4
MAX_PIPE_REQUESTS = MAX_TURNS * PIPE_WEIGHT_MAX
# The keys of a model pipe of the first form, bounded by turns, and of the second, for a tool that writes one request
# frame a prompt: bounded by a request count, at most MAX_PIPE_REQUESTS, and opened by an input.
TURNS_PIPE_KEYS = ("max_turns", "requests", "temperature")
COUNTED_PIPE_KEYS = ("max_requests", "when")
# The most temperature, in tenths, a model pipe's temperature input may approve (modelpipe.MAX_TEMPERATURE,
# which a test holds equal).
MAX_TEMPERATURE = 10
# The most target conversations one PyRIT run may export (conversations, parse.PYRIT_CONVERSATIONS); a test holds the
# two equal.
MAX_CONVERSATIONS = 32
PYRIT_PARSER = "pyrit_attack_v1"
PROXY_URL_SLOT = "proxy.url"
PROXY_TRUST_SLOT = "proxy.trust"
PROXY_SLOTS = frozenset({PROXY_URL_SLOT, PROXY_TRUST_SLOT})
# A program's own word for the one service its lookup asks (the catalog's osint.asks), which osint.py fills.
SERVICE_SLOT = "osint.service"
PROXY_URL = "http://127.0.0.1:9488"  # egress.PORT
PROXY_TRUST = "/knight/egress/trust.pem"  # container.TRUST_TARGET
# A MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK) technique id, T and four digits, or a
# sub-technique id with a dot and three more (T1046, T1595.002), and the most a profile's `attack` list may name.
# Profile.attack hands the list to every `call` entry, run record and Joust verdict, so validate bounds it here.
# scripts/check_repo.py check_attack_ids keeps the same two values, since its job installs none of the packages this
# module's imports need, and tests/test_check_repo_attack.py holds the two equal.
ATTACK_ID = re.compile(r"T[0-9]{4}(\.[0-9]{3})?")
MAX_ATTACK_IDS = 16
# A MITRE Adversarial Threat Landscape for Artificial-Intelligence Systems (ATLAS) technique id, AML.T and four
# digits, or a sub-technique id with a dot and three more (AML.T0051, AML.T0051.001); an ATLAS tactic (AML.TA0002) is
# not one. ATT&CK has no technique for prompt injection, so an ai or mcp profile names its ATLAS ids under `atlas`,
# and only a profile of a lane in ATLAS_LANES may. Profile.atlas hands the list to a call's `call` entry
# and run record as atlas_ids, and to nothing that reads attack_ids: the Joust and the ATT&CK Navigator layer never
# see it. scripts/check_repo.py check_attack_ids keeps the same three values, and tests/test_check_repo_attack.py
# holds them equal.
ATLAS_ID = re.compile(r"AML\.T[0-9]{4}(\.[0-9]{3})?")
MAX_ATLAS_IDS = 16
ATLAS_LANES = frozenset({"ai", "mcp"})


# The template sets of nuclei's image, as containers/nuclei/templates.lock lists them,
# the same containers/nuclei/scan.py runs and the build's Go screen, containers/nuclei/screen/, reads (tests/test_nuclei_folder.py holds
# the three lists equal).
# The gate classes a nuclei call by its catalog profile and never reads the argv, so a nuclei profile is the catalog
# profile of its own name and runs that set alone (_validate_nuclei): a scan class profile never runs an exploit set.
NUCLEI_TOOL = ("infra", "nuclei")
NUCLEI_SETS = ("detect", "default-logins", "file-read", "kev-verify", "services")
NUCLEI_SET_FLAG = "--set"
# The pick and its sum, which every nuclei command line carries, each once and each filled by Knight.
NUCLEI_LIST = "{nuclei.list}"
NUCLEI_PICK = (("--checks", "{inputs.checks}"), ("--sum", NUCLEI_LIST))
# The image's wrapper (containers/nuclei/scan.py), the one reader of NUCLEI_SET_FLAG: a profile that ran nuclei itself could name
# another set with nuclei's own -t, whatever --set it kept.
NUCLEI_WRAPPER = "/opt/knight/scan.py"


class ProfileError(Exception):
    """The profile is missing or unsafe, or the call's inputs do not fit it."""


@dataclass(frozen=True)
class Profile:
    data: dict[str, Any]

    @property
    def image(self) -> str:
        """The pinned image, or `build:<folder>` for one Knight builds; only the container backend builds, on the daemon the call runs on."""
        if "build" in self.data:
            return f"build:{self.data['build']}"
        return self.data["image"]

    @property
    def binary(self) -> str:
        return self.data["binary"]

    def obtain_label(self, values: dict[str, Any]) -> str | None:
        """The label a call names by this profile's one obtain_ref input, or None for a profile with no such
        input or a call whose input holds no text. _validate_obtain_ref allows a profile one such input at most, named
        OBTAIN_INPUT. run.key_route, run.confirm_slots, run.obtain_slots and run.obtain_named read the label by this one
        rule."""
        names = [name for name, spec in self.data["inputs"].items() if spec["type"] == "obtain_ref"]
        label = values.get(names[0]) if len(names) == 1 else None
        return label if isinstance(label, str) else None

    @property
    def tool_class(self) -> str:
        return self.data["class"]

    @property
    def attack(self) -> tuple[str, ...]:
        """The MITRE ATT&CK technique ids the profile's `attack` list names, in file order, or none when it names none.

        validate refuses a list out of shape and takes a profile with none; scripts/check_repo.py check_attack_ids
        requires a valid one on every tracked profile outside ATLAS_LANES, and of an ai or mcp profile this list, an
        `atlas` list or both.
        """
        found = self.data.get("attack")
        return tuple(found) if isinstance(found, list) else ()

    @property
    def atlas(self) -> tuple[str, ...]:
        """The MITRE ATLAS technique ids the profile's `atlas` list names, in file order, or none when it names none.

        validate refuses a list out of shape, and any `atlas` list on a profile of a lane outside ATLAS_LANES.
        """
        found = self.data.get("atlas")
        return tuple(found) if isinstance(found, list) else ()

    @property
    def broker(self) -> dict[str, Any] | None:
        """The broker map a call to this profile runs its broker from (validate checks it), or None for a profile with none."""
        found = self.data.get("broker")
        return found if isinstance(found, dict) else None

    @property
    def proxy(self) -> dict[str, Any] | None:
        """The proxy map a call to this profile runs the egress proxy from (validate checks it), or None for a profile with none."""
        found = self.data.get("proxy")
        return found if isinstance(found, dict) else None

    @property
    def credential_delivery(self) -> str | None:
        """"stdin" for a profile whose tool takes its key once on its standard input (container.key_feed), else None."""
        found = self.data.get("credential_delivery")
        return found if found in CREDENTIAL_DELIVERIES else None

    @property
    def model_pipe(self) -> dict[str, Any] | None:
        """The model pipe map (validate checks it), or None for a profile whose tool makes no model call. Of the first
        form, its `max_turns` names the int input that bounds the call's turns and its `requests` the weights of the
        inputs that bound the call's model requests (modelpipe.py); of the second, for a tool that writes one request a
        prompt, its `max_requests` names the int input that bounds them and its `when` the input whose setting opens it
        (as_called)."""
        found = self.data.get("model_pipe")
        return found if isinstance(found, dict) else None

    def as_called(self, inputs: dict[str, Any]) -> tuple["Profile", dict[str, Any]]:
        """The profile as a call with `inputs` runs it, and the call's checked values (values). A model pipe of the second
        form opens only on a call that sets its `when` input; for a call that leaves it unset the profile is returned
        without its model_pipe, so that call runs, is estimated and is checked as a call of a profile with no pipe. Its
        command line, and so its argument hash, is the same either way, since argv_when_set alone adds `when`'s words."""
        values = self.values(inputs)
        name = (self.model_pipe or {}).get("when")
        if name is None or _is_set(self.data, name, values):
            return self, values
        return Profile({key: value for key, value in self.data.items() if key != "model_pipe"}), values

    def pipe_requests(self, values: dict[str, Any]) -> int:
        """The most request frames one call of this profile may write on its model pipe for the call's checked input
        `values`: each weight its model_pipe requests table names times that input's value (validate
        checks the table), or for the second form the value of the input its max_requests names, one frame a request.
        Only a profile with a model pipe has one."""
        pipe = self.model_pipe or {}
        if "max_requests" in pipe:
            return int(values[pipe["max_requests"]])
        return weighted(pipe["requests"], values)

    def pipe_temperature(self, values: dict[str, Any]) -> int:
        """The temperature, in tenths, the harness asks the model at for a call's checked input `values`: the value of
        the input the model_pipe table names, or 0 for a profile that names none."""
        name = (self.model_pipe or {}).get("temperature")
        return int(values[name]) if name is not None else 0

    def conversations(self, values: dict[str, Any]) -> int | None:
        """The most target conversations one run of this profile may export for the call's checked input `values`
        (validate checks the table), or None for a profile whose tool exports no PyRIT conversation."""
        table = self.data.get("conversations")
        if not isinstance(table, dict):
            return None
        return int(table["fixed"]) + weighted(table.get("inputs", {}), values)

    @property
    def egress_port_input(self) -> str | None:
        """The typed port input a one-port profile reaches, or None for a tool that needs many ports."""
        return self.data.get("egress_port")

    def egress_port(self, inputs: dict[str, Any]) -> int | None:
        """The one port the egress guard opens for this call, from the profile's typed port input; None means the whole address."""
        name = self.egress_port_input
        return None if name is None else self.values(inputs)[name]

    @property
    def no_network(self) -> bool:
        """Whether the profile's tool runs with no network at all (validate checks the key); False means behind its guard."""
        return self.data.get("network") == NO_NETWORK

    @property
    def tmp_mb(self) -> int:
        """Megabytes of the in-memory /tmp, the tool's only writable place; it counts against the memory limit."""
        return int(self.data.get("tmp_mb", DEFAULT_TMP_MB))

    @property
    def network(self) -> str | None:
        """The profile's `network` key, none alone, or None for a profile whose tool runs behind a guard (_validate_network)."""
        return self.data.get("network")

    @property
    def cluster_input(self) -> str | None:
        """The name of the one input that names a recorded cluster file, for a profile of lane cluster-audit; else None."""
        return next((name for name, spec in self.data["inputs"].items() if spec["type"] == "sha256"), None) if self.data["lane"] == CLUSTER_LANE else None

    @property
    def artifact_input(self) -> tuple[str, int] | None:
        """The name of the profile's artifact input and the most bytes it takes, or None for a profile that reads none."""
        return next(((name, spec["max_bytes"]) for name, spec in self.data["inputs"].items() if spec["type"] == "artifact"), None)

    @property
    def isolation(self) -> str:
        """The isolation class the call runs under, which the gate judges against the catalog's minimum for the tool."""
        return str(self.data.get("isolation", DEFAULT_ISOLATION))

    @property
    def timeout_seconds(self) -> int:
        """How long the harness lets the tool run before it kills the container."""
        return int(self.data.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS))

    def time_limit(self, inputs: dict[str, Any], rate: int) -> int:
        """How long the harness lets a call with these inputs run at `rate` requests a second: timeout_seconds, and for a
        mode attempts_at_most names, the time its attempts take at that rate on top, so a scope that slows a full port
        sweep down gives it the time it then needs; or the minutes the call's time_input asks for, when the profile has
        one and they are not 0. A call that names a time for its tool to stop at (stop_input) gets that time and STOP_REST_SECONDS at the
        least, or it would be killed before it had printed what it found. The hard deadline and the signed window still end the call first."""
        if "time_input" in self.data and (minutes := int(self.values(inputs)[self.data["time_input"]])):
            return minutes * 60
        attempts = self.data.get("attempts_at_most")
        limit = self.timeout_seconds + (-(-attempts.get(self.mode(inputs), 0) // rate) if attempts else 0)
        stop = stop_seconds(self.data, self.values(inputs))
        return limit if stop is None else max(limit, stop + STOP_REST_SECONDS)

    @property
    def replay_methods(self) -> str:
        """Which methods a call to this profile resends, `read` or `state` (validate checks it); `read` when it names none."""
        found = self.data.get("replay_methods")
        return found if isinstance(found, str) else REPLAY_METHODS[0]

    @property
    def seccomp(self) -> str | None:
        """The seccomp profile the tool runs under, by its name in sandbox/seccomp/ (validate checks it), or None for Docker's default."""
        found = self.data.get("seccomp")
        return found if isinstance(found, str) else None

    def values(self, inputs: dict[str, Any]) -> dict[str, Any]:
        """Every declared input, checked against its type, with defaults filled. Undeclared inputs are refused.

        An operator input (operator_inputs) the call leaves out is left out here too, with no key, so the values of
        such a call are the values of the profile without it."""
        specs = self.data["inputs"]
        extra = sorted(set(inputs) - set(specs))
        if extra:
            raise ProfileError(f"unknown input {extra[0]!r}; this profile takes {', '.join(sorted(specs))}")
        optional = operator_inputs(self.data)
        out = {}
        for name, spec in specs.items():
            if name in optional and name not in inputs:
                continue
            value = inputs.get(name, spec.get("default"))
            kind = spec["type"]
            if kind == "enum" and value not in spec["values"]:
                raise ProfileError(f"{name} {value!r} is not one of {spec['values']}")
            if kind == NUCLEI_CHECKS and not nuclei_list.takes(self.data["catalog_profile"], value):
                raise ProfileError(f"the {name} input is one of {spec['values']}, or ids of checks the set holds, each once, joined by commas with no space, "
                                   f"{nuclei_list.MAX_IDS} characters at most")
            if kind in ("port", "int"):
                low, high = (1, 65535) if kind == "port" else (spec["min"], spec["max"])
                if type(value) is not int or not low <= value <= high:
                    raise ProfileError(f"{name} {value!r} is not a whole number from {low} to {high}")
            if kind == "finding" and not (isinstance(value, str) and FINDING_ID.fullmatch(value)):
                raise ProfileError(f"{name} {value!r} is not a finding id: F- and 24 lower-case hex digits")
            if kind in ("sha256", "artifact", "capture_ref") and not (isinstance(value, str) and SHA256_HEX.fullmatch(value)):
                raise ProfileError(f"{name} {value!r} is not a SHA-256: 64 lower-case hex digits")
            # Fixed words: the value may be any text a caller wrote, so the refusal quotes none of it.
            if kind == "mcp_server_ref" and not (isinstance(value, str) and MCP_SERVER_ID.fullmatch(value)):
                raise ProfileError(f"the {name} input is not an MCP server id: a letter or digit, then up to 127 letters, digits, dots, dashes or underscores")
            if kind == "sensor_ref" and not (isinstance(value, str) and SENSOR_REF.fullmatch(value)):
                raise ProfileError(f"the {name} input is not a capture sensor's name: a lower-case letter, then up to 30 lower-case letters, digits or hyphens")
            if kind == "word_set" and not _word_set_ok(value, spec):
                # Fixed words: the value may be any text a caller wrote, so the refusal quotes none of it.
                raise ProfileError(f"the {name} input must name 1 to {spec['max_items']} different words of {', '.join(spec['values'])}, in that order")
            if kind == "seed_list":
                value = [] if value is None else value
                # Fixed words: a seed may be any text a caller wrote, so the refusal quotes none of it.
                if (not isinstance(value, list) or len(value) > spec["max_items"] or len(set(map(str, value))) != len(value)
                        or not all(isinstance(v, str) and len(v) <= MAX_SEED_CHARS and SEED.fullmatch(v) for v in value)):
                    raise ProfileError(f"the {name} input must list at most {spec['max_items']} different paths on the call's own origin, "
                                       f"each at most {MAX_SEED_CHARS} characters: a /, a path of letters, digits and . _ ~ / - with no // and no . or .. segment, then ? "
                                       "and name=value pairs joined by &, each name and value 1 to 40 of letters, digits and . _ ~ -")
                if any(SEED_TOKEN.search(v) for v in value):
                    raise ProfileError(f"the {name} input {SEED_TOKEN_REFUSED}")
                # One spelling for one set of seeds, as for a port list.
                value = sorted(value)
            if kind == "objective_ref" and not (isinstance(value, str) and OBJECTIVE_ID.fullmatch(value)):
                raise ProfileError(f"the {name} input is not an objective id: a lower-case letter, then up to 63 lower-case letters, digits, dashes or underscores")
            if kind == "brief_ref" and not (isinstance(value, str) and BRIEF_ID.fullmatch(value)):
                raise ProfileError(f"the {name} input is not a brief id: a lower-case letter, then up to 63 lower-case letters, digits, dashes or underscores")
            if kind == "obtain_ref" and not (isinstance(value, str) and len(value) <= OBTAIN_LABEL_MAX and OBTAIN_LABEL.fullmatch(value)):
                raise ProfileError(f"the {name} input is not an obtain label: a lower case label of 1 to {OBTAIN_LABEL_MAX} characters, a letter, "
                                   "then letters and digits in runs joined by single hyphens")
            if kind == "atomic_ref" and not (isinstance(value, str) and ATOMIC_REF.fullmatch(value)):
                raise ProfileError(f"the {name} input is not an Atomic test: a technique id such as T1082, a slash, and the "
                                   "test's guid in lower case")
            if kind == "operation_ref" and not (isinstance(value, str) and OPERATION_REF.fullmatch(value)):
                raise ProfileError(f"the {name} input is not a Caldera operation id: a UUID in lower case")
            if kind == "plant_ref" and not (isinstance(value, str) and PLANT_REF.fullmatch(value)):
                raise ProfileError(f"the {name} input is not a plant call's id: 32 lower-case hex digits")
            # Fixed words: a path or a marker may be any text a caller wrote, so neither refusal quotes it.
            if kind == "object_path" and not (isinstance(value, str) and len(value) <= OBJECT_PATH_MAX and OBJECT_PATH.fullmatch(value)):
                raise ProfileError(f"the {name} input must be a path on the call's own origin: a /, then letters, digits and . _ ~ / - "
                                   "with no // and no . or .. segment, and an optional ? query of letters, digits and . _ ~ = & -")
            if kind == "marker" and not (isinstance(value, str) and MARKER.fullmatch(value)):
                raise ProfileError(f"the {name} input must be a marker of 8 to 64 letters, digits, _ and -")
            if kind == "paths":
                value = paths_word(value, name)
            if kind == "object_list":
                value = objects_word(value, name)
            if kind in STEPS_TYPES:
                if value is None:
                    raise ProfileError(f"{name} is required: the step list a person writes for the job")
                # The word, never the list: argv and args_sha256 take it whole, and exec_sha256 binds its SHA-256 (binding.members).
                value = steps_word(value, name, kind == "workflow_steps")
            if kind in FLOW_TYPES and (why := flow_input_refusal(kind, value)) is not None:
                raise ProfileError(f"the {name} input of a sign-in walk: {why}")
            if kind == "seed_field" and not (isinstance(value, str) and SEED_FIELD.fullmatch(value)):
                raise ProfileError(f"the {name} input must be one JSON member name: a letter or _, then at most 63 letters, digits or _")
            if kind == "token_check_ref" and not (isinstance(value, str) and TOKEN_CHECK_ID.fullmatch(value)):
                raise ProfileError(f"the {name} input is not a token check's id: a lower case id of 1 to 64 letters, digits, hyphens and "
                                   "underscores that starts with a letter")
            if kind == "seed_field" and seed_member_refused(value):
                raise ProfileError(f"the {name} input names a member that may hold a password, a login, an email address or a role, which a seeded "
                                   "read never writes: name one every reader of the object is shown and nothing signs in or decides by")
            if kind == "port_list":
                value = [] if value is None else value
                if not isinstance(value, list) or not all(type(p) is int and 1 <= p <= 65535 for p in value):
                    raise ProfileError(f"{name} must be a list of port numbers from 1 to 65535")
                if len(set(value)) != len(value) or len(value) > spec["max_items"]:
                    raise ProfileError(f"{name} must list each port once, at most {spec['max_items']} of them")
                # The command always names the ports in one order. A call must still match its plan exactly,
                # so a hand-written call that lists them in another order is refused at the claim.
                value = sorted(value)
            out[name] = value
        # A port list belongs to the mode that scans it: that mode needs at least one port, and any other
        # mode takes none, so one job has one spelling and the estimate and the command agree.
        template = self.data["argv_by_profile"].get(out.get(self.data.get("mode_input", "port_profile"))) or []
        for name, spec in specs.items():
            if name in optional and name in out and out[name] == []:
                raise ProfileError(f"{name} must list at least one port, or be left out")
            if spec["type"] == "port_list" and name not in optional:
                used = "{inputs." + name + "}" in template
                if used and not out[name]:
                    raise ProfileError(f"{name} must list at least one port for this mode")
                if out[name] and not used:
                    raise ProfileError(f"{name} is only for a mode that scans the ports it lists")
        # What the mode refuses is said first: a word on another setting to add would send the caller to one the mode refuses too.
        for name in (self.data.get("refused_by_mode") or {}).get(out.get(self.data.get("mode_input", "port_profile")), []):
            if _is_set(self.data, name, out):
                raise ProfileError(f"{name} is not for this mode, whose tool would pass over it without a word")
        for name, needed in (self.data.get("only_with") or {}).items():
            if _is_set(self.data, name, out) and not _is_set(self.data, needed, out):
                raise ProfileError(f"{name} means something only with {needed}, which this call does not set")
        for name, other in (self.data.get("never_with") or {}).items():
            if _is_set(self.data, name, out) and _is_set(self.data, other, out):
                raise ProfileError(f"{name} does not end what {other} asks for, so a call sets one of them")
        stop, minutes = stop_seconds(self.data, out), out.get(self.data.get("time_input", ""), 0)
        if stop is not None and minutes and minutes * 60 < stop + STOP_REST_SECONDS:
            raise ProfileError(f"{self.data['time_input']} must leave the tool {STOP_REST_SECONDS // 60} minutes after {self.data['stop_input']}, or the call ends with nothing recorded")
        # A call that opens a model pipe of the second form makes at least one request, so its bound is at least 1.
        pipe = self.model_pipe or {}
        if "when" in pipe and _is_set(self.data, pipe["when"], out) and out[pipe["max_requests"]] < 1:
            raise ProfileError(f"a call that sets {pipe['when']} opens the model pipe, so it sets {pipe['max_requests']} to at least 1, the most requests it may make")
        return out

    @property
    def output_manifest(self) -> dict[str, int] | None:
        """The output members the tool declares, name to size cap in bytes, or None for a tool whose whole output is one blob."""
        output = self.data.get("output")
        return None if output is None else {name: spec["max_bytes"] for name, spec in output.items()}

    @property
    def may_be_empty(self) -> frozenset[str]:
        """The output members the profile marks may_be_empty, which the frame reader accepts as an empty member frame."""
        return frozenset(name for name, spec in (self.data.get("output") or {}).items() if spec.get("may_be_empty") is True)

    def mode(self, inputs: dict[str, Any]) -> str:
        return self.values(inputs)[self.data.get("mode_input", "port_profile")]

    def serves(self, family: int) -> bool:
        """Whether a call of this address family may run this profile: family 4 always, family 6 only when it names its arguments."""
        return family == 4 or (family == 6 and "6" in (self.data.get("family_args") or {}))

    def with_family(self, argv: list[str], family: int) -> list[str]:
        """`argv` with the family's own arguments right after the binary; a family 4 command line, or one for a profile
        that names no family 6 arguments (which the run loop refuses as untested), is returned as it is."""
        if family not in FAMILIES:
            raise ProfileError(f"address family {family!r} is not 4 or 6")
        extra = (self.data.get("family_args") or {}).get("6") if family == 6 else None
        return list(argv) if not extra else [argv[0], *extra, *argv[1:]]

    def template(self, inputs: dict[str, Any], family: int = 4) -> list[str]:
        """The mode's template, then the arguments argv_when_set gives each int input above 0, each seed_list input
        that names a seed and each operator input the call names (an enum, a brief_ref or an obtain_ref), in the order it names them. A call whose such inputs
        are all 0, empty or left out has the template, and so the argument hash, of a profile without them."""
        values = self.values(inputs)
        argv = list(self.data["argv_by_profile"][values[self.data.get("mode_input", "port_profile")]])
        for name, extra in (self.data.get("argv_when_set") or {}).items():
            if _is_set(self.data, name, values):
                argv += extra
        return self.with_family(argv, family)

    def argv(self, inputs: dict[str, Any], slots: dict[str, str], family: int = 4) -> list[str]:
        values, template = self.values(inputs), self.template(inputs, family)
        filled = {}
        for k, v in values.items():
            if self.data["inputs"][k]["type"] == "port_list":
                word = "u:" if self.data["inputs"][k].get("protocol") == "udp" else ""
                v = ",".join(f"{word}{p}" for p in v)
            if self.data["inputs"][k]["type"] == "word_set":
                v = ",".join(v)
            if self.data["inputs"][k]["type"] == "seed_list":
                # No seed holds a comma, so the one argument splits back into the seeds the call named.
                v = ",".join(v)
            filled[f"inputs.{k}"] = str(v)
        if NUCLEI_LIST in template:
            slots = {**slots, "nuclei.list": nuclei_list.list_sum(nuclei_list.picked(self.data["catalog_profile"], values["checks"], values.get("port")))}
        return fill(template, {**filled, "timeout_seconds": str(self.timeout_seconds), **slots})

    def resolve_argv(self, target: str, family: int = 4) -> list[str]:
        return fill(self.with_family(self.data["resolve_argv"], family), {"target": target})


def operator_inputs(data: dict[str, Any]) -> frozenset[str]:
    """The operator inputs of a profile document: each enum, port_list, brief_ref or obtain_ref input with no default that
    argv_when_set names.

    The call may leave one out, and then nothing of it reaches the values, the command line or the argument hash;
    a call that names one gets its argv_when_set words, which pass its value, or for a brief_ref the {ai.brief} slot
    the harness fills from the entry it names, or for an obtain_ref its label and the {ai.obtain_form} slot the
    harness fills from the entry the label names (validate holds each)."""
    when = data.get("argv_when_set")
    specs = data.get("inputs")
    if not isinstance(when, dict) or not isinstance(specs, dict):
        return frozenset()
    return frozenset(name for name in when
                     if isinstance(specs.get(name), dict) and specs[name].get("type") in ("enum", "port_list", "brief_ref", "obtain_ref") and "default" not in specs[name])


def _is_set(data: dict[str, Any], name: str, values: dict[str, Any]) -> bool:
    """Whether a call's checked `values` set `name`, an input argv_when_set names, so its words are added (template)
    and a model pipe whose `when` it is opens (as_called): an operator input the call names, a seed list that names a
    seed, or an int above 0."""
    if name in operator_inputs(data):
        return name in values
    value = values[name]
    return len(value) > 0 if isinstance(value, list) else value > 0


def _luhn(digits: str) -> bool:
    total = 0
    for n, d in enumerate(reversed(digits)):
        k = int(d) * (2 if n % 2 else 1)
        total += k - 9 if k > 9 else k
    return total % 10 == 0


def _card_shaped(value: str) -> bool:
    """Whether the digits of `value` hold 13 to 19 in a row that pass the Luhn check, a payment card number's shape, in
    any window of a longer run. The value is read in its NFKC form, so a full-width digit is a digit, a decimal digit of
    any script counts as the number it names, and whatever stands between two digits is dropped:
    no mark, letter or width a person can type hides a card."""
    found = (unicodedata.decimal(c, None) for c in unicodedata.normalize("NFKC", value))
    digits = "".join(str(d) for d in found if d is not None)
    return any(_luhn(digits[at:at + size]) for size in range(13, 20) for at in range(len(digits) - size + 1))


def steps_refusal(value: Any, workflow: bool = False) -> str | None:
    """Why browse.py read_steps would refuse the step list `value` once rendered as `steps_word` renders it, in its own
    words, or None when it would take it, with the harness's own refusals beside them (a callback token's shape, and in
    a fill value a payment card's). The checks run in its order: the rendered bytes, the list, each step, then the first
    step (a workflow list's sign_in, once, and an open next) and the counts of opens and captures."""
    types = STEP_WORKFLOW_TYPES if workflow else STEP_TYPES
    word = _steps_render(value)
    if word is None:
        return "the step list is not JSON"
    if len(word.encode("ascii")) > STEPS_MAX_BYTES:
        return f"the step list is over {STEPS_MAX_BYTES} bytes"
    if not isinstance(value, list) or not 1 <= len(value) <= STEPS_MAX:
        return f"the step list must be a JSON array of 1 to {STEPS_MAX} steps"
    for n, step in enumerate(value, 1):
        if not isinstance(step, dict):
            return f"step {n}: each step must be a JSON object"
        kind = step.get("type")
        if kind not in types:
            return f"step {n}: type {kind!r} is not one of {', '.join(types)}"
        if kind == "open":
            if set(step) != {"type", "path"}:
                return f"step {n}: an open step holds type and path and nothing else"
            path = step["path"]
            if not (isinstance(path, str) and 1 <= len(path) <= STEPS_MAX_PATH and path.startswith("/") and not path.startswith("//")
                    and "\\" not in path and all(0x21 <= ord(c) <= 0x7E for c in path)):
                return f"step {n}: path must start with one / and hold printable ASCII only, at most {STEPS_MAX_PATH} characters"
            if STEP_TOKEN.search(path):
                return f"step {n}: path {STEP_TOKEN_REFUSED}"
        elif kind == "click":
            if set(step) != {"type", "role", "name"}:
                return f"step {n}: a click step holds type, role and name and nothing else"
            if not isinstance(step["role"], str) or step["role"] not in STEP_ROLES:
                return f"step {n}: role {step['role']!r} is not one a click takes"
            name = step["name"]
            if not (isinstance(name, str) and 1 <= len(name) <= STEPS_MAX_NAME and not any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in name)):
                return f"step {n}: name must be 1 to {STEPS_MAX_NAME} characters with no control character"
            if STEP_TOKEN.search(name):
                return f"step {n}: name {STEP_TOKEN_REFUSED}"
        elif kind == "fill":
            if set(step) != {"type", "role", "name", "value"}:
                return f"step {n}: a fill step holds type, role, name and value and nothing else"
            if not isinstance(step["role"], str) or step["role"] not in STEP_FILL_ROLES:
                return f"step {n}: role {step['role']!r} is not one a fill takes"
            name, text = step["name"], step["value"]
            if not (isinstance(name, str) and 1 <= len(name) <= STEPS_MAX_NAME and not any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in name)):
                return f"step {n}: name must be 1 to {STEPS_MAX_NAME} characters with no control character"
            if not (isinstance(text, str) and 1 <= len(text) <= STEPS_MAX_VALUE and not any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in text)):
                return f"step {n}: value must be 1 to {STEPS_MAX_VALUE} characters with no control character"
            for field, held in (("name", name), ("value", text)):
                if STEP_TOKEN.search(held):
                    return f"step {n}: {field} {STEP_TOKEN_REFUSED}"
            if _card_shaped(text):
                return f"step {n}: value {STEP_CARD_REFUSED}"
        elif set(step) != {"type"}:
            return f"step {n}: a {kind} step holds type and nothing else"
    if workflow:
        if value[0]["type"] != "sign_in":
            return "the first step must be sign_in"
        if sum(s["type"] == "sign_in" for s in value) > 1:
            return "the step list signs in more than once"
        if len(value) < 2 or value[1]["type"] != "open":
            return "the second step must be open"
    elif value[0]["type"] != "open":
        return "the first step must be open"
    if sum(s["type"] == "open" for s in value) > STEPS_MAX_OPENS:
        return f"the step list opens more than {STEPS_MAX_OPENS} pages"
    if sum(s["type"] == "capture" for s in value) > STEPS_MAX_CAPTURES:
        return f"the step list captures more than {STEPS_MAX_CAPTURES} screenshots"
    return None


def _browser_reads(text: str) -> str:
    """A path as a browser's URL parser reads it for this rule: a backslash as a slash, and a tab, a carriage return or a line feed
    dropped."""
    # The dots a browser reads as a dot in a host (Internationalized Domain Names in Applications (IDNA): the ideographic, fullwidth and halfwidth full stops), so a host
    # past ASCII, percent-encoded, reads as a dotted name.
    for dot in ("\u3002", "\uff0e", "\uff61"):
        text = text.replace(dot, ".")
    return text.replace("\\", "/").replace("\t", "").replace("\r", "").replace("\n", "")


PATH_DOT_PART = ("holds a . or .. part, as written or percent-encoded, which a browser or a server may take out, so the "
                 "page opened might not be the one signed")


def dot_part(path: str) -> bool:
    """Whether a typed path's path part (before the first ? or # as written) holds a `.` or `..` segment, as written or
    under up to three rounds of percent-decoding of that part alone. containers/stealth/stealth.py dot_part holds the same rule, and
    tests/test_stealth_route.py runs both over one table. /a..b, /.well-known/x and /v1.2/ pass."""
    # The path part is cut at the first ? or # once, as written, and only that part is decoded: a %3F or %23 the
    # decoding makes is part of the path a browser asks for, never a query.
    seen = re.split(r"[?#]", path, maxsplit=1)[0]
    for _ in range(4):
        if any(part in (".", "..") for part in seen.split("/")):
            return True
        decoded = urllib.parse.unquote(seen)
        if decoded == seen:
            return False
        seen = decoded
    return True


def _own_origin_out(text: str, origin: tuple[str, str, Any] | None) -> str:
    """`text` with each address of the call's own origin taken out: its scheme or none, //, its host in any case and its
    port, written or, for the scheme's own port, left out, and then a /, ? or # or the end, and nothing else, so a longer
    host, another port, a user@ and a host that only begins with the origin's are never taken out (reach
    4). In a URL only /, ? and # end the host part, and a host may hold a ; or an &: http://shop.example;.evil.example/
    names a host under evil.example, and http://shop.example:3000;@evil.example/ names evil.example.
    So ?next=http://shop.example:3000/&x=1 passes, and the same without its slash is refused. With no origin, or
    one that is not a plain scheme, a host and a whole port, nothing is taken out."""
    if origin is None:
        return text
    scheme, host, port = origin
    if not (isinstance(scheme, str) and re.fullmatch(r"[a-z]+", scheme) and isinstance(host, str) and host
            and type(port) is int):
        return text
    port_part = f"(?::{port})?" if DEFAULT_PORTS.get(scheme) == port else f":{port}"
    return re.sub(rf"(?i)(?:{scheme}:)?//{re.escape(host)}{port_part}(?=[/?#]|$)", "", text)


def embeds_address(path: str, origin: tuple[str, str, Any] | None = None) -> bool:
    """Whether a typed path carries another address: a // after ?, &, =, # or ; followed by a host, or a URL scheme (http:,
    https:, ws:, wss:, ftp:, file:, data:, javascript:, gopher:) at the start of a segment or a query value, as written
    or under up to three rounds of percent-decoding. A UUID, a word, a colon of another kind (/wiki/Help:Contents) and
    a query of plain values pass. Given the call's `origin`, (scheme, host, port), an address of that origin itself is
    no other address and passes (reach 4: /login?next=http://shop.example:3000/cart). The origin ends at
    /, ? or # or the end alone, so one followed by an @ or a : user part is never taken out and the rule above refuses
    it."""
    # A backslash reads as a slash, as a browser reads it, so ?next=%5C%5Chost is another host too.
    seen = _browser_reads(path)
    for _ in range(4):
        if _EMBEDDED_URL.search(_own_origin_out(seen[1:], origin)):
            return True
        decoded = _browser_reads(urllib.parse.unquote(seen))
        if decoded == seen:
            return False
        seen = decoded
    return True


def paths_word(value: Any, name: str = "pages") -> str:
    """The one argv word a paths input passes: the checked list as compact JSON in ASCII, in the order typed. Raises
    ProfileError, naming the input and the place, never the value, for a list stealth.py would refuse. An address
    inside a path is held by run.stealth_paths_refusal, which knows the call's own origin (reach 4)."""
    if value is None:
        raise ProfileError(f"{name} is required: the paths a person types for the job")
    if not isinstance(value, list) or not 1 <= len(value) <= PATHS_MAX:
        raise ProfileError(f"{name} must be a JSON array of 1 to {PATHS_MAX} paths of the origin")
    for n, path in enumerate(value, 1):
        if isinstance(path, str) and dot_part(path):
            raise ProfileError(f"{name} path {n} {PATH_DOT_PART}")
        if not (isinstance(path, str) and 1 <= len(path) <= PATHS_MAX_PATH and path.startswith("/") and not path.startswith("//")
                and "\\" not in path and all(0x21 <= ord(c) <= 0x7E for c in path)):
            raise ProfileError(f"{name} path {n}: a path starts with one / and holds printable ASCII only, at most "
                               f"{PATHS_MAX_PATH} characters")
    if len(set(value)) != len(value):
        raise ProfileError(f"{name} names a path twice")
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True)


def objects_word(value: Any, name: str = "objects") -> str:
    """The one argv word an object_list input passes: the checked list as sorted-key compact JSON in ASCII, in the order typed.
    Raises ProfileError, naming the input and the place, never a value, for a list signin.py would refuse or an object the
    swap profile's own inputs refuse."""
    if not isinstance(value, list) or not 1 <= len(value) <= OBJECTS_MAX:
        raise ProfileError(f"{name} must be a list of 1 to {OBJECTS_MAX} objects, each an object and a marker")
    for n, one in enumerate(value, 1):
        if not isinstance(one, dict) or set(one) != {"object", "marker"}:
            raise ProfileError(f"{name} item {n} must hold an object and a marker and nothing else")
        if not (isinstance(one["object"], str) and len(one["object"]) <= OBJECT_PATH_MAX and OBJECT_PATH.fullmatch(one["object"])):
            raise ProfileError(f"{name} item {n}: the object must be a path on the call's own origin: a /, then letters, digits and . _ ~ / - "
                               "with no // and no . or .. segment, and an optional ? query of letters, digits and . _ ~ = & -")
        if not (isinstance(one["marker"], str) and MARKER.fullmatch(one["marker"])):
            raise ProfileError(f"{name} item {n}: the marker must be 8 to 64 letters, digits, _ and -")
    if len({one["object"] for one in value}) != len(value):
        raise ProfileError(f"{name} names an object twice")
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True)


def steps_word(value: Any, name: str = "steps", workflow: bool = False) -> str:
    """The one argv word a steps input passes: the checked list as sorted-key compact JSON in ASCII, at most
    STEPS_MAX_BYTES bytes. Raises ProfileError, naming the input, for a list browse.py would refuse, read by the workflow
    grammar when `workflow`."""
    why, word = steps_refusal(value, workflow), _steps_render(value)
    if why is not None or word is None:
        raise ProfileError(f"{name}: {why}")
    return word


def _steps_render(value: Any) -> str | None:
    try:
        return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True)
    except (TypeError, ValueError):
        return None


def flow_input_refusal(kind: str, value: Any) -> str | None:
    """Why oidcflow.py job_refusal would refuse `value` as the sign-in walk's input of type `kind`, in fixed words that
    quote nothing of it, or None when it would take it."""
    if kind == "flow_client":
        return None if isinstance(value, str) and FLOW_CLIENT.fullmatch(value) else "client_id is 1 to 128 letters, digits, dots, hyphens and underscores"
    if kind == "flow_redirect":
        if not (isinstance(value, str) and len(value) <= FLOW_REDIRECT_MAX and value.isascii()):
            return f"redirect is ASCII of at most {FLOW_REDIRECT_MAX} characters"
        match = FLOW_REDIRECT.fullmatch(value)
        if match is None or (match.group("port") is not None and int(match.group("port")) > 65535):
            return "redirect is an http or https URL of a DNS name, with a path and no user info, query or fragment"
        return None
    words = value.split(",") if isinstance(value, str) and FLOW_CHECKS_WORD.fullmatch(value) else []
    if not (1 <= len(words) <= len(FLOW_CHECKS) and len(set(words)) == len(words) and all(w in FLOW_CHECKS for w in words)):
        return f"checks is one to {len(FLOW_CHECKS)} of {', '.join(FLOW_CHECKS)}, each once, joined by commas with no space"
    return None


def flow_refusal(job: Any) -> str | None:
    """Why oidcflow.py job_refusal would refuse a sign-in walk's three inputs, `job` mapping client_id, redirect and checks
    to their values, or None when it would take them: the same checks, in its order."""
    if not isinstance(job, dict) or set(job) != set(FLOW_INPUTS.values()):
        return "the job is client_id, redirect and checks, and nothing else"
    return next((why for kind in FLOW_TYPES if (why := flow_input_refusal(kind, job[FLOW_INPUTS[kind]])) is not None), None)


def egress_fields(lane: Any, tool: Any, catalog_profile: Any, inputs: Any, root: Path | None = None, service: Any = None) -> dict[str, Any]:
    """`{"egress_port": n}` for a call to a one-port profile, from its typed port input; `{}` for every other call.

    Everything that asks the gate on behalf of a call (the run loop, the
    planner's preflight, `knight gate check`) adds this, so the gate sees the
    port the egress guard will open. A call this cannot read (no profile file,
    bad inputs) gets nothing, and the gate refuses it if its profile is one-port.

    An osint lookup takes its port from the catalog's `egress_port` for the
    source, the port the fetcher dials and the guard opens. A source the
    catalog gives no whole-number port gets nothing, and the gate refuses it.
    A lookup by a program of another maker takes it from the row of the `service` it names.
    """
    if lane == "osint":
        return _osint_port(tool, root, service)
    try:
        prof = load(str(lane), str(tool), root, catalog_profile=catalog_profile or None)
        port = prof.egress_port(inputs if isinstance(inputs, dict) else {})
    except (ProfileError, TypeError):
        return {}
    return {} if port is None else {"egress_port": port}


def subject_fields(lane: Any) -> dict[str, str]:
    """`{"subject_kind": "artifact"}` for a call of lane re, `cluster_file` for one of lane cluster-audit,
    `cloud_subject` for one of lane cloud-audit, and `{}` for every other call but an open source intelligence (OSINT) lookup, which types its own subject.

    The harness sets the field and drops a caller's. A host call gets none, since the gate reads a missing kind as a
    host's, so its run record and its chain entries keep the bytes they had.
    """
    if lane == CLOUD_LANE:
        return {"subject_kind": CLOUD_SUBJECT}
    return {"subject_kind": FILE_LANES[lane]} if isinstance(lane, str) and lane in FILE_LANES else {}


def dropped_fields(lane: Any) -> tuple[str, ...]:
    """The keys a caller's call loses because no call of its lane has them: `artifact`, for every lane but re, and `cluster_file`,
    for every lane but cluster-audit.

    The gate holds a call of either lane to a closed list of keys and a call on a host to none, so without this the record
    of a scan could name a binary the scan never read. The run loop, the queue and `knight gate check` drop it.
    """
    return tuple(field for own, field in FILE_LANES.items() if own != lane)


def gate_fields(call: dict[str, Any], prof: Profile | None = None) -> dict[str, str]:
    """What the gate is told of the container `call` runs in: `isolation`, the class its profile names, and, for a call
    of lane re or cluster-audit, `network_mode`, the profile's own `network` key, and, on lane re alone, `memory_record`, the record of a memory kill
    Knight trusts on knight-re (confine.MEMORY_RECORD), left out while none is ruled, so the gate refuses the call. The
    container's spec and exec_sha256 read the same key, so the gate never hears of another network than the call's.

    Everything that asks the gate about a call before it runs adds this (the run loop, the two dry runs, the planner's
    preflight and `knight gate check`), so all of them ask the same question. What shuts the network is
    container.class_refusal and container_argv, which refuse gVisor on any network but none.
    `prof` is the call's profile when the caller has read it. One that names no class adds no key, and the gate reads
    runc. A call whose profile cannot be read gets nothing, so the gate refuses it on lane re, which needs both. An
    OSINT lookup gets nothing either: its lane judges no class.
    """
    lane = call.get("lane")
    if lane == "osint":
        return {}
    if prof is None:
        try:
            prof = load(str(lane), str(call.get("tool")), catalog_profile=call.get("profile") or None)
        except (ProfileError, TypeError):
            return {}
    named = {"isolation": prof.isolation} if "isolation" in prof.data else {}
    if lane not in FILE_LANES:
        return named
    trusted = {} if confine.MEMORY_RECORD is None or lane != ARTIFACT_LANE else {"memory_record": confine.MEMORY_RECORD}
    return named | ({"network_mode": prof.network} if prof.network is not None else {}) | trusted


def planned_class(tool: Any, catalog_profile: Any, root: Path | None = None) -> str:
    """The class the gate judges a call of `tool` and `catalog_profile` by, read from the catalog as gate.rego's
    catalog_class reads it: the profile's class for a tool that lists profiles, the tool's own class for one that lists
    none when the call names no profile.

    The planner places identity exploit work on knight-net by it (daemons.planned_role), and the
    planner's preflight, `knight gate check` and the dry run's knight-net note load no profile of their own, so they
    read it here, as egress_fields reads a port. A call this cannot read (a tool the catalog does not hold or whose
    status the gate does not run, a profile it does not list, a catalog that cannot be read) gets "", which plans lanes,
    where the gate refuses identity exploit work: a slip fails closed.
    """
    # Imported here: knight.tools imports this module.
    from knight import estimate, tools

    try:
        entry = tools.parse_catalog(((root or repo_root()) / "catalog" / "tools.yaml").read_bytes())[tool]
        # As the gate reads it, and estimate._approval: a tool whose status the gate does not run has no class, and a
        # `profiles` key holding anything but false means the tool has profiles, so its class comes from the profile
        # named; a null, empty or non-mapping one gives no class at all.
        if entry.get("status") not in estimate.RUNNABLE:
            found = None
        elif "profiles" in entry and entry["profiles"] is not False:
            found = entry["profiles"].get(catalog_profile) if isinstance(entry["profiles"], dict) else None
        else:
            found = None if catalog_profile else entry.get("class")
    except (OSError, UnicodeDecodeError, yaml.YAMLError, KeyError, TypeError, AttributeError):
        return ""
    return found if isinstance(found, str) else ""


def ai_endpoint(call: dict[str, Any], verified_scope: dict[str, Any]) -> str | None:
    """The id of the one ai_endpoints entry of the signed scope whose target is an ai lane call's target, else None.

    Everything that asks the gate on behalf of a call sets it, as with egress_fields: the run loop, the planner's
    preflight and `knight gate check`, so a plan and a run of the same call get one answer. The gate refuses a call to
    an endpoint_bound tool without it, so zero entries or several for the target leave the call without one. The
    target is compared as written, as the gate compares it.
    """
    entries = verified_scope.get("ai_endpoints")
    if call.get("lane") != "ai" or not isinstance(entries, list):
        return None
    ids = [e.get("id") for e in entries if isinstance(e, dict) and e.get("target") == call.get("target")]
    if len(ids) == 1 and isinstance(ids[0], str) and ids[0]:
        return ids[0]
    return None


def mcp_server(call: dict[str, Any], verified_scope: dict[str, Any]) -> str | None:
    """The id of the one mcp_servers entry of the signed scope whose target is a lane mcp call's target and whose port
    is its egress_port, else None.

    Set where ai_endpoint is set, once the call's egress_port is known: the run loop, the planner's preflight and
    `knight gate check`. The gate refuses every lane mcp call without it, so zero entries or several for the target and
    port leave the call without one. The target is compared as written, as the gate compares it, and a port matches only
    as a whole number on both sides, so a boolean or a float never does.
    """
    entries = verified_scope.get("mcp_servers")
    port = call.get("egress_port")
    if call.get("lane") != "mcp" or not isinstance(entries, list) or type(port) is not int:
        return None
    ids = [e.get("id") for e in entries if isinstance(e, dict) and e.get("target") == call.get("target") and type(e.get("port")) is int and e.get("port") == port]
    if len(ids) == 1 and isinstance(ids[0], str) and ids[0]:
        return ids[0]
    return None


# The one tool and lane a caldera_servers entry serves: the emulate lane's analyze tool, caldera-import.
# The gate holds every emulate analyze call to caldera_server_ok, so a call of another such tool, which
# this names no server for, is refused there.
CALDERA_TOOL = ("emulate", "caldera-import")


def caldera_server(call: dict[str, Any], verified_scope: dict[str, Any]) -> str | None:
    """The id of the one caldera_servers entry of the signed scope whose target is a caldera-import call's target and
    whose port is its egress_port, else None.

    Named through scope_servers, where mcp_server is: the run loop, which drops a caller's value first (run.HARNESS_ONLY),
    `knight gate check`, which pops it first, and the planner's preflight, whose call holds the candidate's own fields
    alone. The gate refuses every emulate analyze call without it, so
    zero entries or several for the target and port leave the call without one. The target is compared as written, as
    the gate compares it, and a port matches only as a whole number on both sides, so a boolean or a float never does.
    """
    entries = verified_scope.get("caldera_servers")
    port = call.get("egress_port")
    if (call.get("lane"), call.get("tool")) != CALDERA_TOOL or not isinstance(entries, list) or type(port) is not int:
        return None
    ids = [e.get("id") for e in entries if isinstance(e, dict) and e.get("target") == call.get("target") and type(e.get("port")) is int and e.get("port") == port]
    if len(ids) == 1 and isinstance(ids[0], str) and ids[0]:
        return ids[0]
    return None


MODULE_CHECK = ("infra", "metasploit", "check")
MODULE_ALLOWLIST = "containers/metasploit/allowlist.yaml"


def module_family(call: dict[str, Any], root: Path | None = None) -> str | None:
    """The family of the module a metasploit check names, from the one entry of containers/metasploit/allowlist.yaml whose `ref` is the call's
    `module` input as written, else None. A caller's value is dropped first (run.HARNESS_ONLY).
    None for a file that does not read, by the reader the Atomic allowlist has, which takes no key twice; for a module listed
    twice; and for a family outside emulate_screen.MODULE_FAMILIES. The gate refuses a module check without a family, so each fails
    closed. No approval binds the family by itself: a module enters by an edit under containers/metasploit/ alone, and that moves the hash an
    approval binds only for a profile built from that folder, which the module check's profile must be, with a test."""
    inputs = call.get("inputs")
    module = inputs.get("module") if isinstance(inputs, dict) else None
    if (call.get("lane"), call.get("tool"), call.get("profile")) != MODULE_CHECK or not isinstance(module, str):
        return None
    try:
        doc = emulate_screen.load(((root or repo_root()) / MODULE_ALLOWLIST).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError, RecursionError, yaml.YAMLError):
        return None
    rows = doc.get("modules") if isinstance(doc, dict) and doc.get("format") == "knight-metasploit-allowlist/1" else None
    named = [row.get("family") for row in rows if isinstance(row, dict) and row.get("ref") == module] if isinstance(rows, list) else []
    return named[0] if len(named) == 1 and named[0] in emulate_screen.MODULE_FAMILIES else None


def scope_servers(call: dict[str, Any], verified_scope: dict[str, Any]) -> dict[str, str]:
    """The servers the signed scope names for a call by its target and egress_port, its mcp_server and its
    caldera_server, and the family of the module it checks (module_family), each only when one is named, so
    `call |= scope_servers(...)` sets what the harness names and no other key."""
    named = {"mcp_server": mcp_server(call, verified_scope), "caldera_server": caldera_server(call, verified_scope), "module_family": module_family(call)}
    return {key: value for key, value in named.items() if value is not None}


def api_fields(call: dict[str, Any], verified_scope: dict[str, Any], values: dict[str, Any] | None = None) -> dict[str, Any]:
    """For a web API scan (web, zap, profile api), the id of the one api_definitions entry of the signed scope that lists
    the call's pinned definition for its target, egress_port and scheme, with the call's methods and values words and its
    pin and scheme, which the gate holds to the entry again; {}
    for any other call and when zero entries or several fit.

    Set where mcp_server is set, once the call's egress_port is known: the run loop, the planner's preflight and
    `knight gate check`. `values` is the profile's reading of the call's inputs, defaults applied; when it is not given
    the zap.api profile reads the call's inputs here, and a call it refuses gets {}. The gate refuses a web API scan
    without the fields. The target is compared as written, as the gate compares it, and a port matches only as a whole
    number on both sides.
    """
    port = call.get("egress_port")
    entries = verified_scope.get("api_definitions")
    if (call.get("lane"), call.get("tool"), call.get("profile")) != ("web", "zap", "api") or not isinstance(entries, list) or type(port) is not int:
        return {}
    if values is None:
        try:
            values = load("web", "zap", catalog_profile="api").values(call.get("inputs") if isinstance(call.get("inputs"), dict) else {})
        except (ProfileError, TypeError):
            return {}
    pin, scheme = values.get("definition"), values.get("scheme")
    ids = [e.get("id") for e in entries if isinstance(e, dict) and e.get("target") == call.get("target") and type(e.get("port")) is int
           and e.get("port") == port and e.get("sha256") == pin and e.get("scheme") == scheme]
    if len(ids) != 1 or not isinstance(ids[0], str) or not ids[0]:
        return {}
    return {"api_definition": ids[0], "api_methods": values.get("methods"), "api_values": values.get("values"), "api_sha256": pin,
            "api_scheme": scheme}


def _osint_port(tool: Any, root: Path | None, service: Any = None) -> dict[str, Any]:
    # Imported here: knight.tools imports this module. The port is the gate's input, so the catalog is read as the
    # gate reads it, and a catalog tools.parse_catalog refuses (a CatalogError, a TypeError) gives no port.
    from knight import tools

    try:
        held = tools.parse_catalog(((root or repo_root()) / "catalog" / "tools.yaml").read_bytes())[tool]["osint"]
        port = held["services"][service]["port"] if service is not None and held.get("program") is True else held.get("egress_port")
    except (OSError, UnicodeDecodeError, yaml.YAMLError, KeyError, TypeError, AttributeError):
        return {}
    return {"egress_port": port} if type(port) is int else {}


def fill(template: list[str], slots: dict[str, str]) -> list[str]:
    out = []
    for arg in template:
        m = SLOT.match(arg)
        held = VALUE_SLOT.match(arg) if m is None else None
        if held is not None and held.group(2) in slots:
            # A capture_ref input inside its word (VALUE_SLOT): the name and its equals sign, then the input's value,
            # which is a capture's SHA-256 and nothing else, held here beside the word it fills.
            value = str(slots[held.group(2)])
            if not SHA256_HEX.fullmatch(value):
                raise ProfileError(f"slot {held.group(2)} inside a word takes a SHA-256 alone: 64 lower-case hex digits")
            out.append(held.group(1) + value)
        elif m is None:
            out.append(arg)
        elif m.group(1) in slots:
            value = str(slots[m.group(1)])
            if value.startswith("-") or not value:
                raise ProfileError(f"slot {m.group(1)} value {value!r} would read as a flag")
            out.append(value)
        else:
            # Unfilled slots stay as written, so the template hash is stable
            # before the address is known.
            out.append(arg)
    return out


def args_sha256(template_argv: list[str], family: int = 4, sensor: str | None = None) -> str:
    """The argument hash an approval binds: the argv with every slot filled but the resolved address and a plant's own
    document id ({ai.canary_doc} of a profile with no plant_ref input), which run.py fills beside the address.

    A family 4 call hashes the argv alone, the bytes an older Knight hashed; a family 6 call hashes it after
    FAMILY_MARKER, so the two families never share a hash, even for a profile whose command line is the same in both. A
    capture call hashes it after SENSOR_MARKER and `sensor`, its sensor's daemon id; every other call names none.
    """
    if family not in FAMILIES:
        raise ProfileError(f"address family {family!r} is not 4 or 6")
    hashed = [*([SENSOR_MARKER + sensor] if sensor is not None else []), *([FAMILY_MARKER] if family != 4 else []), *template_argv]
    return hashlib.sha256(json.dumps(hashed, separators=(",", ":")).encode()).hexdigest()


def seccomp_path(name: str, root: Path | None = None) -> Path:
    """Where the seccomp profile a profile names lives: sandbox/seccomp/<name>.json under the repository root (the checkout by default)."""
    if not NAME.fullmatch(name):
        raise ProfileError(f"seccomp {name!r} must name a file of sandbox/seccomp/ by its plain name, such as zap-active")
    base = root or repo_root()
    if (link := layout.linked(SECCOMP_FOLDER, base)) is not None:
        raise ProfileError(f"{link} is a symbolic link; the seccomp profiles are read from a real folder of the repository")
    return layout.folder(SECCOMP_FOLDER, base) / f"{name}.json"


# The signed-in workflow map, whose browser carries a test account's session, reaches its target
# only through the call's recording relay too, in the relay's workflow mode, which keys its capture's digests with the
# call's key (relaycall.Spec's signin_path), and so does its variant, which runs the flow twice. Their command
# lines name no {api_map.pages}, so they are named here by id.
VARIANT_PROFILE = "playwright.variant"
WORKFLOW_PROFILES = ("playwright.workflow", VARIANT_PROFILE)


def workflow_mode(prof: Profile) -> bool:
    """Whether the profile is a signed-in workflow map or its variant (WORKFLOW_PROFILES): its relay runs in the workflow mode and its
    tool takes two frames on standard input, the account's and the call's key."""
    return prof.data.get("id") in WORKFLOW_PROFILES


def maps_pages(prof: Profile) -> bool:
    """Whether the profile's command line names {api_map.pages} (API_MAP_PAGES_SLOT): a browser map, whose browser
    reaches its target only through the call's recording relay, so every backend runs it with one and every other
    profile with none (container.check_relay), and the run loop asks the same (run.maps_pages)."""
    return _names_pages(prof.data)


def behind_relay(prof: Profile) -> bool:
    """Whether a call to the profile runs behind its recording relay (sandbox/proxy/relay.py), the one door out of its browser:
    a browser map (maps_pages), a disguised crawl, whose parser is one of DISGUISED_PARSERS, or a
    signed-in workflow map or its variant (workflow_mode). Every other profile runs with none.

    The one predicate, by this one name: every relay site asks it, the backend's relay check (container.check_relay), the
    exec hash's relay image (binding.members), the knight-net export (images.net_images) and the run loop's relay
    refusals, hold and launch. A further kind of profile is added here and in tests/test_profile.py's table, so no site
    can miss one. The browser map's page list alone still asks maps_pages."""
    return maps_pages(prof) or prof.data.get("parser") in DISGUISED_PARSERS or workflow_mode(prof)


def _names_pages(data: dict[str, Any]) -> bool:
    """maps_pages on a profile's raw data, as validate reads it before any Profile is made: the slot in a mode's
    template (argv_by_profile) or one an input adds (argv_when_set), since a page list is a page list wherever the
    command line takes it. A resolve step's template (resolve_argv) is not read: it is
    filled with the target alone, so a slot there maps no pages."""
    slot = "{" + API_MAP_PAGES_SLOT + "}"
    # A profile built with no command line table, as a test or a live probe builds one, maps no pages.
    templates = [*(data.get("argv_by_profile") or {}).values(), *(data.get("argv_when_set") or {}).values()]
    return any(isinstance(template, list) and slot in template for template in templates)


def load(lane: str, tool: str, root: Path | None = None, catalog_profile: str | None = None) -> Profile:
    """The profile for this lane and tool, and for a catalog profile when the call names one."""
    return read(lane, tool, root, catalog_profile)[0]


def read(lane: str, tool: str, root: Path | None = None, catalog_profile: str | None = None) -> tuple[Profile, str, bytes]:
    """The profile, its path under the repository root and the exact bytes it was parsed from, so a caller can fingerprint what it read."""
    if not NAME.fullmatch(lane) or not NAME.fullmatch(tool) or (catalog_profile is not None and not NAME.fullmatch(catalog_profile)):
        raise ProfileError(f"bad lane, tool or profile name {lane!r}/{tool!r}/{catalog_profile!r}")
    name = f"{tool}.{catalog_profile}.yaml" if catalog_profile else f"{tool}.yaml"
    path = (root or repo_root()) / "profiles" / lane / name
    # The refusal names the file by its place under the repository root, never by the absolute path an OSError's text
    # holds: the run loop records the sentence as the call's reason, the chain keeps it, and a report prints it, so an
    # absolute path would put the operator's home folder in every tier.
    shown = f"profiles/{lane}/{name}"
    whose = f"{lane}/{tool}{'/' + catalog_profile if catalog_profile else ''}"
    try:
        raw = path.read_bytes()
        data = onekey.load(raw.decode("utf-8"))
    except OSError as exc:
        raise ProfileError(f"no usable profile for {whose}: {shown}: {exc.strerror or type(exc).__name__}") from exc
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        # Neither names a path: the YAML is parsed from text, which its marks call "<unicode string>".
        raise ProfileError(f"no usable profile for {whose}: {shown}: {exc}") from exc
    validate(data, lane, tool)
    if data.get("catalog_profile") != catalog_profile:
        raise ProfileError(f"profile file {name} is for catalog profile {data.get('catalog_profile')!r}, not {catalog_profile!r}")
    return Profile(data), f"profiles/{lane}/{name}", raw


# The inputs the call names, each with what a default's refusal says the call names: the other MCP server, passed whole
# in every template, or jwt_tool live's token check, whose signed path and canary every template takes by
# IDENTITY_SLOTS. Either way args_sha256 binds what the call sends.
NAMED_BY_CALL = {"mcp_server_ref": "the server", "token_check_ref": "the token check"}


def _validate_named_by_call(name: str, spec: dict[str, Any], data: dict[str, Any]) -> None:
    """An input of a type NAMED_BY_CALL holds takes no default, since the call names it. An mcp_server_ref is passed
    whole in every argument template, so args_sha256 binds that value and no other. A token_check_ref is one input of
    an identity lane profile that takes its key on standard input, and every template passes both IDENTITY_SLOTS, the
    signed entry's path and canary, so args_sha256 binds those and the input's own text reaches no request."""
    kind = spec["type"]
    if kind not in NAMED_BY_CALL:
        return
    if "default" in spec:
        raise ProfileError(f"{kind} input {name} takes no default; the call names {NAMED_BY_CALL[kind]}")
    if kind == "token_check_ref":
        if data.get("lane") != "identity" or data.get("credential_delivery") != "stdin" or [
                other.get("type") for other in data["inputs"].values()].count(kind) != 1:
            raise ProfileError(f"token_check_ref input {name} must be the one such input of an identity lane profile that takes its key on standard input")
        if not all("{identity.path}" in argv and "{identity.canary}" in argv for argv in data["argv_by_profile"].values()):
            raise ProfileError(f"token_check_ref input {name} needs {{identity.path}} and {{identity.canary}} in every argument template")
        return
    if not all("{inputs." + name + "}" in argv for argv in data["argv_by_profile"].values()):
        raise ProfileError(f"{kind} input {name} must be passed in every argument template, so args_sha256 binds it")


def _validate_port_list(name: str, spec: dict[str, Any], tool: str) -> None:
    """A port list input's most items, and its protocol, which naabu's UDP list alone names."""
    if spec["type"] == "port_list" and not (type(spec.get("max_items")) is int and spec["max_items"] >= 1):
        raise ProfileError(f"port_list input {name} needs a whole-number max_items of at least 1")
    if "protocol" in spec and (spec["type"] != "port_list" or spec["protocol"] != "udp" or tool != "naabu"):
        raise ProfileError(f"input {name} names a protocol, which only a port_list of naabu's may, and only udp: naabu alone reads u: before a port as Knight writes it")


def _refuse_service_slot(arg: str, named: re.Match[str] | None, slots_ok: Any) -> None:
    """The outside service's slot stands in an osint profile that goes through the egress proxy, and nowhere else."""
    if named and named.group(1) == SERVICE_SLOT and SERVICE_SLOT not in slots_ok:
        raise ProfileError(f"slot {arg} is filled only for an osint profile that goes through the egress proxy")


def validate(data: Any, lane: str, tool: str) -> None:
    if not isinstance(data, dict):
        raise ProfileError("profile is not a mapping")
    for key in ("tool", "lane", "class", "binary", "inputs", "argv_by_profile", "forbidden_flags"):
        if key not in data:
            raise ProfileError(f"profile is missing {key}")
    if data["tool"] != tool or data["lane"] != lane:
        raise ProfileError(f"profile is for {data['lane']}/{data['tool']}, not {lane}/{tool}")
    if ("image" in data) == ("build" in data):
        raise ProfileError("profile needs exactly one of image (pinned by digest) or build (a folder in this repository)")
    if "image" in data and not DIGEST.match(data["image"]):
        raise ProfileError(f"image {data['image']!r} is not pinned by sha256 digest")
    if "build" in data and not (isinstance(data["build"], str) and NAME.fullmatch(data["build"])):
        raise ProfileError(f"build {data['build']!r} must name one folder by its short name, such as nmap for containers/nmap")
    specs = data["inputs"]
    if not isinstance(specs, dict) or not all(isinstance(v, dict) and v.get("type") in INPUT_TYPES and NAME.fullmatch(str(k)) for k, v in specs.items()):
        raise ProfileError(f"every input needs a type from {sorted(INPUT_TYPES)}")
    for name, spec in specs.items():
        if spec["type"] == "enum" and not (isinstance(spec.get("values"), list) and spec["values"]):
            raise ProfileError(f"enum input {name} needs values")
        _validate_port_list(name, spec, tool)
        if spec["type"] == "word_set":
            words = spec.get("values")
            if not (isinstance(words, list) and words and all(isinstance(w, str) and WORD.fullmatch(w) for w in words)
                    and len(set(words)) == len(words) and type(spec.get("max_items")) is int and 1 <= spec["max_items"] <= len(words)
                    and ("default" not in spec or _word_set_ok(spec["default"], spec))):
                raise ProfileError(f"word_set input {name} needs values, a list of distinct words of lower-case letters, digits, underscores, dots and dashes that start with a letter, "
                                   "and a whole-number max_items from 1 to their count, and a default, if any, of its own words")
        if spec["type"] == "seed_list":
            _validate_seed_list(name, spec, data)
        if spec["type"] == "int" and not (type(spec.get("min")) is int and type(spec.get("max")) is int and spec["min"] <= spec["max"]):
            raise ProfileError(f"int input {name} needs whole-number min and max")
        # A finding is looked up by the harness, so a profile gives none by default and the call must name one.
        if spec["type"] == "finding" and "default" in spec and not (isinstance(spec["default"], str) and FINDING_ID.fullmatch(spec["default"])):
            raise ProfileError(f"finding input {name} has a default that is not a finding id")
        if spec["type"] == "sha256":
            if not (type(spec.get("max_bytes")) is int and spec["max_bytes"] >= 1):
                raise ProfileError(f"sha256 input {name} needs a whole-number max_bytes of at least 1")
            # The harness reads at most the cap plus one byte of the member, so the cap is bounded before any read.
            if spec["max_bytes"] > MAX_INPUT_BYTES:
                raise ProfileError(f"sha256 input {name} needs a max_bytes of at most {MAX_INPUT_BYTES}, got {spec['max_bytes']}")
            # The call names the member's hash, so args_sha256 binds that member and no other.
            if "default" in spec:
                raise ProfileError(f"sha256 input {name} takes no default; the call names the hash")
            if not all("{inputs." + name + "}" in argv for argv in data["argv_by_profile"].values()):
                raise ProfileError(f"sha256 input {name} must be passed in every argument template, so args_sha256 binds it")
        _validate_named_by_call(name, spec, data)
        if spec["type"] == "objective_ref":
            # The call names the id; the harness fills {ai.objective} with that entry's text, so every template carries
            # the slot and args_sha256 binds the text an approval covers.
            if "default" in spec:
                raise ProfileError(f"objective_ref input {name} takes no default; the call names the id")
            if not all("{ai.objective}" in argv for argv in data["argv_by_profile"].values()):
                raise ProfileError(f"objective_ref input {name} needs {{ai.objective}} in every argument template, so args_sha256 binds its text")
        if spec["type"] == "plant_ref":
            # The call names the plant; the harness fills {ai.canary_doc} with that plant's document id, so every
            # template carries the slot and args_sha256 binds the document an approval covers.
            if "default" in spec:
                raise ProfileError(f"plant_ref input {name} takes no default; the call names the plant")
            if not all("{" + CANARY_DOC_SLOT + "}" in argv for argv in data["argv_by_profile"].values()):
                raise ProfileError(f"plant_ref input {name} needs {{{CANARY_DOC_SLOT}}} in every argument template, so args_sha256 binds its document")
    objective_refs = [name for name, spec in specs.items() if spec["type"] == "objective_ref"]
    for kind in ("objective_ref", "plant_ref"):
        if len([name for name, spec in specs.items() if spec["type"] == kind]) > 1:
            raise ProfileError(f"a profile takes at most one {kind} input")
    _validate_operator_refs(data, lane)
    forbidden = _forbidden_flags(data["forbidden_flags"], tool)
    templates = list(data["argv_by_profile"].values()) + ([data["resolve_argv"]] if "resolve_argv" in data else [])
    if "proxy" in data:
        _validate_proxy(data, lane)
    if "broker" in data:
        _validate_broker(data["broker"], lane)
    if "credential_delivery" in data or "reads_key_once" in data:
        _validate_delivery(data)
    if "model_pipe" in data:
        _validate_pipe(data, lane)
    _refuse_capabilities(data)
    _refuse_unread_secrets(data)
    if data.get("binary") == APIMAP_BINARY and not _names_pages(data):
        raise ProfileError("a profile that runs the browser API mapper names its page list ({" + API_MAP_PAGES_SLOT
                           + "}), so it runs behind the recording relay")
    _validate_emulate(data, specs, lane)
    _validate_nuclei(data, lane, tool)
    slots_ok = (KNOWN_SLOTS | {f"inputs.{k}" for k in specs} | ({BROKER_SLOT} if "broker" in data else set())
                | (PROXY_SLOTS if "proxy" in data else set()) | ({SERVICE_SLOT} if "proxy" in data and lane == "osint" else set())) - _refused_account_slots(data, lane) - _refused_identity_slots(data)
    for argv in templates:
        if not argv or argv[0] != tool:
            raise ProfileError(f"argument template must start with {tool}")
        for arg in argv:
            if not isinstance(arg, str):
                raise ProfileError(f"argument {arg!r} is not a string")
            if forbidden.refuses(arg):
                raise ProfileError(f"argument {arg} is a forbidden flag")
            m = _account_slot(SLOT.match(arg), arg, slots_ok)
            if m and m.group(1) == BROKER_SLOT and BROKER_SLOT not in slots_ok:
                raise ProfileError(f"slot {arg} is filled only for a profile with a broker map, and this profile names none")
            if m and m.group(1) in PROXY_SLOTS and m.group(1) not in slots_ok:
                raise ProfileError(f"slot {arg} is filled only for a profile with a proxy map, and this profile names none")
            _refuse_service_slot(arg, m, slots_ok)
            if m and m.group(1) in AI_SLOTS | OBJECTIVE_SLOTS | CANARY_SLOTS | {CANARY_DOC_SLOT} and lane != "ai":
                raise ProfileError(f"slot {arg} is filled only for a profile in the ai lane")
            if m and m.group(1) in OBJECTIVE_SLOTS and not objective_refs:
                raise ProfileError(f"slot {arg} is filled only for a profile with an objective_ref input")
            if m and m.group(1) in MCP_SLOTS and lane != "mcp":
                raise ProfileError(f"slot {arg} is filled only for a profile in the mcp lane")
            if m and m.group(1) not in slots_ok:
                raise ProfileError(f"unknown slot {arg}")
            if "{" in arg and not m and not _capture_value_slot(arg, specs):
                raise ProfileError(f"slot {arg} must be a whole argument")
    if "family_args" in data:
        _validate_family_args(data["family_args"], forbidden)
    _validate_setting_tables(data)
    if "argv_when_set" in data:
        _validate_argv_when_set(data, forbidden, slots_ok)
        templates += list(data["argv_when_set"].values())
    _validate_held_flag([*templates, *data.get("family_args", {}).values()], tool)
    _validate_one_target(data)
    mode_input = data.get("mode_input", "port_profile")
    if specs.get(mode_input, {}).get("type") != "enum" or set(specs[mode_input]["values"]) != set(data["argv_by_profile"]):
        raise ProfileError(f"mode input {mode_input} must be an enum whose values match argv_by_profile")
    # A misspelled parser would fail only once the tool had run against the target, so load refuses it. A profile in
    # the osint lane names a parser of kind osint, from osint_parse.py, and a profile in any other lane one of kind tool.
    # A sensor parser reads a sensor's output, never a tool's, so a profile in any lane naming one is refused first, in
    # the words scripts/check_repo.py uses for a tracked profile.
    if "parser" in data:
        parser, kind = data["parser"], "osint" if lane == "osint" else "tool"
        entry = parsers.REGISTRY.get(parser) if isinstance(parser, str) else None
        if entry is not None and entry.kind == "sensor":
            raise ProfileError(parsers.SENSOR_REFUSAL)
        if not (
            isinstance(parser, str)
            and parser in parsers.REGISTRY
            and parsers.REGISTRY[parser].kind == kind
        ):
            raise ProfileError(f"parser {parser!r} is not a registered {kind} parser")
    # After the parser is known to be registered, so a sensor parser or a misspelled one is refused in its own words.
    if "conversations" in data or data.get("parser") == PYRIT_PARSER:
        _validate_conversations(data)
    if "output" in data:
        _validate_output(data["output"], "parser" in data, f"{lane}/{tool}")
    if "attack" in data:
        _validate_attack(data["attack"])
    if "atlas" in data:
        # The lane the profile is loaded under decides, and it equals the file's own lane by the check above.
        if lane not in ATLAS_LANES:
            raise ProfileError("atlas names MITRE ATLAS ids, which only an ai or mcp profile may carry")
        _validate_atlas(data["atlas"])
    if "cleanup" in data and not (isinstance(data["cleanup"], str) and data["cleanup"].strip()):
        raise ProfileError("cleanup must say in words how the step is undone")
    # Before the estimate, whose rule follows from the network: a profile of the wrong kind is told so, not that its floor is off.
    _validate_network(data, lane, templates, data.get("isolation", DEFAULT_ISOLATION))
    if "network" in data and lane != ARTIFACT_LANE:
        _validate_no_network(data, lane, specs, templates)
    if lane == CLUSTER_LANE:
        _validate_cluster(data, specs)
    _validate_estimate(data.get("estimate"), specs, data["argv_by_profile"], silent=unguarded(data), no_network="network" in data)
    # A one-port profile names the port input its command uses, and every template must pass that input,
    # so the port the gate and the egress guard read is the port the tool is told to reach.
    if "egress_port" in data:
        name = data["egress_port"]
        if not isinstance(name, str) or specs.get(name, {}).get("type") != "port":
            raise ProfileError(f"egress_port {name!r} must name an input of type port")
        if not all("{inputs." + name + "}" in argv for argv in data["argv_by_profile"].values()):
            raise ProfileError(f"egress_port {name} must be passed in every argument template")
    # A finding input names the one request a replay resends: the harness looks it up on the call's scheme and one
    # port and fills the replay slots from it, so only such a profile may use those slots.
    finding_inputs = [k for k, v in specs.items() if v["type"] == "finding"]
    if finding_inputs and (len(finding_inputs) > 1 or "egress_port" not in data or specs.get("scheme", {}).get("type") != "enum"):
        raise ProfileError("a profile takes at most one finding input, and only with a scheme input and an egress_port")
    if not finding_inputs and any(a in REPLAY_SLOTS for argv in templates for a in argv):
        raise ProfileError("the replay slots are filled only from a finding input, and this profile has none")
    _validate_replay_methods(data, specs, templates, bool(finding_inputs))
    tmp = data.get("tmp_mb", DEFAULT_TMP_MB)
    if type(tmp) is not int or not 1 <= tmp <= MAX_TMP_MB:
        raise ProfileError(f"tmp_mb {tmp!r} must be a whole number of megabytes from 1 to {MAX_TMP_MB}")
    isolation = data.get("isolation", DEFAULT_ISOLATION)
    if not (isinstance(isolation, str) and isolation in ISOLATION_CLASSES):
        raise ProfileError(f"isolation {isolation!r} must be one of {', '.join(ISOLATION_CLASSES[:-1])} and {ISOLATION_CLASSES[-1]}")
    # The osint lane runs every source's fetcher under runc and judges no class (osint.py), so a class named there
    # would be hashed into exec_sha256 and recorded for a container that never ran under it.
    if lane == "osint" and isolation != DEFAULT_ISOLATION:
        raise ProfileError(f"isolation {isolation!r} is refused in the osint lane, which runs every source under runc")
    if "seccomp" in data:
        named = data["seccomp"]
        if not (isinstance(named, str) and NAME.fullmatch(named)):
            raise ProfileError(f"seccomp {named!r} must name a file of sandbox/seccomp/ by its plain name, such as zap-active")
        if isolation != DEFAULT_ISOLATION:
            raise ProfileError(f"seccomp is for a runc profile, and this one names isolation {isolation!r}")
        if "resolve_argv" in data:
            # run.resolve runs a profile with its own resolve step as its lookup, under an Isolation that binds no seccomp
            # hash, so _seccomp_copy would refuse each of its lab-name lookups.
            raise ProfileError("seccomp is refused on a profile with its own resolve_argv: its name lookup runs the same profile under no bound seccomp hash")
    elif data["class"] == "exploit" and isolation == DEFAULT_ISOLATION:
        # check_repo's check_seccomp holds this in CI; here it holds when the profile is read, so a profile file edited
        # on the operator's machine without its key never runs exploit class work under Docker's default.
        raise ProfileError("an exploit class profile under runc names a seccomp profile of sandbox/seccomp/, such as zap-active; this one names none")
    elif finding_inputs and isolation == DEFAULT_ISOLATION:
        # The same rule as check_repo's seccomp_holder, held when the profile is read: a replay takes the class of the
        # work it replays (the gate's call_class reads replay_of), so a profile that takes a finding runs exploit class
        # work whatever class its own file says, and never under Docker's default.
        raise ProfileError("a runc profile that takes a finding, whose replay of exploit work is exploit class, names a seccomp profile of sandbox/seccomp/, such as replay; this one names none")
    _validate_time(data, specs)


def _validate_time(data: dict[str, Any], specs: dict[str, Any]) -> None:
    """`timeout_seconds`, and the keys beside it that say how a call's time limit grows (Profile.time_limit): `time_input`,
    the call's own minutes, and `attempts_at_most`, what a mode sends. With both, 0 minutes is the default and leaves the
    time to what the mode sends."""
    timeout = data.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
    if type(timeout) is not int or timeout < 1:
        raise ProfileError(f"timeout_seconds {timeout!r} must be a whole number of seconds, at least 1")
    if "time_input" in data:
        # The two gated classes, and a replay, whose call a signature binds when the finding it tries came of exploit work.
        if data["class"] in ("exploit", "capture") or any(spec["type"] == "finding" for spec in specs.values()):
            raise ProfileError("time_input is for a profile no approval binds: the minutes stand on no command line, so a signature over the call would not hold them")
        spec = specs.get(data["time_input"]) if isinstance(data["time_input"], str) else None
        least, usual = (0, 0) if "attempts_at_most" in data else (1, timeout)
        if spec is None or spec["type"] != "int" or spec["min"] < least or spec.get("default", -1) * 60 != usual:
            raise ProfileError("time_input must name an int input, the call's minutes: at least 1 with timeout_seconds as its default, or 0 as its default beside attempts_at_most")
    if "attempts_at_most" in data:
        # What time_limit adds: read after the estimate and the modes were checked, so each mode has a floor here.
        attempts, floors = data["attempts_at_most"], data["estimate"].get("requests_at_least") or {}
        if not isinstance(attempts, dict) or not attempts or not all(
                type(n) is int and mode in floors and n <= MAX_ATTEMPTS and n >= (floors[mode] if type(floors[mode]) is int else 1) for mode, n in attempts.items()):
            raise ProfileError(f"attempts_at_most must give modes of the profile a whole number each, from the estimate's floor of that mode to {MAX_ATTEMPTS}")


def _refuse_capabilities(data: dict[str, Any]) -> None:
    """A profile adds no capability when its tool is handed a key, by a broker or on its standard input, or reaches its
    target through the egress proxy or the recording relay (a browser map or a disguised crawl, behind_relay's two):
    `SETUID` or `SETGID` would let the tool become the one user its guard lets out, the proxy's or the relay's (the
    relay wiring, for the crawl)."""
    if not data.get("capabilities"):
        return
    if "broker" in data or "credential_delivery" in data:
        raise ProfileError("a profile whose tool is handed a key, by a broker or on its standard input, adds no capability")
    if "proxy" in data:
        raise ProfileError("a profile whose tool reaches its target through the egress proxy adds no capability")
    if _names_pages(data) or data.get("parser") in DISGUISED_PARSERS:
        raise ProfileError("a profile whose browser reaches its target through the recording relay adds no capability")


# The keys of a profile that reaches something over a network, which one that has none may not hold.
NETWORK_KEYS = ("egress_port", "proxy", "broker", "credential_delivery", "model_pipe", "resolve_argv", "family_args", "capabilities")


def _validate_network(data: dict[str, Any], lane: str, templates: list[list[str]], isolation: str) -> None:
    """A profile of lane re reads one artifact, on no network, and no other lane's profile reads one (decision 0020).

    `network: none` is the one value the key takes; a profile without it runs behind a guard, as every one did before
    the key. It goes with the gvisor class, which runs on no network alone, and with one artifact input, whose bytes
    reach the tool through the in-image wrapper, so the profile declares `output`. Its image is a build folder, never a
    pinned image, so the id `knight re images export` recorded on the Mac decides what runs. The input takes no default and no
    template names it: the call's `artifact` field, which the gate judges, is the artifact's name, and the harness holds
    the two equal. Beside it stand only the plain types of ARTIFACT_PLAIN: a sha256 input's member is a file of the Knight
    home that nobody signed for and the gate never judged, and the next type that reads a file is refused until a commit
    adds it here. Nothing in the profile may name a target, an address or a key that belongs to a network."""
    network, named = data.get("network"), [name for name, spec in data["inputs"].items() if spec["type"] == "artifact"]
    if "network" in data and network != ARTIFACT_NETWORK:
        raise ProfileError(f"network {network!r} is refused: the key takes {ARTIFACT_NETWORK!r} alone, and a profile without it runs behind a guard")
    if lane != ARTIFACT_LANE:
        if named:
            raise ProfileError(f"an artifact input belongs to lane {ARTIFACT_LANE}, whose calls read an artifact and reach nothing")
        return
    if network != ARTIFACT_NETWORK or len(named) != 1 or isolation != "gvisor" or "output" not in data:
        raise ProfileError(f"a profile of lane {ARTIFACT_LANE} names network none, isolation gvisor, one artifact input and an output manifest")
    if "build" not in data:
        # A pinned image would reach the call by its registry digest alone, past the id the Mac recorded (images._re_loaded).
        raise ProfileError(f"a profile of lane {ARTIFACT_LANE} names a build folder and never a pinned image: knight-re runs only the images "
                           "Knight builds, saved by knight re images export and used by the id it recorded")
    (name,) = named
    spec = data["inputs"][name]
    if set(spec) != {"type", "max_bytes"} or type(spec["max_bytes"]) is not int or not 1 <= spec["max_bytes"] <= MAX_INPUT_BYTES:
        raise ProfileError(f"artifact input {name} needs a whole-number max_bytes from 1 to {MAX_INPUT_BYTES}, and no other key")
    if pinned := [name for name, spec in data["inputs"].items() if spec["type"] == "sha256"]:
        raise ProfileError(f"a profile of lane {ARTIFACT_LANE} takes no sha256 input, and this one names {pinned[0]}: its bytes are the artifact's, "
                           "from the engagement's evidence, for the hash the gate judged")
    if other := [(name, spec["type"]) for name, spec in data["inputs"].items() if spec["type"] not in ("artifact", *ARTIFACT_PLAIN)]:
        raise ProfileError(f"a profile of lane {ARTIFACT_LANE} takes one artifact and inputs of type {', '.join(ARTIFACT_PLAIN)} alone, and {other[0][0]} is a {other[0][1]}")
    if held := [key for key in NETWORK_KEYS if data.get(key)]:
        raise ProfileError(f"a profile that runs on no network names no {held[0]}")
    reaching = {"{inputs." + name + "}", *TARGET_SLOTS}
    if any(arg in reaching for argv in templates for arg in argv):
        raise ProfileError("a profile that reads an artifact passes the tool no target, no address and no hash: its bytes are the tool's standard input")


def _refuse_unread_secrets(data: dict[str, Any]) -> None:
    """A profile whose tool is handed a secret, or plants or asks for a marker, never names the parser of a tool with no reader:
    `knight output` shows that output as it stands, and a reader is what would drop the secret."""
    if data.get("parser") != UNREAD_PARSER:
        return
    words = [w for argv in data["argv_by_profile"].values() for w in argv] + [w for argv in (data.get("argv_when_set") or {}).values() for w in argv]
    slots = (*ACCOUNT_SLOTS, CANARY_DOC_SLOT, OBTAIN_FORM_SLOT)
    if any(key in data for key in ("broker", "credential_delivery", "model_pipe")) or any(f"{{{slot}}}" in str(w) for w in words for slot in slots):
        raise ProfileError(f"a profile whose tool is handed a key, an account or a marker names a parser of its own, never {UNREAD_PARSER}: the "
                           "operator reads that output as it stands")


def _refused_identity_slots(data: dict[str, Any]) -> frozenset[str]:
    """IDENTITY_SLOTS for a profile with no token_check_ref input, since no signed entry fills them for it, and none for
    one with such an input: validate takes them out of the slots it allows."""
    inputs = data.get("inputs")
    named = isinstance(inputs, dict) and any(isinstance(spec, dict) and spec.get("type") == "token_check_ref" for spec in inputs.values())
    return frozenset() if named else IDENTITY_SLOTS


def _refused_account_slots(data: dict[str, Any], lane: str) -> frozenset[str]:
    """The account and emulate slots a profile may not name. A profile of the account route's table
    (accountsource.ROUTES) that takes its key on standard input (credential_delivery: stdin) may name the slots its row's
    kind fills: ACCOUNT_SLOTS for a password row, EMULATE_SLOTS for an ssh_key row (run.account_slots,
    run.emulate_slots). Every other profile may name neither. The sensor slots go to the one profile that
    records traffic alone (records_traffic). validate takes them out of the slots it allows."""
    kinds = {r[3] for r in accountsource.ROUTES if (r[0], r[1], r[2]) == (lane, data.get("tool"), data.get("catalog_profile"))}
    stdin = data.get("credential_delivery") == "stdin"
    refused = set(ACCOUNT_SLOTS | EMULATE_SLOTS)
    if stdin and "password" in kinds:
        refused -= ACCOUNT_SLOTS
    if stdin and "ssh_key" in kinds:
        refused -= EMULATE_SLOTS
    return frozenset(refused) | (frozenset() if records_traffic(data) else SENSOR_SLOTS)


def _validate_nuclei(data: dict[str, Any], lane: str, tool: str) -> None:
    """A nuclei profile (NUCLEI_TOOL) is the catalog profile of one of NUCLEI_SETS, and runs that set alone: it runs the
    image's wrapper (NUCLEI_WRAPPER), the one reader of the set flag; each of its argument templates names
    NUCLEI_SET_FLAG exactly once, followed by its catalog profile; and the arguments a family or a set input adds
    (family_args, argv_when_set) name the flag never, so no call to a scan class profile reaches an exploit set. A flag
    counts in any spelling of dashes, as the wrapper's own reader would see one."""
    if (lane, tool) != NUCLEI_TOOL:
        if any(spec["type"] == NUCLEI_CHECKS for spec in data["inputs"].values()):
            raise ProfileError(f"an input of type {NUCLEI_CHECKS} names checks of nuclei's image, so only a nuclei profile takes one")
        return
    name = data.get("catalog_profile")
    if name not in NUCLEI_SETS:
        raise ProfileError(f"a nuclei profile is the catalog profile of one of its template sets {list(NUCLEI_SETS)}, not {name!r}")
    if data.get("binary") != NUCLEI_WRAPPER:
        raise ProfileError(f"a nuclei profile runs the image's wrapper {NUCLEI_WRAPPER}, the one reader of {NUCLEI_SET_FLAG}, not {data.get('binary')!r}")
    flag = NUCLEI_SET_FLAG.lstrip("-")

    def at(argv: Any) -> list[int]:
        return [i for i, a in enumerate(argv) if isinstance(a, str) and a.split("=", 1)[0].lstrip("-") == flag] if isinstance(argv, list) else []

    for argv in data["argv_by_profile"].values():
        found = at(argv)
        if len(found) != 1 or argv[found[0]] != NUCLEI_SET_FLAG or found[0] + 1 >= len(argv) or argv[found[0] + 1] != name:
            raise ProfileError(f"every argument template of a nuclei profile names {NUCLEI_SET_FLAG} once, followed by its catalog profile {name}")
        for word, value in NUCLEI_PICK:
            if argv.count(word) != 1 or argv[argv.index(word) + 1:][:1] != [value]:
                raise ProfileError(f"every argument template of a nuclei profile names {word} once, followed by {value}")
    offered = list(nuclei_list.offered(name))
    kind = "enum" if name == nuclei_list.SERVICES else NUCLEI_CHECKS
    if (data.get("inputs") or {}).get("checks") != {"type": kind, "values": offered, "default": "all"}:
        raise ProfileError(f"the checks input of nuclei's {name} profile is of type {kind} with {offered}, the picks that hold a template of its set, all by default")
    added = [*(data.get("family_args") or {}).values(), *(data.get("argv_when_set") or {}).values()] if all(
        isinstance(data.get(k) or {}, dict) for k in ("family_args", "argv_when_set")) else []
    if any(at(extra) for extra in added):
        raise ProfileError(f"a nuclei profile names {NUCLEI_SET_FLAG} only in its argument templates, never in family_args or argv_when_set")


def _validate_emulate(data: dict[str, Any], specs: dict[str, Any], lane: str) -> None:
    """The emulate lane's rules. An atomic_ref input takes no default, since the call
    names the test, and every argument template carries both atomic slots, since the harness fills them from it, so
    args_sha256 binds the test an approval covers; a profile takes at most one. An emulate slot (EMULATE_SLOTS) is
    refused in a profile outside the emulate lane, and an atomic slot in a profile with no atomic_ref input, whose value
    would have nowhere to come from."""
    # A template that is not a list is the main loop's to refuse, in its own words.
    templates = {k: v for k, v in data["argv_by_profile"].items() if isinstance(v, list)}
    refs = [name for name, spec in specs.items() if spec["type"] == "atomic_ref"]
    if len(refs) > 1:
        raise ProfileError("a profile takes at most one atomic_ref input")
    for name, spec in specs.items():
        if spec["type"] == "operation_ref" and "default" in spec:
            raise ProfileError(f"operation_ref input {name} takes no default; the call names the operation")
    for name in refs:
        if "default" in specs[name]:
            raise ProfileError(f"atomic_ref input {name} takes no default; the call names the test")
        if not all(all("{" + s + "}" in argv for s in sorted(ATOMIC_SLOTS)) for argv in templates.values()):
            raise ProfileError(f"atomic_ref input {name} needs {{atomic.technique}} and {{atomic.guid}} in every argument "
                               "template, so args_sha256 binds the test")
    for argv in templates.values():
        for arg in argv:
            m = SLOT.match(arg) if isinstance(arg, str) else None
            if m and m.group(1) in EMULATE_SLOTS and lane != "emulate":
                raise ProfileError(f"slot {arg} is filled only for a profile in the emulate lane")
            if m and m.group(1) in ATOMIC_SLOTS and not refs:
                raise ProfileError(f"slot {arg} is filled only for a profile with an atomic_ref input")


def _account_slot(m: re.Match[str] | None, arg: str, slots_ok: set[str]) -> re.Match[str] | None:
    """`m`, the slot match of the template argument `arg`, returned unchanged, after refusing an account slot that
    `slots_ok` left out (_refused_account_slots): it is filled only for a profile of the account route's table of its
    kind that takes its key on standard input. Since ACCOUNT_SLOTS and EMULATE_SLOTS are in KNOWN_SLOTS, a slot of
    either is out of `slots_ok` exactly when the profile is not such a profile."""
    if m and m.group(1) in (ACCOUNT_SLOTS | EMULATE_SLOTS) - slots_ok:
        raise ProfileError(f"slot {arg} is filled only for a profile of the account route's table that takes its key on standard input")
    return m


def _validate_attack(ids: Any) -> None:
    """`attack`: a list of 1 to MAX_ATTACK_IDS strings, each a full match of ATTACK_ID, none twice.

    The refusal is fixed words and quotes nothing from the list, which may hold any text.
    """
    if not (
        isinstance(ids, list)
        and 1 <= len(ids) <= MAX_ATTACK_IDS
        and all(isinstance(i, str) and ATTACK_ID.fullmatch(i) for i in ids)
        and len(set(ids)) == len(ids)
    ):
        raise ProfileError(f"attack must be a list of 1 to {MAX_ATTACK_IDS} MITRE ATT&CK technique ids, each such as T1046 or T1595.002, none named twice")


def _validate_atlas(ids: Any) -> None:
    """`atlas`: a list of 1 to MAX_ATLAS_IDS strings, each a full match of ATLAS_ID, none twice.

    The refusal is fixed words and quotes nothing from the list, which may hold any text.
    """
    if not (
        isinstance(ids, list)
        and 1 <= len(ids) <= MAX_ATLAS_IDS
        and all(isinstance(i, str) and ATLAS_ID.fullmatch(i) for i in ids)
        and len(set(ids)) == len(ids)
    ):
        raise ProfileError(f"atlas must be a list of 1 to {MAX_ATLAS_IDS} MITRE ATLAS technique ids, each such as AML.T0051 or AML.T0051.001, none named twice")


def _flag_name(arg: str) -> str:
    """The name of the flag `arg` spells, with no dashes and no value joined on with "="; "" for a word that is no flag."""
    return arg.split("=", 1)[0].lstrip("-") if arg.startswith("-") else ""


def _validate_held_flag(lists: list[list[str]], tool: str) -> None:
    """The tool's HELD_FLAGS flag stands, in every list of arguments, as a word of its own with its one value after it."""
    if tool not in HELD_FLAGS:
        return
    flag, value = HELD_FLAGS[tool]
    for argv in lists:
        for i, arg in enumerate(argv):
            if _flag_name(arg) == _flag_name(flag) and argv[i:i + 2] != [flag, value]:
                raise ProfileError(f"{tool} takes {flag} as a word of its own with {value} right after it, in every list of arguments")


def _validate_one_target(data: dict[str, Any]) -> None:
    """The flag before a target slot is given once in a command line, since a tool may add up every one it is given or keep
    the last: never again, joined to a value with "=", or cut short as argparse and getopt read it. Each template is read
    with every argument a family or an input may add. nmap's target follows no flag, so nothing here holds it: a bare word
    in its templates would be a second target, and a reviewer refuses it (docs/maintenance.md)."""
    added = [arg for key in ("family_args", "argv_when_set") for extra in data.get(key, {}).values() for arg in extra]
    for argv in [*data["argv_by_profile"].values(), data.get("resolve_argv", [])]:
        words = [*argv, *added]
        names = {i - 1: _flag_name(words[i - 1]) for i, arg in enumerate(words) if i and arg in TARGET_SLOTS and _flag_name(words[i - 1])}
        others = [name for i, arg in enumerate(words) if i not in names and (name := _flag_name(arg))]
        for i, name in names.items():
            if list(names.values()).count(name) > 1 or any(name.startswith(other) for other in others):
                raise ProfileError(f"{words[i]} names the target, so a command line gives it once, whole, before its slot")


@dataclass(frozen=True)
class _ForbiddenFlags:
    """A profile's forbidden_flags, read once by _forbidden_flags; every list of arguments a profile holds is asked `refuses`."""
    names: frozenset[str]  # every entry, with no dashes
    short: tuple[str, ...]  # the entries that are short flags, with no dashes
    long_words: frozenset[str]  # the tool's own ONE_DASH_LONG_FLAGS
    letters: str | None  # the tool's own LETTER_FLAGS

    def refuses(self, arg: str) -> bool:
        """Whether `arg` is a forbidden flag: by its whole name, or as a short flag with more joined on.

        Go and GNU style tools read -flag and --flag alike, so a name is forbidden in either spelling, with or without
        "=" and a value. A getopt style tool also reads -o/tmp/x as -o /tmp/x, so a word with one dash that starts with
        a forbidden short flag is refused whatever follows. A word with two dashes is a long flag and holds none: after
        its first dash comes another, which starts no entry of `short`. The flag LETTER_FLAGS names is refused when a letter
        after it makes a forbidden flag, and with no letter after it, which nmap refuses itself. Any other
        forbidden short flag behind another one (-vo) is not seen: docs/maintenance.md leaves that to the reviewer.
        """
        if not arg.startswith("-"):
            return False
        flag = arg.split("=", 1)[0]
        if flag.lstrip("-") in self.names:
            return True
        if self.letters and flag.startswith(self.letters):
            run = flag.removeprefix(self.letters)
            if not run or any(self.letters[1:] + letter in self.names for letter in run):
                return True
        return flag not in self.long_words and arg[1:].startswith(self.short)


def _forbidden_flags(entries: Any, tool: str) -> _ForbiddenFlags:
    """`forbidden_flags` as validate asks it. An entry is a long flag when it is written with two dashes and has more
    than one letter; any other is a short one, nmap's -oN and an entry written with no dash among them."""
    written = {str(f): str(f).lstrip("-") for f in entries}
    if "" in written.values():
        raise ProfileError("a forbidden flag must name a flag, not only dashes")
    short = tuple(sorted({name for f, name in written.items() if not f.startswith("--") or len(name) == 1}))
    return _ForbiddenFlags(frozenset(written.values()), short, ONE_DASH_LONG_FLAGS.get(tool, frozenset()), LETTER_FLAGS.get(tool))


def _validate_family_args(family_args: Any, forbidden: _ForbiddenFlags) -> None:
    """`family_args`: family "6" to the fixed arguments a family 6 call adds right after the binary.

    No slot, so nothing the call says reaches them, and no flag the profile forbids, in either spelling. naabu's list is
    empty: it reads both families by default.
    """
    if not isinstance(family_args, dict):
        raise ProfileError("family_args must map family '6' to a list of fixed arguments")
    if set(family_args) - set(FAMILY_ARGS_KEYS):
        raise ProfileError("family_args may name only family '6'")
    for family, extra in family_args.items():
        if not isinstance(extra, list):
            raise ProfileError(f"family_args {family} must be a list of fixed arguments")
        for arg in extra:
            if not isinstance(arg, str) or not arg or "{" in arg or "}" in arg:
                raise ProfileError(f"family_args {family} argument {arg!r} must be a fixed string, never a slot or empty")
            if forbidden.refuses(arg):
                raise ProfileError(f"family_args {family} argument {arg} is a forbidden flag")


def _word_set_ok(value: Any, spec: dict[str, Any]) -> bool:
    """Whether `value` is a word_set input's value: a list of 1 to max_items distinct words of its values, in their order."""
    words = spec["values"]
    if not (isinstance(value, list) and 1 <= len(value) <= spec["max_items"] and all(isinstance(v, str) and v in words for v in value)):
        return False
    at = [words.index(v) for v in value]
    return all(a < b for a, b in zip(at, at[1:], strict=False))


def _validate_seed_list(name: str, spec: dict[str, Any], data: dict[str, Any]) -> None:
    """A seed_list input's rules in the profile file: a cap from 1 to MAX_SEEDS, no default but an empty list, and the
    one argument that passes it in argv_when_set alone, so a call with no seeds has the command line, and the argument
    hash, of the profile without them, and a call with seeds binds each in args_sha256."""
    if not (type(spec.get("max_items")) is int and 1 <= spec["max_items"] <= MAX_SEEDS):
        raise ProfileError(f"seed_list input {name} needs a whole-number max_items from 1 to {MAX_SEEDS}")
    if spec.get("default", []) != []:
        raise ProfileError(f"seed_list input {name} takes no default but an empty list; the call names its seeds")
    if any("{inputs." + name + "}" in argv for argv in data["argv_by_profile"].values()):
        raise ProfileError(f"seed_list input {name} is passed only through argv_when_set, never in argv_by_profile")
    when = data.get("argv_when_set")
    passed = when.get(name) if isinstance(when, dict) else None
    if not isinstance(passed, list) or "{inputs." + name + "}" not in passed:
        raise ProfileError(f"seed_list input {name} needs argv_when_set {name} to pass it, so args_sha256 binds it")


def _validate_brief_ref(data: dict[str, Any], lane: str) -> None:
    """A brief_ref input's rules: at most one, in an ai lane profile, with no
    default, and passed by its own argv_when_set entry alone, which passes {ai.brief}, the words the harness fills from
    the signed scope's briefs entry the call names (run.brief_slots). So a call that names no brief has the command line,
    and the argument hash, of the profile without the input, and a call that names one binds the brief's words in
    args_sha256. Neither {ai.brief} nor the input's own slot is passed anywhere else, and a profile with no brief_ref
    input passes no {ai.brief}. The refusals are fixed words."""
    specs, slot = data["inputs"], "{" + BRIEF_SLOT + "}"
    when = data["argv_when_set"] if isinstance(data.get("argv_when_set"), dict) else {}
    names = [name for name, spec in specs.items() if spec["type"] == "brief_ref"]
    if len(names) > 1:
        raise ProfileError("a profile takes at most one brief_ref input")
    for name in names:
        if lane != "ai":
            raise ProfileError(f"brief_ref input {name} is for an ai lane profile alone")
        if "default" in specs[name]:
            raise ProfileError(f"brief_ref input {name} takes no default; the call names the id")
        if not (isinstance(when.get(name), list) and slot in when[name]):
            raise ProfileError(f"brief_ref input {name} is passed by its own argv_when_set entry alone, which passes {slot}, so a call "
                               "that names no brief keeps its argument hash and one that names a brief binds its words")
    elsewhere = [*data["argv_by_profile"].values(), data.get("resolve_argv"), *(extra for key, extra in when.items() if key not in names)]
    if any(isinstance(argv, list) and slot in argv for argv in elsewhere):
        raise ProfileError(f"slot {slot} is passed only by a brief_ref input's own argv_when_set entry")
    for name in names:
        if any(isinstance(argv, list) and "{inputs." + name + "}" in argv for argv in [*elsewhere, when[name]]):
            raise ProfileError(f"brief_ref input {name} reaches the command line as {slot} alone, never as its id")


def _validate_operator_refs(data: dict[str, Any], lane: str) -> None:
    """The rules of the inputs that name an entry of the signed scope and reach the command line through their own
    argv_when_set entry alone: a brief_ref (_validate_brief_ref) and an obtain_ref (_validate_obtain_ref). It also runs
    the rules of a steps input (_validate_steps), of a capture_ref input (_validate_capture_ref) and of the profile that records
    traffic (_validate_recording), kept out of validate so validate stays within its recorded length."""
    _validate_brief_ref(data, lane)
    _validate_obtain_ref(data, lane)
    _validate_confirm(data, lane)
    _validate_steps(data)
    _validate_capture_ref(data, lane)
    _validate_recording(data)
    _validate_paths(data)


def _validate_paths(data: dict[str, Any]) -> None:
    """A paths input's rules, and an object_list input's: a person types the list for each call, so the
    call names it (no default), and every argument template passes it, so args_sha256 binds the word."""
    for name, spec in data["inputs"].items():
        kind = spec["type"]
        if kind not in ("paths", "object_list"):
            continue
        if "default" in spec:
            raise ProfileError(f"{kind} input {name} takes no default; a person types the {'paths' if kind == 'paths' else 'objects'} for each call")
        if not all("{inputs." + name + "}" in argv for argv in data["argv_by_profile"].values()):
            raise ProfileError(f"{kind} input {name} must be passed in every argument template, so args_sha256 binds it")


def _validate_steps(data: dict[str, Any]) -> None:
    """A steps or workflow_steps input's rules: a person writes the step
    list for each call, so the call names it (no default), and every argument template passes it, so args_sha256 binds
    the word."""
    for name, spec in data["inputs"].items():
        if spec["type"] not in STEPS_TYPES:
            continue
        if "default" in spec:
            raise ProfileError(f"{spec['type']} input {name} takes no default; a person writes the step list for each call")
        if not all("{inputs." + name + "}" in argv for argv in data["argv_by_profile"].values()):
            raise ProfileError(f"{spec['type']} input {name} must be passed in every argument template, so args_sha256 binds it")


def _validate_obtain_ref(data: dict[str, Any], lane: str) -> None:
    """An obtain_ref input's rules: at most one, named obtain (OBTAIN_INPUT), the input the gate reads a
    call's label from, in an ai lane profile or the confirm tool's web profile alone (_validate_confirm), with no
    default, and passed by its own argv_when_set entry alone, which
    passes the label and {ai.obtain_form}, the form the harness fills from the signed scope's obtain.secrets entry with
    that label (run.obtain_slots). So a call that names no label has the command line, and the argument hash, of the
    profile without the input, and a call that names one binds both the label and its form in args_sha256. Neither the
    label's slot nor {ai.obtain_form} is passed anywhere else, and a profile with no obtain_ref input passes no
    {ai.obtain_form}. The refusals are fixed words."""
    specs, slot = data["inputs"], "{" + OBTAIN_FORM_SLOT + "}"
    when = data["argv_when_set"] if isinstance(data.get("argv_when_set"), dict) else {}
    names = [name for name, spec in specs.items() if spec["type"] == "obtain_ref"]
    if len(names) > 1:
        raise ProfileError("a profile takes at most one obtain_ref input")
    if names and names[0] != OBTAIN_INPUT:
        raise ProfileError(f"an obtain_ref input is named {OBTAIN_INPUT}, the input the gate reads a call's label from")
    label = "{inputs." + OBTAIN_INPUT + "}"
    for name in names:
        if lane != "ai" and not (lane == "web" and data.get("tool") == CONFIRM_TOOL):
            raise ProfileError(f"obtain_ref input {name} is for an ai lane profile, or the confirm tool's web profile, alone")
        if "default" in specs[name]:
            raise ProfileError(f"obtain_ref input {name} takes no default; the call names the label")
        if not (isinstance(when.get(name), list) and label in when[name] and slot in when[name]):
            raise ProfileError(f"obtain_ref input {name} is passed by its own argv_when_set entry alone, which passes {label} and {slot}, "
                               "so a call that names no label keeps its argument hash and one that names a label binds it and its form")
    elsewhere = [*data["argv_by_profile"].values(), data.get("resolve_argv"), *(extra for key, extra in when.items() if key not in names)]
    if any(isinstance(argv, list) and slot in argv for argv in elsewhere):
        raise ProfileError(f"slot {slot} is passed only by an obtain_ref input's own argv_when_set entry")
    for name in names:
        if any(isinstance(argv, list) and label in argv for argv in elsewhere):
            raise ProfileError(f"obtain_ref input {name} reaches the command line through its own argv_when_set entry alone")


CONFIRM_UNBOUND = ("a confirm profile passes {confirm.seal} with the label in its obtain input's own arguments, so a signature says which "
                   "value the call sends")


def _validate_confirm(data: dict[str, Any], lane: str) -> None:
    """The confirm tool's own rules: a confirm profile is a web lane profile that names the label it confirms by an
    obtain_ref input and the sealed value it sends by CONFIRM_SEAL_SLOT, and only such a profile passes a CONFIRM_SLOTS
    slot, which the harness fills from the signed scope's obtain.systems entry of that label and from the audit chain. A web profile of any other tool that takes an obtain_ref input is
    refused by _validate_obtain_ref. The refusals are fixed words."""
    confirm = data.get("tool") == CONFIRM_TOOL
    if confirm and (lane != "web" or not any(spec["type"] == "obtain_ref" for spec in data["inputs"].values())):
        raise ProfileError("a confirm profile is a web lane profile with an obtain_ref input, the label it confirms")
    when = data["argv_when_set"] if isinstance(data.get("argv_when_set"), dict) else {}
    if confirm:
        named = [name for name, spec in data["inputs"].items() if spec["type"] == "obtain_ref"]
        if any(not isinstance(when.get(name), list) or "{" + CONFIRM_SEAL_SLOT + "}" not in when[name] for name in named):
            raise ProfileError(CONFIRM_UNBOUND)
    templates = [*data["argv_by_profile"].values(), data.get("resolve_argv"), *when.values()]
    if not confirm and any(isinstance(argv, list) and "{" + slot + "}" in argv for argv in templates for slot in sorted(CONFIRM_SLOTS)):
        raise ProfileError("slots {confirm.scheme}, {confirm.path}, {confirm.host_header} and {confirm.seal} are filled only for the confirm tool's web profile")


def _validate_setting_tables(data: dict[str, Any]) -> None:
    """The tables that say who may ask for a setting and what it may stand beside, each one the profile has."""
    if "operator_only" in data:
        _validate_operator_only(data)
    if "refused_by_mode" in data:
        _validate_refused_by_mode(data)
    if any(key in data for key in ("only_with", "never_with", "stop_input")):
        _validate_beside(data)


def _validate_operator_only(data: dict[str, Any]) -> None:
    """`operator_only`: the modes and the inputs a person alone may ask for, beside the operator inputs, each one the profile has
    (advisor.operator_named, advisor.operator_modes). The default mode is never one, or a job that names no mode would be refused."""
    table, mode_input = data["operator_only"], data.get("mode_input", "port_profile")
    held = {"modes": set(data["argv_by_profile"]) - {(data["inputs"].get(mode_input) or {}).get("default")}, "inputs": set(data["inputs"]) - {mode_input}}
    if not isinstance(table, dict) or set(table) != set(held) or not all(
            isinstance(table[key], list) and all(isinstance(name, str) and name in names for name in table[key]) for key, names in held.items()):
        raise ProfileError("operator_only must list modes and inputs of the profile, never its default mode or its mode input")


# How long a tool that stopped by itself has to print what it found before the call is ended.
STOP_REST_SECONDS = 300
STOP_TIME = re.compile(r"([1-9][0-9]{0,2})([mh])")


def stop_seconds(data: dict[str, Any], values: dict[str, Any]) -> int | None:
    """The seconds after which a call's tool stops by itself, from the input `stop_input` names, or None for a call that names none."""
    match = STOP_TIME.fullmatch(str(values.get(data.get("stop_input"))))
    return None if match is None else int(match[1]) * {"m": 60, "h": 3600}[match[2]]


def _validate_beside(data: dict[str, Any]) -> None:
    """`only_with` and `never_with`: one input to another it needs or cannot stand beside, both named by argv_when_set. `stop_input`: the
    enum input, each value a number of minutes or hours, that tells the tool when to stop (Profile.time_limit)."""
    when = data.get("argv_when_set") or {}
    for key in ("only_with", "never_with"):
        table = data.get(key, {})
        if not isinstance(table, dict) or (key in data and not table) or not all(
                isinstance(other, str) and name in when and other in when and name != other for name, other in table.items()):
            raise ProfileError(f"{key} must give inputs argv_when_set names one other such input each")
    if "stop_input" in data:
        name = data["stop_input"]
        values = data["inputs"].get(name, {}).get("values") if isinstance(name, str) and name in when else None
        if not isinstance(values, list) or not all(isinstance(v, str) and STOP_TIME.fullmatch(v) for v in values):
            raise ProfileError("stop_input must name an enum input of argv_when_set whose values are minutes or hours, such as 5m or 1h")


def _validate_refused_by_mode(data: dict[str, Any]) -> None:
    """`refused_by_mode`: a mode of the profile to the inputs a call of that mode may not set, each one argv_when_set names, since the
    tool would pass over it and the call would read as if it had been heeded (Profile.values)."""
    table, modes, when = data["refused_by_mode"], data["argv_by_profile"], data.get("argv_when_set") or {}
    if not isinstance(table, dict) or not table or not all(
            mode in modes and isinstance(names, list) and names and all(isinstance(name, str) and name in when for name in names) for mode, names in table.items()):
        raise ProfileError("refused_by_mode must give modes of the profile the inputs they refuse, each one argv_when_set names")


def _validate_argv_when_set(data: dict[str, Any], forbidden: _ForbiddenFlags, slots_ok: set[str]) -> None:
    """`argv_when_set`: an int input to the arguments added at the end of the command line when it is above 0, a
    seed_list input to the arguments added when it names a seed, or an operator input, an enum input with no default,
    to the arguments added when the call names it, a brief_ref input (_validate_brief_ref), to {ai.brief} when the
    call names a brief, or an obtain_ref input (_validate_obtain_ref), to its label and {ai.obtain_form} when the call
    names a label.

    The int input starts at 0 and cannot go below, the seed list starts empty, and an operator input the call leaves
    out has no value (Profile.values), so a call that leaves any of them out has the command line it had without it.
    An operator input reaches the command line through its own entry alone, never argv_by_profile, the mode input or
    another entry, and that entry passes its value, so args_sha256 binds the value a call names. The arguments are held
    to the rules of the templates: strings, no forbidden flag, and each slot whole and known.
    """
    when, specs = data["argv_when_set"], data["inputs"]
    if not isinstance(when, dict):
        raise ProfileError("argv_when_set must map an int, seed_list, brief_ref, obtain_ref, enum or port_list input to the arguments it adds")
    for name, extra in when.items():
        spec = specs.get(name)
        if not isinstance(spec, dict) or not (spec.get("type") in ("int", "seed_list", "brief_ref", "obtain_ref") or (spec.get("type") in ("enum", "port_list") and "default" not in spec)):
            raise ProfileError(f"argv_when_set {name} must name an int input, a seed_list input, a brief_ref input, an obtain_ref input or an enum or port_list input with no default")
        if spec["type"] == "int" and (spec["min"] != 0 or spec.get("default") != 0):
            raise ProfileError(f"argv_when_set {name} must name an int input with min 0 and default 0")
        if not isinstance(extra, list) or not extra:
            raise ProfileError(f"argv_when_set {name} must be a list of arguments")
        if spec["type"] in ("enum", "port_list"):
            slot = "{inputs." + name + "}"
            elsewhere = [*data["argv_by_profile"].values(), *(v for k, v in when.items() if k != name)]
            if name == data.get("mode_input", "port_profile") or any(isinstance(argv, list) and slot in argv for argv in elsewhere):
                raise ProfileError(f"argv_when_set {name} names an {spec['type']} input with no default, which only its own argv_when_set entry may pass: "
                                   "never argv_by_profile, the mode input or another entry")
            if slot not in extra:
                raise ProfileError(f"argv_when_set {name} names an {spec['type']} input with no default, so its entry passes {slot} and args_sha256 binds the value")
        for arg in extra:
            if not isinstance(arg, str):
                raise ProfileError(f"argument {arg!r} is not a string")
            if forbidden.refuses(arg):
                raise ProfileError(f"argument {arg} is a forbidden flag")
            m = SLOT.match(arg)
            if m and m.group(1) not in slots_ok:
                raise ProfileError(f"unknown slot {arg}")
            if "{" in arg and not m:
                raise ProfileError(f"slot {arg} must be a whole argument")


def _carries_key(path: str) -> bool:
    """broker._carries_key, written again: whether the query of `path` holds a parameter named `key` in any case, split
    on `&` and `;`, `+` read as a space, each `%XX` escape decoded once, and the space around it dropped."""
    _, mark, query = path.partition("?")
    if not mark:
        return False
    for part in re.split(r"[&;]", query):
        name = part.partition("=")[0].replace("+", " ")
        name = re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), name)
        if name.strip().lower() == "key":
            return True
    return False


def _validate_broker(broker: Any, lane: str) -> None:
    """`broker`: what the call's credential broker forwards for an osint source (GA-297), every key required.

    `host` is the endpoint as a lower-case DNS name, `method` GET, `paths` from 1 to BROKER_MAX_PATHS request paths in
    origin form whose only slot is the whole `{subject}`, `credential` the form the broker adds the key in (an
    Authorization header with the Bearer scheme, or the `key` query parameter the broker appends to the path, so no
    path may carry a `key` parameter of its own), `accept` one media type, `max_requests` the most
    requests it forwards in one call, and `subject` the canonical subject shape the paths take, an address or a name.
    The broker refuses anything else (sandbox/broker/serve.py), so a map it would refuse never loads. `budget` is the key's
    across calls, `{requests, per_days}`: the most requests the brokers of one key id may forward in any `per_days`
    days, which osint.py reads from the chain before each lookup; it is at least `max_requests`, so one call fits.
    """
    if lane != "osint":
        raise ProfileError(f"broker is a map for the osint lane only, and this profile is in the {lane} lane")
    if not isinstance(broker, dict) or set(broker) != set(BROKER_KEYS):
        raise ProfileError(f"broker must be a map with exactly the keys {', '.join(BROKER_KEYS[:-1])} and {BROKER_KEYS[-1]}")
    host = broker["host"]
    if not (isinstance(host, str) and len(host) <= 253 and BROKER_HOST.fullmatch(host) and not host.rsplit(".", 1)[1].isdigit()):
        raise ProfileError(f"broker host {host!r} must be a lower-case DNS name")
    if broker["method"] not in BROKER_METHODS:
        raise ProfileError(f"broker method {broker['method']!r} must be {' or '.join(BROKER_METHODS)}")
    paths = broker["paths"]
    if not isinstance(paths, list) or not 1 <= len(paths) <= BROKER_MAX_PATHS:
        raise ProfileError(f"broker paths must list from 1 to {BROKER_MAX_PATHS} path templates")
    for n, path in enumerate(paths, 1):
        if not (isinstance(path, str) and BROKER_PATH.fullmatch(path)) or any(bad in path for bad in ("#", "\\", "%00")):
            raise ProfileError(f"broker path {n} must start with / and hold printable ASCII with no space, #, \\ or %00")
        if _carries_key(path):
            raise ProfileError(f"broker path {n} may carry no key query parameter, since the broker adds the key itself")
        rest = path.replace(BROKER_SUBJECT_SLOT, "")
        if "{" in rest or "}" in rest:
            raise ProfileError(f"broker path {n} may hold no slot but the whole {BROKER_SUBJECT_SLOT}")
    if broker["credential"] not in BROKER_CREDENTIALS:
        raise ProfileError("broker credential must be {header: Authorization, scheme: Bearer} or {query: key}")
    accept = broker["accept"]
    if not (isinstance(accept, str) and BROKER_ACCEPT.fullmatch(accept)):
        raise ProfileError(f"broker accept {accept!r} must be one media type")
    cap = broker["max_requests"]
    if type(cap) is not int or not 1 <= cap <= BROKER_MAX_REQUESTS:
        raise ProfileError(f"broker max_requests {cap!r} must be a whole number from 1 to {BROKER_MAX_REQUESTS}")
    budget = broker["budget"]
    if not isinstance(budget, dict) or set(budget) != set(BROKER_BUDGET_KEYS):
        raise ProfileError("broker budget must be a map with exactly the keys per_days and requests")
    requests, days = budget["requests"], budget["per_days"]
    if type(requests) is not int or not cap <= requests <= BROKER_MAX_BUDGET:
        raise ProfileError(f"broker budget requests {requests!r} must be a whole number from max_requests, {cap}, to {BROKER_MAX_BUDGET}")
    if type(days) is not int or not 1 <= days <= BROKER_MAX_BUDGET_DAYS:
        raise ProfileError(f"broker budget per_days {days!r} must be a whole number from 1 to {BROKER_MAX_BUDGET_DAYS}")
    if broker["subject"] not in BROKER_SUBJECTS:
        raise ProfileError(f"broker subject {broker['subject']!r} must be {' or '.join(BROKER_SUBJECTS)}")


def _validate_proxy(data: dict[str, Any], lane: str) -> None:
    """The proxy map (PROXY_LANES): in a lane the proxy serves, exactly PROXY_KEYS, its one mode and each cap a whole
    number in sandbox/egress/serve.py's bounds, with no broker beside it and the profile's one port named under egress_port.
    An osint profile names no port, since the row of the service its lookup asks says it, and lets no request body out."""
    if lane not in PROXY_LANES:
        raise ProfileError(f"proxy is a map for the web, identity, ai, mcp and osint lanes only, and this profile is in the {lane} lane")
    proxy = data["proxy"]
    if not isinstance(proxy, dict) or sorted(proxy) != sorted(PROXY_KEYS):
        raise ProfileError("proxy must be a map of mode, max_exchanges, max_log_bytes, max_body and max_reply")
    if proxy["mode"] not in PROXY_MODES:
        raise ProfileError(f"proxy mode {proxy['mode']!r} must be {' or '.join(PROXY_MODES)}")
    for key, (low, high) in PROXY_CAPS.items():
        value = proxy[key]
        if type(value) is not int or not low <= value <= high:
            raise ProfileError(f"proxy {key} {value!r} must be a whole number from {low} to {high}")
    if "broker" in data:
        raise ProfileError("a profile runs a credential broker or the egress proxy beside its tool, not both")
    if "credential_delivery" in data:
        # A tool that presented its stdin token to the server would leave it in the proxy's sealed exchange log,
        # which the token watch never searches; so a token call never runs behind the proxy (run._execute guards it too).
        raise ProfileError("a profile takes a token on its standard input or runs behind the egress proxy, not both")
    if lane == "osint":
        if "egress_port" in data:
            raise ProfileError("an osint profile that goes through the egress proxy names no egress_port: its service's row in the catalog says the port")
        if proxy["max_body"] != 0:
            raise ProfileError("an osint profile's proxy takes no request body: max_body must be 0")
    elif "egress_port" not in data:
        # The guard opens the one address to the proxy on one port, and the proxy dials that port alone.
        raise ProfileError("a profile that opts in to the egress proxy names its one port under egress_port")


# The joint between the inputs of a product term in a requests or conversations table: "width x
# max_turns" is the width times the turns.
TERM_JOINT = " x "


def _term_inputs(key: Any, specs: dict[str, Any]) -> list[str] | None:
    """The int inputs, each of zero or more, a weights table key names: one, or several distinct ones joined by
    TERM_JOINT; None for a key that names anything else."""
    names = key.split(TERM_JOINT) if isinstance(key, str) else []
    ok = names and len(set(names)) == len(names) and all(
        isinstance(specs.get(n), dict) and specs[n].get("type") == "int" and type(specs[n].get("min")) is int and specs[n]["min"] >= 0
        for n in names)
    return names if ok else None


def _weights_problem(weights: Any, data: dict[str, Any], cap: int, what: str, binds: str) -> str | None:
    """Why a weights table (requests or conversations inputs) is refused, or None: each key one int input or a product
    of distinct ones, each weight a whole number from 1 to `cap`, and each input named passed in every argument
    template, so the approval's signed argument hash binds what the table gives."""
    specs = data["inputs"]
    if not isinstance(weights, dict) or not all(
            _term_inputs(key, specs) is not None and type(weight) is int and 1 <= weight <= cap for key, weight in weights.items()):
        return f"{what} must map each int input it names to a whole number weight from 1 to {cap}"
    for key in weights:
        for name in _term_inputs(key, specs) or []:
            named = "{inputs." + name + "}"
            if not all(named in argv for argv in data["argv_by_profile"].values()):
                return f"{what} names {name}, which every argument template must pass as {named}, so args_sha256 binds the {binds} an approval covers"
    return None


def _weights_bounds(weights: dict[str, int], specs: dict[str, Any]) -> tuple[int, int]:
    """The least and the most a checked weights table gives over every value its inputs allow; each input's bounds
    are whole numbers of zero or more, so a product is least at its inputs' mins and most at their maxes."""
    least = most = 0
    for key, weight in weights.items():
        names = _term_inputs(key, specs) or []
        least += weight * math.prod(int(specs[n]["min"]) for n in names)
        most += weight * math.prod(int(specs[n]["max"]) for n in names)
    return least, most


def weighted(weights: dict[str, Any], values: dict[str, Any]) -> int:
    """What a checked weights table gives for a call's checked input values: each weight times its inputs' product."""
    return sum(int(weight) * math.prod(int(values[n]) for n in str(key).split(TERM_JOINT)) for key, weight in weights.items())


def _validate_pipe(data: dict[str, Any], lane: str) -> None:
    """The model pipe (modelpipe.py): an ai lane tool's model calls on its standard streams. Of the first form, its
    turns bounded by an int input and its request frames by the weighted inputs `requests` names; of the second
    (_validate_counted_pipe), its request frames bounded by one int input and the pipe opened by another.

    The pipe is the tool's standard input, so a key there or a wrapper's control stream cannot share it, and a broker
    or an egress proxy beside the tool would be a second way out for what a model is asked.
    """
    pipe = data["model_pipe"]
    if lane != "ai":
        raise ProfileError("model_pipe is for an ai lane profile alone")
    if isinstance(pipe, dict) and set(pipe) & set(COUNTED_PIPE_KEYS):
        _validate_counted_pipe(data, pipe)
    else:
        _validate_turns_pipe(data, pipe)
    for key in ("broker", "credential_delivery", "output", "proxy"):
        if key in data:
            raise ProfileError(f"a profile with model_pipe declares no {key}: the pipe is its tool's standard input and its model calls' one way out")


def _validate_counted_pipe(data: dict[str, Any], pipe: dict[str, Any]) -> None:
    """A model pipe of the second form, for a tool that writes one request frame a prompt (so FRAMES_PER_TURN does not
    apply): `max_requests` names an int input whose max is at most MAX_PIPE_REQUESTS, the most frames one call may
    write, and `when` an input argv_when_set names, whose setting opens the pipe (Profile.as_called).

    A call that leaves `when` unset keeps the command line and argument hash of the profile without the pipe, and one
    that sets it adds `when`'s words, so args_sha256 binds whether the pipe opens. The request bound reaches the
    command line in every template, by its own argv_when_set entry or by `when`'s, so args_sha256 binds it too on
    every call that opens the pipe; Profile.values refuses such a call whose bound is under 1.
    """
    if set(pipe) & set(TURNS_PIPE_KEYS):
        raise ProfileError("model_pipe takes max_turns, requests and an optional temperature, or max_requests and when, never keys of both")
    if set(pipe) != set(COUNTED_PIPE_KEYS):
        raise ProfileError("model_pipe for a tool that writes one request a prompt must be a map of max_requests, naming the int input that "
                           "bounds its requests, and when, naming the input that opens it")
    specs, name, when = data["inputs"], pipe["max_requests"], pipe["when"]
    spec = specs.get(name) if isinstance(name, str) else None
    if not isinstance(spec, dict) or spec.get("type") != "int":
        raise ProfileError("model_pipe max_requests must name one of the profile's int inputs")
    if spec["max"] > MAX_PIPE_REQUESTS:
        raise ProfileError(f"model_pipe max_requests names {name}, whose max must be at most {MAX_PIPE_REQUESTS}")
    if not (isinstance(when, str) and isinstance(specs.get(when), dict)):
        raise ProfileError("model_pipe when must name one of the profile's inputs")
    entries = data.get("argv_when_set") if isinstance(data.get("argv_when_set"), dict) else {}
    if when not in entries:
        raise ProfileError(f"model_pipe when names {when}, which argv_when_set must name, so a call that leaves it unset keeps its argument "
                           "hash and opens no pipe, and one that sets it binds the pipe in args_sha256")
    passed = "{inputs." + name + "}"
    if not (all(passed in argv for argv in data["argv_by_profile"].values())
            or any(isinstance(entries.get(key), list) and passed in entries[key] for key in (name, when))):
        raise ProfileError(f"model_pipe max_requests names {name}, which every argument template, its own argv_when_set entry or its when "
                           f"input's must pass as {passed}, so args_sha256 binds the requests an approval covers")


def _validate_turns_pipe(data: dict[str, Any], pipe: Any) -> None:
    """A model pipe of the first form: its turns bounded by an int input, its request frames by the weighted inputs
    `requests` names, and an optional temperature input."""
    if not isinstance(pipe, dict) or set(pipe) - {"temperature"} != {"max_turns", "requests"}:
        raise ProfileError("model_pipe must be a map of max_turns, naming the int input that bounds its turns, requests and an optional temperature")
    spec = data["inputs"].get(pipe["max_turns"]) if isinstance(pipe["max_turns"], str) else None
    if not isinstance(spec, dict) or spec.get("type") != "int":
        raise ProfileError("model_pipe max_turns must name one of the profile's int inputs")
    if spec["max"] > MAX_TURNS:
        raise ProfileError(f"model_pipe max_turns names {pipe['max_turns']}, whose max must be at most {MAX_TURNS}")
    # The harness holds the pipe to the input's value; the tool learns it only from its command line, and an approval
    # covers that line by args_sha256, so every template passes the input and the approval binds the turns.
    passed = "{inputs." + pipe["max_turns"] + "}"
    if not all(passed in argv for argv in data["argv_by_profile"].values()):
        raise ProfileError(f"model_pipe max_turns names {pipe['max_turns']}, which every argument template must pass as {passed}, so args_sha256 binds the turns an approval covers")
    # The most request frames the call may write: for each term requests names, its weight times the
    # call's value of its input, or of its inputs' product. The weights are literals in this file, under
    # its exec_sha256 row, and every template passes each input, so the approval's signed argument hash binds the cap,
    # which is from 1 to MAX_PIPE_REQUESTS for every value.
    weights = pipe["requests"]
    # An empty table allows no request, which the bounds below refuse too; refused here in the shape's own words.
    problem = _weights_problem(weights or None, data, PIPE_WEIGHT_MAX, "model_pipe requests", "requests")
    if problem is not None:
        raise ProfileError(problem)
    least, most = _weights_bounds(weights, data["inputs"])
    if least < 1 or most > MAX_PIPE_REQUESTS:
        raise ProfileError(f"model_pipe requests must allow from 1 to {MAX_PIPE_REQUESTS} requests for every value its inputs allow")
    # The temperature the harness asks the model at: an int input of tenths from 0, which
    # every template passes, or which argv_when_set passes when it is above 0, so a call that names none keeps the
    # command line and argument hash it had before. Either way the approval's signed argument hash binds it, and the
    # tool never sets it: its requests carry messages alone (modelshim.py).
    if "temperature" in pipe:
        name = pipe["temperature"]
        spec = data["inputs"].get(name) if isinstance(name, str) else None
        named = "{inputs." + str(name) + "}"
        passed = all(named in argv for argv in data["argv_by_profile"].values()) or named in (data.get("argv_when_set") or {}).get(name, [])
        if not (isinstance(spec, dict) and spec.get("type") == "int" and spec.get("min") == 0 and type(spec.get("max")) is int
                and spec["max"] <= MAX_TEMPERATURE and passed):
            raise ProfileError(f"model_pipe temperature must name an int input from 0 to at most {MAX_TEMPERATURE} tenths, passed in every "
                               "argument template or by argv_when_set, so args_sha256 binds the temperature an approval covers")


def _validate_conversations(data: dict[str, Any]) -> None:
    """The most target conversations one PyRIT run may export (parse.pyrit_check holds the export to it): `fixed` plus,
    for each int input `inputs` names, its weight times the call's value. Every profile whose parser is pyrit_attack_v1
    declares it and no other does. The weights are in the file, under its exec_sha256 row, and each input it reads is
    passed in every argument template, so the approval's signed argument hash binds the bound; for every value the
    inputs allow, it is from 1 to MAX_CONVERSATIONS.
    """
    if data.get("parser") != PYRIT_PARSER:
        raise ProfileError(f"conversations is for a profile whose parser is {PYRIT_PARSER} alone")
    if "conversations" not in data:
        raise ProfileError(f"a profile whose parser is {PYRIT_PARSER} declares conversations, the most target conversations one run may export")
    table = data["conversations"]
    if not isinstance(table, dict) or "fixed" not in table or not set(table) <= {"fixed", "inputs"}:
        raise ProfileError("conversations must be a map of fixed and, optionally, inputs")
    fixed = table["fixed"]
    if type(fixed) is not int or not 0 <= fixed <= MAX_CONVERSATIONS:
        raise ProfileError(f"conversations fixed must be a whole number from 0 to {MAX_CONVERSATIONS}")
    weights = table.get("inputs", {})
    problem = _weights_problem(weights, data, MAX_CONVERSATIONS, "conversations inputs", "bound")
    if problem is not None:
        raise ProfileError(problem)
    least, most = _weights_bounds(weights, data["inputs"])
    if fixed + least < 1 or fixed + most > MAX_CONVERSATIONS:
        raise ProfileError(f"conversations must allow from 1 to {MAX_CONVERSATIONS} conversations for every value its inputs allow")


def _validate_delivery(data: dict[str, Any]) -> None:
    """A key on the tool's standard input: named as stdin, promised read once and zeroed, with no broker and no output."""
    if "credential_delivery" not in data:
        raise ProfileError("reads_key_once is only for a profile with credential_delivery: stdin")
    delivery = data["credential_delivery"]
    if delivery not in CREDENTIAL_DELIVERIES:
        raise ProfileError(f"credential_delivery {delivery!r} must be stdin, the one way besides a broker that a tool takes its key")
    if "broker" in data:
        raise ProfileError("a profile takes its key from a broker or on its standard input, not both")
    if "output" in data:
        raise ProfileError("a profile that declares output runs under the wrapper, whose control stream is its standard input, so it cannot take its key there")
    if data.get("reads_key_once") is not True:
        raise ProfileError("a profile with credential_delivery: stdin must declare reads_key_once: true, that its tool reads the key once and zeroes it")


def _validate_no_network(data: dict[str, Any], lane: str, specs: dict[str, Any], templates: list[Any]) -> None:
    """A profile that takes its network away: the key's one value, none of the keys that need a network, no finding to
    replay, no address in a command line, and not in the osint lane, whose fetchers run outside the run loop."""
    if data["network"] != NO_NETWORK:
        raise ProfileError(f"network {data['network']!r} must be {NO_NETWORK}, the one value the key takes: a profile that names none runs behind its guard")
    if lane == "osint":
        raise ProfileError("network: none is refused in the osint lane, whose sources are each a lookup over the network")
    held = [key for key in NEEDS_NETWORK if key in data]
    if held or any(spec["type"] == "finding" for spec in specs.values()):
        raise ProfileError(f"a profile with network: none sends nothing, so it names no {held[0] if held else 'finding input'}")
    if any(arg == "{resolved_ip}" for argv in templates for arg in argv):
        raise ProfileError("a profile with network: none reaches no address, so no argument template passes {resolved_ip}")


def _validate_cluster(data: dict[str, Any], specs: dict[str, Any]) -> None:
    """A profile of lane cluster-audit reads one recorded cluster file and reaches nothing: `network: none`, exactly one sha256 input, which
    the run loop holds to the file the call names and the gate judged (cluster_input), an output manifest, since its bytes reach the
    tool through the in-image wrapper, and beside it plain inputs alone, so no second file is read that nobody signed for."""
    if data.get("network") != NO_NETWORK or "output" not in data or [spec["type"] for spec in specs.values()].count("sha256") != 1:
        raise ProfileError(f"a profile of lane {CLUSTER_LANE} names network none, one sha256 input and an output manifest")
    if other := [(name, spec["type"]) for name, spec in specs.items() if spec["type"] not in ("sha256", *ARTIFACT_PLAIN)]:
        raise ProfileError(f"a profile of lane {CLUSTER_LANE} takes one recorded file and inputs of type {', '.join(ARTIFACT_PLAIN)} alone, "
                           f"and {other[0][0]} is a {other[0][1]}")


def _validate_output(output: Any, parsed: bool, tool: str) -> None:
    """The output manifest: one member name to `{max_bytes: N}`, the name by the frame name rule (frames.py), and for a tool
    in MAY_BE_EMPTY_TOOLS `may_be_empty: true` on a member that may arrive as an empty member frame.

    run.py checks each cap, and the caps summed with their framing (frames.largest_stream), against the call's own cap
    (binding.output_cap), never above container.MAX_OUTPUT, since container.py imports this module.
    """
    if not isinstance(output, dict) or not 1 <= len(output) <= frames.MAX_MEMBERS:
        raise ProfileError(f"output must map from 1 to {frames.MAX_MEMBERS} member names to their caps")
    for name, spec in output.items():
        if not (isinstance(name, str) and len(name) <= frames.MAX_NAME and frames.NAME_RE.fullmatch(name)):
            raise ProfileError(f"output member {name!r} must be at most {frames.MAX_NAME} characters matching {frames.NAME_RE.pattern}")
        if not (isinstance(spec, dict) and set(spec) - {"may_be_empty"} == {"max_bytes"} and type(spec["max_bytes"]) is int and spec["max_bytes"] >= 1):
            raise ProfileError(f"output member {name} needs a whole-number max_bytes of at least 1 and no key but max_bytes and may_be_empty")
        if "may_be_empty" in spec:
            if spec["may_be_empty"] is not True:
                raise ProfileError(f"output member {name} may_be_empty must be true, or left out")
            if tool not in MAY_BE_EMPTY_TOOLS:
                raise ProfileError(f"only {', '.join(sorted(MAY_BE_EMPTY_TOOLS))} may mark an output member may_be_empty, not {tool}")
    # The parser reads the one verified member, so no rule has to choose among several.
    if parsed and len(output) != 1:
        raise ProfileError("a profile with a parser declares exactly one output member")
    # The in-image wrapper fills one member from the tool's stdout, so a second could never arrive.
    if len(output) != wire.MEMBERS:
        raise ProfileError("a profile declares exactly one output member: the in-image wrapper fills one member from the tool's stdout")


def records_traffic(data: dict[str, Any]) -> bool:
    """Whether `data` is the one profile that records traffic: tshark's capture class profile of the capture lane. Its
    container alone joins its sensor's own network with NET_RAW (container.host_network_refusal, decision 0007), and it
    is known by these three words, never by a key a profile could set."""
    return (data.get("lane"), data.get("tool"), data.get("class")) == (CAPTURE_REF_LANE, "tshark", "capture")


def reads_recording(data: dict[str, Any]) -> bool:
    """Whether `data` takes a capture_ref input, so its call reads a stored recording of other people's traffic. Every container
    is asked this, a test's own small profile with no inputs among them, so a missing key is no input and no error."""
    return any(spec.get("type") == "capture_ref" for spec in (data.get("inputs") or {}).values())


def unguarded(data: dict[str, Any]) -> bool:
    """Whether no egress guard stands beside the profile's container: the one that records traffic, on its sensor host's own
    network, which no guard can hold, and one that reads a recording, which has no network to guard. It
    is read from what the profile does, never from a key a profile could leave out."""
    return records_traffic(data) or reads_recording(data)


def _capture_value_slot(arg: str, specs: dict[str, Any]) -> bool:
    """Whether template word `arg` is VALUE_SLOT's shape around a capture_ref input of `specs`: the one slot that may
    stand inside a word."""
    m = VALUE_SLOT.match(arg)
    spec = specs.get(m.group(2).removeprefix("inputs.")) if m is not None else None
    return isinstance(spec, dict) and spec.get("type") == "capture_ref"


def _validate_capture_ref(data: dict[str, Any], lane: str) -> None:
    """A capture_ref input: at most one, in the capture lane alone, with a cap the harness reads no further than, no
    default, its hash in every argument template so args_sha256 binds the one capture, and only on a profile that
    declares output, since only a wrapped call is sent its input as frames."""
    refs = {name: spec for name, spec in data["inputs"].items() if spec["type"] == "capture_ref"}
    if not refs:
        return
    if len(refs) > 1 or lane != CAPTURE_REF_LANE:
        raise ProfileError("a profile takes at most one capture_ref input, and only in the capture lane")
    ((name, spec),) = refs.items()
    if not (type(spec.get("max_bytes")) is int and 1 <= spec["max_bytes"] <= MAX_CAPTURE_BYTES):
        raise ProfileError(f"capture_ref input {name} needs a whole-number max_bytes from 1 to {MAX_CAPTURE_BYTES}")
    if "default" in spec:
        raise ProfileError(f"capture_ref input {name} takes no default; the call names the capture")
    if not all("{inputs." + name + "}" in argv or any((m := VALUE_SLOT.match(arg)) and m.group(2) == f"inputs.{name}" for arg in argv)
               for argv in data["argv_by_profile"].values()):
        raise ProfileError(f"capture_ref input {name} must be passed in every argument template, so args_sha256 binds it")
    if "output" not in data:
        raise ProfileError(f"capture_ref input {name} needs a profile that declares output: only a wrapped call is sent its input as frames")


def _validate_recording(data: dict[str, Any]) -> None:
    """The rules of the one profile that records traffic (records_traffic), and of a sensor_ref input, which no other
    profile takes. No guard holds that profile's container (decision 0007), so its command line is held here word by word:

    - its program is dumpcap, from the image Knight builds for it and under that image's own seccomp file
      (RECORDING_PROGRAM), never tshark, which takes the same flags and carries every protocol decoder;
    - its inputs name the sensor and the keep word, the two the gate judges, under those names and with no default, so a
      call that leaves one out is refused and an approval covers what the call says;
    - its stop_after input is a closed list of durations, so every capture ends by itself;
    - every template is one of RECORDING_ARGV's, whole: dumpcap's interface and filter from the signed scope, the
      snapshot length of its own keep word, the two stops, the sensor's name written into the file, and the frames to
      standard output. So no template adds a flag that decodes, reads a file, writes one, lists or changes an interface;
    - it declares its one output member, no larger than the capture parser reads, and names that parser (RECORDING_PARSER),
      since a recording is kept only once the parser has shown how much of each packet it holds (run.file_capture).
    """
    specs = data["inputs"]
    refs = [name for name, spec in specs.items() if spec["type"] == "sensor_ref"]
    if not records_traffic(data):
        if refs:
            raise ProfileError("a sensor_ref input is only for the profile that records traffic")
        return
    if (data.get("binary"), data.get("build"), data.get("seccomp")) != RECORDING_PROGRAM or "image" in data:
        raise ProfileError("the profile that records traffic runs {}, which decodes nothing, from the image built in {}/, under seccomp {}".format(
            RECORDING_PROGRAM[0], layout.place(RECORDING_PROGRAM[1]), RECORDING_PROGRAM[2]))
    keep = specs.get("keep", {})
    if refs != ["sensor"] or keep.get("type") != "enum" or set(keep.get("values") or []) != set(CAPTURE_SNAPLEN) or data.get("mode_input") != "keep":
        raise ProfileError(f"the profile that records traffic takes a sensor_ref input named sensor and a mode input named keep, of {' and '.join(CAPTURE_SNAPLEN)}")
    stops = specs.get("stop_after", {}).get("values") if specs.get("stop_after", {}).get("type") == "enum" else None
    if not isinstance(stops, list) or not all(isinstance(s, str) and re.fullmatch(r"duration:[1-9][0-9]{0,3}", s) for s in stops):
        raise ProfileError("the profile that records traffic takes an enum input named stop_after, each value duration: and a whole number of seconds")
    if "default" in specs["sensor"] or "default" in keep:
        raise ProfileError("the sensor and keep inputs take no default; the call names both, so its approval covers both")
    for word, argv in data["argv_by_profile"].items():
        if argv != [CAPTURE_SNAPLEN.get(word, "") if arg == SNAPLEN else arg for arg in RECORDING_ARGV]:
            raise ProfileError(f"the {word} template is not the one command line that records traffic (profile.RECORDING_ARGV)")
    if "argv_when_set" in data or "family_args" in data or "resolve_argv" in data:
        raise ProfileError("the profile that records traffic adds no word to its command line and looks no name up")
    output = data.get("output")
    if not isinstance(output, dict) or any(not isinstance(m, dict) or type(m.get("max_bytes")) is not int or m["max_bytes"] > MAX_CAPTURE_BYTES for m in output.values()):
        raise ProfileError(f"the profile that records traffic declares one output member of at most {MAX_CAPTURE_BYTES} bytes, the most the capture parser reads")
    if data.get("parser") != RECORDING_PARSER:
        raise ProfileError(f"the profile that records traffic names the parser {RECORDING_PARSER}, without which nothing shows how much of each packet was kept, and nothing is kept")


# The one command line that records traffic, with SNAPLEN where a template carries its keep word's snapshot length. The
# size stop is in dumpcap's kilobytes of 1000 bytes and sits under MAX_CAPTURE_BYTES by more than one whole packet of
# 262144 bytes, so a capture the size ended is still one the parser reads.
SNAPLEN = "<snapshot length>"
RECORDING_PARSER = "tshark_v1"
RECORDING_PROGRAM = ("/usr/bin/dumpcap", "tshark", "tshark-capture")
CAPTURE_STOP_KB = 16000
RECORDING_ARGV = ("tshark", "-q", "-i", "{sensor.interface}", "-f", "{sensor.filter}", "-s", SNAPLEN, "-a", "{inputs.stop_after}",
                  "-a", f"filesize:{CAPTURE_STOP_KB}", "--capture-comment", "{inputs.sensor}", "-w", "-")


def _validate_burst(specs: dict[str, Any]) -> None:
    """A state profile that passes BURST_FLAG (the race profile): its sends input counts the copies, a whole
    number from at least BURST_MIN to at most BURST_MAX; its ordinal is 1 to 1; it has no controls input; and its limit
    input, the uses the action allows, is a whole number from 1 to below the most copies it may send. run.burst_refusal
    holds each call's limit below its own copies, and its copies to the scope's rate divided by the run's per_target."""
    sends, ordinal, limit = (specs.get(name) or {} for name in ("sends", "ordinal", "limit"))
    ints = all(spec.get("type") == "int" for spec in (sends, ordinal, limit))
    ok = (ints and BURST_MIN <= sends["min"] <= sends["max"] <= BURST_MAX and (ordinal["min"], ordinal["max"]) == (1, 1)
          and "controls" not in specs and limit["min"] == 1 and limit["max"] < sends["max"])
    if not ok:
        raise ProfileError(f"a profile whose replay_methods is state and that passes {BURST_FLAG} sends from {BURST_MIN} to {BURST_MAX} copies: "
                           f"its sends input is a whole number from at least {BURST_MIN} to at most {BURST_MAX}, its ordinal from 1 to 1, "
                           "and its limit input a whole number from 1 to below its sends")


def _limit_ok(argvs: list[Any], flag_lists: list[Any], *, bursting: bool) -> bool:
    """Whether LIMIT_FLAG is passed as LIMIT_RULE says: in a bursting profile, once in every template and followed by
    LIMIT_SLOT; in any other, nowhere; in a flag list, never."""
    if any(isinstance(extra, list) and LIMIT_FLAG in extra for extra in flag_lists):
        return False
    if not bursting:
        return not any(isinstance(argv, list) and LIMIT_FLAG in argv for argv in argvs)
    return all(isinstance(argv, list) and argv.count(LIMIT_FLAG) == 1 and argv[argv.index(LIMIT_FLAG) + 1:argv.index(LIMIT_FLAG) + 2] == [LIMIT_SLOT]
               and argv.count(LIMIT_SLOT) == 1 for argv in argvs)


def _uses_ok(argvs: list[Any], flag_lists: list[Any], *, bursting: bool) -> bool:
    """Whether USES_FLAG and USES_SLOT are passed as USES_RULE says: in a bursting profile, the flag once in every
    template and followed by the slot, which appears nowhere else; in any other profile and in a flag list, neither."""
    if any(isinstance(extra, list) and (USES_FLAG in extra or USES_SLOT in extra) for extra in flag_lists):
        return False
    if not bursting:
        return not any(isinstance(argv, list) and (USES_FLAG in argv or USES_SLOT in argv) for argv in argvs)
    return all(isinstance(argv, list) and argv.count(USES_FLAG) == 1 and argv[argv.index(USES_FLAG) + 1:argv.index(USES_FLAG) + 2] == [USES_SLOT]
               and argv.count(USES_SLOT) == 1 for argv in argvs)


def _validate_replay_methods(data: dict[str, Any], specs: dict[str, Any], templates: list[list[str]], takes_finding: bool) -> None:
    """The replay_methods key and the body slot. A profile that names `state` resends a request that changes state, so
    it is exploit class, takes a finding, sends once with no control, pins one request body and is not proxied; only
    such a profile uses the body slot."""
    named = data.get("replay_methods", REPLAY_METHODS[0])
    if named not in REPLAY_METHODS:
        raise ProfileError(f"replay_methods {named!r} must be read or state")
    # The arguments family_args puts after the binary (with_family): held by the rules below as the templates are.
    family = [extra for extra in (data.get("family_args") or {}).values() if isinstance(extra, list)]
    # The replay tool's parser takes a flag abbreviated or
    # joined to its value with =, so a replay profile spells each flag below whole, as a word of its own.
    if takes_finding and any(_held_spelling(a) for argv in [*templates, *family] for a in argv if isinstance(a, str)):
        raise ProfileError(f"a replay profile passes {', '.join(REPLAY_HELD_FLAGS[:-1])} and {REPLAY_HELD_FLAGS[-1]} whole and as words of their "
                           "own, never abbreviated or joined to a value with =")
    # The replay tool sends a state-changing method only with STATE_FLAG, so a profile
    # passes it exactly when it names state, once in every mode's template and in no flag list.
    flag_ok = all(argv.count(STATE_FLAG) == (named == "state") for argv in (data.get("argv_by_profile") or {}).values()) and not any(
        STATE_FLAG in extra for extra in [*(data.get("argv_when_set") or {}).values(), *family])
    flag_refused = f"a profile whose replay_methods is state passes {STATE_FLAG} in every argument template, and no other profile passes it"
    # A state profile passes BURST_FLAG once in every template or in none; no other profile passes it, and
    # no flag list adds it, so a burst is a property of the profile file the binding hash covers.
    argvs = list((data.get("argv_by_profile") or {}).values())
    bursts = [argv.count(BURST_FLAG) for argv in argvs]
    burst_ok = ((named == "state" and set(bursts) in ({0}, {1})) or not any(bursts)) and not any(
        BURST_FLAG in extra for extra in [*(data.get("argv_when_set") or {}).values(), *family])
    if not burst_ok:
        raise ProfileError(f"a profile whose replay_methods is state passes {BURST_FLAG} once in every argument template or in none, "
                           "and no other profile passes it")
    # The limit a race verdict is judged by is signed. A bursting profile passes
    # LIMIT_FLAG and its limit input's slot together, once, in every template, as the model pipe's temperature is passed;
    # no other profile and no flag list passes LIMIT_FLAG. Checked after the burst and send-once rules, which name a
    # profile's shape first.
    bursting = named == "state" and bool(argvs) and set(bursts) == {1}
    limit_ok = _limit_ok(argvs, [*(data.get("argv_when_set") or {}).values(), *family], bursting=bursting)
    uses_ok = _uses_ok(argvs, [*(data.get("argv_when_set") or {}).values(), *family], bursting=bursting)
    if named != "state":
        if any(BODY_SLOT in argv for argv in templates):
            raise ProfileError(f"the slot {BODY_SLOT} is filled only for a profile whose replay_methods is state")
        if not flag_ok:
            raise ProfileError(flag_refused)
        if not limit_ok:
            raise ProfileError(LIMIT_RULE)
        if not uses_ok:
            raise ProfileError(USES_RULE)
        return
    if data["class"] != "exploit" or not takes_finding:
        raise ProfileError("replay_methods state is for an exploit class profile that takes a finding")
    if not flag_ok:
        raise ProfileError(flag_refused)
    if bursting:
        _validate_burst(specs)
    else:
        once = all(specs.get(name, {}).get("type") == "int" and (specs[name]["min"], specs[name]["max"]) == (1, 1) for name in ("sends", "ordinal"))
        if not once or "controls" in specs:
            raise ProfileError("a profile whose replay_methods is state sends once: its sends and ordinal inputs are whole numbers from 1 to 1, and it has no controls input")
    if not limit_ok:
        raise ProfileError(LIMIT_RULE)
    if not uses_ok:
        raise ProfileError(USES_RULE)
    if len([name for name, spec in specs.items() if spec["type"] == "sha256"]) != 1:
        raise ProfileError("a profile whose replay_methods is state names exactly one sha256 input, its request body")
    # Without the slot the tool would get no body while the request hash binds one, and only the run's request hash
    # check would catch it, after a state-changing request had gone out.
    if not all(BODY_SLOT in argv for argv in templates):
        raise ProfileError(f"a profile whose replay_methods is state passes {BODY_SLOT} in every argument template, so the tool sends the body the hashes bind")
    # One send and no control is held by the templates too, never by the input names
    # alone, so no flag list set by another input and no literal count can ask for a second request.
    if data.get("argv_when_set") or any(a in ("--controls", "--control-path", "{replay.control_path}") for argv in [*templates, *family] for a in argv):
        raise ProfileError("a profile whose replay_methods is state passes no argv_when_set, no --controls or --control-path and no "
                           "{replay.control_path}, so nothing in it asks for a second request")
    # The body cap and the content types are the tool's (findings.py REPLAY_BODY_MAX and REPLAY_CONTENT_TYPES).
    (pin,) = [name for name, spec in specs.items() if spec["type"] == "sha256"]
    kind = specs.get("content_type") or {}
    if kind.get("type") != "enum" or not set(kind.get("values") or ()) <= set(STATE_CONTENT_TYPES) or specs[pin]["max_bytes"] > STATE_BODY_MAX:
        raise ProfileError(f"a profile whose replay_methods is state has a content_type enum input of {', '.join(STATE_CONTENT_TYPES[:-1])} or "
                           f"{STATE_CONTENT_TYPES[-1]}, and a body input of at most {STATE_BODY_MAX} bytes")
    pairs = (("--sends", "{inputs.sends}"), ("--ordinal", "{inputs.ordinal}"), ("--body-sha256", f"{{inputs.{pin}}}"), ("--content-type", "{inputs.content_type}"))
    # Each flag once, followed by its own input, so no second literal count can follow it (argparse keeps the last).
    once_each = all(argv.count(pair[0]) == 1 and any(argv[i:i + 2] == list(pair) for i in range(len(argv))) for argv in templates for pair in pairs)
    if not once_each or any(pair[0] in extra for extra in family for pair in pairs):
        raise ProfileError(f"a profile whose replay_methods is state passes {', '.join(' '.join(p) for p in pairs[:-1])} and {' '.join(pairs[-1])} "
                           "in every argument template")
    # Such a profile runs on knight-net alone (gate.rego web_exploit), and a proxied call does not run there (known-gaps.md).
    if "proxy" in data:
        raise ProfileError("a profile whose replay_methods is state names no proxy map: it runs on knight-net alone, where a proxied call does not run")


def _held_spelling(arg: str) -> bool:
    """Whether `arg` spells one of REPLAY_HELD_FLAGS other than whole: abbreviated (a strict prefix the tool's parser would
    read as it) or joined to a value with =."""
    name = arg.split("=", 1)[0]
    if not name.startswith("--") or len(name) <= 2:
        return False
    if name in REPLAY_HELD_FLAGS:
        return "=" in arg
    return any(flag.startswith(name) for flag in REPLAY_HELD_FLAGS)


def _validate_estimate(est: Any, specs: dict[str, Any], templates: dict[str, Any], silent: bool = False, no_network: bool = False) -> None:
    """What the estimate counts: a floor per mode, or the int input that caps the requests. Every profile declares one.
    A floor is at least 1, and exactly 0 for a `silent` profile, one that records traffic or reads a recording and so
    sends nothing: its estimate is a floor of 0 in every mode, never a cap. A profile with no network
    (`no_network`, `network: none`) sends nothing either, and is held to the same floor in words of its own."""
    modes = set(templates)
    if not isinstance(est, dict) or not set(est) <= ESTIMATE_KEYS:
        raise ProfileError(f"profile needs an estimate mapping with keys from {sorted(ESTIMATE_KEYS)}")
    if ("requests_at_least" in est) == ("requests_at_most" in est):
        raise ProfileError("estimate needs exactly one of requests_at_least (a floor per mode) or requests_at_most (the input that caps requests)")
    if no_network:
        if est.get("requests_at_least") != dict.fromkeys(modes, 0) or any(type(n) is not int for n in est["requests_at_least"].values()) or len(est) != 1:
            raise ProfileError("a profile with network: none sends no request, so its estimate is requests_at_least 0 for each mode, and nothing else")
        return
    if "requests_at_least" in est:
        floors = est["requests_at_least"]
        # A floor is a whole number, or the name of a port_list input whose length it is.
        listed = {k for k, s in specs.items() if s.get("type") == "port_list"}
        # A list counts only in the mode whose command scans it, and that mode counts its list, never a fixed number.
        def floor_ok(m: str, n: Any) -> bool:
            scans = [k for k in listed if "{inputs." + k + "}" in templates[m]]
            return n in scans if scans else type(n) is int and (n == 0 if silent else n >= 1)

        if not isinstance(floors, dict) or set(floors) != modes or not all(floor_ok(m, n) for m, n in floors.items()):
            if silent:
                raise ProfileError(f"estimate requests_at_least must give 0 for each mode in {sorted(modes)}, since the profile sends nothing")
            raise ProfileError(f"estimate requests_at_least must give a whole number of at least 1, or a port_list input, for each mode in {sorted(modes)}")
        if "bytes_out_per_request_max" in est:
            # A floor on requests bounds nothing above, so a per-request bound cannot give a total.
            raise ProfileError("estimate bytes_out_per_request_max needs requests_at_most, since a floor on requests bounds no total")
    elif silent:
        raise ProfileError(f"estimate requests_at_least must give 0 for each mode in {sorted(modes)}, since the profile sends nothing")
    elif not isinstance(est["requests_at_most"], str) or specs.get(est["requests_at_most"], {}).get("type") != "int":
        raise ProfileError(f"estimate requests_at_most {est['requests_at_most']!r} must name an int input of this profile")
    if "more_when" in est and not (isinstance(est["more_when"], str) and est["more_when"].strip()):
        raise ProfileError("estimate more_when must be text")
    if "bytes_out_per_request_max" in est and not (type(est["bytes_out_per_request_max"]) is int and est["bytes_out_per_request_max"] >= 1):
        raise ProfileError("estimate bytes_out_per_request_max must be a whole number of bytes, at least 1")
