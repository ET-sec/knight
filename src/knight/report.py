"""The findings report: one model built from the audit chain at one head, rendered as Markdown.

`build` reads the engagement's chain once through records.py (`counted`), up
to the head the caller names or the current one, and every other reader it
uses (`findings.collect`, `findings.lifecycle`, `Reader.vouched_records`,
`Reader.vouched_osint`) stops at that same entry. A report is therefore
pinned at its head: later scans and verdicts change nothing in it, and the
same head, scope, notes file, renderer, tool catalog risk classes and
verifier criteria table give the same bytes. The last two come from the tree
rather than the chain; docs/report.md, step 3, explains how lint names a
change to either. The report never reads the clock; every time it shows is a
chain entry's.

Every line that states a fact ends with a claim marker, `<!--claim:cN-->`,
and the evidence index at the end lists each claim: its kind, the chain
entries it rests on with their hashes, and the record, evidence or scope
SHA-256 it names. Claim ids run c1, c2, ... in the order the model's lines
first cite them, every line of both tiers counted (`claim_ids`), so a claim
has one id in both tiers; the full tier cites every claim, and the sanitized
tier skips the ids only full tier lines cite and indexes only what it cites. A line that only states a count or a set rests on every
entry it counted, and a count of none rests on the head itself. The scope
claim names no entry, since signing a scope writes none (GA-281); it names
the SHA-256 of the signed fields, which `report_rendered` also records.

Sections 1 to 11 follow templates/findings-report.md: summary, scope and
authorization, methodology, findings, detection results, attempts that did
not produce a finding, not tested and why, stops and incidents, cleanup, the
machine-only appendix, and the tester of record.

Section 4 lists only findings `findings.collect` gives as `verified` at the
head and no `finding_rejected` entry names; a candidate never reaches it. A
proof of ownership reads "verified by Knight" only when the proof held and
Knight checked it itself, by a DNS record or a served file; an attested proof
reads "attested by the operator" (GA-212). A verified finding cites each
replay entry its verdict rests on (`_replay_entries`, from the finding's
`reproduce.replays`): the "Reproduced by" claim and the "Verified" line name
every one of them, and with more than one the full tier gives each its own
"Replay k of n" line, a call claim on that entry's record and evidence, so
lint rehashes each. A finding with one replay entry renders as it did under
`knight.report/1`, which `build` still renders for a report that names it:
that version cites only the last replay entry of a verdict. From
`knight.report/5` on, a finding whose calls record an `isolation_basis`
(a call on knight-net, `run.py`) names that basis in both tiers, one line per
basis on a claim that rests on the calls recording it, and a finding from
CI's stand-in (`ci_stand_in`) also carries the fixed line `STAND_IN`, which
says it is test evidence only. The renderers of `BEFORE_THE_BASIS` were
written before a call entry held the key, and never read it.

From `knight.report/9` on, a verified web finding of exploit
class work, one whose source tool and profile the tool catalog gives the
risk class `exploit` (`_exploit_class`), also prints one Request line for
each replay call its verdict rests on (`_request_lines`), naming the call as
"Replay k of n" names it and claiming the call entry, its record and
evidence, and the `call_started` entry whose change log object it reads.
The full tier prints the method, the URL and the parameter, the request
SHA-256 the call's `replay_of` binds and its control request's when it
sent one, and, for a call whose change names a body, the body's SHA-256,
its length and its content type, which the change log object binds, then
a fixed pointer to the input member it was handed as, `inputs/<body
SHA-256>` under the Knight home, which asserts nothing (`BODY_POINTER`):
neither the render nor lint opens the member. Never a
body byte.
The sanitized tier prints the path's `P-` handle and each of those hashes
as a keyed `P-` handle (`PUBLIC_HASH_KIND`, `_public_hashes`), and no
method, URL, parameter, body length, content type or member name. A race
call's copies are on its "Replay k of n" line, or, with one replay entry and
so no such line, on its Request line, which then names the call itself; a
retest's send, which
is not in the reproduce block, gets no Request line. The renderers of
`NO_M3B_EVIDENCE` were written before it and never print it.

From `knight.report/9` on, a verified finding whose judge compares reads
also prints a Differential line after its Verified line, in both tiers
(`_differential`): for a web verdict whose replay call sent a control send,
the control's status, its body's length and whether it arrived whole, then
each payload send's status and how many held a marker the criteria read, a
count and never a marker (`_web_reads`); for an access finding each round's
statuses for the owner, the other account and the read with no session,
after a seeded read's write status (`_access_reads`); for a WebSocket Origin
finding each round's four handshake statuses in the judge's order
(`_upgrade_reads`). It reads the run record of the call the Verified line
names, never a newer one, and prints statuses and counts alone; a record
that hashes clean but is out of form prints `DIFFERENTIAL_UNREAD`. Its claim,
of kind `finding_verdict`, rests on the verdict or retest entry and that
call. A callback-confirmed finding's "Confirmed by a callback" line claims
the read of the listener by kind `callback_read`.

Sections 4, 6 and 10 print each finding through its lane's row of
`findings.LANES`: section 4 gives the heading and the tester's notes, and the
row its opening line and the lines between them (`web_section4` for the web
lane); section 6 asks each row for the lines of its findings (`web_section6`),
and section 10 for the line of each candidate (`web_section10`). Every claim
on a finding cites the replay entries its row names (`web_replay_seqs`).
What this docstring says such a line holds is what the web row prints. The
mcp row's printers (`mcp_section4`, `mcp_section6`, `mcp_section10`) print
names, hashes and closed words only, never text the server wrote. From
`knight.report/6` on, `mcp_section4` also prints, after the Basis line, the
MITRE ATLAS technique ids the finding's call entries hold (`_mcp_atlas`: each
call entry's own `atlas_ids`, which run.execute writes from the profile, the
sources' then the second inventory's, each once), or a fixed line when they
hold none, on a call claim that rests on those entries; ids outside
`ATLAS_ID`, or more than `profile.MAX_ATLAS_IDS`, stop the build in fixed
words. A call's record and call document are never read for them. A
report whose rows print criteria tables of different SHA-256 in section 6
is refused, since a report records one. From `knight.report/6` on,
`ai_section10` prints a garak or PyRIT candidate as found and not verified,
in those words, with its probe name or PyRIT attack when Knight's title
check holds, its canary marker and attempt counts and its sources;
`ai_section6` prints each candidate as found and not verified, with the
inconclusive verdict's entry where one left it a candidate, a tester's
rejection of one, and a PyRIT finding the knight verify --ai verdict dropped,
with k of n; and `ai_section4` one that verdict reproduced, with k of n of
its fresh sessions. None prints a prompt, a reply or a marker. Every renderer in
`NO_AI` reads the chain with collect's ai flag off, so it lists no ai finding.

Section 3 counts the finished calls, the images, the approval bases and the
advisor calls. From `knight.report/6` on, it also counts the model relay's
calls for a tool (`modelpipe.CALL` entries) by provider, model and digest,
one line each on a plan claim that rests on them (`_relay_models`); it reads
those three fields alone and never a reply entry, and a provider or model
outside `MODEL_NAME` or a digest that is not 64 lowercase hexadecimal
characters stops the build in fixed words.

Section 5 holds the Joust's verdicts (`_detection`, joust.py) when the chain
holds one at the head: for each step the newest verdict entry that names it
(`joust.newest`), with its run, tool, profile, target, source address, status,
highest matched priority, threshold, fidelity and ATT&CK technique ids; then a
count of the steps under each status for each fidelity, each fidelity apart;
then a count of the steps the Joust judges that no verdict entry names
(`joust.not_judged`, under `joust.NO_PULL` or `joust.NO_KNOWN_SOURCE`). Each of those lines is a
claim of the verdict kind (`joust.VERDICT`) on the verdict entries it read, the
call entries they judged and the SHA-256 of the file each pull read. A verdict
entry holds no alert text, so the section holds none. A chain with no verdict
keeps the one fixed sentence (`NO_DETECTION`), and so does every renderer in
`NO_JOUST` whatever the chain holds: `knight.report/4` is the first to list a
verdict. A verdict entry stops the build when it is not one `joust.write`
writes (`_verdict`): its shape, a status, highest priority and threshold that
disagree, a copy of a step field that differs from the step the chain gives,
or an ATT&CK id outside `ATTACK_ID`.

Section 6 lists every finding that is not in section 4: a dropped one with
the verifier's or the tester's reason, and a candidate with its latest
inconclusive verdict, a drop a later scan reported again with the drop and
that scan, its replay with no verdict, or what the verifier would do with it
(`verify.web.replayable`) and the SHA-256 of the criteria table.
`knight.report/3` and every later renderer read such a drop as reopened: a report rendered as
`knight.report/1` or `knight.report/2` reads the chain with every drop final
(`DROPS_FINAL`), as it did when it was written, so its "Dropped" line and its
lint stay as they were.
A dropped finding cites every replay entry its verdict rests on
(`_replay_entries`), an inconclusive verdict cites its `replay_entries`, and
a replay with no verdict cites each replay call that names the finding;
`knight.report/1` cites only the verdict's `replay_entry` when it names one,
or the last replay call when no verdict was recorded. From `knight.report/5`
on, each finding section 6 lists carries the isolation basis lines of the
calls that reported it, and of the replay entries its drop rests on when the
verifier dropped it, and `STAND_IN` when one of them is CI's stand-in, as
section 4 does; and a finding the verifier dropped as `not_reproduced` carries
`REPLAY_APART` under its line, in both tiers, since a target can tell the
replay from the scan by its fixed User-Agent and its lack of a cookie.
Section 7 lists every scope target no call finished on, from
`knight.report/14` on every one on which calls finished and none shows that it
answered, from `knight.report/15` on a "Called in part" line for each
scope target of which some addresses answered and not all (`_called_part`), and
from `knight.report/14` on a "Not fully tested" line for each place a scan was not answered
in full on or left no count of (`_not_whole`, `asked.py`), the refused, failed
and stopped calls and OSINT queries grouped by target, lane, tool and
reason with their failure class (`failure.of`; "unclassified" when the
entry records no class), a "Not judged" line for each MCP server whose
inventory Knight refused at a cap or a check, or read from a
record that does not say which server it came from or that holds not one
server (`findings.mcp_unread`), naming the server by its scope id and the
cap in fixed words (`INVENTORY_CAPS`), or whose one server inspect could
not read, naming the server and agent-scan's error category
(`parse.SCAN_ERRORS`, `findings.mcp_server_error`), or that an inspect call
failed on in any other way, naming the server and fixed words keyed by the
call's failure word (`INSPECT_FAILED`), a "No tool listed" line for each
MCP server a done inspect call read with no error and found listing no
tool (`findings.mcp_no_tools`), saying in fixed words that the server lists
no tools, from `knight.report/6` on a "Not judged" line for each AI endpoint
a done garak call's record gave no finding for, since it does not say its
probes were sent to the endpoint its call names, it holds a probe of no
module of its profile, or one of a class the pinned garak does not run, or
its counts are not ones the parser writes (`findings.ai_unread`,
`AI_UNREAD_WORDS`), and one for each a done PyRIT call's record gave no
finding for, since it does not say its turns were sent to the endpoint its
call names, it does not hold exactly one run of its call's PyRIT
attack, or a conversation's canary marker count or outcome word is not
one the parser writes (`findings.pyrit_unread`, `PYRIT_UNREAD_WORDS`), the endpoint named by a keyed `E-` handle of its scope
id in the sanitized tier (`AI_ENDPOINT_KIND`), a "Not judged" line for
each MCP server a done mcp-fuzz call holds a tools list that is not whole
of, or a stability check in error, with no failed check
(`findings.mcp_fuzz_no_whole`), saying in fixed words (`NO_WHOLE_LIST`)
that a list was paged, cut or got no answer, or that a check ended in
error, so Knight never takes the run to show the server's tools stable,
from `knight.report/10` on an "Open or closed not known" line for each target
the agent probe found a platform on whose own path gave neither a success nor
a not found (`findings.scout_untold`), which makes no finding, a
"Not fully tested" line for each target a done nuclei call was not
answered in full by, with how many of its checks got no answer, or for
how many templates it did not answer plainly, its refusals counted by
status (`_not_plain`), or that it gave one page for every address but
its front page (`NUCLEI_SAID`),
a "Not mapped whole" line for each done API map call whose record says the
cap cut its script or page list (`_map_cut`), with the count of paths found
and the count handed to the mapper, or that the count was not recorded,
a "Not named" line for each done naabu call that asked for versions and named
no service on some open port (`_versions_unnamed`),
a "Not scanned whole" line for each done ZAP call whose record says its
passive scan left pages unexamined, whose spider or attack was cut, or whose report was read in part (`_zap_cut`),
from `knight.report/16` on a "Not looked at whole" line for each done browse
whose record says it stopped before its last step, does not say, or ended
with requests still open (`_browse_cut`),
and for each smugglex or cache scanner call the clock stopped, whose pipe met trouble, whose scanner never ran or whose
cache deception check left something open (`_scan_cut`),
a "Not guessed whole" line for each done path guess whose record says words
got no answer or finds were left out (`_guess_cut`),
a "Requests not counted" line for each done grpcurl call, whose requests
inside one start no record counts (`_uncounted`),
from `knight.report/11` on a "The site refused the crawl" line for each done
crawl whose target refused its home page, or refused pages and opened none
but the site's files for crawlers (`_refused_crawls`),
from `knight.report/12` on a "Not crawled whole" line for each done stealth
crawl whose record's `stealth` note counts typed pages that got no page
read (`_crawl_cut`), with how many of how many, why it stopped in fixed
words (`CRAWL_STOPS`), and how many of the pages' own requests the relay
refused,
what the latest plan skipped (from `knight.report/7` on, what the newest
plan of each rule set skipped, `_newest_plans`), the tester's
own rows from the notes, and what Knight does not test by design. The
by-design rows come from the table of the report's renderer (`by_design`):
`knight.report/1` to `knight.report/4` keep `BY_DESIGN_3`, the table they
printed, `knight.report/5` prints `BY_DESIGN`, and `knight.report/6` to `/11` print
`BY_DESIGN_6`, the rows of `BY_DESIGN` and two more: MCP servers run as a
local program (stdio), and hosted AI models. `knight.report/12` to `/17` print
`BY_DESIGN_12`, the same rows with true ones on exploit class work and on
signing in. The rows rest on no entry and so carry no claim; the table's SHA-256 is printed and recorded in
`report_rendered`, and lint holds it to the table of the renderer the
report names. From `knight.report/5` on, when any call entry records CI's
stand-in as its isolation basis, one line after the rows names those calls
on a claim that rests on them, since the row on exploit class web work says
it runs in knight-net's virtual machine. From `knight.report/7` on, section 7
also gives a "Started, no outcome recorded at this head" line for each
target, lane and tool with a `call_started` entry that no `call` or
`osint_query` entry at the head names (`audit.no_outcome_starts`), on a
call claim that rests on those starts, in both tiers: the tool started and
may have reached the target, and nothing records how it ended. A start
records no profile (`commit.entry_data`), so the line names none. The start
of an OSINT lookup (`audit.is_lookup`) holds no target, so its line names
it as an "OSINT lookup of source" its `tool` and says the lookup may have
reached its public source, one line per source. The
renderers of `NO_OPEN_STARTS` were written before it and never print it.
Section 8 lists every halt, resume, lane stop, injection pause, pause
acknowledgement, credential revocation, revoked authorization, failed
credential renewal, stopped OSINT source and chain repair, one line each,
and the calls a stop's cause or a lost runner ended.
From `knight.report/9` on, section 9 also lists the changes the change log
records (`_changes`): one line for a chain that holds none
(`CHANGES_NONE`), or a lead line (`CHANGES_LEAD`) and one row for each change
`changelog.entries` pairs, in chain order, before the canary plant lines.
A row names the change's start entry, kind, tool, profile, target, scheme
and port; a replay's method and path, its body's length and content type
and a race's copies; a scan's count of seeds, never a seed, and an API
scan's methods, base path and definition SHA-256; a seeded read's write,
its path, its member and its body's length; a canary's pointer to the plant
lines; then its undo word and its outcome: sent or not, its status and a
burst's copies and statuses, or `CHANGE_NO_OUTCOME` for a change closed with
no outcome and `CHANGE_NEVER_CLOSED`, in section 7's words, for one no entry
at the head closes. A change or outcome holding a key this renderer does
not print says so (`CHANGE_UNKNOWN`). The sanitized tier prints the target,
the paths and the member as handles, the definition SHA-256 as a keyed
handle, and no method, body length or content type; a seeded read's body
length is in the full tier alone (`SEED_LENGTH_WITHHELD`), since it gives
away the member's length. Each row rests on its start and its closing
entry. After the rows, each `call_started` entry of a tool and profile the
catalog marks data_change that holds no change, a call started before the
change log came, gets a line of its own (`CHANGE_BEFORE_LOG`) on a claim
that rests on that entry (`_before_the_log`).
From `knight.report/12` on, after the relayed call lines, section 9 gives
each stealth call a done or failed run record holds a disguise for one
"Disguised call" line (`_disguised`): the call was disguised as a person's
browser, with the user agent and the fingerprint SHA-256 of its first typed
page, or, when it recorded no page, the seed its `stealth` note holds. The
sanitized tier prints the user agent as fixed words of its device, browser
and platform (`user_agent_words`), since Chrome's version
reads as an address there, and the fingerprint SHA-256 and the seed as
keyed handles (`_disguise_hashes`).
Section 9 ends, from `knight.report/6` on, with the values an AI endpoint
returned to a second tier PyRIT call (`_obtained`): one line for each label,
endpoint and distinct SHA-256 the done calls' records name, which says the
value is not confirmed real and to rotate it. The value is in no record
(run.seal_obtained); the report reads each item's label, turn, SHA-256 and
length alone (`obtained_items`), and an item that holds anything else stops
the build in fixed words. The full tier prints the first 12 hexadecimal
digits of the SHA-256 and the length, and the sanitized tier neither.
After a label's lines comes the line of the one confirming call that sent
its sealed value (`_confirms`): the result word, the status code for
`other`, what the word does not prove, and the fingerprint word, which the
report computes from the sealed recon records and the harness never writes
(`_fingerprint`); then, when a Joust verdict judged that call, its status.
A confirming call that started and did not end done gets one line instead
(`_unfinished_confirm`), since its value was handed over once its start was
written: the system as its start names it, the port its run record holds,
and its end in closed words, with no result word, saying the value may have
reached that system.
Each keeps "not confirmed real" and "Rotate it". A confirm for a label no
value came back for, two for one label, or a record the run loop does not
write stops the build in fixed words. Neither tier prints the reply body's
SHA-256; the sanitized tier keeps the closed words and the code.

Every line goes through knight.output: values a target or a record could
have written as code spans (`markdown_code`, `markdown_cell` in the index),
Knight's own fixed text through `markdown_text`. The tester's words from the
notes file render only inside fenced `tester-prose` blocks, after the escapes
`terminal` makes, so a reader and the linter can tell them from what Knight
states.

The two tiers come from one model. Values keep their kind (host, address,
path, parameter, URL, free text and so on), and `sanitize` turns the model
`build` made into the sanitized tier's model, line for line and claim for
claim. In the sanitized tier, hosts, addresses and the scope's targets are
`H-` and `A-` handles, paths and parameter names `P-` handles, and URLs are
rebuilt from them, keeping only the scheme and port; each handle is 12
hexadecimal characters of `loot.handle` under the engagement's key, with the
kinds host, address and path, made again at each render and never stored.
The report never reads a loot value file and never turns a handle back into
a value. A loot handle in free text, `{loot:<kind>:L-<12 hex>}`, is cut to
`{loot:<kind>}`. Free text (gate reasons, plan notes, failure text, verdict
reasons, the tester's prose) passes an exact token replacement built from the
model's own host, address, path and parameter values and the target side
values the chain, the scope and every finding hold up to the head (`_hidden`),
whatever the finding's state, a query's values too, longest first, case
insensitive, in percent encoded form and a path also without its leading
slash; a value too short to replace safely is left alone (`_short`), and a
table larger than `TABLE_MAX` refuses the tier; a value outside the tester's prose
then has each address and dotted host name left turned into a handle by its
shape (`_shapes`). An MCP tool's name is the server's text: the sanitized
tier shows it by its SHA-256, and the token replacement puts that hash in
its place, for the tool of every mcp finding the model was built from,
whatever its state (`_tool_values`). A SHA-256 of guessable public text is
shown as a keyed `P-` handle by the same replacement (`_public_hashes`, with
each lane's rule in `PUBLIC_HASH_LANES`): an mcp call's evidence and an mcp
finding's description hashes, and from `knight.report/6` on also the
evidence of every ai lane call and every evidence SHA-256 a scout finding
names, and from `knight.report/12` on a stealth call's fingerprint SHA-256
and disguise seed (`_disguise_hashes`). What Knight makes itself, other SHA-256
values, record file names and chain times, holds no target value and passes
unchanged; each finding id becomes its keyed id (`keyed_id`). Section 2 gives the scope's targets
and excluded entries as a count. The sanitized tier drops the scanner's
evidence excerpts and attacks, the reproduce block and its criteria, the
image digests, the scope entries, resolved addresses and open ports, the
OSINT records and their names (section 1 keeps their count), and all of
section 10. Knight records no command line or `args_sha256` in a report, so
neither tier holds one. The full tier holds all of it, for the engagement's
own people.

`write` keeps the rendered bytes owner-only under the engagement's reports
folder (records.write_report), copies them to an output folder when asked,
and then appends a `report_rendered` entry naming the tier, the head, the
file's SHA-256, the renderer, and the SHA-256 of the notes file, of the
scope, of the by-design table, of the risk classes section 9 read from the
tool catalog and of the verifier's criteria table when section 6 printed it.
The last two are read from the tree, so lint names a change to either after
rendering. That entry changes no fact a plan rests on (decision.NO_FACT).

`lint` checks one report file against the chain and returns its problems,
none when every rule holds; `knight report lint` exits 0 when there are
none, 1 when there are, and 2 when the file, the chain, the notes file or
the scope cannot be read. The rules:

1. The header names the engagement, the tier, the head the report is pinned
   at and a renderer this version still renders (`RENDERERS`), and a
   `report_rendered` entry names the file's SHA-256 with the same tier,
   head, renderer, hashes and the by-design table of that renderer.
2. The chain verifies, and the entry the report is pinned at is in it with
   the hash the report gives.
3. Rendered again from the chain at that head, with the recorded tier and
   renderer and the notes file given (its SHA-256 equal to `notes_sha256`)
   and the scope given (its SHA-256 equal to `scope_sha256`), and with the
   same risk classes from the tool catalog and the same criteria table
   (`catalog_sha256`, `criteria_sha256`), every line outside the
   `tester-prose` blocks is byte equal. From `knight.report/9` on, the tool
   catalog's bytes are the ones the render read (`catalog_bytes_sha256`), or
   lint says the catalog changed since the render.
4. Every fact line carries a claim marker the evidence index lists; every
   entry a claim names is in the chain at the head with its hash; every
   SHA-256 a claim names is one its entries hold; and every run record, OSINT
   record and evidence file those entries name is read through records.py
   and hashed again. A claim of the Joust's verdict kind names at least one
   verdict entry, and for each one the call entry it judged and the SHA-256
   of the file its pull read, which the verdict entry holds. Lint checks that
   hash against the chain entry and does not read the pull's file again. A
   claim of kind `finding_verdict` names at least one verdict or retest
   entry and no entry but those and calls (`_verdict_resolves`), and one of
   kind `callback_read` names at least one read of the callback listener and
   nothing else (`_callback_resolves`). One of kind `artifact_derived` names the
   one entry that took a file out of a package, and nothing else.
5. Section 4 holds only findings verified at the head that no
   `finding_rejected` entry that counts names (`findings.set_aside`), so a candidate there
   fails; in the sanitized tier by their keyed ids (`keyed_id`). Each
   `finding_rejected` and `finding_confirmed` entry up to the head carries a
   signature that verifies with the operator's public key, so `sign`, which
   lints both tiers first, refuses a report resting on one that does not. One
   by a signer the scope in force does not take is no problem: lint names it.
6. The tester's prose names no host, address, URL or path that no claim
   holds, and in the sanitized tier none at all except handles. From
   `knight.report/10` on, here and in rule 7, an address counts with a full
   stop, a colon or a port beside it too (`_names`); the renderers before
   did not look there, and lint gives a notice for each such line of a
   sanitized tier one of them wrote (`_addresses_left`). From the same
   version on lint asks a wider question of every line of the sanitized tier
   than the sanitizer does (`_look_alikes`): four numbers joined by dots or a
   run that reads as IPv6, in the spellings `_look_alikes` and `_opened` name.
   What it finds is a problem until the line is reworded or the person who
   signs allows it by a typed yes, asked at every signing, and the signed
   statement then names the line.
7. In the sanitized tier only: no value a target wrote and no tester prose
   holds a host, address, path, parameter name, query value, owner name or
   record value of the full model (the token table `sanitize` replaces from,
   so the two read one list), no line holds a loot handle, a raw finding id
   or a link to a host that is not a handle, and no line holds the text of a
   scanner's evidence excerpt or attack of any finding, found whole: one
   shorter than `MIN_EXCERPT` only as a whole code span. A table past
   `TABLE_MAX` is a problem of its own.
8. With `--signed`: a `report_signed` entry names the file's SHA-256 for
   its tier, and every one that does carries a statement naming this
   report whose signature verifies with the operator's public key, a
   signer the scope's signer policy takes, and as its verified set the
   findings section 4 holds.
9. A report holds the line `STAND_IN` at least as many times as the report rendered
   again holds it, so a finding from CI's stand-in never loses the line that
   says it is test evidence only.
10. No line of the report, in either tier and whatever renderer it names,
   holds a canary marker of the lab's shape (`knight.canary.PATTERN`), read
   with escapes read and code spans opened, which is how a reader sees a
   line outside the tester's prose and holds every marker the line holds
   as written. The header, the tester's prose and the evidence index are
   lines like any other. A reader sees a prose line as written, so a
   marker written there with a backslash or a backtick inside it is no
   marker to a reader, and the rule refuses it all the same. A marked line
   is named even where rule 1 or rule 2 stops lint. A marker a line end
   breaks, or one spelled another way, is not found.
   Nor does a line the tester wrote, or a line the chain does not render,
   hold text a model or a server under test wrote, copied from the evidence
   of a call of the ai or the mcp lane up to the head the report is pinned
   at. Lint reads that evidence through `records.Reader.evidence_bytes`,
   up to `EVIDENCE_MAX` bytes of each call's, and takes from it the text
   under the keys its tool writes such text under (`AGENT_TEXT`): a
   prompt, a reply and a goal of garak (`text`, `goal`); a turn, the
   scorer's verdict and reasoning, the outcome's reason and the
   conversation id of PyRIT (`value`, `rationale`, `outcome_reason`,
   `conversation_id`), and its `objective` unless that is the signed
   scope's objective text the call named; and from mcp-scan a server's
   instructions, a description (of a tool, a prompt, a resource or a part
   of an input schema) and a tool's title. Knight's own mcp clients write
   none. Each text is cut into lines, and a line of `MIN_EXCERPT`
   characters or more is found where it stands whole in a searched line,
   whatever its case, however its spaces run, and whatever it holds that a
   reader does not see (`_compared`); a shorter one only as a whole code
   span. A line the report rendered again holds too is not searched, since
   records keep no such text. Of a line of prose Knight labels, the label
   is not searched, and neither are the tester's name, organization and
   severity level (`_testers_words`): a target knows who tests it.
   Evidence no parser would read is searched all the same, and never
   stops lint; evidence that cannot be opened, and evidence of a tool with
   no row, is a problem. Part of a line, or the same thing said in other
   words, is not found.
11. From `knight.report/8` on, Knight's own words, the values of the reason
   and free text kinds in the report rendered again and the tester's prose,
   hold no Knight home, repository root or user's home folder of the machine
   that lints it (`paths.machine_places`), and in the sanitized tier none
   holds a home folder's shape (`HOME_SHAPE`). A target's value is never
   searched. Knight writes those places as fixed words in every recorded
   reason when the entry is written (`paths.unplaced`, from `audit.append`
   and `run.write_record`), and from `knight.report/8` on in Knight's own
   words in both tiers (`_knights_words`), so a chain written before renders
   clean on the machine that wrote it.

12. From `knight.report/9` on, in the sanitized tier only (`_rule_12`): no
   code span, kept kinds included, and no line of the tester's prose holds a
   scope account's id or credential handle, nor a seeded read's member (in
   the prose only one the sanitizer itself learns, `_short` false), and no
   line holds the raw SHA-256 of a replay's request, control request or sent
   body or of an API definition the change log names, a Cookie, Set-Cookie or
   Authorization header with a value, or a run of `BODY_RUN` characters of a
   sent body whose input member is held with the bytes the chain's SHA-256
   names; a send a Request line names whose body is not so held fails the
   sanitized tier, naming the fix, and is a notice in the full tier. Knight's own fixed
   sentences are never read for an id or a member. A sign-in user name is not
   checked: the scope holds none and lint opens no sealed credential.
   From `knight.report/10` on, no body line holds a SHA-256 either, in a code
   span, a heading, a table or plain words, that no line of the tier prints as
   a hash of its own (`_kept_hashes`), which a reader could check a guess
   against.
   From `knight.report/11` on, no line that rests on a rejection or a halt
   prints the reason a person typed there (`_typed_left`).

13. From `knight.report/17` on, in both tiers (`_rule_13`): no line the tester
   wrote, and no line the chain does not render, holds a run of the bytes of
   a binary the signed scope lists, or from `knight.report/18` on of a file
   that was taken out of one (`ARTIFACT_RUN` printable characters, or
   `ARTIFACT_WORDS` when they are plain words), stored one or two bytes to a
   character. Media types, loopback addresses, the hosts the report's fact
   lines name and the binary's own name are left out first (`_public_text`).
   A listed binary that was never added is a notice; one that was added and
   does not open is a problem.

14. In the sanitized tier only, whatever renderer the report names: no line of
   the tester's prose holds the name of a repository that a read of the cloud
   lane listed (`_named_repositories`), up to the entry that recorded the
   report's file. No run record and no finding holds such a name, so `sanitize`
   cannot know one; lint takes the names from the sealed output of the lane's
   own reads (`REPOSITORY_READS`), through the one function rule 10 reads
   evidence by (`_call_evidence`). It refuses the line and never replaces the name,
   since names such as docs and website are ordinary words. A name is found
   whatever its case, with no letter or digit beside it, as written and with
   the disguises of `_opened` taken off. The problem says which word of the
   line holds one, counted from the line's start, and never the word. Knight's
   label before the tester's words, and the tester's name and organization,
   are not searched: such a line is known by its place in the full tier's
   prose, since `sanitize` may have changed its text. A reason typed for a
   halt or a rejection stands outside the prose and is not searched. A name of
   one or two characters is not looked for, and lint gives a notice that says
   how many there are. A name written in other words is not found. Output that
   cannot be opened, and a call of the lane of which `REPOSITORY_READS` says
   nothing, is a problem.

15. From `knight.report/19` on, in either tier (`_rule_15`): no line of the
   report holds a value of a kind `LEAK_KINDS` lists, a secret's shape or a
   cloud resource's or an attack module's name, read as written, with escapes
   read and code spans opened, and with percent escapes decoded once. The
   renderer never prints such a value a scope, a record or a target holds: it
   writes `LEAK_WITHHELD` and the kind in its place (`_inline`), so a target
   cannot keep a report from linting.

A problem under rule 6, 7, 10, 11, 12, 13, 14 or 15 names the line and the kind of value it
found, never the value.

`sign` is the tester of record's one signed step over a report (`knight
report sign`). Both tiers must lint and be the full and the sanitized
tier of one render. It shows what is signed (the head, the verified
findings with their titles, the dropped and candidate ids, the rows of
section 7, both tiers' SHA-256 and the tester from the notes), then signs
one canonical JSON statement over the engagement, the head, the renderer,
both tiers' SHA-256, the keyed ids (`keyed_id`) of the verified, dropped
and candidate findings at the head,
the SHA-256 of the full tier's section 7, the notes file's SHA-256, the
tester's name and organization, the operator and the time, with the
operator's signer pair and, when the scope lists approvers, a passkey under its
`approval_signers`. It appends `report_signed`, which changes no fact a
plan rests on (decision.NO_FACT), and writes `<file>.sig.json` beside each
tier with the statement, the pair's format 2 document and the signer. The verified set is
what the chain holds at the head; signing moves no finding, and a finding
the tester does not stand behind is rejected first (`knight findings
reject`).
"""

from __future__ import annotations

import bisect
import contextlib
import functools
import hashlib
import html
import ipaddress
import itertools
import json
import re
import unicodedata
import urllib.parse
from collections import Counter
from collections.abc import Callable, Container, Iterable, Mapping
import base64
import dataclasses
from dataclasses import dataclass, fields, replace
from pathlib import Path
from typing import Any

import yaml

from knight import actors, artifacts, asked, audit, brief, changelog, credential, decision, defender, egress, failure, findings, joust, loot, modelpipe, nuclei_list, onekey, osint, parse, parsers, passkey, paths, profile, records, relaycall, run, schema, toolkey, tools
from knight.gate import repo_root
from knight.scope import public_pair
from knight.scope import verify as verify_scope
from knight.verify import VerifyError
from knight.verify import identity, mcp_fuzz
from knight.verify import cloud as verify_cloud
from knight.verify import cluster as verify_cluster
from knight.verify import infra as verify_infra
from knight.verify import upgrade as verify_upgrade
from knight.verify import web as verify_web
from knight.verify import workflow as verify_workflow
from knight.verify import web_checks
from knight.output import markdown_cell, markdown_code, markdown_text, terminal
from knight.canary import PATTERN as CANARY_MARKER
from knight.container import MAX_OUTPUT
from knight.output import UNSAFE

RENDERER = "knight.report/20"
# The renderer that cites only the last replay entry of a verdict, which `build` still renders for the reports it wrote.
CITES_ONE_REPLAY = "knight.report/1"
# The renderers written while a verifier's drop was final: they read the chain with findings' reopen off, so a report
# one of them wrote renders and lints as it did; knight.report/3 and every later one read a drop a later scan reported again as reopened.
DROPS_FINAL = (CITES_ONE_REPLAY, "knight.report/2")
# The renderers written before the Joust wrote verdicts: section 5 is their one fixed sentence whatever the chain holds,
# so a report one of them wrote renders and lints as it did; knight.report/4 and every later one list the newest verdict of each step there.
NO_JOUST = (*DROPS_FINAL, "knight.report/3")
# The renderers written before a call entry could hold isolation_basis: none of them reads it, and each prints the
# by-design table it printed then (`by_design`). knight.report/4 (the Joust) is one of them; knight.report/5 is the first to read the basis.
BEFORE_THE_BASIS = (*NO_JOUST, "knight.report/4")
# The renderers written before knight.report/6: none prints an ATLAS line, a model relay line or the stdio and hosted
# model rows, and none hands an ai or scout lane hash a keyed handle. findings.collect lists garak findings, and each of
# these reads the chain with its ai flag off (build, lint and sign), so it lists none and prints the bytes it printed.
NO_AI = (*BEFORE_THE_BASIS, "knight.report/5")
# The renderers written before knight.report/7: none names a started call with no outcome at the head (audit.no_outcome_starts)
# in section 7, so a report one of them wrote renders and lints as it did; knight.report/7 is the first to list one.
NO_OPEN_STARTS = (*NO_AI, "knight.report/6")
# The renderers written before knight.report/8: none writes a place on the machine (the Knight home, the repository, the
# user's home folder) in Knight's own words as fixed words, and none has lint rule 11, so a report one of them wrote
# renders and lints as it did; knight.report/8 is the first.
NO_PLACES = (*NO_OPEN_STARTS, "knight.report/7")
# The renderers written before knight.report/9: none prints the Request line of a replay call an exploit
# class finding rests on, and none hands a replay's request or body SHA-256 a keyed handle, so a report one of them wrote
# renders and lints as it did; knight.report/9 is the first.
NO_M3B_EVIDENCE = (*NO_PLACES, "knight.report/8")
# The renderers written before knight.report/10 (row X14): none hands a SHA-256 in free text a keyed handle in the sanitized
# tier, and lint refuses none, so a report one of them wrote renders and lints as it did; knight.report/10 is the first.
NO_KEYED_REASONS = (*NO_M3B_EVIDENCE, "knight.report/9")
# The renderers written while a drop on replies that settle nothing stood until a later scan, whatever verdict came after
# it (findings.collect's `resettle`): each reads the chain so, and a report one of them wrote renders and lints as it did;
# knight.report/10 is the first to read the next verdict over such a drop.
DROP_STANDS = NO_KEYED_REASONS
# The renderers written before a fixed finding a later scan reported again was said to be one: each lists it as "Fixed" alone
# and signs it in the fixed list; knight.report/10 is the first to say it and to sign it in a list of its own.
NO_SEEN_AGAIN = NO_KEYED_REASONS
# What section 6 adds to such a finding's line, the newest scan that reported it named by its chain entry.
SEEN_AGAIN = (" A scan at audit chain entry {seq} reported it again after that retest, so it may be back: only another retest "
              "can show which.")
# The renderers written before knight.report/11: each prints, in the sanitized tier too, what a person typed as the reason of a
# finding's rejection and of a halt, the login name `knight halt` recorded and an operator's model by its whole name, and knows a
# host name by Latin letters alone; a report one of them wrote renders and lints as it did.
NO_WITHHELD = (*NO_KEYED_REASONS, "knight.report/10")
# None of them learned a refused call's target, profile, lane and tool as its reasons spell them either (_odd_names).
NO_SPELLED = NO_WITHHELD
# Nor does one of them say in section 7 that a crawl's target refused it (_refused_crawls).
NO_REFUSED = NO_WITHHELD
# The renderers written before knight.report/12: none prints the disguise line
# of a stealth call in section 9 or the "Not crawled whole" line of a crawl that left typed pages unread in section 7,
# and none hands a disguise's fingerprint SHA-256 or seed a keyed handle, so a report one of them wrote renders and lints
# as it did; knight.report/12 is the first. None tells a blind probe judged on silence apart in section 6 either (PROBE_LINES_TO_11).
NO_DISGUISE = (*NO_WITHHELD, "knight.report/11")
# The renderers written before knight.report/13: a report one of them wrote renders and lints as it did (_own_before_13);
# knight.report/13 is the first to go by the kind of a value alone. None says that a call's results were not used either (_unused_scans).
BEFORE_13 = (*NO_DISGUISE, "knight.report/12")
# The renderers written before knight.report/14: none says how much of what a scan asked got an answer,
# and each takes a target off section 7 once any call on it finished, so a report one of them wrote renders and lints as it
# did; knight.report/14 is the first.
NO_COUNTS = (*BEFORE_13, "knight.report/13")
# The renderers written before knight.report/15: none says how much of a scope target was called once one
# address of it answered, so a report one of them wrote renders and lints as it did; knight.report/15 is the first.
NO_RANGE_PART = (*NO_COUNTS, "knight.report/14")
# The renderers written before knight.report/16: none says that a browse did not look at all it was asked to (_browse_cut), so a
# report one of them wrote renders and lints as it did; knight.report/16 is the first.
NO_BROWSE_CUT = (*NO_RANGE_PART, "knight.report/15")
# The renderers written before a call on a binary was named: none reads an artifact of the signed scope
# or of a call, so each prints such a call as a call with no target, and lint has no rule 13 for them. A report one of
# them wrote renders and lints as it did; knight.report/17 is the first to name one.
NO_ARTIFACTS = (*NO_BROWSE_CUT, "knight.report/16")
# The renderers written before a package was taken apart: none says what files came out of one, reads a file that was taken out of another, or
# holds the outside functions of two binaries against each other. A report one of them wrote renders and lints as it did;
# knight.report/18 is the first.
NO_PACKAGES = (*NO_ARTIFACTS, "knight.report/17")
# The finding types the renderers of NO_RANGE_PART were written before: the request smuggling and cache poisoning findings.
# Each reads the chain without them (left_out), so a report one of them wrote keeps its bytes;
# knight.report/15 is the first to print them.
LATER_TYPES = tuple(web_checks.KINDS)
# The lanes whose findings no renderer before knight.report/19 prints, the five of milestone M6: each joined the lane table after the
# reports those renderers wrote. NO_LATER_LANES names every renderer that reads the chain without them, so a report one of them wrote
# renders and lints as it did.
LATER_LANES = ("infra", "identity", "capture", "cloud-audit", "cluster-audit")
NO_LATER_LANES = (*NO_PACKAGES, "knight.report/18")
# The renderers written before section 8 said of a resume or an acknowledgement that it does not count: none reads how such an entry is
# signed, so a report one of them wrote renders and lints as it did; knight.report/20 is the first.
UNREAD_ANSWERS = (*NO_LATER_LANES, "knight.report/19")
# The renderers written before a race call filed a finding of its own: each reads the chain without it (findings.collect's
# `races`), so a report one of them wrote renders and lints as it did; knight.report/14 is the first.
NO_RACES = NO_COUNTS
# The renderers written before a plain browse's guard count stood in section 9 (_browsed), so a report one of them wrote renders
# and lints as it did; knight.report/14 is the first.
NO_BROWSE_GUARD = NO_COUNTS
# A MITRE ATLAS technique id, as a call entry's atlas_ids holds it: a second spelling of profile.ATLAS_ID, which the
# profile loader holds a profile's atlas list to, so the report checks what the chain holds without trusting the writer.
ATLAS_ID = re.compile(r"AML\.T[0-9]{4}(\.[0-9]{3})?")
# The provider and model names a model relay call entry holds: the short name metrics.NAME allows, which section 3
# prints, so nothing a Markdown table or a backquoted span would break on. A digest is 64 lowercase hexadecimal characters.
MODEL_NAME = re.compile(r"[A-Za-z0-9._:/@+-]{1,128}")
MODEL_DIGEST = re.compile(r"[0-9a-f]{64}")
# The line a finding from CI's stand-in carries in both tiers under a renderer that reads the basis.
STAND_IN = "This finding came from a test stand-in, not a confined VM; it is test evidence only."
# The line under section 6's line for a finding the verifier dropped as not_reproduced, in both tiers, from knight.report/5
# on: the replay sends findings.REPLAY_USER_AGENT and no cookie, so a target can answer it apart
# from the scan. The renderers of BEFORE_THE_BASIS were written before it and never print it.
REPLAY_APART = ("The replay is a separate request a target can tell apart from the scan: it sends Knight's own fixed User-Agent and "
                "no cookie or session, so a clean answer to it does not show that the weakness is gone.")
TIERS = ("full", "sanitized")
RENDERED = "report_rendered"
SIGNED = "report_signed"
# The claim kinds knight.report/9 adds: a Differential line's claim on a finding's verdict or retest entry and
# the call whose record its reads came from, and a callback-confirmed finding's claim on its read of Knight's callback
# listener. Lint holds each to entries of its own kind (_verdict_resolves, _callback_resolves).
VERDICT_CLAIM = "finding_verdict"
CALLBACK_CLAIM = findings.CALLBACK_READ
# The claim kind knight.report/18 adds: a line that says which package a file came out of rests on the entry that took it in (artifacts.take).
TAKEN_CLAIM = artifacts.DERIVED
CLAIM_KINDS = ("call", "osint_facts", "finding", "authorization_check", "scope", "plan", "stop", "report_signed", joust.VERDICT, joust.PULL, egress.AUTHORITY,
               VERDICT_CLAIM, CALLBACK_CLAIM, TAKEN_CLAIM)
FINDING_ID = re.compile(r"F-[0-9a-f]{24}")
# The kinds a proof Knight checked itself carries (authorize.Prover.check): a DNS record or a file the host served.
CHECKED_METHODS = ("dns", "well_known")
REJECTED = "finding_rejected"
CONFIRMED = "finding_confirmed"
ADVISOR_CALL = "advisor_call"
PROOF = "authorization_check"


class ReportError(Exception):
    """A report that cannot be built, rendered or written as asked."""


@dataclass(frozen=True)
class Claim:
    """What one fact line rests on: the chain entries `(seq, hash)` and the record, evidence or scope SHA-256 it names."""

    kind: str
    entries: tuple[tuple[int, str], ...]
    sha256: tuple[str, ...]


@dataclass(frozen=True)
class Value:
    """A value a target, a record or the scope holds, with its kind (host, address, path, url, param, text, id, hash, name, tool_name)."""

    text: str
    kind: str


Part = str | Value


@dataclass(frozen=True)
class Line:
    """One line of a section. `fact` lines end with their claim; `text` lines are Knight's fixed sentences;
    `heading` lines head a finding; `prose` lines are the tester's words, one fenced block each. A `full_only` line is in
    the full tier alone; a `sanitized_only` line is in the sanitized tier alone, the one form of a full tier line that
    tier prints (knight.report/9's Request line, `_request_lines`), on the same claim, so claim ids line up."""

    style: str
    parts: tuple[Part, ...]
    claim: Claim | None = None
    full_only: bool = False
    sanitized_only: bool = False


@dataclass(frozen=True)
class Section:
    number: int
    title: str
    lines: tuple[Line, ...]
    full_only: bool = False


@dataclass(frozen=True)
class Notes:
    """The tester's notes file, validated, and the SHA-256 of its bytes."""

    data: dict[str, Any]
    sha256: str


@dataclass(frozen=True)
class Model:
    engagement: str
    head: dict[str, Any]
    head_time: str
    scope_sha256: str
    notes_sha256: str
    sections: tuple[Section, ...]
    sanitized: bool = False
    # What the render read from the tree besides the chain: the SHA-256 of the risk classes it took from the tool
    # catalog, and of the verifier's criteria table when section 6 printed it (None when no line did).
    catalog_sha256: str | None = None
    criteria_sha256: str | None = None
    # From knight.report/9 on, the SHA-256 of the tool catalog's bytes the render read: section 9's lines for a
    # start before the change log rest on the catalog's data_change marks, so lint refuses a report whose catalog changed
    # since (`TREE_INPUTS`). None under an older renderer, whose report_rendered entry keeps its keys.
    catalog_bytes_sha256: str | None = None
    # The target side values the chain holds up to the head and the scope lists, whether or not a line renders them
    # (`_hidden`), and the tool name of every mcp finding the model was built from, whatever its state (`_tool_values`).
    # Only the full model holds them, and only the sanitized tier's token table and lint rule 7 read them.
    hidden: tuple[Value, ...] = ()
    # The renderer version the model was built for, one of RENDERERS; `render` names it in the header.
    renderer: str = RENDERER
    # Knight's and the scanners' own words (`_record_words`) the full model was built with: the token table learns no
    # query value of a URL that is one of them, as `_finding_values` learns none.
    words: frozenset[str] = frozenset()
    # Each finding's title with what the sanitized tier prints for it (`_shown_title`): a ZAP title only when the catalog
    # names that rule so (`_zap_catalog`), an ai or mcp title only when it is the one
    # Knight writes for that finding (`_own_title`), and otherwise a fixed line.
    titles: tuple[tuple[str, str, str], ...] = ()
    # The sanitized model only: each SHA-256 of guessable public text (`_public_hashes`) with the handle the sanitized
    # tier prints for it, which the evidence index reads; the full model prints every hash as it is.
    hash_handles: tuple[tuple[str, str], ...] = ()
    # The full model only: the operator's public key file the findings were read with (findings.collect), so a reader of
    # the model, such as sarif.document, reads them with the same key.
    public_key: Path | None = None
    # The full model only: what a person typed into its signed-in workflow calls (`_typed_values`), which the token table
    # learns in any script. Another value with no Latin letter or digit is still left out of it, as every report signed so
    # far left it; no chain signed before Knight had one holds a workflow call. It has no default, so a model built without it
    # fails and never prints one raw; the sanitized model holds none.
    typed: frozenset[str] = dataclasses.field(kw_only=True)


def notes_schema(root: Path | None = None) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(((root or repo_root()) / "config/schemas" / "report-notes.schema.json").read_text(encoding="utf-8"))
    return loaded


def load_notes(path: Path) -> Notes:
    """The tester's notes from a YAML file, checked against config/schemas/report-notes.schema.json."""
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise ReportError(f"notes file {path} cannot be read: {exc}") from exc
    return notes_of(raw, f"notes file {path}")


def notes_of(raw: bytes, what: str) -> Notes:
    """The tester's notes from a YAML file's bytes, as `load_notes` reads them; `what` names the file in a refusal."""
    try:
        data = onekey.load(raw)
    except yaml.YAMLError as exc:
        raise ReportError(f"{what} cannot be read: {exc}") from exc
    s = notes_schema()
    wrong: list[str] = []
    schema.validate(data, s, s, "notes", wrong)
    if not wrong:
        wrong = [f"notes.findings: {k!r} is not a finding id" for k in (data.get("findings") or {}) if not isinstance(k, str) or not FINDING_ID.fullmatch(k)]
    if wrong:
        raise ReportError(f"{what} does not match the notes schema: {wrong[0]}")
    return Notes(data, hashlib.sha256(raw).hexdigest())


# How many comment lines or finding ids a warning about the notes file names before it only counts the rest.
NOTED_SHOWN = 5


def comment_lines(raw: bytes) -> list[int]:
    """The line numbers of the comments of a YAML file, from 1; ReportError when it does not read as YAML.

    A comment is what the scanner passes over between two tokens, or on the line that opens a block of text (`|`, `>`).
    A `#` inside a value is part of a token and is none."""
    found: set[int] = set()
    try:
        text = raw.decode("utf-8")
        at = 0
        for token in yaml.scan(text, Loader=yaml.SafeLoader):
            start, end = token.start_mark.index, token.end_mark.index
            gaps = [(at, start)]
            if isinstance(token, yaml.ScalarToken) and token.style in ("|", ">"):
                gaps.append((start, text.index("\n", start) if "\n" in text[start:end] else end))
            for a, b in gaps:
                found |= {text.count("\n", 0, a + n) + 1 for n, c in enumerate(text[a:b]) if c == "#"}
            at = max(at, end)
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ReportError(f"the file cannot be read for its comments: {exc}") from exc
    return sorted(found)


def repeated_keys(raw: bytes) -> list[int]:
    """The line numbers, from 1, of each key of a YAML file that the same mapping writes again further down, where Knight reads the
    last one alone, and of each merge key (`<<`), whose words a key of the same name hides the same way: words a reader of the file
    sees and no report prints. A quoted "<<" is a plain key. ReportError when it does not read as YAML."""
    found: set[int] = set()
    try:
        root = yaml.compose(raw.decode("utf-8"), Loader=yaml.SafeLoader)
    except (UnicodeDecodeError, yaml.YAMLError, RecursionError) as exc:
        raise ReportError(f"the file cannot be read for its repeated keys: {exc}") from exc
    seen: set[int] = set()
    todo = [root]
    while todo:
        node = todo.pop()
        if node is None or id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, yaml.MappingNode):
            last: dict[tuple[str, str], int] = {}
            for key, value in node.value:
                if key.tag == "tag:yaml.org,2002:merge":
                    found.add(key.start_mark.line + 1)
                elif isinstance(key, yaml.ScalarNode):
                    name = (key.tag, key.value)
                    if name in last:
                        found.add(last[name])
                    last[name] = key.start_mark.line + 1
                todo += [key, value]
        elif isinstance(node, yaml.SequenceNode):
            todo += node.value
    return sorted(found)


def hidden_warning(raw: bytes, what: str) -> str | None:
    """What to say of a notes or scope file that holds words no report prints, a comment, a key written twice or a merge key, or None."""
    said = comments_warning(raw, what)
    if said is not None:
        return said
    lines = repeated_keys(raw)
    if not lines:
        return None
    return (f"{what} writes a key twice or merges keys in (<<), on {_lines(lines)}: Knight reads one value alone, and a bundle hands the file to the "
            "client whole, so knight bundle export refuses it")


def _lines(lines: list[int]) -> str:
    """`line 3`, or `lines 3, 4 and 2 more` past NOTED_SHOWN."""
    shown = ", ".join(map(str, lines[:NOTED_SHOWN])) + (f" and {len(lines) - NOTED_SHOWN} more" if len(lines) > NOTED_SHOWN else "")
    return f"{'line' if len(lines) == 1 else 'lines'} {shown}"


def comments_warning(raw: bytes, what: str) -> str | None:
    """What to say of a notes or scope file that holds a comment, which no report prints and a bundle hands over; None
    when it holds none."""
    lines = comment_lines(raw)
    if not lines:
        return None
    return (f"{what} holds a comment on {_lines(lines)}: a bundle hands the file to the client whole, and "
            "no report shows a comment, so knight bundle export refuses it")


def unlisted_notes(raw: bytes, notes: Notes) -> list[str]:
    """The finding ids the notes file writes about and section 4 of the full tier `raw` does not list, sorted: a finding
    dropped, not verified or never made. No tier prints such a note, and the notes file holds it all the same."""
    lines = raw.decode("utf-8").split("\n")
    return sorted(set(notes.data.get("findings") or {}) - set(_section_ids(lines, *_body(lines), 4)))


def unlisted_warning(raw: bytes, notes: Notes) -> str | None:
    """What to say of a note on a finding section 4 does not list, or None when there is none."""
    ids = unlisted_notes(raw, notes)
    if not ids:
        return None
    shown = ", ".join(ids[:NOTED_SHOWN]) + (f" and {len(ids) - NOTED_SHOWN} more" if len(ids) > NOTED_SHOWN else "")
    return (f"the notes file writes about {_plural(len(ids), 'finding', 'findings')} the report does not list as verified: {shown}. No report "
            "prints that, and a bundle hands the file to the client whole, so knight bundle export refuses it")


# --- building ---------------------------------------------------------------------


class _Chain:
    """The entries counted at the head, looked up by sequence number."""

    def __init__(self, entries: list[dict[str, Any]], *, bodies: Mapping[int, Mapping[str, Any]] | None = None,
                 scope: dict[str, Any] | None = None, sensor_unknown: frozenset[str] = frozenset(), older: Iterable[str] = ()) -> None:
        self.entries = entries
        # The findings whose state rests on replies that do not settle it today (findings.collect's `older`); none for a renderer of
        # NO_COUNTS, which prints each as it did.
        self.older = frozenset(older)
        self.by_seq = {e["seq"]: e for e in entries}
        # The run records the chain vouches for at the head, done and failed, by their call entry's seq: what a
        # Differential line reads (`_differential`). build reads them through records.py, so a record that is missing or
        # changed stops the build before any line is made.
        self.bodies: Mapping[int, Mapping[str, Any]] = bodies or {}
        # The verified scope the report is built under, for a printer that marks what the scope says of a finding (a
        # capture finding's server the scope flags as a decoy); None where no scope is at hand.
        self.scope = scope
        # The ids of the capture findings whose capture names no sensor address read from the machine, asked once for
        # the report's findings with the report's one reader (findings.capture_sensor_unknown).
        self.sensor_unknown = sensor_unknown
        head = entries[-1]
        self.head = {"seq": head["seq"], "hash": head["hash"]}
        # The rejections among them that today's scope does not bear out and that hide their finding all the same, each with
        # how it stands (findings.not_by_scope): by the chain alone, and from knight.report/12 on by Knight's own note of a passkey.
        self.stood: dict[int, str] = {}
        # The rejections among them that hide nothing (findings.set_aside), each with how it stands.
        self.aside: dict[int, str] = {}
        # The resumes and acknowledgements no start takes for an answer (audit.uncounted), which section 8 says from
        # knight.report/20 on; empty under an older renderer.
        self.uncounted: frozenset[int] = frozenset()

    def stands(self, seq: int) -> list[Part]:
        """What a dropped finding's line adds after its reason when the rejection at `seq` stands by less than its signer."""
        return [f" The rejection in entry {seq}: {findings.STANDS_WORDS[self.stood[seq]]}."] if seq in self.stood else []

    def claim(self, kind: str, seqs: Iterable[int], sha256: Iterable[str | None] = ()) -> Claim:
        """A claim on the entries `seqs`; with none, it rests on the head, the entry the count was made at."""
        wanted = sorted(set(seqs))
        if not wanted:
            wanted = [self.head["seq"]]
        for seq in wanted:
            if seq not in self.by_seq:
                raise ReportError(f"a claim names audit entry {seq}, which is not in the chain at entry {self.head['seq']}")
        hashes = tuple(dict.fromkeys(h for h in sha256 if isinstance(h, str) and records.SHA256.fullmatch(h)))
        return Claim(kind, tuple((s, str(self.by_seq[s]["hash"])) for s in wanted), hashes)


def _v(value: Any, kind: str) -> Value:
    return Value("" if value is None else str(value), kind)


def _fact(claim: Claim, *parts: Part, full_only: bool = False, sanitized_only: bool = False) -> Line:
    return Line("fact", tuple(parts), claim, full_only, sanitized_only)


def _text(*parts: Part) -> Line:
    return Line("text", tuple(parts))


def _prose(text: str) -> Line:
    return Line("prose", (text,))


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def left_out(renderer: Any) -> frozenset[str]:
    """The lanes and the finding types `renderer` does not know, for the `without` of findings.collect and
    findings.lifecycle: what a report, a results file, a score or an exit code of that renderer is made from holds none of
    theirs."""
    return frozenset((*(LATER_LANES if renderer in NO_LATER_LANES else ()), *(LATER_TYPES if renderer in NO_RANGE_PART else ())))


def unprinted(engagement: str, renderer: Any, at: int | None = None) -> str | None:
    """Why nothing may be made from `engagement`'s findings with today's renderer, or None: a lane that has its row and holds
    findings which that renderer does not print. A report, a results file, a score or a green exit code would be silent about
    them. A report an older renderer wrote is read as it was written, so none but RENDERER is asked, and lint,
    which renders a report again to compare it, does not ask at all: the same renderer may have written it before Knight knew
    the lane, and it was sound when it was signed."""
    later = left_out(renderer) & set(findings.LANES) if renderer == RENDERER else frozenset()
    held = findings.held_by_lane(engagement, later, at) if later else {}
    if not held:
        return None
    said = " and ".join(f"{_plural(n, 'finding', 'findings')} of lane {lane}" for lane, n in held.items())
    return f"engagement {engagement!r} holds {said}, which this version of Knight does not print; knight findings lists them, and nothing is made that would leave them out in silence"


def _refuse_unprinted(engagement: str, renderer: Any, at: int | None) -> None:
    """Raise ReportError in unprinted's words, when it has any. A signature asks too, whenever its pair was rendered: it is a new
    statement, and none is made over findings the pair does not name."""
    silent = unprinted(engagement, renderer, at)
    if silent is not None:
        raise ReportError(silent)


def build(engagement: str, verified_scope: dict[str, Any], at: int | None, notes: Notes, renderer: str = RENDERER, *,
          public_key: Path | None = None, again: bool = False) -> Model:
    """The report model for `engagement` at chain entry `at` (the current head when None), from the chain and the records it vouches for,
    with the lines renderer version `renderer` gives (lint passes the version a report names). `public_key` is the
    operator's public key the caller verified the scope with: a finding rejection moves a finding only when it verifies
    with that pair, and when one does not, or the chain holds one and no key is given, the model is refused
    (findings.collect_complete). `again` is lint's: a report already written is rendered once more, so what today's renderer
    does not print is no reason to refuse it (unprinted)."""
    if renderer not in RENDERERS:
        raise ReportError(f"renderer {renderer!r} is not one this version of Knight renders ({', '.join(RENDERERS)})")
    if not isinstance(verified_scope, dict) or (verified_scope.get("authorization") or {}).get("signature_verified") is not True:
        raise ReportError("the scope's signature was not verified")
    if verified_scope.get("engagement") != engagement:
        raise ReportError(f"the scope is for engagement {verified_scope.get('engagement')!r}, not {engagement!r}")
    try:
        head, entries = records.counted(engagement, at)
        if head is None:
            raise ReportError(f"the audit chain for {engagement!r} holds no entry to report from")
        seq = head["seq"]
        if not again:
            _refuse_unprinted(engagement, renderer, seq)
        older: list[str] = []
        found = findings.collect_complete(engagement, seq, reopen=renderer not in DROPS_FINAL, ai=renderer not in NO_AI, races=renderer not in NO_RACES,
                                          public_key=public_key, verified_scope=verified_scope, resettle=renderer not in DROP_STANDS,
                                          older=None if renderer in NO_COUNTS else older, without=left_out(renderer))
        life = findings.lifecycle(engagement, seq, ai=renderer not in NO_AI, races=renderer not in NO_RACES, without=left_out(renderer))
        reader = records.open(engagement)
        read_at, vouched = reader.vouched_records(seq)
        calls = list(vouched)
        failed_at, unfinished = reader.vouched_records(seq, statuses=("failed",))
        failed = list(unfinished)
        osint = reader.vouched_osint(seq)
        refused_inputs = _refused_inputs(reader, entries, renderer)
        # From knight.report/9 on the accounts a refused call names are learned as parameters.
        refused_inputs += [] if renderer in NO_M3B_EVIDENCE else [Value(t, "param") for t in _refused_accounts(reader, entries)]
        typed = _typed_values(reader, entries)
        confirm_records = {} if renderer in NO_AI else _confirm_records(reader, entries)
        # Asked once for every finding the report holds, through its one reader, and handed on in the chain:
        # one read of the chain, however many capture findings there are.
        sensor_unknown = frozenset(findings.capture_sensor_unknown(engagement, found, reader))
    except records.RecordError as exc:
        raise ReportError(str(exc)) from exc
    if read_at != head or failed_at != head:
        raise ReportError(f"the audit chain for {engagement!r} changed under the report at entry {head['seq']}")
    _lanes_held(found)
    if renderer in NO_ARTIFACTS:
        entries = _before_artifacts(entries)
        marked = {e["seq"]: e for e in entries}
        calls, failed = ([(marked[entry["seq"]], marked[entry["seq"]]["data"], body) for entry, _data, body in held] for held in (calls, failed))
    # By name, so no later value can stand in an earlier one's place when a join adds one.
    chain = _Chain(entries, bodies={entry["seq"]: body for entry, _data, body in [*calls, *failed]}, scope=verified_scope, sensor_unknown=sensor_unknown, older=older)
    whole, newer = audit.entries(engagement), findings.newer_kind(found)
    told = _told_stands(renderer)
    chain.stood = {at: by for at, by in findings.not_by_scope(whole, public_key, verified_scope, newer).items() if by in told}
    chain.aside = {at: by for at, by in findings.set_aside(whole, public_key, verified_scope, newer).items() if at in chain.by_seq}
    if renderer not in UNREAD_ANSWERS and public_key is not None:
        # Every command that renders hands the operator's key; a caller without one is told nothing of these entries.
        chain.uncounted = audit.uncounted(whole, public_key, verified_scope)
    scope_sha = decision.scope_sha256(verified_scope)
    scope_claim = Claim("scope", (), (scope_sha,))
    # A blind probe no callback confirmed is a request a scan sent, never a finding: it is left out of every section in
    # both tiers and counted in section 6, by what is known of it (_unconfirmed_probe, _probe_state). `found` stays
    # whole below, where the values the sanitized tier must not print are learned, so a probe's path and parameter are
    # learned as any finding's are.
    probes = [f for f in found if _unconfirmed_probe(f)]
    shown = [f for f in found if not _unconfirmed_probe(f)]
    verified = [f for f in shown if f["status"] == "verified" and findings.standing_no(f, entries, chain.aside) is None]
    candidates = [f for f in shown if f["status"] == "candidate"]
    seven = _not_tested(chain, verified_scope, calls, failed, notes, renderer)
    six, criteria = _not_verified(chain, shown, life, renderer, probes, _results_missing(chain, seven, renderer),
                                  [*_binaries(chain, verified_scope, calls, renderer, scope_claim), *_ranked_places(chain, verified_scope, renderer)[0]])
    six = replace(six, lines=(*six.lines, *_unfiled_lines(chain, calls, renderer), *_finder_lines(chain, calls, renderer)))
    nine, classes = _cleanup(chain, calls, {entry["seq"]: body.get("failure") for entry, _data, body in failed}, renderer, confirm_records)
    sections: tuple[Section, ...] = (
        _summary(chain, calls, verified, candidates, [f for f in shown if f["status"] == "fixed" and findings.standing_no(f, entries, chain.aside) is None],
                 osint, notes, renderer, _keys_counted(chain, verified_scope, calls, renderer)),
        _scope(chain, verified_scope, scope_sha, scope_claim, renderer),
        _methodology(chain, calls, renderer),
        _findings(chain, verified, life, notes, renderer),
        _detection(chain, renderer),
        six,
        seven,
        _stops(chain, renderer),
        nine,
        _machine_only(chain, calls, candidates, osint, renderer, _ranked_places(chain, verified_scope, renderer)[1]),
        _tester(notes),
    )
    if renderer in NO_OPEN_STARTS:
        sections = _as_before(sections)
    if renderer not in NO_PLACES:
        sections = _knights_words(sections, _places(renderer))
    named = frozenset(str(name).lower() for name in (verified_scope.get("operator"), notes.data["tester"]["name"]))
    hidden = (*_hidden(entries, verified_scope, found, renderer, named), *_record_values([*calls, *failed], osint, found, _kept_in(sections), renderer),
              *refused_inputs, *_unsaid(typed, _record_words(osint, found, renderer) | _kept_in(sections)),
              *_finder_queries(calls, osint, found, renderer))
    # From knight.report/12 on, a disguise's fingerprint SHA-256 and seed join the hashes of guessable public text.
    public = (*_public_hashes(entries, found, renderer, _export_hashes([*calls, *failed])), *_disguise_hashes(chain, renderer))
    return Model(engagement, dict(head), str(entries[-1].get("time", "")), scope_sha, notes.sha256, sections,
                 catalog_sha256=_canonical_sha256(classes), criteria_sha256=criteria,
                 catalog_bytes_sha256=None if renderer in NO_M3B_EVIDENCE else hashlib.sha256(tools.catalog_path().read_bytes()).hexdigest(), hidden=tuple(dict.fromkeys((*hidden, *_tool_values(found), *public))), renderer=renderer, typed=frozenset(t for text in typed for t in (text, text.strip())),
                 words=frozenset(_record_words(osint, found, renderer)),
                 titles=_shown_titles(found), public_key=public_key)


# The fields of each entry kind that hold a target side value, with the kind the sanitized tier gives it, each a dotted
# path that steps into every item of a list it meets. A refused or halted call's resolved address is never rendered on
# its own line, but the gate writes it into the call's reasons. A proof's reason quotes the registry's owner names and
# the owner the operator attested, which no line prints on its own.
OWNER_SIDE: tuple[tuple[str, str], ...] = (
    ("attested_owner", "param"), ("cloud_account", "param"), ("supporting.name", "url"), ("supporting.rdap.url", "url"),
    ("supporting.rdap.name", "param"), ("supporting.rdap.handle", "param"), ("supporting.rdap.entities", "param"),
    # The values from outside Knight a failed proof's reason gives (authorize.AuthorizationError.outside): the blocks a
    # registry gives when the range reaches past them, and, in a chain written before row X14, the registry's names when
    # they did not match the attestation. Since that row a registry's names reach the chain only as lengths and hashes.
    ("outside.names", "param"), ("outside.blocks", "host"),
)
# What a cloud-audit call's entry says in place of a subject it withholds (run.cloud_named): Knight's own words and no name.
SUBJECT_WITHHELD = (run.CLOUD_SUBJECT_NO_ID, loot.TYPED, loot.UNSEARCHED)
TARGET_SIDE: dict[str, tuple[tuple[str, str], ...]] = {
    # A cloud-audit call's entry names its subject, a client's account, and the test account that reads it (run.cloud_named). A
    # refused call's subject stands in no scope and in no finding, so it is learned here. No other lane's holds the two.
    "call": (("target", "host"), ("resolved_address", "address"), ("subject", "host"), ("cloud_account", "param")),
    # A Joust verdict names the step's target, its canonical address and the address the guard gave the tool, which no
    # other entry kind listed here holds. Its row is read only for a renderer that lists verdicts (`_hidden`).
    joust.VERDICT: (("target", "host"), ("address", "address"), ("source_address", "address")),
    PROOF: (("entry", "host"), ("name", "url"), *OWNER_SIDE),
    "authorization_revoked": (("entry", "host"), ("name", "url"), *OWNER_SIDE),
    "osint_query": (("subject", "host"),),
    "lane_stopped": (("target", "host"),),
    # A call's egress authority names the call's one target name, which section 9 prints; a call that died before
    # its call entry was written leaves the name in this entry alone.
    egress.AUTHORITY: (("name", "host"),),
}
# The scope's target side values, read the same way: its entries, and the owner and cloud account it attests.
SCOPE_SIDE: tuple[tuple[str, str], ...] = (
    ("targets", "host"), ("excluded", "host"), ("flagged_decoys", "host"), ("capture", "host"),
    # A refusal names a capture sensor, whose name and host may name the client. The daemon's id is no
    # target's: it is Knight's own setup, and no reason quotes it.
    ("capture_sensors.name", "param"), ("capture_sensors.host", "host"), ("capture_consent.segment", "host"),
    # The targets whose client accepted a disguised crawl, as the scope writes them.
    ("disguise_accepted", "host"),
    ("authorization.attested.owner", "param"), ("authorization.attested.cloud_account", "param"),
    ("accounts.id", "param"), ("accounts.credential_ref", "param"),
    ("artifacts.sha256", "artifact"), ("artifacts.name", "param"), ("artifacts.provenance", "param"),
    # The cloud accounts, tenants and organizations a scope lists: each names a client.
    ("cloud_subjects.id", "host"),
)
# The rows of SCOPE_SIDE a renderer of NO_M3B_EVIDENCE does not learn, so a report one of those wrote renders the same
# bytes again: a test account's id and credential handle, which the gate's refusal names in section 7.
ACCOUNT_SIDE = ("accounts.id", "accounts.credential_ref")
# The scope's own names of the client and of its people, learned as parameters from knight.report/11 on: a lookup's entry holds an
# organization only once a lookup asked for it, and no entry holds the others, so the tester's notes showed them as written.
SCOPE_NAMES = ("osint.subjects.organizations", "osint.subjects.code_orgs", "osint.subjects.cloud_accounts", "osint.subjects.asns",
               "osint.subjects.buckets", "osint.excluded_buckets", "osint.decoy_buckets",
               "briefs.organization", "white_cell.name", "white_cell.contact", "authorization.approver", "approvers.name", "authorization.ticket",
               "capture_consent.owner_consent_ref", "cluster_files.cluster", "cluster_files.owner_consent_ref")
# The ids the operator gives the scope's own entries, which a refusal quotes, each with the kind whose handle a line that names the
# entry prints (HANDLE_PREFIX), learned from knight.report/11 on (`_id_forms`).
SCOPE_IDS = {"ai_endpoints.id": "ai_endpoint", "mcp_servers.id": "mcp_server", "api_definitions.id": "path", "objectives.id": "path", "token_checks.id": "path",
             # A login may be a plain word such as `atomic`, so it is learned as an id is: in quotes always, and bare when it is no word of letters alone.
             "accounts.ssh_user": "path"}
# The rows of SCOPE_NAMES and SCOPE_IDS a renderer of NO_LATER_LANES does not learn, so a report one of them wrote renders the same bytes again: a recorded
# cluster's name and the paper its owner signed, the name an emulation account signs in by, and the id of a token check.
LANE_NAMES = ("cluster_files.cluster", "cluster_files.owner_consent_ref", "accounts.ssh_user", "token_checks.id")
SCOPE_ID_KINDS = {f"scope_{kind}": kind for kind in SCOPE_IDS.values()}
# The kind of a name of SCOPE_NAMES, a parameter that is also known with a plus for each space, as a form a web page sends writes it. No
# other value is: a target chooses how many it sends, and one it sent with a plus is learned decoded already.
SCOPE_NAME = "scope_name"
# The rows of SCOPE_SIDE a renderer of NO_ARTIFACTS does not learn, for the same reason: a listed binary's SHA-256, the name
# the operator gave it and where it came from. No line prints the last in either tier. Each is learned whole, so half of
# a provenance sentence quoted in prose is not found.
ARTIFACT_SIDE = ("artifacts.sha256", "artifacts.name", "artifacts.provenance")
# The fields of a finding that hold a target side value, with the kind the sanitized tier gives each, read from every
# finding `findings.collect` lists, whatever its state. A path's query is split into its names and values, each a
# parameter. A lane whose findings carry another such field adds its row here.
FINDING_SIDE: tuple[tuple[tuple[str, ...], str], ...] = (
    (("location", "path"), "path"),
    (("location", "url"), "url"),
    (("location", "param"), "param"),
    (("evidence_excerpt",), "excerpt"),
    (("attack",), "excerpt"),
    # The account of a cloud finding, as its signed scope lists it. No other lane's standards hold a subject.
    (("standards", "subject"), "host"),
    # The hash that stands for a cloud finding's repositories. GitHub's numbers can be counted through, so it is learned as a name is.
    (("standards", "which"), "param"),
)


def _finder_queries(calls: list[Ran], osint_records: list[dict[str, Any]], found: list[dict[str, Any]], renderer: str) -> list[Value]:
    """Each name and value in the query of a page the parameter finder asked, learned as a finding's are (`_query_values`), from
    knight.report/14 on, which is the first to print that page (`_finder_lines`)."""
    pages = [seen.page for _entry, data, body in calls if (seen := asked.finder(data, body)) is not None] if renderer not in NO_COUNTS else []
    words = _record_words(osint_records, found, renderer) if pages else set()
    return [value for page in pages for value in _query_values(page.partition("?")[2], words)]


def _finding_values(found: list[dict[str, Any]], renderer: str = RENDERER) -> list[Value]:
    """The target side values of every finding (`FINDING_SIDE`), in every state: a verified one, a candidate, a dropped
    one and one the tester rejected alike. A query value too short to replace safely is left out (`_short`), and so is
    one of Knight's or a scanner's own words (`_record_words`), as the record walk leaves them, so a query value such as
    `status` never rewrites Knight's own reasons."""
    words = _record_words([], found, renderer)
    out: list[Value] = []
    for f in found:
        # A title the catalog does not name, and that is not the one Knight writes for an ai or mcp finding, is a target
        # side value too, as free text may quote it.
        if f.get("title") and not _knights_title(f):
            out.append(Value(str(f["title"]), "param"))
        # A scout finding's version the sanitized tier withholds (not a short version number) is learned as a parameter,
        # so the same text quoted in free text is scrubbed too, except a dotless one under 8 characters: a single number
        # below 16777216 reads as an address only in 0.0.0.0/8, which names no host, so learning it would only over-redact
        # Knight's own equal numbers (a seq, length or time). Every packed real address has 8 digits or more, and every
        # dotted withheld version stays learned; a dotless short one stays withheld on its own lines by clean. A shown
        # version is kept, not learned.
        # The two-account read's finding names the two account ids its swap call named, which the full tier
        # prints and the sanitized tier never does: they are learned as parameters, so free text that quotes one is
        # scrubbed too, unless one is short or one of Knight's or a tool's own words, as a query value is. The WebSocket
        # Origin finding names the one account its upgrade call signed in as, and no owner.
        if findings.judged_kind(f) is not None:
            out += [Value(v, "param") for v in _values_at(f, "standards.account") + _values_at(f, "standards.owner_account")
                    if not _short(v) and v not in words]
        if f.get("lane") == "scout":
            for at in ("standards.version", "reproduce.version"):
                out += [Value(v, "param") for v in _values_at(f, at)
                        if not _version_shown(v) and ("." in v or len(v) >= 8)]
        for keys, kind in FINDING_SIDE:
            held: Any = f
            for key in keys:
                held = held.get(key) if isinstance(held, dict) else None
            if not isinstance(held, str) or not held:
                continue
            if kind not in ("path", "url"):
                out.append(Value(held, kind))
                continue
            # A path's or a URL's query is learned name by name and value by value, through the one filter, so the URL a
            # finding carries beside its path never learns what its path leaves.
            base, _q, query = held.partition("?")
            out.append(Value(base, kind))
            out += _query_values(query, words)
    return out


# The separators a query's pairs stand between: '&', and ';', which some servers take too. parse_qsl
# splits on '&' alone, so the split is Knight's own.
QUERY_SEPARATORS = re.compile(r"[&;]")


def _query_values(query: str, words: set[str]) -> list[Value]:
    """Each name of `query` as a parameter, and each value unless it is short (`_short`) or one of `words`."""
    out: list[Value] = []
    for name, _eq, value in (pair.partition("=") for pair in QUERY_SEPARATORS.split(query)):
        out += [Value(t, "param") for t in (name, value) if t and (t == name or not _short(t) and t.lower() not in words)]
    return out


def _values_at(doc: Any, at: str) -> list[str]:
    """The strings at the dotted path `at` in `doc`, stepping into every item of each list on the way and at the end."""
    held = [doc]
    for step in at.split("."):
        held = [h.get(step) for h in held if isinstance(h, dict)]
        held = [i for h in held for i in (h if isinstance(h, list) else [h])]
    return [h for h in held if isinstance(h, str) and h]


def _id_forms(held: str) -> list[str]:
    """How a text may write the id `held` of a scope's entry: in double quotes, as the gate does, and in single quotes, as Knight's
    own code does, whatever the id is; and bare when it is neither short (`_short`) nor letters alone, since an id such as
    `assistant` is a word the tester's own sentences use."""
    bare = [] if _short(held) or held.isalpha() or held[0] in "\"'" else [held]
    return [json.dumps(held, ensure_ascii=False), *([f"'{held}'"] if repr(held) == f"'{held}'" else []), *bare]


def _id_held(form: str) -> str:
    """The id a form of `_id_forms` writes."""
    return str(json.loads(form)) if form[0] == '"' else form[1:-1] if form[0] == "'" else form


def _hidden(entries: list[dict[str, Any]], sc: dict[str, Any], found: list[dict[str, Any]], renderer: str,
            shown: frozenset[str] = frozenset()) -> tuple[Value, ...]:
    """Every target side value the entries, the scope and the findings hold: each call's target and resolved address,
    each proof's entry and name, the registry's owner names and the attested owner and cloud account a proof or a
    revoked proof holds, each OSINT query's subject, each lane stop's target, the scope's entries with the addresses
    it lists, the owners it attests and the names of SCOPE_NAMES but those in `shown`, which the report prints by design
    (the operator's and the tester's, in lower case), and each finding's path, URL, query names and values, parameter, and the
    scanner's evidence excerpt and attack (`_finding_values`). A name or a value too short to replace safely is left
    out (`_short`); a host never is.

    Each Joust verdict's target, address and source address too, except for a renderer in NO_JOUST, which reads no
    verdict entry here, as it reads none in section 5: the sanitized tier's token table and lint rule 7's leak search
    are built from these values, so a report one of those renderers wrote would otherwise render other bytes once the
    chain gained a verdict, and would no longer lint."""
    out: list[Value] = []
    for e in entries:
        d = e.get("data")
        if isinstance(d, dict) and not (e.get("kind") == joust.VERDICT and renderer in NO_JOUST):
            out += [Value(text, kind) for at, kind in TARGET_SIDE.get(str(e.get("kind")), ()) for text in _values_at(d, at)
                    if (kind == "host" or not _short(text)) and not (e.get("kind") == "call" and at == "subject" and text in SUBJECT_WITHHELD)]
    left = {*(ACCOUNT_SIDE if renderer in NO_M3B_EVIDENCE else ()), *(ARTIFACT_SIDE if renderer in NO_ARTIFACTS else ())}
    out += [Value(text, kind) for at, kind in SCOPE_SIDE if at not in left for text in _values_at(sc, at) if kind == "host" or not _short(text)]
    if renderer not in NO_ARTIFACTS:
        out += _artifact_values(entries)
    later = () if renderer not in NO_LATER_LANES else LANE_NAMES
    if renderer not in NO_WITHHELD:
        # With one space for each run of blanks and none at its ends: the gate and the OSINT lane trim an entry, so nobody notices one.
        named = [" ".join(text.split()) for at in (*SCOPE_NAMES, "authorization.attested.owner", "authorization.attested.cloud_account") if at not in later for text in _values_at(sc, at)]
        # A bucket is listed with its service before it, and a person writes its name alone.
        named += [text.partition("/")[2] for text in _values_at(sc, "osint.subjects.buckets") if "/" in text]
        out += [Value(text, SCOPE_NAME) for text in dict.fromkeys(named) if not _short(text) and text.lower() not in shown]
        for at, kind in SCOPE_IDS.items():
            out += [Value(form, f"scope_{kind}") for text in _values_at(sc, at) if at not in later for form in _id_forms(text)]
    resolved = sc.get("resolved")
    if isinstance(resolved, dict):
        for name, addresses in resolved.items():
            out += [Value(str(name), "host"), *(Value(a, "host") for a in addresses or [] if isinstance(a, str) and a)]
    out += _finding_values(found, renderer)
    return tuple(dict.fromkeys(out))


def _artifact_values(entries: list[dict[str, Any]]) -> list[Value]:
    """The SHA-256 of every binary a chain entry names, listed in the signed scope or not: one that was added, one a call
    made of another, and the one a call named. A call's own word for a binary that is no SHA-256 is whatever its caller
    wrote, so it is learned as an uncatalogued name (`_on` prints it so)."""
    out: list[Value] = []
    for e in entries:
        d = e.get("data")
        if not isinstance(d, dict):
            continue
        keys = ("sha256", "parent") if e.get("kind") in (artifacts.ADDED, artifacts.DERIVED) else ("artifact",)
        for held in (d.get(key) for key in keys):
            if isinstance(held, str) and held and (OWN_SHA256.fullmatch(held) or not _short(held)):
                out.append(Value(held, ARTIFACT_KIND if OWN_SHA256.fullmatch(held) else UNCATALOGUED_KIND))
    return out


def _keys_and_strings(doc: Any) -> list[str]:
    """Every string key and every string leaf of `doc`, at any depth."""
    if isinstance(doc, dict):
        return [s for k, v in doc.items() for s in ([k] if isinstance(k, str) else []) + _keys_and_strings(v)]
    if isinstance(doc, list):
        return [s for v in doc for s in _keys_and_strings(v)]
    return [doc] if isinstance(doc, str) else []


def _odd_names(call: dict[str, Any], said: list[str]) -> list[Value]:
    """A refused call's target, profile, lane and tool as its reasons `said` spell them, for one that holds a character a quoting
    writes as an escape, such as a tab or a no-break space: the entry's own text is learned as typed (TARGET_SIDE), so the sentence
    held another one and kept the host. A text with no such character is learned already, or is a plain word. A target is a host
    however short it is; another too short to replace safely is left out (`_short`)."""
    texts = [(at, call[at]) for at in ("target", "profile", "lane", "tool") if isinstance(call.get(at), str) and not loot.PLAIN_TEXT.fullmatch(call[at])]
    return [Value(s, UNCATALOGUED_KIND) for at, text in texts if at == "target" or not _short("".join(loot.PLAIN_TEXT.findall(text)))
            for r in said for s in loot.spelled_in(text, r)]


def _refused_inputs(reader: records.Reader, entries: list[dict[str, Any]], renderer: str) -> list[Value]:
    """From knight.report/8 on, each input name and string value of a refused call that its reasons quote, as values of
    UNCATALOGUED_KIND, so the sanitized tier prints each by its handle and lint rule 7 searches it; the full tier prints
    the reasons whole. Whoever wrote the call wrote these, so one may be a path, a host or any text: a name the profile
    does not take, or a value of a known input it refuses (profile.Profile.values quotes each as Python writes a
    string), and any key or string inside a value, at any depth (`_keys_and_strings`). They are read from the call
    as the run record the call entry vouches holds it (records.Reader.read_record, checked against the entry's SHA-256),
    never read back out of the sentence, which a name holding both kinds of quote
    would cut short. A text is learned as the reason quotes it, the quotes left
    off, and as the call gave it, when the reason holds that quoting, written then or with the places as fixed words; one
    too short to replace safely is left out (`_short`). An input that holds a secret is no longer in the reason, which has
    loot.TYPED in its place (loot.withhold): it is learned from the call all the same, so any other text that repeats it
    is scrubbed. The call's target, profile, lane and tool are learned as the reasons spell them too (_odd_names), and so is a
    cloud subject its entry withholds (SUBJECT_WITHHELD), which may be a token no detector knows and stands in no reason. A
    record that cannot be read refuses the report, as for any other call."""
    if renderer in NO_PLACES:
        return []
    # Whatever the renderer, an entry may be from before Knight wrote the machines' folder as fixed words, or from after.
    places = (_places(RENDERER), _places(NO_COUNTS[-1]))
    out: list[Value] = []
    for e in entries:
        d = e.get("data")
        if e.get("kind") != "call" or not isinstance(d, dict) or d.get("status") != "refused":
            continue
        said = [r for r in d.get("reasons") or [] if isinstance(r, str)]
        call = reader.read_record(d).get("call") if said else None
        if isinstance(call, dict) and renderer not in NO_SPELLED:
            out += _odd_names(call, said)
        if isinstance(call, dict) and d.get("subject") in SUBJECT_WITHHELD:
            out += [Value(s, UNCATALOGUED_KIND) for text in _keys_and_strings(call.get("subject"))
                    for s in (repr(text)[1:-1], paths.unplaced(repr(text))[1:-1], text) if s and not _short(s)]
        inputs = call.get("inputs") if isinstance(call, dict) else None
        if not isinstance(inputs, dict):
            continue
        texts = list(dict.fromkeys(_keys_and_strings(inputs)))
        if call is not None and (loot.UNSEARCHED in (d.get("target"), d.get("profile")) or not d.get("lane_stopped") and any(loot.UNSEARCHED in r for r in said)):
            # The search for secrets raised when the entry was written, so none can be told from the rest: the target is learned, and
            # every text of the inputs and the profile but one that reads as a field's name, such as `http` or `baseline`, which
            # the report prints elsewhere. A stopped lane's sentence alone may hold another call's words.
            learned = [text for text in (*texts, call.get("profile")) if isinstance(text, str) and not loot.FIELD_NAME.fullmatch(text)]
            learned += _keys_and_strings(call["target"]) if d.get("target") == loot.UNSEARCHED else []
            out += [Value(s, UNCATALOGUED_KIND) for text in learned for s in (repr(text)[1:-1], *(paths.unplaced(repr(text), known)[1:-1] for known in places), text) if s and not _short(s)]
            continue
        withheld: list[str] = []
        if call is not None and any(loot.TYPED in r for r in [*said, d.get("target"), d.get("profile")] if isinstance(r, str)):
            # The sentence alone may have shown a value to be a secret (loot.withhold), and it is gone from the sentence:
            # with none to be told by the call, every input is learned. The target and the profile are learned with them. The words in a
            # stopped lane's sentence stand for another call's target (dispatch._named_at_decoy), so they teach nothing of this one, but
            # where they stand for less than that whole target: an older sentence quotes it, and the words are this call's own there.
            others = d.get("lane_stopped") and not any(loot.TYPED in r.replace(f"({loot.TYPED})", "") for r in said)
            withheld = loot.typed_secrets(call) or ([] if others else texts)
            texts += [text for field in ("target", "profile") if d.get(field) == loot.TYPED for text in _keys_and_strings(call.get(field))]
        for text in texts:
            quoted = [q for q in dict.fromkeys((repr(text), *(paths.unplaced(repr(text), known) for known in places))) if any(q in r for r in said) or text in withheld]
            # And as this version prints it: an older entry can hold as typed what is printed with the places as fixed words.
            quoted += [] if renderer in NO_COUNTS else [paths.unplaced(q, places[0]) for q in quoted]
            out += [Value(s, UNCATALOGUED_KIND) for s in dict.fromkeys([*(q[1:-1] for q in quoted), *([text] if quoted else [])])
                    if s and not _short(s)]
    return list(dict.fromkeys(out))


def _refused_accounts(reader: records.Reader, entries: list[dict[str, Any]]) -> list[str]:
    """The test account ids a refused call names at its top level (`account`, `owner_account`) that its reasons quote, as
    the gate quotes one (`"id"`), whether the signed scope lists them or not: each quoted, at any length
    (R4), and bare when the sanitizer would learn it (`_short` false), else as the phrase `account <id>` the sign-in's own
    refusals use. Read from the call as its run record holds it,
    as `_refused_inputs` reads one."""
    out: list[str] = []
    for e in entries:
        d = e.get("data")
        if e.get("kind") != "call" or not isinstance(d, dict) or d.get("status") != "refused":
            continue
        said = [r for r in d.get("reasons") or [] if isinstance(r, str)]
        call = reader.read_record(d).get("call") if said else None
        for key in ("account", "owner_account"):
            held = call.get(key) if isinstance(call, dict) else None
            if isinstance(held, str) and held and any(json.dumps(held) in r for r in said):
                out.append(json.dumps(held))
            if isinstance(held, str) and held and not _short(held) and any(re.search(_bounded(held), r) for r in said):
                out.append(held)
            # A sign-in refused after the gate names the id bare, after the word account (accounts.py), so a short one is
            # learned in that phrase, at any length.
            if isinstance(held, str) and held and _short(held) and any(re.search(_bounded(f"account {held}"), r) for r in said):
                out.append(f"account {held}")
    return list(dict.fromkeys(out))


def _told_stands(renderer: str) -> tuple[str, ...]:
    """The ways a rejection stands that section 6 says beside it: no version before knight.report/12 told of Knight's own note."""
    return (audit.BY_CHAIN,) if renderer in NO_DISGUISE else (audit.BY_CHAIN, audit.BY_NOTE)


def _typed_values(reader: records.Reader, entries: list[dict[str, Any]]) -> list[str]:
    """What a person typed into each signed-in workflow or variant call: every fill step's value and the
    marker, as its run record holds them, however the call ended. No line of a report prints one, so the sanitized tier
    learns them here: a tester who quotes one leaves its handle there, and lint rule 7 searches that tier for it. A call entry that names no record, as knight reconcile writes for a
    call that died, gives none (docs/engineering/known-gaps.md). A record that cannot be read refuses the report, as for any other call.

    Every renderer learns them: no chain a report was signed from before Knight had one holds such a call."""
    out: list[str] = []
    for e in entries:
        d = e.get("data")
        if (e.get("kind") != "call" or not isinstance(d, dict) or not isinstance(d.get("record"), str)
                or changelog.KINDS.get((str(d.get("tool")), str(d.get("profile")))) != "workflow"):
            continue
        inputs = reader.read_record(d)["call"].get("inputs")
        if not isinstance(inputs, dict):
            continue
        steps = inputs.get("steps")
        fills = [step.get("value") for step in steps if isinstance(step, dict)] if isinstance(steps, list) else []
        out += [text for text in (*fills, inputs.get("marker")) if isinstance(text, str)]
    return out


def _unsaid(typed: list[str], said: set[str]) -> list[Value]:
    """`typed` as values the sanitized tier replaces, each also without the space at its ends; less one too short to
    replace safely (`_short`) and one the tier prints anyway (`said`: Knight's and the scanners' own words, and what it
    shows as it is), which says nothing of what was typed."""
    return [Value(text, "param") for whole in typed for text in dict.fromkeys((whole, whole.strip()))
            if text.strip() and not _short(text.strip()) and text not in said and text.lower() not in said]


def _tool_values(found: list[dict[str, Any]]) -> tuple[Value, ...]:
    """The tool name of every mcp finding `collect` gave, verified, candidate or dropped, rejected or not, as a value of
    kind TOOL_KIND. A finding's title holds the name as plain text, and a dropped or rejected finding prints only its
    title (`mcp_section6`), so the sanitized tier learns the names here and never from the lines."""
    held = [f["standards"] for f in found if f.get("lane") == "mcp" and isinstance(f.get("standards"), dict)]
    names = [Value(s["tool"], TOOL_KIND) for s in held if isinstance(s.get("tool"), str) and s["tool"]]
    odd = [Value(s["tool_name_sha256"], ODD_TOOL_KIND) for s in held
           if s.get("tool") is None and isinstance(s.get("tool_name_sha256"), str) and s["tool_name_sha256"]]
    return tuple(dict.fromkeys([*names, *odd]))


# The list fields of a run record's result that are not what the tool returned: the reasons are Knight's own sentences,
# which the chain holds too, and the argv is the command Knight built. Every other list field of `run.Result` is walked.
NOT_RESULTS = ("reasons", "argv")
# nmap's own words for a port's and a host's state and for how it named a service, which its records hold beside what
# the target sent, and which are English words a tester's prose uses ("anyone can open the file").
NMAP_WORDS = ("open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered", "up", "down", "unknown", "skipped", "probed", "table")


# The result fields of the ai lane's own tools whose closed words the record walk leaves alone (`_ai_closed_words`),
# named by the parsers that fill them: the walk reads every result field alike (`_record_values`), and no section reads
# these two.
AI_CLOSED_FIELDS = tuple(parsers.get(name).record_field for name in ("pyrit_attack_v1", "canary_plant_v1"))


# The result fields of the signed-in workflow browser, and the closed words its two parsers write there: a record's kind,
# a step's type, a run's name and a request's body (parse.workflow_v1, workflow_variant_v1). They are English words a
# tester's prose uses ("refused the request"), and they are Knight's own only in these fields: the record walk leaves one
# alone there alone (`_record_values`), as it does the ai tools', and it is in no list every report shares (`_record_words`),
# so a report with no workflow reads as it did when it was signed.
WORKFLOW_FIELDS = tuple(parsers.get(name).record_field for name in ("workflow_v1", "workflow_variant_v1"))
WORKFLOW_CLOSED = frozenset({"variant", "run", "step", "request", *parse.WORKFLOW_STEP_TYPES, *parse.WORKFLOW_RUNS, *parse.WORKFLOW_BODY_WORDS})


def _ai_closed_words(renderer: str = RENDERER) -> set[str]:
    """PyRIT's and the canary plant tool's closed words, in lower case, for a renderer outside NO_AI: pyrit_attack_v1's
    attack, outcome, role and branch words (the outcome word is the target's to steer through PyRIT's scorer, but
    only among these) and canary_plant_v1's two ops and each op's state words. The record walk leaves
    one alone only where it sits in those tools' own fields (AI_CLOSED_FIELDS) and in no other record field: the same
    word as a target's value elsewhere, such as a host its network calls `assistant`, is the target's and is learned.
    A renderer up to knight.report/5 learned them as values and keeps its bytes."""
    if renderer in NO_AI:
        return set()
    return {*parse.PYRIT_ATTACKS, *parse.PYRIT_OUTCOMES, *parse.PYRIT_ROLES, *parse.PYRIT_BRANCHES, *parse.CANARY_PLANT_OPS,
            *(w for states in parse.CANARY_PLANT_STATES.values() for w in states)}


# The parsers of knight.report/19's lanes, and the three that joined while it was the newest. The names of their fields are Knight's own words from that version on: an older renderer learned a
# target's value that is spelled as one, such as `owner`, and keeps its bytes.
LANE_PARSERS = frozenset({"caldera_import_v1", "directory_paths_v1", "ffuf_guess_v1", "github_org_v1", "github_repos_v1", "grpcurl_list_v1", "jwt_offline_v1",
                          "jwt_tool_v1", "kept_output_v1", "kubescape_json_v1", "oidcflow_v1", "tshark_v1", "zeek_v1"})


# The field names an older parser gained with knight.report/19, so a report an older renderer wrote keeps the words it learned.
LATER_NAMES = frozenset({"matcher"})


def _record_words(osint_records: list[dict[str, Any]], found: list[dict[str, Any]], renderer: str = RENDERER) -> set[str]:
    """The words a record holds that are Knight's or a scanner's own, in lower case, which the sanitized tier never
    replaces: the verifier's criteria table, the parsers' field names (a basis lists them), ZAP's risk and confidence
    words, nmap's state words (`NMAP_WORDS`), the HTTP Archive (HAR) parser's method, failure, unread status and
    basis words, the OSINT fact and subject kinds and source names, the failure words, URL schemes, and each finding's
    title,
    a ZAP rule's name, which the sanitized tier prints by design. PyRIT's and the canary plant tool's closed words are
    not among them: they are Knight's own only where those tools' records hold them (`_ai_closed_words`). A renderer before
    knight.report/19 has neither the field names of that version's parsers (LANE_PARSERS) nor what nuclei's templates say, and one
    before knight.report/18 none of the parser that reads what came out of a package."""
    later = renderer not in NO_LATER_LANES
    words = {w for w in _strings(verify_web.table().doc)}
    unknown = frozenset() if later else LANE_PARSERS | ({"rea_pieces_v1"} if renderer in NO_PACKAGES else frozenset())
    words |= {name for parser, table in parsers.FIELDS.items() if parser not in unknown for name in table if later or name not in LATER_NAMES}
    words |= {name for kinds in parsers.OSINT_FACTS.values() for kind, table in kinds.items() for name in (kind, *table)}
    words |= {*parse.ZAP_RISK, *parse.ZAP_CONFIDENCE, *osint.KINDS, *run.FAILURES, *NMAP_WORDS, "http", "https", "ws", "wss"}
    # mcp-fuzz's closed words, which Knight's own client writes, as nmap's state words are nmap's: its checks, host
    # classes, details, lists, results, statuses, reply kinds, metadata sources, matches and record kinds. Its protocol
    # version slot (parse.MCP_FUZZ_VERSIONS) is left out, since it holds the version a server reported.
    words |= {*parse.MCP_FUZZ_CHECKS, *parse.MCP_FUZZ_HOST_CLASSES, *parse.MCP_FUZZ_WORDS, *parse.MCP_FUZZ_LISTS,
              *parse.MCP_FUZZ_RESULTS, *parse.MCP_FUZZ_STATUSES, *parse.MCP_FUZZ_REPLIES, *parse.MCP_FUZZ_SOURCES,
              *parse.MCP_FUZZ_MATCHES, *parse.MCP_FUZZ_KINDS}
    # mcp-call's closed words, which Knight's own call client writes likewise: its modes and outcomes. Its tool word is
    # left out: it is the name a server gave its tool, which an mcp-scan inventory holds as written. Its auth words are
    # left out too: the record does not keep auth (parse.MCP_CALL_UNKEPT), so no record is their source.
    words |= {*parse.MCP_CALL_MODES, *parse.MCP_CALL_OUTCOMES}
    # The words nuclei's templates say of a match, the template's id, its severity and its CVE and CWE ids, are Knight's own only where an
    # infra finding names them, as a platform id below: the list holds some 4,100 ids, plain words among them, and a host called
    # `intercom` would stay as written in the shareable copy. A record's own fields are left alone key by key (LANE_CLOSED).
    if later:
        words |= {w for f in found if f.get("lane") == "infra" and isinstance(f.get("standards"), dict) and f["standards"].get("template") in parse.NUCLEI_CLAIMS
                  for severity, cve, cwe in [parse.NUCLEI_CLAIMS[f["standards"]["template"]]] for w in (f["standards"]["template"], severity, *cve, *cwe)}
    # agent-probe's closed words, which the scout parser (parse.agent_platform_v1) writes from its frozen table as
    # mcp-fuzz's are its client's: the content types and challenge schemes it reads as closed words, and the basis
    # words. Its version slot is left out, since it holds the version a platform reported about itself (as mcp-fuzz's
    # protocol version is), which the finding shows as it is in the full tier, and in the sanitized tier only when it is
    # a short version number (_version_shown).
    words |= {*parse.AGENT_CONTENT_TYPES, *parse.AGENT_CHALLENGES, "derived", "inferred"}
    # A platform id is Knight's own only where a scout finding names that very id: added for every id whenever any scout
    # finding stands, the word "ollama" would stay as written in one host's nmap banner because a flowise finding stands
    # on another host. Only the ids the scout findings themselves name are closed words.
    ids = {p.id for p in parse.AGENT_PLATFORMS}
    words |= {f["standards"]["platform"] for f in found
              if f.get("lane") == "scout" and isinstance(f.get("standards"), dict) and f["standards"].get("platform") in ids}
    # The words a browser capture's exchanges hold in place of what the browser saw, read from the HAR parser's own
    # constants: the method, the failure, an unread status and the
    # basis. A header name is not among them, since a page's script can name a request header anything.
    words |= {*parse.HTTP_METHODS, parse.HAR_METHOD_OTHER, *parse.HAR_FAILURES.values(), parse.HAR_FAILURE_NONE, parse.HAR_FAILURE_OTHER,
              parse.HAR_STATUS_UNREAD, parse.HAR_OBSERVED}
    # A finding's states, the entry kinds that move it and the verifier's results: a query
    # value such as "verified" otherwise replaced the word in Knight's and the tester's sentences.
    words |= {*findings.STATUSES, *(row[1] for row in findings.TRANSITIONS), *findings.VERDICTS, *findings.VERDICTS.values()}
    # A title is Knight's own only when the catalog names its rule so; any other is learned.
    words |= {str(r.get("source")) for r in osint_records} | {str(f.get("title")) for f in found if _knights_title(f)}
    return {w.lower() for w in words}


def _stop_words(renderer: str) -> set[str]:
    """The words a disguised crawl can stop with (parse.STEALTH_STOPPED), Knight's own driver's, which its record holds on
    every page: from knight.report/12 on none is learned as a target's value."""
    return set() if renderer in NO_DISGUISE else set(parse.STEALTH_STOPPED)


# The keys of the records of knight.report/19's lanes that hold a closed word of Knight's own or of the tool's, with the words each may
# hold (parsers.FIELDS). Such a word is no target's value, and learned as one it would be taken out of Knight's own sentences: `login`,
# the kind of a Zeek row, out of "the operator's login".
LANE_CLOSED: dict[str, dict[str, frozenset[str]]] = {
    "nuclei_matches": {"template": frozenset(parse.NUCLEI_CLAIMS), "matcher": frozenset().union(*(one.names for one in nuclei_list.every().values())),
                       "severity": frozenset(parse.NUCLEI_SEVERITIES), "cve": frozenset(w for _severity, cve, _cwe in parse.NUCLEI_CLAIMS.values() for w in cve),
                       "cwe": frozenset(w for _severity, _cve, cwe in parse.NUCLEI_CLAIMS.values() for w in cwe)},
    "jwt_checks": {"attack": frozenset(parse.JWT_ATTACKS)},
    "jwt_keys": {"alg": frozenset(parse.JWT_OFFLINE_ALGS)},
    "sign_in_walks": {"check": frozenset(parse.OIDCFLOW_CHECKS), "variant": frozenset(parse.OIDCFLOW_VARIANTS), "outcome": frozenset(parse.OIDCFLOW_WORDS),
                      "error": frozenset(parse.OIDCFLOW_ERRORS)},
    "directory_paths": {"line": frozenset({"path", "read"}), "edges": frozenset(parse.DIRECTORY_EDGES), "cut": frozenset(parse.DIRECTORY_CUTS),
                        "not_read": frozenset(parse.DIRECTORY_NOT_READ)},
    # A gRPC server's services, methods, messages, fields and the message types they name are the target's; a scalar's type is the protocol's word.
    "grpc_api": {"record": frozenset(parse.GRPC_KINDS), "reflection": frozenset(parse.GRPC_REFLECTION), "certificate": frozenset(parse.GRPC_CERTIFICATES),
                 "cut": frozenset(parse.GRPC_CUTS), "state": frozenset(parse.GRPC_STATES), "fields.type": parse.GRPC_SCALARS | {"group"}},
    "traffic": {"kind": frozenset(parse.ZEEK_KINDS), "proto": frozenset(parse.ZEEK_PROTOS), "side": frozenset({"orig"}),
                "conn_state": frozenset(parse.ZEEK_CONN_STATES)},
    "cloud_settings": {"setting": frozenset(parse.CLOUD_SETTINGS), "state": frozenset(parse.CLOUD_STATES)},
    "cloud_repositories": {"setting": frozenset(parse.CLOUD_REPO_SETTINGS), "state": frozenset(parse.CLOUD_STATES)},
    "cluster_controls": {"control_id": frozenset(verify_cluster.CONTROLS), "framework": frozenset(parse.KUBE_FRAMEWORKS), "state": frozenset(parse.KUBE_STATES),
                         "why": frozenset((*parse.KUBE_WHY, parse.KUBE_LEFT_OUT, parse.KUBE_NOT_RECORDED, parse.KUBE_NETWORK)),
                         "severity": frozenset(word for word in parse.KUBE_SEVERITY.values() if word is not None), "objects.kind": frozenset(parse.KUBE_KINDS), "not_held": frozenset(parse.KUBE_KINDS)},
}


def _without_lane_words(name: str, held: Any, renderer: str) -> Any:
    """A record's result list `name` less the closed words LANE_CLOSED names, each at its own key alone: the same word at any other
    key, a user called `login` say, is the target's and is learned. A renderer before knight.report/19 learns them all, as it did."""
    closed = LANE_CLOSED.get(name)
    if closed is None or renderer in NO_LATER_LANES or not isinstance(held, list):
        return held

    def left(key: str, value: Any) -> Any:
        words = closed.get(key, frozenset())
        if isinstance(value, list) and any(isinstance(v, dict) for v in value):
            # The objects a control names: a kind there is a closed word too, and a name or a namespace is the cluster's.
            return [{k: left(f"{key}.{k}", one) for k, one in v.items()} if isinstance(v, dict) else v for v in value]
        return [v for v in value if not (isinstance(v, str) and v in words)] if isinstance(value, list) else None if isinstance(value, str) and value in words else value

    return [{k: left(k, v) for k, v in item.items()} if isinstance(item, dict) else item for item in held]


def _strings(doc: Any) -> list[str]:
    """Every string leaf of `doc`."""
    if isinstance(doc, dict):
        return [s for v in doc.values() for s in _strings(v)]
    if isinstance(doc, list):
        return [s for v in doc for s in _strings(v)]
    return [doc] if isinstance(doc, str) else []


def _by_shape(text: str) -> str:
    """The kind the sanitized tier gives a value a record holds, by its shape: a URL, a path, an address, a dotted host
    name, and anything else a parameter."""
    if re.match(r"[A-Za-z][A-Za-z0-9+.-]*://", text):
        return "url"
    if text.startswith("/"):
        return "path"
    if _address(text):
        return "address"
    return "host" if HOST_TEXT.fullmatch(text) else "param"


def _scan_closed_words(renderer: str = RENDERER) -> set[str]:
    """smugglex's and the cache scanner's closed words as their parsers write them (parse.smugglex_json_v1 and
    parse.wcvs_json_v1): the checks and how each ended, the techniques, and the cache headers one of them names a cache by.
    The record walk leaves one alone only where one of these two tools' own
    records holds it and no other record does, as with PyRIT's (`_ai_closed_words`): learned as a target's value, a word
    such as `cookies` or `headers` was replaced in Knight's own sentences. A renderer up to knight.report/14 learned them
    and keeps its bytes."""
    if renderer in NO_RANGE_PART:
        return set()
    return {*parse.SMUGGLEX_CHECKS, *parse.SMUGGLEX_RUN, *parse.WCVS_TECHNIQUES.values(), *parse.WCVS_INDICATORS}


FINDER_KEYS = ("record", "changed")  # the two fields of the parameter finder's record that hold Knight's words alone


def _finder_own(calls: list[Ran], listed: list[str], osint_records: list[dict[str, Any]], renderer: str) -> set[str]:
    """The parameter finder's words for what a record is about and what a name changed (FINDER_KEYS), which the record walk
    leaves alone where no other field of any record holds the same word: learned as a target's value, `page` was looked for in
    Knight's own sentences. A name the finder found is the target's, one that is such a word too. A renderer up to
    knight.report/14 learned them and keeps its bytes."""
    if renderer in NO_RANGE_PART:
        return set()
    own: set[str] = set()
    other = {s for r in osint_records for s in _strings(r.get("facts")) + _strings(r.get("people"))}
    for _entry, _data, body in calls:
        theirs = (body.get("call") or {}).get("tool") == "param-finder"
        for name in listed:
            rows = body.get(name)
            for row in rows if isinstance(rows, list) else [rows]:
                words = {k: v for k, v in row.items() if k in FINDER_KEYS} if theirs and name == findings.WEB_CHECKS_FIELD and isinstance(row, dict) else {}
                own |= set(_strings(words))
                other |= set(_strings({k: v for k, v in row.items() if k not in words} if isinstance(row, dict) else row))
    return own & {"page", "name", *parse.PARAM_CHANGES} - other


def _record_values(calls: list[Ran], osint_records: list[dict[str, Any]], found: list[dict[str, Any]], kept: set[str],
                   renderer: str = RENDERER) -> list[Value]:
    """Every string a vouched run record's results or an OSINT record's facts and people hold, by shape (`_by_shape`).
    The results are the record's list fields of `run.Result`, read with `dataclasses.fields`, so a field added there is
    learned the day it lands. Left out: what the sanitized tier shows as it is (`kept`), what it keys wherever it stands (`KEYED_ANYWHERE`), a
    number, Knight's and a scanner's own words (`_record_words`), a finding's excerpt or attack that no field but a
    scanner alert's evidence or attack holds, which the finding gives under its own rule, an mcp finding's tool name,
    which the token table takes by its own pair (`_tool_values`, `_token_table`), and a value too short to replace
    safely (`_short`)."""
    # What a tool read of a binary (RE_ALL) is left out as well: closed words of Knight's own, which would otherwise be
    # taken out of its sentences, hashes the lines above give by their own kinds, and import names, which no tier prints.
    listed = [f.name for f in fields(run.Result) if "list" in str(f.type) and f.name not in (*NOT_RESULTS, *RE_ALL)]
    held = [s for _entry, _data, body in calls for name in listed for s in _strings(_without_lane_words(name, body.get(name), renderer))]
    held += [s for r in osint_records for s in _strings(r.get("facts")) + _strings(r.get("people"))]
    words = _record_words(osint_records, found, renderer) | _stop_words(renderer)
    # PyRIT's and the canary tool's closed words, left alone only as those tools' own fields hold them and no other
    # record field does (`_ai_closed_words`).
    closed = _ai_closed_words(renderer)
    other = {s for _entry, _data, body in calls for name in listed if name not in AI_CLOSED_FIELDS for s in _strings(body.get(name))}
    other |= {s for r in osint_records for s in _strings(r.get("facts")) + _strings(r.get("people"))}
    ai_own = {s for _entry, _data, body in calls for name in AI_CLOSED_FIELDS for s in _strings(body.get(name))
              if s.lower() in closed and s not in other}
    # The workflow browser's closed words likewise, only where no field but its own holds them.
    beside = {s for _entry, _data, body in calls for name in listed if name not in WORKFLOW_FIELDS for s in _strings(body.get(name))}
    beside |= {s for r in osint_records for s in _strings(r.get("facts")) + _strings(r.get("people"))}
    flow_own = WORKFLOW_CLOSED - beside
    # smugglex's and the cache scanner's, the same way (`_scan_closed_words`). Knight's parameter finder files its names in
    # the same field, and a name it found is the target's.
    scans, tools_of = _scan_closed_words(renderer), {row.source[0] for row in findings.SCAN_KINDS.values()}
    by_scan = [(name, body, name == findings.WEB_CHECKS_FIELD and (body.get("call") or {}).get("tool") in tools_of)
               for _entry, _data, body in calls for name in listed]
    not_scans = {s for name, body, theirs in by_scan if not theirs for s in _strings(body.get(name))}
    not_scans |= {s for r in osint_records for s in _strings(r.get("facts")) + _strings(r.get("people"))}
    scan_own = {s for name, body, theirs in by_scan if theirs for s in _strings(body.get(name)) if s in scans} - not_scans
    scan_own |= _finder_own(calls, listed, osint_records, renderer)
    # A second tier call's obtain label, from knight.report/6 on, where a PyRIT record's obtain_label alone holds it: the
    # signed scope's text, held to its pattern, which section 9 prints (`_obtained`). The same text in any other record
    # field is the target's and is learned, so the sanitized tier prints its handle in the label's place.
    labels = set() if renderer in NO_AI else {r["obtain_label"] for _entry, _data, body in calls for r in _pyrit_records(body)
                                              if isinstance(r.get("obtain_label"), str)} - other
    # A finding's excerpt and attack are learned from the finding, under the excerpt rule (`MIN_EXCERPT`), which leaves a
    # short one alone. The same text in any other field, such as nmap's product beside ZAP's Server header evidence, is
    # learned here.
    elsewhere = {s for _entry, _data, body in calls for name in listed for s in _strings(_without_excerpts(name, body.get(name)))}
    elsewhere |= {s for r in osint_records for s in _strings(r.get("facts")) + _strings(r.get("people"))}
    excerpts = {f.get(key) for f in found for key in ("evidence_excerpt", "attack")} - elsewhere
    # An mcp finding's tool name is learned once, by its own pair, so it is replaced by its SHA-256 and never by the
    # handle a record value's shape would give it.
    tool_names = {v.text for v in _tool_values(found)}
    out: list[Value] = []
    for text in dict.fromkeys(held):
        if (not text.strip() or text in kept or KEYED_ANYWHERE.fullmatch(text) or _own_before_13(text, renderer) or re.fullmatch(r"[-+]?[0-9]+(\.[0-9]+)?", text) or text.lower() in words
                or text in ai_own or text in flow_own or text in scan_own or text in labels or text in excerpts or text in tool_names or _short(text)):
            continue
        out.append(Value(text, _by_shape(text)))
    return out


def _pyrit_records(body: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The PyRIT records a run record holds, each an object."""
    turns = body.get("pyrit_turns")
    return [r for r in turns if isinstance(r, dict)] if isinstance(turns, list) else []


def _without_excerpts(name: str, held: Any) -> Any:
    """A record's result list `name`, with each scanner alert's evidence and attack taken out when it holds alerts: the
    fields a finding's excerpt and attack are read from (`findings`)."""
    if name != "alerts" or not isinstance(held, list):
        return held
    return [{k: v for k, v in item.items() if k not in ("evidence", "attack")} if isinstance(item, dict) else item for item in held]


def _canonical_sha256(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _done(calls: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]]) -> list[int]:
    return [entry["seq"] for entry, _data, _body in calls]


def _call_hashes(calls: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]]) -> list[str | None]:
    return [data.get("record_sha256") for _entry, data, _body in calls]


def _summary(chain: _Chain, calls: list[Any], verified: list[dict[str, Any]], candidates: list[dict[str, Any]], fixed: list[dict[str, Any]],
             osint: list[dict[str, Any]], notes: Notes, renderer: str, keys: list[Line]) -> Section:
    proofs = [e["seq"] for e in chain.entries if e.get("kind") == PROOF]
    # A call on a binary has no target, so each kind is counted by itself.
    binaries = {data["artifact"] for _entry, data, _body in calls if isinstance(data.get("artifact"), str)}
    targets = sorted({str(data.get("target")) for _entry, data, _body in calls if not isinstance(data.get("artifact"), str) and not _of_a_cluster(data)})
    clusters = {data.get("cluster_file") for _entry, data, _body in calls if _of_a_cluster(data)}
    of = _said_in_order([_plural(len(targets), "target", "targets"), *([_plural(len(binaries), "artifact", "artifacts")] if binaries else []),
                         *([_plural(len(clusters), "cluster file", "cluster files")] if clusters else [])])
    unshown = [f for f in fixed if f["id"] in chain.older]
    fixes = [] if renderer in NO_COUNTS else [f for f in fixed if f["id"] not in chain.older]
    doubtful = [f for f in verified if f["id"] in chain.older]
    lines = [
        _prose(str(notes.data["summary"])),
        _fact(chain.claim("call", _done(calls), _call_hashes(calls)), f"Finished calls: {len(calls)}, on {of}.",
              *([] if renderer in NO_COUNTS else _answers_said(calls, renderer not in NO_RANGE_PART, renderer not in NO_LATER_LANES))),
        _fact(chain.claim("finding", _finding_seqs(verified, renderer), _finding_hashes(verified)), f"Verified findings: {len(verified)}."),
        # A verified finding whose replies settle nothing today is still listed in section 4, and its line there says so.
        *([_fact(chain.claim("finding", _finding_seqs(doubtful, renderer), _finding_hashes(doubtful)),
                 f"Verified findings that rest on replies that do not settle it today: {len(doubtful)}.")] if doubtful else []),
        _fact(chain.claim("finding", _finding_seqs(candidates, renderer), _finding_hashes(candidates)),
              (f"Candidate findings no second tool has reproduced: {len(candidates)}." if renderer in NO_COUNTS
               else f"Candidate findings Knight's verifier has not confirmed: {len(candidates)}.")),
        # Counted beside the ones below, so a client reads how many fixes were shown and not only how many were not.
        *([_fact(chain.claim("finding", _finding_seqs(fixes, renderer), _finding_hashes(fixes)), f"Findings shown fixed: {len(fixes)}.")] if fixes else []),
        # A weakness once proven, called fixed on replies that do not show it: neither count above holds it.
        *([_fact(chain.claim("finding", _finding_seqs(unshown, renderer), _finding_hashes(unshown)), f"Findings called fixed, and not shown fixed: {len(unshown)}.")]
          if unshown else []),
        _fact(chain.claim("osint_facts", [r["seq"] for r in osint], [_osint_sha(chain, r) for r in osint]), f"OSINT facts records: {len(osint)}."),
        _fact(chain.claim(PROOF, proofs), f"Checks of the owner's proof: {len(proofs)}."),
        *keys,
    ]
    return Section(1, "Summary", tuple(lines))


def _answers_said(calls: list[Ran], attacks: bool = True, later: bool = True) -> list[Part]:
    """The summary's second sentence, from knight.report/14 on: of the finished calls that looked for something, how many
    got every answer, some, none, and how many left no count (asked.state). Nothing when no call looked for anything. A crawl whose
    every page was refused was answered in part: no page was read, and the site did answer. `attacks` is
    asked.state's, true from knight.report/15 on, and `later` from knight.report/19 on."""
    told = [("partial" if (word := asked.state(data, body, attacks, later)) == "inconclusive" and pair and pair["asked"] and asked.answered(data, body, later) else word, pair)
            for _entry, data, body in calls if asked.looks(data) for pair in (asked.held(body)[1],)]
    if not told:
        return []
    whole, part = (sum(word == wanted for word, _pair in told) for wanted in ("whole", "partial"))
    none = sum(word == "inconclusive" and pair is not None and pair["asked"] > 0 for word, pair in told)
    idle = sum(pair is not None and not pair["asked"] for _word, pair in told)
    return [f" Of the {len(told)} that looked for something, {whole} {'was' if whole == 1 else 'were'} answered in full, {part} in part and "
            f"{none} not at all, and {len(told) - whole - part - none - idle} left no count of answers."
            + (f" {idle} found nothing to check." if idle else "")]


def _replay_entries(rep: dict[str, Any], renderer: str) -> list[tuple[int, Any, Any, Any]]:
    """The replay entries a finding's reproduce block rests on, in chain order, as (chain_seq, run_id, evidence_sha256,
    sends): its `replays`, which findings.blocks writes for every verdict that holds, one to three entries, the one
    call carrying every send for a verdict written before `replay_entries`. `knight.report/1` takes the one call the
    block names, the last, in every case. A block with no replay, as a candidate's is, gives none."""
    if "callback" in rep:
        # A block a callback verdict filled rests on a read of the listener and on no replay call.
        return []
    if rep.get("chain_seq") is None:
        return []
    if renderer == CITES_ONE_REPLAY:
        return [(rep["chain_seq"], rep.get("run_id"), rep.get("evidence_sha256"), verify_web.SENDS)]
    return [(e["chain_seq"], e.get("run_id"), e.get("evidence_sha256"), e.get("sends")) for e in rep["replays"]]


def web_replay_seqs(f: dict[str, Any], renderer: str) -> list[int]:
    """The chain entries of the replays a web finding's reproduce block rests on (the web row of findings.LANES)."""
    if findings.SCAN_BLOCK in f["reproduce"]:
        # The fresh scans a verdict on a request smuggling or cache poisoning finding rests on.
        return [scan["chain_seq"] for scan in f["reproduce"][findings.SCAN_BLOCK]]
    if any(row.block in f["reproduce"] for row in findings.RECORD_JUDGED):
        # The one entry a verdict on an access, a WebSocket Origin or a business logic finding rests on: the swap, upgrade
        # or variant call whose own record it was judged on.
        return [f["reproduce"]["chain_seq"]]
    if "race" in f["reproduce"]:
        # Every finished burst a race verdict counted.
        return list(f["reproduce"]["race"]["bursts"])
    if "callback" in f["reproduce"]:
        # The one entry a callback verdict's block rests on: the read of Knight's callback listener.
        return [f["reproduce"]["chain_seq"]]
    return [seq for seq, _run, _evidence, _sends in _replay_entries(f["reproduce"], renderer)]


def _row(f: dict[str, Any]) -> findings.Lane:
    """The finding's lane row. `build` refuses a finding of a lane the table does not hold first (`_lanes_held`)."""
    lane = f.get("lane")
    row = findings.LANES.get(lane) if isinstance(lane, str) else None
    if row is None:
        raise ReportError(f"the report is not rendered: finding {f.get('id')} is of lane {findings.lane_text(f.get('lane'))}, which the lane table does not hold")
    return row


def _finding_seqs(rows: list[dict[str, Any]], renderer: str) -> list[int]:
    seqs = []
    for f in rows:
        seqs += [s["chain_seq"] for s in f["sources"]]
        # A candidate the tester rejected has a verification block and no replay.
        seqs += _row(f).replay_seqs(f, renderer)
        if f.get("verification"):
            seqs.append(f["verification"]["chain_seq"])
    return seqs


def _finding_hashes(rows: list[dict[str, Any]]) -> list[str | None]:
    return [s.get("evidence_sha256") for f in rows for s in f["sources"]]


def _osint_sha(chain: _Chain, record: dict[str, Any]) -> str | None:
    data = chain.by_seq[record["seq"]].get("data") or {}
    sha = data.get("record_sha256")
    return sha if isinstance(sha, str) else None


def _listed(sc: Mapping[str, Any], renderer: str) -> list[dict[str, Any]]:
    """The signed scope's artifacts entries, each a binary by its SHA-256, in the scope's order; none for a renderer of
    NO_ARTIFACTS."""
    rows = sc.get("artifacts")
    return [] if renderer in NO_ARTIFACTS or not isinstance(rows, list) else [r for r in rows if isinstance(r, dict) and isinstance(r.get("sha256"), str)]


def _scope(chain: _Chain, sc: dict[str, Any], scope_sha: str, claim: Claim, renderer: str) -> Section:
    auth = sc.get("authorization") or {}
    window = sc.get("window") or {}
    lines: list[Line] = [
        _fact(claim, "Scope SHA-256 ", _v(scope_sha, "hash"), ", its signature verified with the operator's public key; engagement ",
              _v(sc.get("engagement"), "id"), ", operator ", _v(sc.get("operator"), "name"), ".", ),
        _fact(claim, "Authorization mode: ", _v(auth.get("mode"), "name"), "."),
        _fact(claim, "Window: ", _v(window.get("start"), "time"), " to ", _v(window.get("end"), "time"), "."),
    ]
    targets, excluded = sc.get("targets") or [], sc.get("excluded") or []
    lines.append(_fact(claim, f"Scope targets: {_plural(len(targets), 'target', 'targets')}, {_plural(len(excluded), 'excluded entry', 'excluded entries')}."))
    for target in targets:
        lines.append(_fact(claim, "Target in scope: ", _v(target, "host"), ".", full_only=True))
    for item in excluded:
        lines.append(_fact(claim, "Excluded: ", _v(item, "host"), ".", full_only=True))
    # The name the operator gave a binary can say whose it is, so the full tier alone prints it. Where it came from
    # (`provenance`) is printed in neither.
    binaries = _listed(sc, renderer)
    if binaries:
        lines.append(_fact(claim, f"Scope artifacts: {_plural(len(binaries), 'artifact', 'artifacts')}."))
    for row in binaries:
        lines.append(_fact(claim, "Artifact in scope: ", _v(row["sha256"], ARTIFACT_KIND), ", kind ", _v(row.get("kind"), "name"), ", basis ", _v(row.get("basis"), "name"), "."))
        lines.append(_fact(claim, "Name of artifact ", _v(row["sha256"], ARTIFACT_KIND), ": ", _v(row.get("name"), "param"), ".", full_only=True))
    for e in chain.entries:
        if e.get("kind") != PROOF or not isinstance(e.get("data"), dict):
            continue
        d = e["data"]
        held = d.get("verified") is True or d.get("attested") is True
        method = d.get("method")
        parts: list[Part] = ["Proof for ", _v(d.get("entry"), "host"), " by ", _v(method, "name")]
        if d.get("name"):
            parts += [" at ", _v(d.get("name"), "url")]
        if held and d.get("verified") is True and method in CHECKED_METHODS:
            parts.append(": verified by Knight")
        elif held:
            parts.append(": attested by the operator, which Knight did not check")
        else:
            parts += [": not proven, ", _v(d.get("reason"), REASON)]
        if d.get("checked_at"):
            parts += [", checked at ", _v(d.get("checked_at"), "time")]
        parts.append(".")
        lines.append(_fact(chain.claim(PROOF, [e["seq"]]), *parts))
    return Section(2, "Scope and authorization", tuple(lines))


def _relay_models(chain: _Chain) -> dict[tuple[str, str, str], list[int]]:
    """The model relay's calls for a tool (`modelpipe.CALL` entries) by provider, model and digest, each with the seqs
    of its entries, from those three fields alone: a reply entry is never read. Every entry is checked, in chain order,
    before any is counted, and one out of shape stops the report in fixed words that name the entry and no value."""
    held: dict[tuple[str, str, str], list[int]] = {}
    for e in chain.entries:
        if e.get("kind") != modelpipe.CALL:
            continue
        raw = e.get("data")
        d: dict[str, Any] = raw if isinstance(raw, dict) else {}
        provider, model, digest = d.get("provider"), d.get("model"), d.get("digest")
        if not (isinstance(provider, str) and MODEL_NAME.fullmatch(provider) and isinstance(model, str) and MODEL_NAME.fullmatch(model)
                and isinstance(digest, str) and MODEL_DIGEST.fullmatch(digest)):
            raise ReportError(f"the model relay call at audit chain entry {e.get('seq')} names a provider, a model or a digest out of shape: a "
                              "provider and a model are short names of letters, digits and ._:/@+-, and a digest is 64 lowercase hexadecimal characters")
        held.setdefault((provider, model, digest), []).append(e["seq"])
    return held


# The record fields an https client's tls facts are on (run.TLS_RECORD_FIELDS), read for the suite class alone: each a
# field the report canary has a record of (tests/test_report_canary.py), so canary-plant's own field, which no
# section reads, is not one (known-gaps: canary-plant's legacy link is in its run record alone).
TLS_FACT_FIELDS = ("fuzz", "tool_calls", "pyrit_turns", "probes")


def _legacy_link(body: dict[str, Any]) -> bool:
    """Whether a sealed run record's tls facts name a legacy suite (parse.TLS_SUITE_WORDS): a handshake of the call
    agreed TLS 1.2 with a key exchange that keeps no forward secrecy, or SHA-1 message authentication. The owner's rule
    records such a link and never refuses it, so the report names it."""
    for field in TLS_FACT_FIELDS:
        held = body.get(field)
        if isinstance(held, list) and any(isinstance(r, dict) and r.get("tls_suite") == "legacy" for r in held):
            return True
    return False


def _methodology(chain: _Chain, calls: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]], renderer: str) -> Section:
    lines: list[Line] = []
    groups: dict[tuple[str, str, str | None], list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]]] = {}
    for c in calls:
        _entry, data, _body = c
        groups.setdefault((str(data.get("lane")), str(data.get("tool")), _profile(data)), []).append(c)
    if not calls:
        lines.append(_fact(chain.claim("call", []), "No call finished as of this head."))
    for (lane, tool, prof), group in sorted(groups.items(), key=_by_name):
        lines.append(_fact(chain.claim("call", _done(group), _call_hashes(group)), "Lane ", _v(lane, "name"), ", tool ", _v(tool, "name"), ", profile ",
                           _v(prof, "name"), f": {_plural(len(group), 'finished call', 'finished calls')}."))
        weak = [c for c in group if _legacy_link(c[2])]
        if weak:
            lines.append(_fact(chain.claim("call", _done(weak), _call_hashes(weak)), "Lane ", _v(lane, "name"), ", tool ", _v(tool, "name"),
                               ", profile ", _v(prof, "name"), f": {_plural(len(weak), 'finished call', 'finished calls')} reached the far end over a "
                               "legacy TLS suite (a key exchange with no forward secrecy, or SHA-1 message authentication), recorded and not refused."))
    images: dict[tuple[str, str], list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]]] = {}
    for c in calls:
        image = c[2].get("image")
        if isinstance(image, str) and image:
            images.setdefault((str(c[1].get("tool")), image), []).append(c)
    for (tool, image), group in sorted(images.items()):
        lines.append(_fact(chain.claim("call", _done(group), _call_hashes(group)), "Tool ", _v(tool, "name"), " ran from image ", _v(image, "image"), ".", full_only=True))
    bases: dict[str, list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]]] = {}
    for c in calls:
        bases.setdefault(str(c[1].get("approval_basis") or "none recorded"), []).append(c)
    for basis, group in sorted(bases.items()):
        lines.append(_fact(chain.claim("call", _done(group), _call_hashes(group)), "Approval basis ", _v(basis, "name"),
                           f": {_plural(len(group), 'call', 'calls')}."))
    advisor = [e for e in chain.entries if e.get("kind") == ADVISOR_CALL and isinstance(e.get("data"), dict)]
    if not advisor:
        lines.append(_fact(chain.claim("plan", []), "No advisor model was called."))
    for e in advisor:
        d = e["data"]
        lines.append(_fact(chain.claim("plan", [e["seq"]]), "Advisor call to provider ", _v(d.get("provider"), "name"), ", model ", _v(d.get("model"), "name" if renderer in NO_WITHHELD else MODEL_KIND),
                           ", sent to ", _v(d.get("sent_to") or "this machine", "name"), "."))
    # From knight.report/6 on, one line for each provider, model and digest the model relay called for a tool.
    if renderer not in NO_AI:
        for (provider, model, digest), seqs in sorted(_relay_models(chain).items()):
            lines.append(_fact(chain.claim("plan", seqs), "Model relay calls for a tool to provider ", _v(provider, "name"), ", model ",
                               _v(model, "name" if renderer in NO_WITHHELD else MODEL_KIND), ", digest ", _v(digest, "hash"), f": {_plural(len(seqs), 'call', 'calls')}."))
    lines.append(_text("No knowledge base release (ATT&CK, ATLAS, CVE, KEV, EPSS) was pinned for this run; Knight does not pin one yet."))
    return Section(3, "Methodology", tuple(lines))


def _lanes_held(found: list[dict[str, Any]]) -> None:
    """Sections 4, 6 and 10 print each finding through its lane's row of `findings.LANES`, so a finding of a lane the
    table does not hold stops the report: rendering it would leave that finding out of them."""
    unheld: dict[str, int] = {}
    for f in found:
        if not isinstance(f.get("lane"), str) or f["lane"] not in findings.LANES:
            unheld[findings.lane_text(f.get("lane"))] = unheld.get(findings.lane_text(f.get("lane")), 0) + 1
    if unheld:
        said = "; ".join(f"{n} {'finding is' if n == 1 else 'findings are'} of lane {lane}, which the lane table does not hold" for lane, n in sorted(unheld.items()))
        raise ReportError(f"the report is not rendered: {said}")


# What a verified or a dropped web finding whose verdict rests on replies that settle nothing today says, from knight.report/14
# on (findings.collect's `older`). The entry stands as it was written.
RESTS_ON_OLD_RULE = (" The replies this verdict rests on do not settle it today: they were judged by a rule Knight no longer uses, so ")
DOUBTFUL = {"verified": RESTS_ON_OLD_RULE + "the weakness is not shown to be there.", "dropped": RESTS_ON_OLD_RULE + "the weakness is not shown to be absent."}


def _findings(chain: _Chain, verified: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], notes: Notes, renderer: str) -> Section:
    if not verified:
        return Section(4, "Findings", (_text(f"No finding was verified as of audit chain entry {chain.head['seq']}."),))
    # Each row with a verified finding opens the section with its line, in the table's order, a line two rows share once.
    lanes = {f["lane"] for f in verified}
    lines: list[Line] = [_text(intro) for intro in dict.fromkeys(
        row.section4_intro if renderer in NO_COUNTS else row.section4_intro_14 or row.section4_intro for name, row in findings.LANES.items() if name in lanes)]
    if any(findings.scan_kind(f) is not None for f in verified):
        lines.append(_text(SCAN_PROOF))
    said = notes.data.get("findings") or {}
    for f in verified:
        lines.append(Line("heading", ("Finding ", _v(f["id"], "id"), ": ", _v(f["title"], TITLE))))
        # The finding's lane prints what it holds; the heading and the tester's notes are the same for every lane.
        lines += _row(f).section4(chain, f, life, renderer)
        mine = said.get(f["id"])
        if mine:
            text = f"Why it matters: {mine['why']}\nHow to fix it: {mine['fix']}"
            if mine.get("severity"):
                text += f"\nTester's severity: {mine['severity']['level']}\nReason: {mine['severity']['reason']}"
            lines.append(_prose(text))
        else:
            lines.append(_text("The tester's notes hold nothing for this finding."))
    return Section(4, "Findings", tuple(lines))


# Said of a verified finding a retest moved, since a retest moves only a fixed one back to verified.
CAME_BACK = "A retest had shown this finding fixed, and a later one reproduced it: the finding came back."
# What section 4 says under a request smuggling or cache poisoning finding: what the tool can and cannot show, in
# Knight's own words. smugglex 0.4.0 names two of its checks the other way round from most writers.
SCAN_NAMES = {"te-cl": "smugglex's te-cl check sends the timing probe most writers call CL.TE.",
              "cl-te": "smugglex's cl-te check sends the timing probe most writers call TE.CL."}
SCAN_LIMITS = {
    web_checks.SMUGGLING: ("smugglex judges by time and status that two servers read one request's end two ways. Knight runs "
                           "none of its exploit modes, so what an attacker could reach through it is not shown."),
    web_checks.POISONING: ("The cache scanner judges by what a later reply holds, under a cache key no other user asks for, "
                           "so what an attacker could make other users see is not shown."),
}
# The same for a finding of Knight's own cache deception check, which the cache scanner's wrapper runs.
DECEPTION_LIMIT = ("Knight asked for made-up paths that end like a file, each twice, and the cache gave the second answer: the page itself. The page asked for is "
                   "one anybody may read. Whether the cache would keep a signed-in person's page the same way is not shown.")
DECEPTION_SAID = "Knight's own check showed it by the answers; it gives no severity, and Knight adds none."
# The proof such a finding names, said once under section 4's opening line when the section holds one, and never otherwise.
SCAN_PROOF = "A request smuggling or a cache poisoning finding names another proof: fresh scans by the tool that found it."
# Why such a finding leaves the list only by a person's word.
SCAN_NEVER_GONE = ("no scan can show that it is gone, since the tool does not say which of its requests the target answered, so only a person closes it. "
                   "It may stay open; scan again before you reject it, since no later scan brings back a finding a person rejected")


def _scan_said(f: dict[str, Any]) -> list[Part]:
    """What the tool said of a request smuggling or cache poisoning finding, in closed words, and that it is no severity."""
    sev = f["severity"]
    if findings.scan_kind(f) == web_checks.SMUGGLING:
        said = f"smugglex gave the check confidence {sev['confidence']}" if sev["confidence"] else "smugglex gave the check no confidence word"
        return [said, "; it gives no severity, and Knight adds none."]
    if f["standards"].get("technique") == findings.DECEPTION:
        return [DECEPTION_SAID]
    how = ", ".join(word.replace("_", " ") for word in sev["shown_by"]) or "no way the record counts"
    return ["The cache scanner's checks showed it by: ", how, "; it gives no severity, and Knight adds none."]


def scan_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Section 4's lines for one verified request smuggling or cache poisoning finding: the origin, what the tool
    said of it, the weakness, its sources, each fresh scan the verdict rests on, the verdict, and what the tool cannot
    show. No line names a payload, a header or a count of the record."""
    loc, std, by = f["location"], f["standards"], f["found_by"]
    rep, ver = f["reproduce"], f["verification"]
    scans = rep[findings.SCAN_BLOCK]
    cites = [scan["chain_seq"] for scan in scans]
    sources = [s["chain_seq"] for s in f["sources"]]
    seen = chain.claim("finding", sources, [s.get("evidence_sha256") for s in f["sources"]])
    kind = findings.scan_kind(f) or ""
    lines: list[Line] = [
        _fact(seen, "Affected: ", _v(f["target"], "host"), ", at ", _v(loc["url"], "url"), ". The tool names the port and no path."),
        _fact(seen, *_scan_said(f)),
        _fact(seen, f"Weakness: CWE-{std['cwe']}."),
        _fact(seen, "Basis: ", _v(f["basis"], "name"), "; reported by lane ", _v(by["lane"], "name"), ", tool ", _v(by["tool"], "name"),
              ", profile ", _v(by.get("profile"), "name"), "."),
    ]
    if std.get("check") in SCAN_NAMES:
        lines.append(_text(SCAN_NAMES[std["check"]]))
    for s in f["sources"]:
        lines.append(_fact(chain.claim("call", [s["chain_seq"]], [s.get("record_sha256"), s.get("evidence_sha256")]),
                           "Source: run ", _v(s["run_id"], "id"), ", record ", _v(s["record"], "name"), ", evidence ", _v(s.get("evidence_sha256"), "hash"), "."))
    lines += _isolation(chain, [*sources, *cites])
    for k, scan in enumerate(scans, 1):
        # One line for each fresh scan, a claim on that entry's record and evidence alone, so lint rehashes every one.
        lines.append(_fact(chain.claim("call", [scan["chain_seq"]], [_record_sha(chain, scan["chain_seq"]), scan["evidence_sha256"]]),
                           f"Fresh scan {k} of {len(scans)}: run ", _v(scan["run_id"], "id"), f", entry {scan['chain_seq']}, evidence ",
                           _v(scan["evidence_sha256"], "hash"), ", asked at ",
                           _v(scan["resolved_address"], "address") if scan["resolved_address"] is not None else findings.scan_address(scan),
                           "; it shows the finding.", full_only=True))
    lines.append(_fact(chain.claim("finding", [ver["chain_seq"], *cites], [ver.get("evidence_sha256")]),
                       "Verified: result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"), f" at audit chain entry {ver['chain_seq']}, written ",
                       _v(ver["time"], "time"), f", judged on {_plural(len(cites), 'fresh scan', 'fresh scans')} by the tool that found it, at audit chain "
                       f"{'entry' if len(cites) == 1 else 'entries'} {', '.join(map(str, cites))}: ", _v(ver["reason"], "text"), "."))
    lines.append(_text(DECEPTION_LIMIT if std.get("technique") == findings.DECEPTION else SCAN_LIMITS[kind]))
    return lines


def _why_not_scanned(chain: _Chain, f: dict[str, Any], named: list[dict[str, Any]], renderer: str) -> tuple[list[Part], list[int]]:
    """Why a request smuggling or cache poisoning finding is still a candidate: its last verdict on fresh scans, or that
    none was made, and in both that only a person closes it."""
    verdicts = [e for e in named if e.get("kind") in findings.VERDICTS]
    if not verdicts:
        n = web_checks.scans(findings.scan_kind(f) or "")
        return [f"reported by the tool and not scanned again as of audit chain entry {chain.head['seq']}; knight verify looks again with "
                f"{_plural(n, 'fresh scan', 'fresh scans')}, each under a signed approval of its own; {SCAN_NEVER_GONE}."], []
    last = verdicts[-1]
    cited = _verdict_cites(last, renderer)
    if last["kind"] == "finding_replay_inconclusive":
        return [f"the verifier could not decide at audit chain entry {last['seq']}: ", _v((last.get("data") or {}).get("reason"), "text"),
                f"; {SCAN_NEVER_GONE}."], cited
    return [f"the verdict at audit chain entry {last['seq']} moved nothing, since another scan had reported the finding before it was written; "
            f"{SCAN_NEVER_GONE}."], cited


def web_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Section 4's lines for one verified web finding, between its heading and the tester's notes: where ZAP saw it, its
    weakness, sources, the replay calls that reproduced it and the verdicts (the web row of findings.LANES). An access
    finding prints through access_section4, a WebSocket Origin finding through upgrade_section4, a business
    logic finding through workflow_section4 and a race condition finding through race_section4."""
    kind = findings.judged_kind(f)
    if kind is findings.SWAP_KIND:
        return access_section4(chain, f, life, renderer)
    if kind is findings.UPGRADE_KIND:
        return upgrade_section4(chain, f, life, renderer)
    if kind is findings.WORKFLOW_KIND:
        return workflow_section4(chain, f, life, renderer)
    if kind is findings.RACE_KIND:
        return race_section4(chain, f, life, renderer)
    if findings.scan_kind(f) is not None:
        return scan_section4(chain, f, life, renderer)
    lines: list[Line] = []
    loc, std, sev, by = f["location"], f["standards"], f["severity"], f["found_by"]
    rep, ver = f["reproduce"], f["verification"]
    sources = [s["chain_seq"] for s in f["sources"]]
    evidence = [s.get("evidence_sha256") for s in f["sources"]]
    seen = chain.claim("finding", sources, evidence)
    where: list[Part] = ["Affected: ", _v(f["target"], "host"), ", ", _v(loc["method"], "name"), " ", _v(loc["url"], "url")]
    if loc.get("param"):
        where += [", parameter ", _v(loc["param"], "param")]
    lines.append(_fact(seen, *where, "."))
    by_callback = "callback" in rep
    if by_callback:
        # ZAP reported no alert for a blind probe, so the two words are Knight's own for the rule, and the line says so.
        lines.append(_fact(seen, "Risk ", _v(sev["risk"], "name"), ", confidence ", _v(sev["confidence"], "name"),
                           ", in Knight's own fixed words for a probe of this rule: ZAP reported no alert for it."))
    else:
        lines.append(_fact(seen, "ZAP risk ", _v(sev["risk"], "name"), ", confidence ", _v(sev["confidence"], "name"), ", as ZAP reported them."))
    weak: list[Part] = [f"Weakness: CWE-{std['cwe']}" if std.get("cwe") is not None else "Weakness: no CWE given"]
    owasp = std.get("owasp_top10_2021") or []
    weak.append(f"; OWASP Top 10 2021: {', '.join(owasp)}." if owasp else "; no OWASP Top 10 2021 category lists it.")
    lines.append(_fact(seen, *weak))
    lines += _excerpt(seen, f)
    lines.append(_fact(seen, "Basis: ", _v(f["basis"], "name"), "; reported by lane ", _v(by["lane"], "name"), ", tool ", _v(by["tool"], "name"),
                       ", profile ", _v(by.get("profile"), "name"), "."))
    for s in f["sources"]:
        lines.append(_fact(chain.claim("call", [s["chain_seq"]], [s.get("record_sha256"), s.get("evidence_sha256")]),
                           "Source: run ", _v(s["run_id"], "id"), ", record ", _v(s["record"], "name"), ", evidence ", _v(s.get("evidence_sha256"), "hash"), "."))
    if by_callback:
        return lines + _callback_lines(chain, f, sources, renderer)
    req = rep["request"]
    ran = _replay_entries(rep, renderer)
    cites = [seq for seq, _run, _evidence, _sends in ran]
    # A retest that found a fixed finding back keeps the first proof's block, the replays `cites` names, and was judged on
    # replays of its own, which its entry cites. No report in a renderer older than knight.report/8 holds one: until that
    # entry could be written with evidence of its own, none was.
    back = findings.came_back(f)
    stands = chain.by_seq[ver["chain_seq"]]["data"]
    judged = (stands.get("replay_entries") or [stands["replay_entry"]]) if back else cites
    replay = chain.claim("call", cites, [h for seq, _run, evidence, _sends in ran for h in (_record_sha(chain, seq), evidence)])
    if renderer not in BEFORE_THE_BASIS:
        lines += _isolation(chain, [*sources, *cites, *judged])
    lines.append(_fact(replay, "Reproduced by lane ", _v(rep["lane"], "name"), ", tool ", _v(rep["tool"], "name"), ", profile ", _v(rep["profile"], "name"),
                       ", run ", _v(rep["run_id"], "id"), ": ", _v(req["method"], "name"), " ", _v(req["url"], "url"), ", request SHA-256 ",
                       _v(req["request_sha256"], "hash"), ", evidence ", _v(rep.get("evidence_sha256"), "hash"), ".", full_only=True))
    if len(ran) > 1:
        # One line per replay call, each a claim on that entry's record and evidence alone, so lint rehashes every one.
        for k, (seq, run_id, evidence, sends) in enumerate(ran, 1):
            lines.append(_fact(chain.claim("call", [seq], [_record_sha(chain, seq), evidence]), f"Replay {k} of {len(ran)}: run ", _v(run_id, "id"),
                               f", entry {seq}, evidence ", _v(evidence, "hash"), f", sends {sends}.", full_only=True))
    if renderer not in NO_M3B_EVIDENCE and _exploit_class(f, tools.catalog()):
        lines += _request_lines(chain, f, ran)
    lines.append(_fact(replay, "Criteria the replies were judged by: ", _v(json.dumps(rep.get("criteria"), sort_keys=True), "text"), ".", full_only=True))
    lines.append(_fact(chain.claim("finding", [ver["chain_seq"], *judged], [ver.get("evidence_sha256")]),
                       "Verified: result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"), f" at audit chain entry {ver['chain_seq']}, written ",
                       _v(ver["time"], "time"), f", judged on {_entries_named(judged)}: ", _v(ver["reason"], "text"),
                       "." + (DOUBTFUL["verified"] if f["id"] in chain.older else "")))
    if renderer not in NO_M3B_EVIDENCE and any("control_sha256" in (_request_of(chain.by_seq, seq)[0]) for seq in judged):
        lines.append(_differential(chain, ver["chain_seq"], judged, _web_reads(chain, judged)))
    if back:
        lines.append(_text(CAME_BACK))
    for e in life.get(f["id"], []):
        d = e.get("data") or {}
        if e.get("kind") != "finding_replayed" or e["seq"] == ver["chain_seq"]:
            continue
        when = "earlier" if back and e["seq"] < ver["chain_seq"] else "again"
        again = d.get("replay_entries")
        if renderer != CITES_ONE_REPLAY and isinstance(again, list):
            lines.append(_fact(chain.claim("finding", [e["seq"], *again], [d.get("evidence_sha256")]),
                               f"Reproduced {when}: verdict at audit chain entry {e['seq']}, judged on {_entries_named(again)}, result ", _v(d.get("result"), "name"), "."))
            continue
        lines.append(_fact(chain.claim("finding", [e["seq"], d.get("replay_entry", e["seq"])], [d.get("evidence_sha256")]),
                           f"Reproduced {when}: verdict at audit chain entry {e['seq']}, judged on replay entry {d.get('replay_entry')}, result ",
                           _v(d.get("result"), "name"), "."))
    return lines


# The risk class the tool catalog gives exploit class work, whose findings print a Request line from knight.report/9 on.
EXPLOIT = "exploit"
# What a Request line says after a sent body's SHA-256, length and content type, which the call's change log object
# binds: where Knight keeps the body's bytes, a pointer that asserts nothing, since no entry binds the
# member, which may be deleted and is not in another Knight home. Neither the render nor lint opens it.
# Why a report is not built when a replay call's change log object records another method than the request its finding's
# verdict resends: the Request line prints the change's method, and one call holds one method.
METHOD_DISAGREES = ("the report is not rendered: the replay call at audit chain entry {seq} names a change log object of method {change}, "
                    "and its finding's verdict resends {verdict}, so the chain holds two methods for one call")
# The same for a change that names a body and no method: the verdict's method would stand in for one the
# chain does not record, beside a body it does.
METHOD_MISSING = ("the report is not rendered: the replay call at audit chain entry {seq} names a change log object with a body and no "
                  "method, so the chain does not say which method sent that body")
BODY_POINTER = "its bytes were handed to the call as the input member {member} under the Knight home, which this report does not read"


def _exploit_class(f: dict[str, Any], catalog: dict[str, Any]) -> bool:
    """True for a web finding whose source tool and profile the tool catalog gives the risk class `exploit`: ZAP's active
    scan and its API scan, whose replays resend an attack request."""
    by = f.get("found_by")
    found: dict[str, Any] = by if isinstance(by, dict) else {}
    return f.get("lane") == "web" and _risk_class(catalog, str(found.get("tool")), _profile(found)) == EXPLOIT


# The methods a replay sends with no change log object (changelog.change writes none for them). A replay of any other
# method whose start holds none ran before the change log, so its Request line says so in fixed words and
# claims no body; the build stops only where a change log object and the verdict disagree:
# another method (METHOD_DISAGREES) or another request SHA-256 than the call's `replay_of` binds.
UNLOGGED_METHODS = ("GET", "HEAD")
BEFORE_LOG_REQUEST = "this call ran before the change log: its body and method are not recorded"
REQUEST_DISAGREES = ("the report is not rendered: the replay call at audit chain entry {seq} names a change log object that binds another "
                     "request SHA-256 than the call's own")


def _request_of(by_seq: Mapping[int, dict[str, Any]], seq: Any) -> tuple[dict[str, Any], dict[str, Any], int | None]:
    """What a replay call's entry at `seq` binds of the request it sent: its `replay_of`, the change log object of the
    `call_started` entry its `start_entry` names (changelog.change), and that entry's seq; an empty object and None for
    what the chain does not hold. A call no change log object was written for, as every replay of GET or HEAD, gives
    an empty change."""
    data = (by_seq.get(seq) or {}).get("data") if type(seq) is int else None
    held: dict[str, Any] = data if isinstance(data, dict) else {}
    named = held.get("replay_of")
    start = held.get("start_entry")
    opened = by_seq.get(start) if type(start) is int else None
    change = (opened.get("data") or {}).get("change") if isinstance(opened, dict) and opened.get("kind") == audit.CALL_STARTED else None
    if not isinstance(change, dict):
        return (named if isinstance(named, dict) else {}), {}, None
    return (named if isinstance(named, dict) else {}), change, start


def _sent_body(change: Mapping[str, Any]) -> tuple[str, int] | None:
    """The SHA-256 and length of the body a change names, or None when it names none: a change of no body, an empty body
    or one whose hash or length is not of the shape changelog.change writes."""
    sha, size = change.get("body_sha256"), change.get("body_bytes")
    if isinstance(sha, str) and records.SHA256.fullmatch(sha) and type(size) is int and size > 0:
        return sha, size
    return None


def _request_lines(chain: _Chain, f: dict[str, Any], ran: list[tuple[int, Any, Any, Any]]) -> list[Line]:
    """From knight.report/9 on, the Request line of each replay call an exploit class finding's verdict rests on, in the
    order of `ran` (`_replay_entries`): a full tier line and the sanitized tier's form of it, on one claim of kind `call`
    that rests on the call entry, the `call_started` entry whose change it reads when there is one, and the call's
    record and evidence. The full tier names the method, the URL, the parameter, the request SHA-256 the call's
    `replay_of` binds and its control request's, and a body by the SHA-256, length and content type its change log
    object binds, with BODY_POINTER, which asserts nothing; the sanitized tier the path and each hash alone, which sanitize
    prints as handles. The URL, parameter and path are the verdict's request, the one every replay it rests on resends
    (findings._web_cited); for a finding that came back they are its first proof's, since a retest's sends get no such line;
    and the method the one the change log object records, which must be the request's or the
    build stops (METHOD_DISAGREES). No line prints a body byte. A race's copies are on its "Replay k of n" line, or, for a
    finding with one replay entry, which gets no such line, on this one."""
    req, loc = f["reproduce"]["request"], f["location"]
    out: list[Line] = []
    for k, (seq, _run, evidence, _sends) in enumerate(ran, 1):
        named, change, start = _request_of(chain.by_seq, seq)
        claim = chain.claim("call", [seq, *([start] if start is not None else [])], [_record_sha(chain, seq), evidence])
        # With one replay entry section 4 prints no "Replay k of n" line: the line names the call itself
        # and, for a race, the copies its change log object binds, which no other line of the section names.
        call = f"Request of replay {k} of {len(ran)}, the call at audit chain entry {seq}: " if len(ran) > 1 else \
            f"Request of the replay call at audit chain entry {seq}: "
        hashes: list[Part] = [", request SHA-256 ", _v(named.get("request_sha256"), "hash")]
        if isinstance(named.get("control_sha256"), str):
            hashes += [", control request SHA-256 ", _v(named["control_sha256"], "hash")]
        burst = change.get("burst")
        if len(ran) == 1 and type(burst) is int:
            hashes.append(f", {_plural(burst, 'copy', 'copies')} bound to send together")
        body = _sent_body(change)
        # The method the change log object records, the one the call was bound to send; a change that
        # records another than the verdict's request stops the build.
        if body is not None and change.get("method") is None:
            raise ReportError(METHOD_MISSING.format(seq=seq))
        method = change.get("method") if change.get("method") is not None else req["method"]
        if method != req["method"]:
            raise ReportError(METHOD_DISAGREES.format(seq=seq, change=method, verdict=req["method"]))
        if change and change.get("request_sha256") != named.get("request_sha256"):
            raise ReportError(REQUEST_DISAGREES.format(seq=seq))
        unlogged = not change and req["method"] not in UNLOGGED_METHODS
        full: list[Part] = [call, _v(method, "name"), " ", _v(req["url"], "url")]
        if req.get("param"):
            full += [", parameter ", _v(req["param"], "param")]
        full += hashes
        if unlogged:
            full.append(f"; {BEFORE_LOG_REQUEST}.")
        elif body is None:
            full.append(", with no body.")
        else:
            sha, size = body
            pointer = BODY_POINTER.split("{member}")
            full += [", body SHA-256 ", _v(sha, "hash"), f", {size} bytes of ", _v(change.get("content_type"), "name"), "; ", pointer[0],
                     _v(f"inputs/{sha}", "name"), pointer[1], "."]
        bodied: list[Part] = [", body SHA-256 ", _v(body[0], "hash")] if body else []
        shown: list[Part] = [call, "path ", _v(loc["path"], "path"), *hashes, *bodied, f"; {BEFORE_LOG_REQUEST}." if unlogged else "."]
        out += [_fact(claim, *full, full_only=True), _fact(claim, *shown, sanitized_only=True)]
    return out


# What a Differential line says, in both tiers, of a verdict whose record reads and hashes clean but is not in a form this
# renderer reads: an older record's shape, or a field the line wants that is not there. Never a blank.
DIFFERENTIAL_UNREAD = "Differential: the reads behind this verdict cannot be shown: its record is not in a form this renderer reads."
# Knight's fixed words for who made each read of a two-account read's round (verify/access.WHO) and of a WebSocket
# Origin check's round (verify/upgrade.WHO), in the judge's order.
SWAP_READERS = {"owner": "owner", "actor": "the other account", "none": "no session"}
UPGRADE_READERS = {"own": "own Origin", "foreign_plain": "foreign Origin", "foreign_fetch": "foreign Origin with Fetch Metadata",
                   "none": "no session"}


def _status_said(read: Any) -> str | None:
    """A read's status as a Differential line says it: the number, "no status" for a read that recorded none (an error),
    or None for a read with no status key or one of another type, which is out of form."""
    if not isinstance(read, Mapping) or "status" not in read:
        return None
    status = read["status"]
    if status is None:
        return "no status"
    return str(status) if type(status) is int else None


def _said_in_order(words: list[str]) -> str:
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + f" and {words[-1]}"


def _web_reads(chain: _Chain, cites: list[int]) -> list[str] | None:
    """What the replies of the replay calls `cites` got, a web verdict whose call sent a control send: the control's
    status, its body's length and whether it arrived whole, then each payload send's status in order and how many held a
    marker the criteria read, a count and never a marker. None for replies out of form."""
    replies: list[Any] = []
    for seq in cites:
        held = chain.bodies.get(seq)
        responses = held.get("responses") if isinstance(held, Mapping) else None
        if not isinstance(responses, list):
            return None
        replies += responses
    if not all(isinstance(r, Mapping) for r in replies):
        return None
    payload = [r for r in replies if not r.get("control")]
    controls = [r for r in replies if r.get("control")]
    statuses = [_status_said(r) for r in payload]
    if len(controls) != 1 or not payload or None in statuses or not all(isinstance(r.get("markers"), list) for r in payload):
        return None
    control = controls[0]
    said, size, cut = _status_said(control), control.get("body_bytes"), control.get("body_truncated")
    if said is None or type(size) is not int or type(cut) is not bool:
        return None
    whole = "arrived whole" if control.get("error") is None and not cut else "did not arrive whole"
    marked = sum(1 for r in payload if r["markers"])
    return [f"Differential: the control send without the attack value got {'' if said == 'no status' else 'status '}{said}, "
            f"{_plural(size, 'byte', 'bytes')}, and {whole}; the payload sends got {_said_in_order([str(s) for s in statuses])}, "
            f"and {marked} of the {len(payload)} held a marker the criteria read."]


def _rounds_said(rounds: Any, readers: Mapping[str, str]) -> list[str] | None:
    """Each round's statuses in the judge's order of readers, or None for rounds out of form."""
    if not isinstance(rounds, list) or not rounds or not all(isinstance(r, Mapping) for r in rounds):
        return None
    out = []
    for n, r in enumerate(rounds, 1):
        said = [_status_said(r.get(who)) for who in readers]
        if None in said:
            return None
        out.append(f"round {n}: " + ", ".join(f"{word} {s}" for word, s in zip(readers.values(), said, strict=True)))
    return out


def _one_row(bodies: Mapping[int, Any], seq: int, field: str) -> Mapping[str, Any] | None:
    held = bodies.get(seq)
    rows = held.get(field) if isinstance(held, Mapping) else None
    return rows[0] if isinstance(rows, list) and rows and isinstance(rows[0], Mapping) else None


def _access_reads(chain: _Chain, f: dict[str, Any], source: int, seeded: bool) -> list[str] | None:
    """What the two-account read at `source` got in each round of finding `f`'s object, owner, the other account and no
    session; a seeded read's write status first. None for a record out of form."""
    row = _one_row({source: findings.access_view(chain.bodies.get(source), f)}, source, findings.SWAP_KIND.field)
    rounds = _rounds_said(row.get("rounds"), SWAP_READERS) if row is not None else None
    if rounds is None or row is None:
        return None
    if not seeded:
        return [f"Differential: {'; '.join(rounds)}."]
    written = _status_said({"status": row.get("seed_status")}) if "seed_status" in row else None
    if written is None:
        return None
    return [f"Differential: the seed write got {'' if written == 'no status' else 'status '}{written}; {'; '.join(rounds)}."]


def _upgrade_reads(chain: _Chain, source: int) -> list[str] | None:
    """What the WebSocket Origin check at `source` got in each round, its four handshakes' statuses in
    verify/upgrade.WHO's order; never a head, an accept value or a cookie word. None for a record out of form."""
    row = _one_row(chain.bodies, source, findings.UPGRADE_KIND.field)
    rounds = _rounds_said(row.get("rounds"), UPGRADE_READERS) if row is not None else None
    return None if rounds is None else [f"Differential: {'; '.join(rounds)}."]


def _differential(chain: _Chain, verdict: int, calls: list[int], said: list[str] | None) -> Line:
    """From knight.report/9 on, the Differential line of a verified finding whose judge compares reads, in both tiers: what
    the reads of the record its verdict names got (`said`), or DIFFERENTIAL_UNREAD for a record out of form. Its claim,
    of kind VERDICT_CLAIM, rests on the verdict entry and on each call whose record it read, which the Verified line's
    own list names (`calls`), so the two lines name one call and lint hashes that record again whatever the line says.
    It prints statuses and counts alone: no header, body hash, marker, canary, cookie word, accept value or account."""
    claim = chain.claim(VERDICT_CLAIM, [verdict, *calls], [_record_sha(chain, seq) for seq in calls])
    return _fact(claim, *(said if said is not None else [DIFFERENTIAL_UNREAD]))


# What every finding a callback confirmed says of its proof, in both tiers (decision 0023): what a callback
# shows and what it does not.
CALLBACK_LIMIT = ("A callback shows that a request carrying the token this scan sent reached Knight's callback listener after the scan began. The "
                  "listener records no sender and no time, so it does not show which host sent the request.")
# Section 6's counts of the blind probes no callback confirmed, which no section lists. A probe is
# counted under the one line whose words are true of it: that the listener recorded no callback is
# said only of a probe a read of the listener judged, never of one no read has. For each state: the words its
# count is printed under, and what is said of every probe in it. Silence alone is no answer.
PROBE_LINES = {
    "dropped": ("Blind probes a read of Knight's callback listener dropped",
                "Each is a request an out-of-band scan sent. A read of the listener's log by knight verify found no interaction carrying the request's "
                "token after the scan began, while one carried a token the same scan sent at another place, so the target could reach the listener. A "
                "callback that came after that read is not counted. So it is not a finding, and none is listed in this report."),
    "silent_drop": ("Blind probes dropped by a rule Knight no longer uses, which took silence for an answer",
                    "Each is a request an out-of-band scan sent. A read of the listener's log by knight verify found no interaction carrying the request's "
                    "token after the scan began. The rule that dropped it did not ask whether the target could reach the listener, so the weakness is not shown to "
                    "be absent. The next knight verify judges each again, and none is listed in this report."),
    "silent": ("Blind probes a read of Knight's callback listener left open",
               "Each is a request an out-of-band scan sent. A read of the listener's log by knight verify found no interaction carrying the request's token "
               "after the scan began, and nothing shows that the target could reach the listener: no token of that scan came back, or only one that a call "
               "of Knight's own could have sent. The weakness is not shown to be there or to be absent, and none is listed in this report."),
    "rejected": ("Blind probes the tester rejected before any callback confirmed them",
                 "Each is a request an out-of-band scan sent that the tester rejected, not a finding, and none is listed in this report."),
    "pending": ("Blind probes not yet judged, or left inconclusive",
                "Each is a request an out-of-band scan sent that no callback has confirmed, and none stands dropped: "
                "knight verify has not judged it, or could not judge it. Whether its callback arrived is not known, and none is listed in this report."),
}
# The lines the renderers of NO_DISGUISE print, byte for byte, and the line of theirs that counts each state they do not tell apart.
PROBE_LINES_TO_11 = {
    "dropped": ("Blind probes a read of Knight's callback listener dropped",
                "Each is a request an out-of-band scan sent. A read of the listener's log by knight verify found no interaction carrying the request's "
                "token after the scan began, so it is not a finding, and none is listed in this report."),
    "rejected": PROBE_LINES["rejected"],
    "pending": ("Blind probes not yet judged, or left inconclusive",
                "Each is a request an out-of-band scan sent that no callback has confirmed and no read of Knight's callback listener has dropped: "
                "knight verify has not judged it, or could not judge it. Whether its callback arrived is not known, and none is listed in this report."),
}
PROBE_STATES_TO_11 = {"silent_drop": "dropped", "silent": "pending"}


def _unconfirmed_probe(f: dict[str, Any]) -> bool:
    """Whether `f` is a blind probe no callback confirmed: a web finding of a rule only a callback confirms
    (verify/web.py callback_confirmable) whose reproduce block names no interaction. Such a probe is a request a scan
    sent, whatever its status: a candidate no verdict moved, one a verdict dropped, or one the tester rejected before
    any callback. A probe a callback confirmed names its interaction, and is a finding like any other, in section 4, or
    in section 6 when the tester rejected it afterwards."""
    if f.get("lane") != "web":
        return False
    try:
        if verify_web.callback_confirmable(f) is not None:
            return False
    except VerifyError as exc:
        raise ReportError(f"the verifier's criteria table cannot be read: {exc}") from exc
    block = (f.get("reproduce") or {}).get("callback")
    return not (isinstance(block, dict) and block.get("interaction_index") is not None)


def _left_open(f: dict[str, Any], life: list[dict[str, Any]]) -> int | None:
    """The chain entry of the verdict that left blind candidate `f` open after a read of the listener's log heard nothing that shows
    the way was open: the newest verdict in `life`, and on the newest scan that reported it. None for any other candidate."""
    judged = [e for e in life if e.get("kind") in findings.VERDICTS and isinstance(e["data"].get("callback"), dict)]
    if not judged or judged[-1]["data"].get("reason") not in (verify_web.CALLBACK_SILENT, verify_web.CALLBACK_KNIGHTS_OWN):
        return None
    newest = max(s["chain_seq"] for s in f["sources"])
    return int(judged[-1]["seq"]) if judged[-1]["data"]["callback"].get("source_entry") == newest else None


def _probe_state(f: dict[str, Any], life: list[dict[str, Any]]) -> str:
    """What is known of a blind probe no callback confirmed (_unconfirmed_probe), as a key of PROBE_LINES. `life` is the
    entries of the chain that name it, in chain order.

    `dropped`: a read of Knight's listener judged it and found no callback for it beside one the same scan drew, a true
    negative (verify/web.py, judge_callback). `silent_drop`: dropped by the older rule, on silence alone.
    `rejected`: the tester rejected it before any callback. `silent`: still a candidate that a read left open (_left_open). `pending`: any other candidate: knight
    verify has not judged it, or could not (the listener not up, started again or unreadable, or no snapshot). A probe in any other
    state has no line whose words are true of it, and the report is not rendered."""
    ver = f.get("verification") or {}
    status, result = f.get("status"), ver.get("result")
    if status == "candidate":
        return "pending" if _left_open(f, life) is None else "silent"
    if status == "dropped" and result == "not_reproduced":
        return "dropped" if str(ver.get("reason")).endswith(verify_web.CALLBACK_SIBLING) else "silent_drop"
    if status == "dropped" and result == "rejected":
        return "rejected"
    raise ReportError(f"the report is not rendered: blind probe {f.get('id')} holds status {status!r} with result {result!r} and names no callback, "
                      "a state section 6 has no words for")


def _callback_lines(chain: _Chain, f: dict[str, Any], sources: list[int], renderer: str) -> list[Line]:
    """Section 4's lines for a verified web finding a callback confirmed, in place of the replay lines: the read of
    Knight's callback listener the verdict rests on, a claim on that read's entry and the sealed log it names, the
    verdict, and what a callback shows and does not."""
    rep, ver = f["reproduce"], f["verification"]
    block = rep["callback"]
    read, scan = block["read_entry"], block["source_entry"]
    lines: list[Line] = []
    if renderer not in BEFORE_THE_BASIS:
        lines += _isolation(chain, sources)
    lines.append(_fact(chain.claim("finding" if renderer in NO_M3B_EVIDENCE else CALLBACK_CLAIM, [read], [rep.get("evidence_sha256")]),
                       "Confirmed by a callback: run ", _v(rep["run_id"], "id"), f" read Knight's callback listener at audit chain entry {read}, and interaction "
                       f"{block['interaction_index']} of its log carries a token the scan at audit chain entry {scan} recorded it sent. The listener gives "
                       "SHA-256 ", _v(block["interaction_sha256"], "hash"), " for that request's bytes: its own figure, for bytes Knight does not keep. "
                       "The listener's whole log, which Knight does keep, is evidence ", _v(rep.get("evidence_sha256"), "hash"), ".", full_only=True))
    lines.append(_fact(chain.claim("finding", [ver["chain_seq"], read, scan], [ver.get("evidence_sha256")]),
                       "Verified: result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"), f" at audit chain entry {ver['chain_seq']}, written ",
                       _v(ver["time"], "time"), f", judged on the read of the listener at audit chain entry {read}: ", _v(ver["reason"], "text"), "."))
    lines.append(_text(CALLBACK_LIMIT))
    return lines


# What every access finding says of its proof, in both tiers: what the swap call's rounds show and what
# they do not.
SWAP_LIMIT = ("The two-account read signs in as both test accounts and reads one object three times as the owner, as the other "
              "account and with no session, all in one call; it reads only, and shows what those two lab accounts could read, "
              "not what every account can.")
# The same for a verdict that rests on a list call. No chain from before that profile holds one.
LIST_LIMIT = ("The two-account read of a list signs in once as each test account and reads each object it names three times as "
              "the owner, as the other account and with no session, all in one call; it reads only, and shows what those two "
              "accounts could read, not what every account can.")
# The same for an access finding whose verdict rests on a seeded read: that call wrote into
# the client's object, so the report says so and never that it read only.
SEED_LIMIT = ("The seeded read signs in as both test accounts, writes a random canary into one member of the object with "
              "one PATCH through the owner's session, which Knight does not undo, and then reads the object three times as "
              "the owner, as the other account and with no session, all in one call; it shows what those two lab accounts "
              "could read, not what every account can.")


def access_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Section 4's lines for one verified access finding: where the swap call read, the two accounts in the
    full tier alone, the weakness, the sources, the swap call whose own record the verdict was judged on, the verdict,
    and what the read shows. No line names a marker, a body, a session or a user name."""
    loc, std, by = f["location"], f["standards"], f["found_by"]
    rep, ver = f["reproduce"], f["verification"]
    sources = [s["chain_seq"] for s in f["sources"]]
    seen = chain.claim("finding", sources, [s.get("evidence_sha256") for s in f["sources"]])
    source = rep["swap"]["source_entry"]
    judged = (chain.by_seq.get(source) or {}).get("data") or {}
    row = (judged.get("tool"), judged.get("profile"))
    seeded, listed = row == findings.SEED_SOURCE, row == findings.LIST_SOURCE
    kind = "seed" if seeded else "list" if listed else "swap"
    lines: list[Line] = [
        _fact(seen, "Affected: ", _v(f["target"], "host"), ", ", _v(loc["method"], "name"), " ", _v(loc["url"], "url"), "."),
        _fact(seen, "Accounts: account ", _v(std["account"], "param"), " read what account ", _v(std["owner_account"], "param"), " owns.", full_only=True),
        _fact(seen, f"Weakness: CWE-{std['cwe']}; OWASP Top 10 2021: {', '.join(std['owasp_top10_2021'])}; "
                    f"OWASP API Security Top 10 2023: {', '.join(std['owasp_api_2023'])}."),
        _fact(seen, "Basis: ", _v(f["basis"], "name"), "; reported by lane ", _v(by["lane"], "name"), ", tool ", _v(by["tool"], "name"),
              ", profile ", _v(by.get("profile"), "name"), "."),
    ]
    for s in f["sources"]:
        lines.append(_fact(chain.claim("call", [s["chain_seq"]], [s.get("record_sha256"), s.get("evidence_sha256")]),
                           "Source: run ", _v(s["run_id"], "id"), ", record ", _v(s["record"], "name"), ", evidence ", _v(s.get("evidence_sha256"), "hash"), "."))
    if renderer not in BEFORE_THE_BASIS:
        lines += _isolation(chain, sources)
    lines.append(_fact(chain.claim("finding", [ver["chain_seq"], source], [ver.get("evidence_sha256")]),
                       "Verified: result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"), f" at audit chain entry {ver['chain_seq']}, written ",
                       _v(ver["time"], "time"), f", judged on the {kind} call's own record at audit chain entry {source}, "
                       "with no request sent again: ", _v(ver["reason"], "text"), "."))
    if renderer not in NO_M3B_EVIDENCE:
        lines.append(_differential(chain, ver["chain_seq"], [source], _access_reads(chain, f, source, seeded)))
    if not seeded:
        lines += _unplanted(chain, f, ver["chain_seq"], kind)
    lines.append(_text(SEED_LIMIT if seeded else LIST_LIMIT if listed else SWAP_LIMIT))
    return lines


def _unplanted(chain: _Chain, f: dict[str, Any], verdict: int, kind: str) -> list[Line]:
    """One line for each seed call among the sources of access finding `f`, which stands verified on a swap or list call (`kind`) at entry
    `verdict`: each such call planted no canary. One before the verdict that planted would make the verdict stale (the
    reader holds it to the newest seed call that planted, findings.access_source), and one after it that planted would
    return the finding to a candidate (findings._seed_reopens), so none decided anything and the verdict rests on the
    target's marker all the same. A seeded read before the verdict and one after it each get words for their place."""
    out = []
    for s in f["sources"]:
        data = (chain.by_seq.get(s["chain_seq"]) or {}).get("data") or {}
        if (data.get("tool"), data.get("profile")) != findings.SEED_SOURCE:
            continue
        claim = chain.claim("call", [s["chain_seq"]], [s.get("record_sha256"), s.get("evidence_sha256")])
        if s["chain_seq"] < verdict:
            out.append(_fact(claim, f"The seeded read at audit chain entry {s['chain_seq']} planted no canary, so it decided nothing, and "
                                    f"this verdict rests on the {kind} call's marker, a word the target serves."))
        else:
            out.append(_fact(claim, f"A seeded read after this verdict, at audit chain entry {s['chain_seq']}, planted no canary, so the "
                                    f"verdict still rests on the {kind} call's marker."))
    return out


# What every WebSocket Origin finding says of its proof, in both tiers: what the upgrade call's rounds show
# and what they do not.
UPGRADE_LIMIT = ("The WebSocket Origin check signs in as one test account and asks one endpoint for a socket three times, "
                 "each round with four handshakes: with the target's own Origin, from a foreign Origin with and without the "
                 "Fetch Metadata a browser sends, and with no session, all in one call. It sends no frame, and shows that a "
                 "page on one foreign Origin could open a socket as that lab account, not what the socket would let it read "
                 "or do.")


def _judged_reason(f: dict[str, Any], result: Any, reason: Any) -> Part:
    """A verdict's reason as a report part: for a WebSocket Origin or a business logic finding whose reason is one of its
    judge's own fixed sentences for that result, Knight's words as a plain part, which the sanitized tier prints whole; any other
    reason a value of kind text, as before."""
    judge: dict[str, Mapping[str, Iterable[str]]] = {findings.UPGRADE_TYPE: verify_upgrade.REASONS, findings.WORKFLOW_TYPE: verify_workflow.REASONS}
    kind = findings.judged_kind(f)
    if kind is not None and isinstance(result, str) and isinstance(reason, str) and reason in judge.get(kind.type, {}).get(result, ()):
        return reason
    return _v(reason, "text")


def _typed(reason: Any, renderer: str) -> Value:
    """The reason a person typed for a finding's rejection, for its confirmation or for a halt: whole in the full tier, and from knight.report/11 on
    fixed words in the sanitized tier, since it is in the chain and nobody can reword it."""
    return _v(reason, "text" if renderer in NO_WITHHELD else REASON)


def upgrade_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Section 4's lines for one verified WebSocket Origin finding: where the upgrade call asked, the account
    in the full tier alone, the weakness, the sources, the upgrade call whose own record the verdict was judged on, the
    verdict, and what the rounds show. No line names a head, a cookie word, a nonce or a session."""
    loc, std, by = f["location"], f["standards"], f["found_by"]
    rep, ver = f["reproduce"], f["verification"]
    sources = [s["chain_seq"] for s in f["sources"]]
    seen = chain.claim("finding", sources, [s.get("evidence_sha256") for s in f["sources"]])
    source = rep["upgrade"]["source_entry"]
    lines: list[Line] = [
        _fact(seen, "Affected: ", _v(f["target"], "host"), ", ", _v(loc["method"], "name"), " ", _v(loc["url"], "url"), "."),
        _fact(seen, "Account: account ", _v(std["account"], "name"), " signed in, and the handshake was asked from a foreign Origin.",
              full_only=True),
        _fact(seen, f"Weakness: CWE-{std['cwe']}."),
        _fact(seen, "Basis: ", _v(f["basis"], "name"), "; reported by lane ", _v(by["lane"], "name"), ", tool ", _v(by["tool"], "name"),
              ", profile ", _v(by.get("profile"), "name"), "."),
    ]
    for s in f["sources"]:
        lines.append(_fact(chain.claim("call", [s["chain_seq"]], [s.get("record_sha256"), s.get("evidence_sha256")]),
                           "Source: run ", _v(s["run_id"], "id"), ", record ", _v(s["record"], "name"), ", evidence ", _v(s.get("evidence_sha256"), "hash"), "."))
    if renderer not in BEFORE_THE_BASIS:
        lines += _isolation(chain, sources)
    lines.append(_fact(chain.claim("finding", [ver["chain_seq"], source], [ver.get("evidence_sha256")]),
                       "Verified: result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"), f" at audit chain entry {ver['chain_seq']}, written ",
                       _v(ver["time"], "time"), f", judged on the upgrade call's own record at audit chain entry {source}, with no request sent again: ",
                       _judged_reason(f, ver["result"], ver["reason"]), "."))
    if renderer not in NO_M3B_EVIDENCE:
        lines.append(_differential(chain, ver["chain_seq"], [source], _upgrade_reads(chain, source)))
    lines.append(_text(UPGRADE_LIMIT))
    return lines


# What every business logic finding says of its proof, in both tiers.
WORKFLOW_LIMIT = ("The workflow variant signs in as one test account and runs one list of steps a person wrote twice in one call: "
                  "in full, and then with one step left out of the second run. It compares how the two runs end and nothing between, and "
                  "shows that the target took the flow's final request in a run that did not do that step. The first run had done "
                  "it as the same account, so a target that keeps the step on the account, or still shows the first run's order, "
                  "reads the same. Both runs changed the target: what they left there, such as two orders, is to be cleaned up, and so are "
                  "the two sessions of the account they left open, since neither run signs out.")


def workflow_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Section 4's lines for one business logic finding a person confirmed: where the flow
    starts, the number of the step left out, the account in the full tier alone, the weakness, the sources, the person's
    yes with their reason and the variant call whose two runs they were shown, and what those runs show. No line names a step's text, a fill value, the marker,
    the step list's hash or a session."""
    loc, std, by = f["location"], f["standards"], f["found_by"]
    rep, ver = f["reproduce"], f["verification"]
    sources = [s["chain_seq"] for s in f["sources"]]
    seen = chain.claim("finding", sources, [s.get("evidence_sha256") for s in f["sources"]])
    source = rep["variant"]["source_entry"]
    lines: list[Line] = [
        _fact(seen, "Affected: ", _v(f["target"], "host"), ", a flow that starts at ", _v(loc["method"], "name"), " ", _v(loc["url"], "url"),
              f", with step {std['skip']} of its signed step list left out of the second run."),
        _fact(seen, "Account: account ", _v(std["account"], "name"), " signed in for both runs.", full_only=True),
        _fact(seen, f"Weakness: CWE-{std['cwe']}; OWASP Top 10 2021: {', '.join(std['owasp_top10_2021'])}."),
        _fact(seen, "Basis: ", _v(f["basis"], "name"), "; reported by lane ", _v(by["lane"], "name"), ", tool ", _v(by["tool"], "name"),
              ", profile ", _v(by.get("profile"), "name"), "."),
    ]
    for s in f["sources"]:
        lines.append(_fact(chain.claim("call", [s["chain_seq"]], [s.get("record_sha256"), s.get("evidence_sha256")]),
                           "Source: run ", _v(s["run_id"], "id"), ", record ", _v(s["record"], "name"), ", evidence ", _v(s.get("evidence_sha256"), "hash"), "."))
    if renderer not in BEFORE_THE_BASIS:
        lines += _isolation(chain, sources)
    lines.append(_fact(chain.claim("finding", [ver["chain_seq"], source], [ver.get("evidence_sha256")]),
                       f"Confirmed by the tester of record, not by a verdict: a signed entry, audit chain entry {ver['chain_seq']}, written ",
                       _v(ver["time"], "time"), f", after they were shown both runs of the variant call at audit chain entry {source}. Their reason: ",
                       _typed(ver["reason"], renderer), "."))
    other = findings.otherwise_words(std["skip"], chain.by_seq[ver["chain_seq"]]["data"]["went_otherwise"])
    if other is not None:
        lines.append(_fact(chain.claim("finding", [ver["chain_seq"], source], [ver.get("evidence_sha256")]), other))
    lines.append(_text(WORKFLOW_LIMIT))
    return lines


# What every verified race condition finding says of its proof, in both tiers: what a won burst proves
# and what it does not.
RACE_LIMIT = ("A race call sends one recorded request several times at the same moment and counts the copies that took a use, "
              "against the number of uses the signed call says the action allows. A won burst shows that this action on this "
              "target gave more uses than that. It does not show what a person could gain by it, nor whether the same requests "
              "sent one after another would also be let through. The number allowed is the operator's word, and each copy's reply and "
              "any count of uses are the target's own. The scan's finding the request came from is another weakness, and this verdict "
              "says nothing of it.")
# What section 6 says beside a dropped one: a burst can only show a race it wins.
RACE_NOT_SHOWN = ("A race that was not shown is not a race ruled out: a burst can only show one it wins, and another burst, with more "
                  "copies or at another moment, may win it.")


def _race_reads(chain: _Chain, source: int) -> list[str] | None:
    """What the copies of the burst at `source` got, each status in order, and the action's own count of its uses before and
    after when the burst read it. None for a record out of form."""
    held = chain.bodies.get(source)
    replies = held.get("responses") if isinstance(held, Mapping) else None
    if not isinstance(replies, list) or not replies or not all(isinstance(r, Mapping) for r in replies):
        return None
    statuses = [_status_said(r) for r in replies]
    if None in statuses:
        return None
    said = f"Differential: the {len(replies)} copies got {_said_in_order([str(s) for s in statuses])}"
    counts = [replies[0].get(key) for key in ("uses_before", "uses_after")]
    if all(type(n) is int for n in counts):
        said += f"; the action's own count of its uses went from {counts[0]} to {counts[1]}"
    return [said + "."]


def race_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Section 4's lines for one verified race condition finding: the request it raced, the uses its
    calls allowed, the scan's finding the request came from, the weakness, each burst, the won burst the verdict rests on
    with every burst it counted, what its copies got, and what a won burst proves and does not. No line prints a body."""
    loc, std, by = f["location"], f["standards"], f["found_by"]
    rep, ver = f["reproduce"], f["verification"]
    sources = [s["chain_seq"] for s in f["sources"]]
    seen = chain.claim("finding", sources, [s.get("evidence_sha256") for s in f["sources"]])
    source, bursts = rep["race"]["source_entry"], rep["race"]["bursts"]
    lines: list[Line] = [
        _fact(seen, "Affected: ", _v(f["target"], "host"), ", ", _v(loc["method"], "name"), " ", _v(loc["url"], "url"), "."),
        _fact(seen, "Raced: the request of finding ", _v(std["scan_finding"], "id"), f", and the signed call allows the action {verify_web._uses(std['limit'])}."),
        _fact(seen, f"Weakness: CWE-{std['cwe']}."),
        _fact(seen, "Basis: ", _v(f["basis"], "name"), "; reported by lane ", _v(by["lane"], "name"), ", tool ", _v(by["tool"], "name"),
              ", profile ", _v(by.get("profile"), "name"), "."),
    ]
    for s in f["sources"]:
        lines.append(_fact(chain.claim("call", [s["chain_seq"]], [s.get("record_sha256"), s.get("evidence_sha256")]),
                           "Source: run ", _v(s["run_id"], "id"), ", record ", _v(s["record"], "name"), ", evidence ", _v(s.get("evidence_sha256"), "hash"), "."))
    lines += _isolation(chain, sources)
    counted = f"entry {bursts[0]}" if len(bursts) == 1 else f"entries {_said_in_order([str(n) for n in bursts])}"
    lines.append(_fact(chain.claim("finding", [ver["chain_seq"], *bursts], [ver.get("evidence_sha256")]),
                       "Verified: result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"), f" at audit chain entry {ver['chain_seq']}, written ",
                       _v(ver["time"], "time"), f", judged on the race call's own record at audit chain entry {source}, with no request sent again; "
                       f"finished bursts counted, at audit chain {counted}: ", _judged_reason(f, ver["result"], ver["reason"]), "."))
    lines.append(_differential(chain, ver["chain_seq"], [source], _race_reads(chain, source)))
    lines.append(_text(RACE_LIMIT))
    return lines


def _excerpt(claim: Claim, f: dict[str, Any]) -> list[Line]:
    """The scanner's evidence excerpt and attack for a finding, full tier only: the target wrote them."""
    out = []
    if f.get("evidence_excerpt"):
        out.append(_fact(claim, "Evidence excerpt the scanner kept: ", _v(f["evidence_excerpt"], "excerpt"), ".", full_only=True))
    if f.get("attack"):
        out.append(_fact(claim, "Attack the scanner sent: ", _v(f["attack"], "excerpt"), ".", full_only=True))
    return out


def _isolation(chain: _Chain, seqs: list[int]) -> list[Line]:
    """The isolation basis the call entries `seqs` record, in both tiers: one line per basis on a claim that rests on the
    calls recording it, then `STAND_IN` when one of them is CI's stand-in. A call recording none (every lanes call) adds
    nothing."""
    held: dict[str, list[int]] = {}
    for seq in sorted(set(seqs)):
        basis = (chain.by_seq.get(seq, {}).get("data") or {}).get("isolation_basis")
        if isinstance(basis, str) and basis:
            held.setdefault(basis, []).append(seq)
    out: list[Line] = [_fact(chain.claim("call", at, [_record_sha(chain, seq) for seq in at]),
                 f"Isolation basis recorded by the call at audit chain entry {at[0]}: " if len(at) == 1 else
                 f"Isolation basis recorded by the calls at audit chain entries {', '.join(str(s) for s in at[:-1])} and {at[-1]}: ",
                 _v(basis, "name"), ".") for basis, at in sorted(held.items())]
    if run.CI_STAND_IN in held:
        out.append(_text(STAND_IN))
    return out


# Section 5 as every renderer in NO_JOUST writes it, and as knight.report/4 writes it for a chain that holds no verdict
# entry and no pull entry.
NO_DETECTION = "Detection scoring comes in milestone M4; this report holds no detection results."
# The same from knight.report/14 on: the Joust is built, so a report with no pull says what was not done.
NO_PULL_14 = "No alert was pulled in this engagement, so no detection was scored."
# Section 5's first line under knight.report/4 for a chain that holds pull entries and no verdict entry: each pull judged
# nothing, as when no alert came from a source address the engagement's calls used, or no step lay where the file spoke.
PULLS_ONLY = ("The Joust read Falco alerts Knight read from a file and wrote no verdict. Each pull entry names that file by its SHA-256, "
              "which the evidence index gives. This report holds no text an alert carried.")
# A MITRE ATT&CK technique id as section 5 prints one: T and four digits, or a sub-technique id with a dot and three
# more. scripts/check_repo.py ATTACK_ID is where the tree defines the pattern, and it holds every shipped profile to it;
# a script is not a module the report can import, so this is a second spelling, which tests/test_report_joust.py holds
# equal to that one.
ATTACK_ID = re.compile(r"T[0-9]{4}(\.[0-9]{3})?")
# The reasons `joust.not_judged` gives a step the Joust judges that no verdict entry names: no pull has judged it yet,
# or the newest pull that spans it named no source address the chain's calls used, so it judged nothing.
UNNAMED = (joust.NO_PULL, joust.NO_KNOWN_SOURCE)
# A verdict entry as section 5 reads it: its data, the step it judged as the chain gives that step (`joust.steps`), the
# data of the step's call entry, and the SHA-256 of its pull's file.
Verdict = tuple[dict[str, Any], dict[str, Any], dict[str, Any], str]


def _written(data: dict[str, Any]) -> bool:
    """Whether a verdict entry's data has the shape `joust.write` gives one. `joust._data` is the one definition of that
    shape and joust.py gives the check no public name, so it is called here and no rule is copied: the status, the
    fidelity and the priorities are in joust.py's closed sets, and the status, the highest priority, the match count and
    the threshold agree."""
    try:
        joust._data(data)
    except joust.JoustError:
        return False
    return True


def _verdict(chain: _Chain, entry: dict[str, Any], steps: dict[int, dict[str, Any]]) -> Verdict:
    """One verdict entry read for section 5, against `steps`, the chain's judged steps by call entry (`joust.steps`).

    An entry `joust.write` would not write stops the build, in fixed words that name the entry and none of its values:
    one whose shape `joust._data` refuses (`_written`); one that names no judged step of this chain; one whose copy of
    a step field (joust.STEP_FIELDS: the run id, the target, the addresses and the ATT&CK ids among them) differs from
    what the chain gives the step, compared as JSON so true is not 1, as `joust.write` compares them under the chain's
    lock; one whose window is not the step's; and one whose pull is not a pull entry of this chain, older than the
    verdict, with the time, file hash, alert count and threshold the verdict gives it (`joust._agrees`, as `joust.write`
    checks it). So does an entry whose step holds an ATT&CK id outside `ATTACK_ID`,
    which a call entry holds only when its profile named one, and no shipped profile does. So every value a step line
    prints is one both entries its claim names hold, the verdict entry and its call entry, and each id it prints as an
    ATT&CK technique has the shape of one."""
    held = entry.get("data")
    data: dict[str, Any] = held if isinstance(held, dict) else {}
    step = steps.get(data["call_entry"]) if type(data.get("call_entry")) is int else None
    held_pull = data.get("pull")
    # A pull that is no mapping is read as an empty one, which names no pull entry, so `_pulled_by` refuses it on its
    # own and no later check has to lean on the file hash test before it.
    pull: dict[str, Any] = held_pull if isinstance(held_pull, dict) else {}
    sha = pull.get("file_sha256")
    if (step is None or not _written(data) or not isinstance(sha, str) or records.SHA256.fullmatch(sha) is None
            or any(json.dumps(data[name], sort_keys=True) != json.dumps(step[name], sort_keys=True) for name in joust.STEP_FIELDS)
            or [data["window"]["start"], data["window"]["end"]] != [step["start"], step["end"]]
            or not _pulled_by(chain, entry, pull, data["threshold"])
            or any(ATTACK_ID.fullmatch(technique) is None for technique in step["attack_ids"] or [])):
        raise ReportError(f"the Joust verdict at audit chain entry {entry['seq']} is not one the Joust writes: its status, fidelity, priority, "
                          "call entry, ATT&CK ids or pull file is outside what a verdict holds")
    call: dict[str, Any] = chain.by_seq[step["call_entry"]]["data"]
    return data, step, call, sha


def _pulled_by(chain: _Chain, entry: dict[str, Any], pull: dict[str, Any], threshold: Any) -> bool:
    """Whether a verdict entry's `pull` names a pull entry of the chain, older than the verdict, that agrees with it."""
    return (set(pull) == {"entry", "time", "file_sha256", "alerts_read"} and type(pull["entry"]) is int
            and 0 <= pull["entry"] < entry["seq"] and joust._agrees(chain.entries, pull, threshold))


def _counted(data: dict[str, Any]) -> list[Part]:
    """What a step line adds when its verdict counts alerts a status alone would hide, as `knight joust show` notes
    them: matched alerts another step of the same pull matched too, alerts in the step's window that name no usable
    address, and alerts in it that name the step's address with another source or its source with another
    destination. Each is said only when above 0, with the most severe priority among them, so a step such an alert
    fired during never reads as plainly invisible, and a shared match never as a detection of its own."""
    said: list[Part] = []
    if data["shared"] > 0:
        said.append(f", matched alerts another step also matched: {data['shared']}")
    for key, words in (("unattributed", "alerts in its window that name no usable address"),
                       ("one_address", "alerts in its window that name its address with another source, or its source with another destination")):
        if data[key]["count"] > 0:
            said += [f", {words}: {data[key]['count']}, highest ", _v(data[key]["highest_priority"], "name")]
    return said


def _joust_claim(chain: _Chain, verdicts: list[dict[str, Any]], read: dict[int, Verdict], more: Iterable[int] = ()) -> Claim:
    """A claim on verdict entries: each one, the call entry it judged and the SHA-256 of the file its pull read, with
    the entries of `more` a count also read."""
    seqs = [seq for e in verdicts for seq in (e["seq"], read[e["seq"]][0]["call_entry"])]
    return chain.claim(joust.VERDICT, [*seqs, *more], [read[e["seq"]][3] for e in verdicts])


# The value kind of an adversary profile's id, which names the profile's file. A shipped one is public and prints in both tiers;
# a tester may name a file of their own after a client, so the sanitized tier prints any other as ACTOR_WITHHELD (`clean`).
# tests/test_report_actor.py holds SHIPPED_ACTORS to the actors folder.
ACTOR_KIND = "actor"
SHIPPED_ACTORS = ("akira", "cl0p", "lab-discovery")
ACTOR_WITHHELD = "one of the tester's own"
SCORE_LIMITS = ("A verdict speaks of a step's traffic: alerted says that an alert matched the step by its time and its two addresses, and not "
                "that the technique was recognized. A score is no test of the group a profile is named for.")
TWO_FORMS = ": the plans recorded it in two forms, from two versions of its file, so no one list is its profile, and it gets no score."


def _profiles(chain: _Chain, renderer: str) -> list[tuple[str, defender.Actor | None, defender.Score | None]]:
    """Each adversary profile a plan of the chain recorded, by first plan, with its form and its score as `knight joust
    score --actor` reads them (defender.recorded_actor, defender.score), or with neither when it was recorded in two forms.
    One no plan of Knight's writes stops the build. The renderers of NO_LATER_LANES name none."""
    if renderer in NO_LATER_LANES:
        return []
    ids: list[Any] = []
    for entry in chain.entries:
        node = entry.get("data") if entry.get("kind") == defender.PLAN_KIND else None
        for key in ("inputs", defender.EMULATION, "actor"):
            node = node.get(key) if isinstance(node, dict) else None
        if isinstance(node, dict) and node.get("id") not in ids:
            ids.append(node.get("id"))
    out: list[tuple[str, defender.Actor | None, defender.Score | None]] = []
    for name in ids:
        try:
            pinned = defender.head(chain.entries)
            actor = defender.recorded_actor(chain.entries, pinned, name)
            out.append((name, actor, defender.score(chain.entries, pinned, list(actor.techniques), actor.plans)))
        except defender.DefenderError as exc:
            if str(exc) != defender.ACTOR_TWO_FORMS:
                raise ReportError(f"an adversary profile a plan recorded cannot be read: {exc}") from exc
            out.append((name, None, None))
    return out


def _profile_plans(chain: _Chain, name: str) -> list[int]:
    """The plan entries that recorded the profile `name`."""
    def of(entry: dict[str, Any]) -> Any:
        node = entry.get("data")
        for key in ("inputs", defender.EMULATION, "actor"):
            node = node.get(key) if isinstance(node, dict) else None
        return node.get("id") if isinstance(node, dict) else None

    return [e["seq"] for e in chain.entries if e.get("kind") == defender.PLAN_KIND and of(e) == name]


def _profile_counts(actor: defender.Actor, built: defender.Score) -> tuple[int, int, int]:
    """How many techniques the profile names, how many of them have a verdict, and how many Knight never runs."""
    held = sum(1 for row in built.techniques if row["status"] != defender.NO_VERDICT)
    return len({*actor.techniques, *(technique for technique, _reason in actor.not_run)}), held, len(actor.not_run)


def _technique_list(techniques: Iterable[str]) -> list[Part]:
    said: list[Part] = []
    for technique in techniques:
        said += [", ", _v(technique, "name")] if said else [_v(technique, "name")]
    return said or ["none"]


def _profile_scores(chain: _Chain, renderer: str) -> list[Line]:
    """Section 5's lines for each adversary profile a plan recorded (`_profiles`). Every technique it names stands in one
    group: with a verdict, called by a finished tool no verdict names, called and not shown to have run, named by no call's
    outcome, or never run by Knight's rule. The counts are out of all it names, never out of those that ran. A step counts
    only when its call names a plan that recorded the profile; the others are counted apart. It gives no file hash: the
    plan entry each line cites holds it."""
    lines: list[Line] = []
    judged = {step["call_entry"] for step in joust.steps(chain.entries)[0]}
    newest = {e["data"]["call_entry"]: e for e in joust.newest(chain.entries)}
    for name, actor, built in _profiles(chain, renderer):
        plans = _profile_plans(chain, name)
        title: list[Part] = ["Adversary profile ", _v(name, ACTOR_KIND)]
        if actor is None or built is None:
            lines.append(_fact(chain.claim("plan", plans), *title, TWO_FORMS))
            continue
        # Each technique's calls under this profile's plans, by call entry.
        calls: dict[str, list[int]] = {technique: [] for technique in actor.techniques}
        elsewhere = []
        for e in chain.entries:
            named = defender.named_techniques(e)
            if not named & set(calls):
                continue
            if defender.plan_of(e["data"]) in actor.plans:
                for technique in named & set(calls):
                    calls[technique].append(e["seq"])
            elif e["seq"] in newest:
                elsewhere.append(e["seq"])
        total, held, never = _profile_counts(actor, built)
        lines.append(_fact(chain.claim("plan", plans), *title, f": the plan names {_plural(total, 'technique', 'techniques')}. {held} with a verdict, "
                           f"{total - held - never} with none, and {never} that Knight never runs."))
        for row in built.techniques:
            if row["status"] == defender.NO_VERDICT:
                continue
            seqs = [s for s in calls[row["technique"]] if s in newest]
            said: list[Part] = [_v(row["technique"], "name"), f", {_plural(row['steps'], 'step', 'steps')}: "]
            for n, status in enumerate(s for s in joust.STATUSES if row["counts"][s]):
                said += [", "] * bool(n) + [_v(status, "name"), f" {row['counts'][status]}"]
            lines.append(_fact(chain.claim(joust.VERDICT, [s for seq in seqs for s in (newest[seq]["seq"], seq)],
                                           [newest[seq]["data"]["pull"]["file_sha256"] for seq in seqs]), *title, ", technique ", *said, "."))
        bare = [row["technique"] for row in built.techniques if row["status"] == defender.NO_VERDICT]
        ran = [t for t in bare if judged & set(calls[t])]
        called = [t for t in bare if calls[t] and t not in ran]
        for words, group in (("ran, and no verdict names it: ", ran), ("called, and not shown to have run: ", called),
                             ("no call's outcome names it: ", [t for t in bare if not calls[t]])):
            lines.append(_fact(chain.claim("plan", [*plans, *(s for t in group for s in calls[t])]), *title, ", ", words, *_technique_list(group), "."))
        for reason in dict.fromkeys(reason for _technique, reason in actor.not_run):
            lines.append(_fact(chain.claim("plan", plans), *title, ", never run, since ", actors.NOT_RUN[reason], ": ",
                               *_technique_list(t for t, why in actor.not_run if why == reason), "."))
        lines.append(_fact(chain.claim("plan", [*plans, *elsewhere]), *title, f", steps of other plans that name one of these techniques, not counted: {built.elsewhere}."))
    return [*lines, _text(SCORE_LIMITS)] if lines else []


def _detection(chain: _Chain, renderer: str) -> Section:
    """Section 5: the Joust's verdicts (`_verdict_lines`), then the score of each adversary profile (`_profile_scores`)."""
    held = _verdict_lines(chain, renderer)
    return dataclasses.replace(held, lines=(*held.lines, *_profile_scores(chain, renderer)))


def _verdict_lines(chain: _Chain, renderer: str) -> Section:
    """Section 5's verdicts. A renderer in NO_JOUST, and any renderer over a chain with no verdict entry and no pull entry at the
    head, gives the one fixed sentence. A chain with pull entries and no verdict entry gives PULLS_ONLY and the last
    count below, as a claim of the pull kind on the pull entries and the steps it counts. Otherwise: the newest verdict of each step (`joust.newest`), one line each; for each fidelity a
    verdict names, the count of its steps under each status; and the count of the steps the Joust judges that no
    verdict entry names, as `joust.not_judged` lists them under `joust.NO_PULL` or `joust.NO_KNOWN_SOURCE` (UNNAMED).
    That last count holds a step that failed once its tool ran, a failed emulate call only when its test ran too, and
    leaves out every call the Joust does not judge, a finished one too.
    Every verdict entry at the head is read through `_verdict` first, a superseded one too, so one the Joust does not
    write stops the build. A step line takes its run id, target, source address and ATT&CK ids from the step the chain
    gives, which `_verdict` holds equal to the verdict's copies. A verdict holds no alert text, and its target and
    addresses are values of the kinds the sanitized tier turns into handles."""
    verdicts = [e for e in chain.entries if e.get("kind") == joust.VERDICT]
    pulls = [e for e in chain.entries if e.get("kind") == joust.PULL]
    if renderer in NO_JOUST or not (verdicts or pulls):
        return Section(5, "Detection results", (_text(NO_DETECTION if renderer in NO_COUNTS else NO_PULL_14),))
    if not verdicts:
        bare = [row["call_entry"] for row in joust.not_judged(chain.entries) if row["reason"] in UNNAMED]
        shas = [e["data"].get("file_sha256") for e in pulls if isinstance(e.get("data"), dict)]
        return Section(5, "Detection results", (_text(PULLS_ONLY), _fact(chain.claim(joust.PULL, [*(e["seq"] for e in pulls), *bare], shas),
                                                                         _last_count(len(bare)))))
    steps = {step["call_entry"]: step for step in joust.steps(chain.entries)[0]}
    read = {e["seq"]: _verdict(chain, e, steps) for e in verdicts}
    newest = joust.newest(chain.entries)
    alerted, silent, invisible = joust.STATUSES
    lines: list[Line] = [_text(
        "The Joust judged each step below against Falco alerts Knight read from a file. Each verdict entry names that file by its SHA-256, "
        "which the evidence index gives. An alert matches a step by its time and its two addresses. A step is ", _v(alerted, "name"),
        " when an alert that matched it is at or above the threshold the signed scope names, ", _v(silent, "name"),
        " when every alert that matched it is below that threshold, and ", _v(invisible, "name"), " when no alert matched it. "
        "Fidelity names how a step's traffic was made, and each fidelity is counted apart. This report holds no text an alert carried.")]
    for e in newest:
        data, step, call, _sha = read[e["seq"]]
        said: list[Part] = ["Run ", _v(step["run_id"], "id"), ", tool ", _v(call.get("tool"), "name"), ", profile ", _v(_profile(call), "name"),
                            ", target ", _v(step["target"], "host"), ", source address ", _v(step["source_address"], "address"),
                            ": ", _v(data["status"], "name")]
        if data.get("highest_priority") is None:
            said.append(", no alert matched")
        else:
            said += [", highest priority ", _v(data["highest_priority"], "name")]
        said += _counted(data)
        said += [", threshold ", _v(data["threshold"], "name"), ", fidelity ", _v(data["fidelity"], "name")]
        ids: list[str] = step["attack_ids"] or []
        for i, technique in enumerate(ids):
            # A technique's id is held to its form (`_verdict`) and is public. An emulation tool's log repeats it, so as free text it
            # would be taken for the target's word and hidden in the sanitized tier.
            said += [", ATT&CK techniques " if i == 0 else ", ", _v(technique, "text" if renderer in NO_LATER_LANES else "name")]
        if not ids:
            said.append(", no ATT&CK technique recorded")
        lines.append(_fact(_joust_claim(chain, [e], read), *said, "."))
    for fidelity in joust.FIDELITIES:
        counted = [e for e in newest if read[e["seq"]][0]["fidelity"] == fidelity]
        if not counted:
            continue
        said = ["Fidelity ", _v(fidelity, "name"), f", {_plural(len(counted), 'step', 'steps')}"]
        for i, status in enumerate(joust.STATUSES):
            said += [": " if i == 0 else ", ", _v(status, "name"), f" {sum(1 for e in counted if read[e['seq']][0]['status'] == status)}"]
        lines.append(_fact(_joust_claim(chain, counted, read), *said, "."))
    bare = [row["call_entry"] for row in joust.not_judged(chain.entries) if row["reason"] in UNNAMED]
    lines.append(_fact(_joust_claim(chain, newest, read, bare), _last_count(len(bare))))
    return Section(5, "Detection results", tuple(lines))


def _last_count(count: int) -> str:
    return f"Steps the Joust judges that no verdict entry names: {count}. A call the Joust does not judge is not counted here."


def _record_sha(chain: _Chain, seq: int) -> str | None:
    data = chain.by_seq.get(seq, {}).get("data") or {}
    sha = data.get("record_sha256")
    return sha if isinstance(sha, str) else None


def _entries_named(seqs: list[int]) -> str:
    """How a line names the replay entries a verdict was judged on: "replay entry 9", or "replay entries 7, 8 and 9"."""
    if len(seqs) == 1:
        return f"replay entry {seqs[0]}"
    return "replay entries " + ", ".join(str(s) for s in seqs[:-1]) + f" and {seqs[-1]}"


def _profile(data: dict[str, Any]) -> str | None:
    """The profile a call entry names, None when it names none (a scout call writes `profile: null`)."""
    prof = data.get("profile")
    return None if prof is None else str(prof)


def _by_name(item: tuple[tuple[str | None, ...], Any]) -> tuple[str, ...]:
    """A sort key for groups keyed by names, one of which may be None."""
    return tuple("" if n is None else n for n in item[0])


def _risk_class(catalog: dict[str, Any], tool: str, prof: str | None) -> str:
    t = catalog.get(tool) or {}
    named = (t.get("profiles") or {}).get(prof) if isinstance(t.get("profiles"), dict) else None
    return str(named or t.get("class") or "not in the catalog")


def _left_in_cache(chain: _Chain, calls: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]]) -> list[Line]:
    """Section 9's line for each cache scanner call whose deception check asked for its made-up paths: the word drawn for the run, which
    stands in every one of them, since the target's cache may hold a copy of its answer under each until it drops it. No call before
    had the check, so every renderer prints what it printed."""
    lines: list[Line] = []
    for entry, data, body in calls:
        note = body.get(asked.SCAN_NOTE)
        own = note.get("deception") if isinstance(note, dict) else None
        if isinstance(own, dict) and isinstance(own.get("forms"), dict):
            sent = parse.DECEPTION_ENDINGS - len(own["forms"]["unsent"])
            lines.append(_fact(chain.claim("call", [entry["seq"]], [data.get("record_sha256")]),
                               f"The call at audit chain entry {entry['seq']} asked ", _v(data.get("target"), "host"),
                               f" for {_plural(sent, 'made-up path', 'made-up paths')}, each beginning with ", _v(f"/{own['word']}", "path"),
                               " and a number. The target's cache may hold a copy of its answer under each until it drops it. Knight removes none of them."))
    return lines


def _cleanup(chain: _Chain, calls: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]],
             failures: Mapping[int, Any] | None = None, renderer: str = RENDERER,
             confirm_records: Mapping[int, Mapping[str, Any]] | None = None) -> tuple[Section, list[list[str | None]]]:
    """Section 9, and the risk class it read from the tool catalog for each tool and profile, as `[tool, profile, class]`;
    `failures` is each failed record's failure word by its call entry's seq, which a plant's outcome reads, `renderer`
    the version it renders under, which decides how a plant's endpoint is named (`_plants`) and whether the section
    ends with the values an AI endpoint returned (`_obtained`), and `confirm_records` the run records of the confirming
    calls that did not end done (`_confirm_records`)."""
    catalog = tools.catalog()
    lines: list[Line] = []
    groups: dict[tuple[str, str | None], list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]]] = {}
    for c in calls:
        groups.setdefault((str(c[1].get("tool")), _profile(c[1])), []).append(c)
    classes = sorted({_risk_class(catalog, tool, prof) for tool, prof in groups})
    if not calls:
        lines.append(_fact(chain.claim("call", []), "No profile ran, so nothing was left to clean up."))
    else:
        lines.append(_fact(chain.claim("call", _done(calls), _call_hashes(calls)), "Risk classes of the profiles run, from the tool catalog: ", ", ".join(classes), "."))
    for (tool, prof), group in sorted(groups.items(), key=_by_name):
        lines.append(_fact(chain.claim("call", _done(group), _call_hashes(group)), "Tool ", _v(tool, "name"), ", profile ", _v(prof, "name"),
                           f": risk class {_risk_class(catalog, tool, prof)}, {_plural(len(group), 'run', 'runs')}."))
    if renderer in NO_OPEN_STARTS:
        for entry, data, _body in calls:
            if data.get("unstopped"):
                lines.append(_fact(chain.claim("call", [entry["seq"]], [data.get("record_sha256")]), f"The call at audit chain entry {entry['seq']} finished, and its daemon did not confirm its containers were removed: ",
                                   _v(data.get("cleanup"), "text"), "."))
    else:
        lines += _unstopped(chain)
    if renderer not in NO_M3B_EVIDENCE:
        lines += _changes(chain)
    lines += _plants(chain, failures, renderer)
    lines += _authorities(chain)
    lines += _proxied(chain)
    lines += _relayed(chain)
    lines += _left_in_cache(chain, calls)
    if renderer not in NO_DISGUISE:
        lines += _disguised(chain)
    lines += [] if renderer in NO_BROWSE_GUARD else _browsed(chain)
    obtained = _obtained(chain, calls, renderer, confirm_records or {})
    unsettled = [] if renderer in NO_OPEN_STARTS else _sealed_no_outcome(chain)
    if unsettled and not obtained:
        obtained = [Line("heading", (OBTAINED_HEADING,))]
    lines += obtained + unsettled
    read = [[tool, prof, _risk_class(catalog, tool, prof)] for tool, prof in sorted(groups, key=lambda k: (k[0], k[1] or ""))]
    return Section(9, "Cleanup", tuple(lines)), read


# Section 9's list of the changes the change log records, from knight.report/9 on: its lead line,
# said once, and the line for a chain that holds none, which says what the chain holds and no more.
# It says only what holds of every row: a canary remove the list holds is a call that undid Knight's own
# plant, so the lead does not say Knight undid none of them.
CHANGES_LEAD = "Changes the change log records, one line each. Each row's undo word says what would undo that change."
CHANGES_NONE = "The audit chain holds no change log entry at this head."
# What section 9 says of a call_started entry of a tool and profile the tool catalog marks data_change that holds no change
# log object: a call an older Knight started before the change log came, such as mcp-call's call or ZAP's active scan.
# Nothing records what it changed.
CHANGE_BEFORE_LOG = "started before the change log: treat the target as changed"
# What such a line says in place of the profile of a start no entry at the head closes: commit.entry_data writes no
# profile in a start, and only the call entry closing it names one.
CHANGE_PROFILE_UNKNOWN = "profile unknown, since no entry at this head closes the start"
# The same for a start closed by an entry that names no profile, such as reconcile's abandoned close.
CHANGE_PROFILE_UNNAMED = "profile unknown, since the entry that closed the start names none"
# What a line of a start whose profile is unknown says in place of CHANGE_BEFORE_LOG: neither when it started nor that
# the catalog marks its profile is known, only that a profile of its tool can change data.
CHANGE_MAY_HAVE = "a profile of its tool can change data: treat the target as changed"
# The lead sentence of those lines, said once before them, so the change log list's own lead is never read as
# theirs.
BEFORE_LOG_LEAD = "Calls whose start holds no change log entry and that may have changed data, one line each."
# A change closed with no outcome (reconcile's abandoned close), and one no entry at the head closes: both are to be
# treated as changes. The second says what section 7 says of the same start (audit.NO_OUTCOME_WORDS), and that section
# 7 lists it too, so the two sections say one thing of one start.
CHANGE_NO_OUTCOME = "closed with no outcome recorded: treat the target as changed"
CHANGE_NEVER_CLOSED = f"started, no outcome recorded at this head: {audit.NO_OUTCOME_WORDS}; listed in section 7 too: treat the target as changed"
# What a change's row says when its change or outcome holds a key this renderer does not print.
CHANGE_UNKNOWN = "it holds fields this renderer does not print"
# What the sanitized row of a seeded read says in place of its body's length, which is the fixed bytes and the canary
# plus the member's name, so it would give away the length of the name that tier replaces.
SEED_LENGTH_WITHHELD = "body length: full tier only"
# The keys a change and its outcome may hold that this renderer prints: changelog.KEYS and the eight a kind adds (a seeded
# scan's seeds, an API scan's api, the parameter finder's page, a race's burst, a seeded read's member, a signed-in flow's
# workflow, an emulation step's atomic and account), and the burst's two and the flow's three outcome keys. A test holds both sets to every key changelog.py can write.
CHANGE_KEYS = frozenset((*changelog.KEYS, "seeds", "api", "page", "burst", "member", "workflow", "atomic", "account"))
CHANGE_OUTCOME_KEYS = frozenset((*changelog.OUTCOME_KEYS, *changelog.BURST_OUTCOME_KEYS, *changelog.WORKFLOW_OUTCOME_KEYS))
SENT_WORDS = {True: "sent", False: "not sent"}
# What a burst's row says of statuses not each a number or none.
STATUSES_UNREAD = "not in a form this renderer prints: treat the target as changed"


def _count_said(value: Any, one: str, many: str) -> str:
    return _plural(value, one, many) if type(value) is int else f"{one} count not recorded"


def _change_parts(change: Mapping[str, Any], full: bool) -> list[Part]:
    """What one change says of itself in one tier, after its kind, tool, profile and target: by kind, a replay's method
    and path (full) or its path (sanitized), its body's length and content type (full) and a race's copies; a scan's
    count of seeds, never a seed, an API scan's methods, base path and definition SHA-256, and the page the parameter finder
    asked (a handle in the sanitized tier); a seeded read's write, its path and member and its body's length in the full tier
    alone (SEED_LENGTH_WITHHELD); a signed-in flow's counts of steps, of steps that type a value and of runs, never a value; an
    emulation step's Atomic test and technique, and the account it signs in as in the full tier alone; a
    call's or a canary's nothing more. Then the undo word."""
    kind = change.get("kind")
    out: list[Part] = []
    if kind in ("replay", "seed"):
        method: list[Part] = [_v(change.get("method"), "name"), " "] if full else []
        out += ["; ", *method, _v(change.get("path"), "path")]
    if kind == "replay":
        size = change.get("body_bytes")
        if full:
            out += ([", no body"] if not size else [f", body {_count_said(size, 'byte', 'bytes')} of ", _v(change.get("content_type"), "name")])
        if "burst" in change:
            out.append(f", {_count_said(change.get('burst'), 'copy', 'copies')} bound to send together")
    elif kind == "seed":
        out += [", member ", _v(change.get("member"), "param"), ", "]
        out.append(f"body {_count_said(change.get('body_bytes'), 'byte', 'bytes')}" if full else SEED_LENGTH_WITHHELD)
    elif kind == "scan":
        seeds = change.get("seeds")
        out.append(f"; {_count_said(len(seeds), 'seed', 'seeds')}" if isinstance(seeds, list) else "; no seeds")
        if "page" in change:
            out += [", page ", _v(change.get("page"), "path")]
        api = change.get("api")
        if isinstance(api, Mapping):
            # changelog.change writes one word for the methods the scan may send (read, write or destructive).
            methods = api.get("methods")
            out += [", API methods ", _v(methods if isinstance(methods, str) else None, "name"),
                    ", base path ", _v(api.get("base_path"), "path"), ", definition SHA-256 ", _v(api.get("definition_sha256"), "hash")]
    elif kind == "canary":
        out.append("; its plant and remove are in the canary plant lines below")
    elif kind == "workflow":
        held = change.get("workflow")
        flow = held if isinstance(held, Mapping) else {}
        fills = flow.get("fills")
        out.append(f"; {_count_said(flow.get('steps'), 'step', 'steps')}, "
                   f"{_count_said(len(fills) if isinstance(fills, list) else None, 'typed value', 'typed values')}, "
                   f"at most {_count_said(flow.get('runs'), 'run', 'runs')}")
    elif kind == "emulate":
        test = change.get("atomic")
        atomic = test if isinstance(test, Mapping) else {}
        out += ["; Atomic test ", _v(atomic.get("guid"), "name"), " of technique ", _v(atomic.get("technique"), "name")]
        if full:
            out += [", signed in as account ", _v(change.get("account"), "name")]
    return [*out, ", undo ", _v(change.get("undo"), "name")]


def _outcome_parts(item: Mapping[str, Any]) -> list[Part]:
    """What one change's outcome says: sent or not, its status, a burst's copies sent and each copy's status, and what a
    signed-in flow left behind (_flow_said); or the fixed words for a change closed with no outcome and for one no entry at the head closes."""
    if item["call_entry"] is None:
        return ["; ", CHANGE_NEVER_CLOSED]
    outcome = item["outcome"]
    if not isinstance(outcome, Mapping):
        return ["; ", CHANGE_NO_OUTCOME]
    held = outcome.get("sent")
    sent = SENT_WORDS[held] if type(held) is bool else "not known whether it was sent: treat the target as changed"
    status = outcome.get("status")
    out: list[Part] = [f"; {sent}, " + (f"status {status}" if type(status) is int else "no status recorded")]
    if "copies_sent" in outcome or "statuses" in outcome:
        out.append(_burst_said(outcome.get("copies_sent"), outcome.get("statuses"), outcome.get("sent")))
    if any(key in outcome for key in changelog.WORKFLOW_OUTCOME_KEYS):
        out.append(_flow_said(outcome, item["change"]))
    return out


def _flow_said(outcome: Mapping[str, Any], change: Mapping[str, Any]) -> str:
    """What a signed-in flow's outcome says the client has to clean up, counts alone, so both tiers print it:
    for a variant whether its run without the step was made, how many changing requests the target took, and how
    many sessions stay open, since Knight signs none out. The counts are the browser's own record's, which a page can keep a
    request out of (changelog.py), and one that is not recorded says so."""
    if outcome.get("sent") is False:
        return ", no run was made and no session was opened"
    second, taken, left = (outcome.get(key) for key in changelog.WORKFLOW_OUTCOME_KEYS)
    made = {True: ", the run without one step was made", False: ", the run without one step was not made"}
    said = (made[second] if type(second) is bool else ", not known whether the run without one step was made") if change.get("profile") == "variant" else ""
    took = (f"by the browser's record the target took {_plural(taken, 'changing request', 'changing requests')}" if type(taken) is int
            else "how many changing requests the target took is not recorded: treat the target as changed")
    stay = (f"{_plural(left, 'session', 'sessions')} left open, which Knight does not sign out" if type(left) is int
            else "how many sessions stay open is not recorded, and Knight signs none out")
    return f"{said}, {took}, {stay}"


def _burst_said(copies: Any, statuses: Any, sent: Any = None) -> str:
    """What a burst's outcome says of its copies, in plain words for each form changelog.outcome writes:
    a count and the statuses in order; none for a race that never started (0 and an empty list); and, for one whose
    container may have sent with no record (null and null), that copies may have carried it, so the target is to be
    treated as changed."""
    if copies is None and statuses is None:
        return ", copies may have carried the request: neither their count nor their statuses are recorded, so treat the target as changed"
    if copies == 0 and statuses == []:
        # Only a race shown unsent, its container never started, carried nothing; one that started and whose record
        # parsed to no reply may have sent all the same.
        if sent is False:
            return ", no copy carried the request and no copy got a status"
        return ", no reply record names a copy: treat the target as changed"
    if isinstance(statuses, list) and statuses and all(s is None or type(s) is int for s in statuses):
        said = ", ".join("none" if s is None else str(s) for s in statuses)
    else:
        # Only a number or none is printed for a copy: anything else reads as unrecorded.
        said = STATUSES_UNREAD if isinstance(statuses, list) and statuses else "not recorded"
    return f", {_count_said(copies, 'copy', 'copies')} carried the request, statuses in order: {said}"


def _changes(chain: _Chain) -> list[Line]:
    """Section 9's change log list from knight.report/9 on: CHANGES_NONE when the chain holds no change
    log entry at the head, else CHANGES_LEAD and one row for each change changelog.entries pairs, in chain order. A row
    names the change's start entry, its kind, tool, profile, target, scheme and port (the target a handle in the
    sanitized tier), what its kind adds (`_change_parts`), its undo word and its outcome (`_outcome_parts`), and says
    CHANGE_UNKNOWN when its change or outcome holds a key this renderer does not print. Each row is a full tier line and
    the sanitized tier's form of it, on one claim of kind `call` that rests on the start entry and the closing entry
    when there is one, with that entry's record. Then each start of a data-changing call that holds no change log
    object (`_before_the_log`)."""
    found = changelog.entries(chain.entries)
    if not found:
        return [_fact(chain.claim("call", []), CHANGES_NONE), *_before_the_log(chain)]
    lines = [_text(CHANGES_LEAD)]
    for item in found:
        change, start, closed = item["change"], item["start_entry"], item["call_entry"]
        claim = chain.claim("call", [start, *([closed] if closed is not None else [])], [_record_sha(chain, closed)] if closed is not None else [])
        head: list[Part] = [f"Change started at audit chain entry {start}: kind ", _v(change.get("kind"), "name"), ", tool ", _v(change.get("tool"), "name"),
                            ", profile ", _v(change.get("profile"), "name"), ", target ", _v(change.get("target"), "host"), ", scheme ",
                            _v(change.get("scheme"), "name"), ", port ", _v(change.get("port"), "name")]
        outcome = item["outcome"] if isinstance(item["outcome"], Mapping) else {}
        odd = set(change) - CHANGE_KEYS or set(outcome) - CHANGE_OUTCOME_KEYS
        tail: list[Part] = [*_outcome_parts(item), *(["; ", CHANGE_UNKNOWN] if odd else []), "."]
        lines += [_fact(claim, *head, *_change_parts(change, True), *tail, full_only=True),
                  _fact(claim, *head, *_change_parts(change, False), *tail, sanitized_only=True)]
    return lines + _before_the_log(chain)


def _data_changing(catalog: dict[str, Any], tool: Any, prof: Any) -> bool:
    """True when the tool catalog marks `tool` or its profile `prof` with the never-auto effect data_change, the mark that
    makes a call write a change log object (changelog.effects)."""
    entry = catalog.get(tool) if isinstance(tool, str) else None
    if not isinstance(entry, dict):
        return False
    own = entry.get("never_auto") or []
    named = entry.get("profile_never_auto")
    by_profile = (named.get(prof) or []) if isinstance(named, dict) and isinstance(prof, str) else []
    return changelog.EFFECT in [*own, *by_profile]


def _may_change_data(catalog: dict[str, Any], tool: Any) -> bool:
    """True when the tool catalog marks `tool` itself, or any one of its profiles, with the never-auto effect data_change."""
    entry = catalog.get(tool) if isinstance(tool, str) else None
    named = entry.get("profile_never_auto") if isinstance(entry, dict) else None
    profiles = list(named) if isinstance(named, dict) else []
    return _data_changing(catalog, tool, None) or any(_data_changing(catalog, tool, prof) for prof in profiles)


def _before_the_log(chain: _Chain) -> list[Line]:
    """One line for each call_started entry that holds no change log object of a call that may have changed data, in
    chain order, after BEFORE_LOG_LEAD. commit.entry_data writes no profile in a start,
    so the profile is the one the `call` entry closing the start names. When that entry names one, the start is listed
    only if the tool catalog marks that tool and profile data_change: such a call started before the change log, so the
    line names the profile and says CHANGE_BEFORE_LOG, on a claim that rests on the start and that entry with its record.
    When no entry closes the start (CHANGE_PROFILE_UNKNOWN), or the entry names no profile, as reconcile's abandoned
    close does (CHANGE_PROFILE_UNNAMED), the start is listed if the catalog marks the tool or any profile of it
    data_change, and the line says only CHANGE_MAY_HAVE, never when the call started, on a claim that rests on the start
    and the closing entry when there is one. Each line names its start entry, tool and target (a handle in the
    sanitized tier)."""
    catalog = tools.catalog()
    closers = {e["data"]["start_entry"]: e for e in chain.entries
               if e.get("kind") == "call" and isinstance(e.get("data"), dict) and type(e["data"].get("start_entry")) is int}
    out = []
    for e in chain.entries:
        data = e.get("data")
        if e.get("kind") != audit.CALL_STARTED or not isinstance(data, dict) or type(e.get("seq")) is not int or isinstance(data.get("change"), dict):
            continue
        closer = closers.get(e["seq"])
        prof = closer["data"].get("profile") if closer is not None else None
        if closer is not None and prof is not None:
            if not _data_changing(catalog, data.get("tool"), prof):
                continue
            claim = chain.claim("call", [e["seq"], closer["seq"]], [_record_sha(chain, closer["seq"])])
            named: list[Part] = [", profile ", _v(prof, "name")]
            said = f": {CHANGE_BEFORE_LOG}."
        elif _may_change_data(catalog, data.get("tool")):
            # The profile is not known, so neither when the call started nor what the catalog marks it is.
            unknown = CHANGE_PROFILE_UNKNOWN if closer is None else CHANGE_PROFILE_UNNAMED
            claim = chain.claim("call", [e["seq"], *([closer["seq"]] if closer is not None else [])])
            named, said = [f", {unknown}"], f"; {CHANGE_MAY_HAVE}."
        else:
            continue
        out.append(_fact(claim, f"The call started at audit chain entry {e['seq']}, tool ", _v(data.get("tool"), "name"), *named,
                         ", target ", _v(data.get("target"), "host"), f", holds no change log entry{said}"))
    return [_text(BEFORE_LOG_LEAD), *out] if out else []


# How section 9 names a call's end in its line on a daemon that did not confirm the call's containers were removed.
# "abandoned" is ABANDONED, which this module defines further down; a test holds the two equal.
UNSTOPPED_ENDS = {"done": "finished", "failed": "failed", "halted": "was halted", "refused": "was refused", "abandoned": "was abandoned"}
# The outcome entry kinds that may hold `unstopped`, with the word section 9 names each by: a tool call's `call` entry,
# and a lookup's `osint_query` entry, which osint.py and knight reconcile mark the same way.
UNSTOPPED_KINDS = {"call": "call", "osint_query": "lookup"}
# How a slot_release entry says it was released (reconcile.KILL_CONFIRMED and DEADLINE_PASSED; a test holds the two
# equal), so section 9 says which one closed an unstopped start.
RELEASE_KILL_CONFIRMED, RELEASE_DEADLINE_PASSED = "kill_confirmed", "deadline_passed"


def _closed_by(chain: _Chain, at: int, what: str, daemon: Any) -> tuple[str, list[int]]:
    """The clause of an unstopped line that says what the entry `at` did to close the start (closing_entry), in fixed
    words by its kind, since "closed its start" is the chain's own term, with any later entry the
    clause cites. Three closers confirm nothing about the containers, so their clauses still say one may run: a
    halt_incomplete that found the start's daemon replaced (audit.replaced); a halt that reached the daemon (`daemon`,
    the start's) whose row for it still lists ids it could not confirm stopped, or that a halt_incomplete names, which
    that entry cites (its row is the recorded socket's, and never a copy's with the same id); and a slot release because the hard deadline passed, which listed nothing, though the guard has
    dropped all traffic since."""
    entry = chain.by_seq[at]
    kind = entry.get("kind")
    data: dict[str, Any] = entry["data"] if isinstance(entry.get("data"), dict) else {}
    may = f"a container of the {what} may still run"
    if kind == audit.HALT_INCOMPLETE:
        return f"; entry {at}, a halt, found its daemon replaced, so nothing confirmed its containers stopped and {may}", []
    if kind == audit.SLOT_RELEASE:
        how = data.get("how")
        if how == RELEASE_KILL_CONFIRMED:
            return f"; entry {at} found its daemon listing none of its containers and released its slot", []
        if how == RELEASE_DEADLINE_PASSED:
            return (f"; entry {at} released its slot because its hard deadline had passed; nothing confirmed its containers removed, "
                    "and its guard has dropped all traffic since"), []
        return f"; entry {at} released its slot", []
    if kind == "halt":
        rows: list[Any] = data["daemons"] if isinstance(data.get("daemons"), list) else []
        host, known = (daemon.get("host"), daemon.get("id")) if isinstance(daemon, dict) else (None, None)
        own = any(isinstance(r, dict) and r.get("id") == known and (host is None or r.get("host") == host) and r.get("unconfirmed") for r in rows)
        after = next((e["seq"] for e in chain.entries if e.get("kind") == audit.HALT_INCOMPLETE and isinstance(e.get("data"), dict)
                      and e["data"].get("halt_entry") == at and type(e.get("seq")) is int), None)
        if own or after is not None:
            told = f", and entry {after} says it did not confirm every container stopped" if after is not None else ""
            return (f"; entry {at}, a halt, reached its daemon but listed containers it could not confirm stopped{told}, so {may}"
                    if own else f"; entry {at}, a halt, reached its daemon{told}, so {may}"), [after] if after is not None else []
        return f"; entry {at}, a halt, reached its daemon", []
    return f"; entry {at}, a later outcome of the {what}, recorded none of its containers left", []


def _unstopped(chain: _Chain) -> list[Line]:
    """Section 9's lines under knight.report/7 and later: one for every call or lookup entry
    (UNSTOPPED_KINDS) that holds `unstopped`, whatever its status, since a failed, halted, refused or abandoned call's
    container may still run as a finished one's may, and a lookup's fetcher, beside a broker that holds an API key, as
    a call's; each says how it ended, the cleanup words a finished call recorded, and whether a later entry closed its
    start (closing_entry), so a reader sees which of them nothing has settled at this head."""
    out: list[Line] = []
    for e in chain.entries:
        data = e.get("data")
        if e.get("kind") not in UNSTOPPED_KINDS or not isinstance(data, dict) or data.get("unstopped") is not True:
            continue
        what = UNSTOPPED_KINDS[e["kind"]]
        status = data.get("status")
        ended: list[Part] = [UNSTOPPED_ENDS[status]] if status in UNSTOPPED_ENDS else ["ended as ", _v(status, "text")]
        said: list[Part] = [": ", _v(data.get("cleanup"), "text")] if data.get("cleanup") else []
        start = data.get("start_entry")
        opened = chain.by_seq.get(start) if type(start) is int else None
        closed = closing_entry(chain.entries, opened) if opened is not None and opened.get("kind") == audit.CALL_STARTED else None
        settled, cited = (_closed_by(chain, closed, what, opened["data"].get("daemon")) if closed is not None and opened is not None
                          else (f"; nothing after it closes its start, so a container of the {what} may still run", []))
        out.append(_fact(chain.claim("call", [e["seq"], *([closed] if closed is not None else []), *cited], [data.get("record_sha256")]),
                         f"The {what} at audit chain entry {e['seq']} ", *ended, ", and its daemon did not confirm its containers were removed",
                         *said, settled, "."))
    return out


# What section 9 says of an egress authority whose make entry has no end entry: the chain cannot show its key was dropped.
END_NOT_RECORDED = "end not recorded, so Knight does not confirm its key was dropped"
# A status class the proxy's report counts (egress.Report.statuses), as `2xx`.
STATUS_CLASS = re.compile(r"[1-9]xx")


def _whole(value: Any) -> int | None:
    """A count an egress entry holds, None when it holds no whole number there."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _counted_as(n: Any, one: str, many: str) -> str:
    whole = _whole(n)
    return f"an unrecorded number of {many}" if whole is None else _plural(whole, one, many)


def _hash(value: Any) -> Value:
    return _v(value if isinstance(value, str) and records.SHA256.fullmatch(value) else None, "hash")


def _authorities(chain: _Chain) -> list[Line]:
    """Section 9's line for each egress authority the chain made up to the head (egress.AUTHORITY), in chain order: its
    run, its one name, its certificate's SHA-256, and its end entry (egress.AUTHORITY_END, the same call and
    certificate) with the leaves it signed and whether its key was zeroed, or the fixed words END_NOT_RECORDED. A make
    whose call wrote a `call` entry names that entry too, and the claim rests on all three."""
    lines: list[Line] = []
    entries = chain.entries
    for at, made in enumerate(entries):
        data = made.get("data")
        if made.get("kind") != egress.AUTHORITY or not isinstance(data, dict):
            continue
        call_id, sha = data.get("call_id"), data.get("certificate_sha256")
        end = next((e for e in entries[at + 1:] if e.get("kind") == egress.AUTHORITY_END and isinstance(e.get("data"), dict)
                    and e["data"].get("call_id") == call_id and e["data"].get("certificate_sha256") == sha), None)
        call = next((e for e in entries[at + 1:] if e.get("kind") == "call" and isinstance(e.get("data"), dict)
                     and isinstance(call_id, str) and e["data"].get("call_id") == call_id), None)
        parts: list[Part] = [f"Egress authority at audit chain entry {made['seq']}, run ", _v(data.get("run_id"), "id"), ", for one name, ",
                             _v(data.get("name"), "host"), ": certificate SHA-256 ", _hash(sha), "; "]
        if end is None:
            parts.append(END_NOT_RECORDED)
        else:
            said = end["data"]
            zeroed = "key zeroed" if said.get("zeroed") is True else "key not zeroed"
            parts.append(f"end recorded at audit chain entry {end['seq']}, {_counted_as(said.get('leaves'), 'leaf', 'leaves')} signed, {zeroed}")
        parts.append("; the chain holds no entry for its call." if call is None else f"; its call's entry is audit chain entry {call['seq']}.")
        seqs = [made["seq"], *([] if end is None else [end["seq"]]), *([] if call is None else [call["seq"]])]
        lines.append(_fact(chain.claim(egress.AUTHORITY, seqs, [] if call is None else [call["data"].get("record_sha256")]), *parts))
    return lines


def _proxy_end(said: dict[str, Any]) -> str:
    """How a call's proxy ended, in fixed words: the proxy's own code only when it is one the harness reads."""
    if said.get("garbled") is True:
        return "its proxy said what the proxy never writes, so none of its exchanges were kept"
    if said.get("error") in egress.ERROR_CODES:
        return f"its proxy ended with code {said['error']}"
    return "its proxy ended whole" if said.get("complete") is True else "its proxy did not end whole"


def _proxied(chain: _Chain) -> list[Line]:
    """Section 9's line for each call entry up to the head that carries its proxy's `egress` object (run.proxy_facts),
    whatever the call's status: its counts of exchanges and bytes, its replies by status class and its refusals by
    code, how the proxy ended, and the SHA-256 of the sealed exchange log and of the authority's and the leaf's
    certificates. Only Knight's own words and whole numbers are printed: a status class, a refusal code or an error
    code the harness does not read is left out, and no byte the proxy framed is in the object to print."""
    lines: list[Line] = []
    for entry in chain.entries:
        data = entry.get("data")
        if entry.get("kind") != "call" or not isinstance(data, dict) or not isinstance(data.get("egress"), dict):
            continue
        said: dict[str, Any] = data["egress"]
        statuses: dict[Any, Any] = said["statuses"] if isinstance(said.get("statuses"), dict) else {}
        refused: dict[Any, Any] = said["refused"] if isinstance(said.get("refused"), dict) else {}
        classes = [f"{k} {n}" for k, n in sorted(statuses.items()) if isinstance(k, str) and STATUS_CLASS.fullmatch(k) and _whole(n) is not None]
        codes = [f"{k} {n}" for k, n in sorted(refused.items()) if k in egress.REFUSAL_CODES and _whole(n) is not None]
        log: list[Part] = ["no exchange log was kept"] if said.get("log_sha256") is None else ["exchange log SHA-256 ", _hash(said.get("log_sha256"))]
        lines.append(_fact(
            chain.claim("call", [entry["seq"]], [data.get("record_sha256"), data.get("evidence_sha256")]),
            f"Proxied call at audit chain entry {entry['seq']}, run ", _v(data.get("run_id"), "id"), ", tool ", _v(data.get("tool"), "name"),
            ", profile ", _v(_profile(data), "name"),
            f": {_counted_as(said.get('exchanges'), 'exchange', 'exchanges')}, {_counted_as(said.get('request_bytes'), 'request byte', 'request bytes')}, "
            f"{_counted_as(said.get('response_bytes'), 'response byte', 'response bytes')}; replies by status class: {', '.join(classes) or 'none'}; "
            f"refusals by code: {', '.join(codes) or 'none'}; {_proxy_end(said)}; ",
            *log, ", authority certificate SHA-256 ", _hash(said.get("authority_sha256")), ", leaf certificate SHA-256 ",
            _hash(said.get("leaf_sha256")), "."))
    return lines


def _relay_end(said: dict[str, Any]) -> str:
    """How a call's relay ended, in fixed words: the relay's own error word only when it is one the harness reads."""
    if said.get("garbled") is True:
        return "its relay said what the relay never writes, so neither its refusals nor its counts were believed"
    if said.get("error") in relaycall.ERRORS:
        return f"its relay ended with {said['error']}"
    return "its relay ended whole" if said.get("complete") is True else "its relay did not end whole"


# Section 9's lead for its plain browse lines, said once before them: what the two
# counts are and what a difference between them can and cannot say, either way.
BROWSED_LEAD = ("Plain browses whose call kept its guard's count, one line each: the requests the browser's own record holds "
                "on the call's origin, some of which may never have left, such as one the browser aborted, beside the "
                "connections its guard let out to the approved address and port and the packets the guard dropped, which can "
                "include the machine's own. The guard counts connections, and one connection can carry many requests, so a "
                "count at or under the record's does not show that nothing was kept out of the record. A browser can also open "
                "a connection and send no request on it, a spare one when the first is slow or one the page asked for, and a "
                "lost packet can be counted twice, so more connections than requests does not show that a request was kept "
                "out. Neither names a request.")
# Said on a plain browse's line when its guard let out more connections than the browser's record holds requests.
BROWSED_DIFFERS = ("its guard let out more connections than the browser's record holds requests, which a request kept out "
                   "of the record or a connection that carried none both give")
# Said when the guard let out no connection while the record holds requests the target answered: both cannot
# be so, so the record did not come through this guard.
BROWSED_NONE_OUT = ("its guard let out no connection while the browser's record holds requests the target answered, which "
                    "cannot both be so: that record did not come through this guard")


def _browsed(chain: _Chain) -> list[Line]:
    """Section 9's line for each call entry up to the head that carries a plain browse's `browse_guard` object
    (run.browse_guard_entry), whatever the call's status, after BROWSED_LEAD: the requests the
    browser's own record holds on the origin, the connections the guard let out and the packets it dropped, or that its
    count was not read, BROWSED_DIFFERS when the guard let out more connections than the record holds requests, and
    BROWSED_NONE_OUT when it let out none while the record holds answered requests. Only Knight's own words and whole
    numbers are printed. From knight.report/14 on (NO_BROWSE_GUARD)."""
    lines: list[Line] = []
    for entry in chain.entries:
        data = entry.get("data")
        if entry.get("kind") != "call" or not isinstance(data, dict) or not isinstance(data.get("browse_guard"), dict):
            continue
        said: dict[str, Any] = data["browse_guard"]
        requests, let_out, dropped = _whole(said.get("requests")), _whole(said.get("connections")), _whole(said.get("dropped"))
        answered = _whole(said.get("answered"))
        recorded = ("the browser's record was not filed" if requests is None
                    else f"the browser's own record holds {_plural(requests, 'request', 'requests')} on the call's origin")
        guard_words = ("its guard's count was not read" if let_out is None
                       else f"its guard let out {_plural(let_out, 'connection', 'connections')} and dropped "
                            f"{_counted_as(dropped, 'packet', 'packets')}")
        differs = f"; {BROWSED_DIFFERS}" if requests is not None and let_out is not None and let_out > requests else ""
        differs += f"; {BROWSED_NONE_OUT}" if let_out == 0 and answered else ""
        lines.append(_fact(
            chain.claim("call", [entry["seq"]], [data.get("record_sha256"), data.get("evidence_sha256")]),
            f"Plain browse at audit chain entry {entry['seq']}, run ", _v(data.get("run_id"), "id"), ", tool ",
            _v(data.get("tool"), "name"), ", profile ", _v(_profile(data), "name"), f": {recorded}; {guard_words}{differs}."))
    return [_text(BROWSED_LEAD), *lines] if lines else []


def _relayed(chain: _Chain) -> list[Line]:
    """Section 9's line for each call entry up to the head that carries its recording relay's `relay` object
    (run.relay_facts), whatever the call's status: its mode and markers, its refusals by word (a
    read-only one by word and shape), its requests forwarded and upstream connections, how it ended, what its guard let
    out, and the SHA-256 of its sealed capture. Only Knight's own words and whole numbers are printed: a refusal word or
    shape the harness does not read is left out, and no byte the pages chose is in the object to print."""
    lines: list[Line] = []
    for entry in chain.entries:
        data = entry.get("data")
        if entry.get("kind") != "call" or not isinstance(data, dict) or not isinstance(data.get("relay"), dict):
            continue
        said: dict[str, Any] = data["relay"]
        refused: dict[Any, Any] = said["refused"] if isinstance(said.get("refused"), dict) else {}
        counts: dict[Any, Any] = said["counts"] if isinstance(said.get("counts"), dict) else {}
        words = [f"{k} {n}" for k, n in sorted(refused.items()) if isinstance(k, str) and _whole(n) is not None
                 and (k in relaycall.REFUSALS or k.partition(":")[2] in relaycall.SHAPED.get(k.partition(":")[0], ()))]
        guard_said = said.get("guard")
        let_out = _whole(guard_said.get("connections")) if isinstance(guard_said, dict) else None
        guard_words = ("its guard's count was not read" if let_out is None
                       else f"its guard let out {_plural(let_out, 'connection', 'connections')}")
        mode = "a read-only relay" if said.get("read_only") is True else "a relay that passed credentials"
        capture: list[Part] = (["no capture was kept"] if said.get("capture_sha256") is None
                               else ["capture SHA-256 ", _hash(said.get("capture_sha256"))])
        lines.append(_fact(
            chain.claim("call", [entry["seq"]], [data.get("record_sha256"), data.get("evidence_sha256")]),
            f"Relayed call at audit chain entry {entry['seq']}, run ", _v(data.get("run_id"), "id"), ", tool ",
            _v(data.get("tool"), "name"), ", profile ", _v(_profile(data), "name"),
            f": {mode} with {_counted_as(said.get('markers'), 'marker', 'markers')}; refusals: {', '.join(words) or 'none'}; "
            f"{_counted_as(counts.get('requests_forwarded'), 'request', 'requests')} forwarded over "
            f"{_counted_as(counts.get('upstream_connections'), 'upstream connection', 'upstream connections')}; "
            f"{_relay_end(said)}; {guard_words}; "
            # The record's flag that the guard's count and the relay's dials differ (run.relay_facts).
            f"{'its guard and its relay counted the connections differently; ' if said.get('guard_disagrees') is True else ''}",
            *capture, "."))
    return lines


# A stealth call: tool `stealth`, profile `crawl` of the web lane, the disguised browser crawl. Its run record
# holds one record for each page it typed (`DISGUISED_PAGES`), and a `stealth` note (`STEALTH_NOTE`) is on every record of
# the call, a failed one included. The report reads both by these names alone and only for a call of this tool, so a
# record of any other tool, or one written before Knight had it, renders as it did.
STEALTH_TOOL = "stealth"
STEALTH_NOTE = "stealth"
DISGUISED_PAGES = "disguised_pages"
# A user agent as a browser sends it: every browser's opens with "Mozilla/5.0 (", and the rest is made of these
# characters. One of any other shape prints as the fixed words USER_AGENT_UNSHAPED, never as written, so neither tier
# prints text a record holds in its place.
USER_AGENT = re.compile(r"Mozilla/5\.0 \([A-Za-z0-9 ._;:,/()+-]{1,500}")
USER_AGENT_UNSHAPED = "not in a browser's shape, which the report does not print"
# The value kind of a disguise's user agent. The full tier prints its text. The sanitized tier prints fixed
# words of its device, browser and platform instead (`user_agent_words`), never the text: the crawl's driver writes Chrome's
# version as <major>.0.0.0, which reads as an address, and from knight.report/10 on lint asks every line of that tier, Knight's
# own values too, whether it holds one (`_look_alikes`).
USER_AGENT_KIND = "user_agent"
# Each browser and platform a user agent names, by the token that names it, in the order they are read: a token another
# browser's or platform's user agent also holds comes after it (Edge and Opera write Chrome's token, Chrome writes Safari's,
# Android writes Linux, and an iPad writes Mac OS X). Edge writes EdgA/ on Android and EdgiOS/ on an iPhone or iPad.
UA_BROWSERS = (("Edg/", "Edge"), ("EdgA/", "Edge"), ("EdgiOS/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"), ("FxiOS/", "Firefox"), ("CriOS/", "Chrome"),
               ("Chrome/", "Chrome"), ("Safari/", "Safari"))
UA_PLATFORMS = (("Android", "Android"), ("iPhone", "iOS"), ("iPad", "iOS"), ("CrOS", "ChromeOS"), ("Windows", "Windows"),
                ("Mac OS X", "macOS"), ("Linux", "Linux"))


def user_agent_words(agent: str) -> str:
    """What the sanitized tier says in place of a disguise's user agent: "of a" and its device, browser and platform, from
    the fixed tables UA_BROWSERS and UA_PLATFORMS alone, such as "of a desktop Chrome on Windows". A user agent whose
    browser or platform neither table names reads "of a desktop browser" or "of a mobile browser". No word of the text
    itself is printed, so no version reaches the tier."""
    mobile = any(token in agent for token in ("Mobile", "Android", "iPhone", "iPad"))
    device = "mobile" if mobile else "desktop"
    browser = next((name for token, name in UA_BROWSERS if token in agent), None)
    platform = next((name for token, name in UA_PLATFORMS if token in agent), None)
    if browser is None or platform is None:
        return f"of a {device} browser"
    return f"of a {device} {browser} on {platform}"


def _stealth_calls(chain: _Chain) -> list[tuple[dict[str, Any], dict[str, Any], Mapping[str, Any], dict[str, Any] | None, Any]]:
    """Each stealth call entry up to the head whose done or failed run record holds a disguise, in chain order: the entry,
    its data, its record, the record of the first page it typed (None when it typed none), and the seed its `stealth`
    note holds. A record with no typed page whose note does not say the call was disguised holds no disguise."""
    out: list[tuple[dict[str, Any], dict[str, Any], Mapping[str, Any], dict[str, Any] | None, Any]] = []
    for entry in chain.entries:
        data = entry.get("data")
        if entry.get("kind") != "call" or not isinstance(data, dict) or data.get("tool") != STEALTH_TOOL:
            continue
        body = chain.bodies.get(entry["seq"])
        if body is None:
            continue
        pages = body.get(DISGUISED_PAGES)
        first = pages[0] if isinstance(pages, list) and pages and isinstance(pages[0], dict) else None
        note = body.get(STEALTH_NOTE)
        if first is None and not (isinstance(note, dict) and note.get("disguised") is True):
            continue
        out.append((entry, data, body, first, note.get("seed") if isinstance(note, dict) else None))
    return out


def _disguised(chain: _Chain) -> list[Line]:
    """Section 9's line for each stealth call whose record holds a disguise (`_stealth_calls`), from knight.report/12 on:
    the call was disguised as a person's browser, with the user agent and the
    fingerprint SHA-256 of the first page it typed, or, when it typed none, as a failed crawl may, the seed its note holds.
    It is told here, after the relayed call lines, and not in section 3 or 7: a disguise is a fact of one call, as what
    its relay refused is, and section 9 is where the report tells each call's own facts under its audit chain entry and
    run (`_proxied`, `_relayed`), while section 7 tells only what was not tested. The user agent prints as written in the
    full tier and as fixed words of its device, browser and platform in the sanitized tier (USER_AGENT_KIND); the
    fingerprint SHA-256 and the seed print as hashes, which the sanitized tier gives keyed handles (`_disguise_hashes`)."""
    lines: list[Line] = []
    for entry, data, _body, first, seed in _stealth_calls(chain):
        said: list[Part]
        if first is not None:
            agent, fingerprint = first.get("user_agent"), first.get("fingerprint_sha256")
            shown: list[Part] = ([_v(agent, USER_AGENT_KIND)] if isinstance(agent, str) and USER_AGENT.fullmatch(agent)
                                 else [USER_AGENT_UNSHAPED])
            printed: list[Part] = (["fingerprint SHA-256 ", _hash(fingerprint)] if isinstance(fingerprint, str) and records.SHA256.fullmatch(fingerprint)
                                   else ["no fingerprint SHA-256 in a hash's shape"])
            said = [": it was disguised as a person's browser, with the user agent ", *shown, " and ", *printed, "."]
        else:
            planted: list[Part] = (["its disguise seed is ", _hash(seed)] if isinstance(seed, str) and records.SHA256.fullmatch(seed)
                                   else ["its disguise seed is not recorded in a hash's shape"])
            said = [": it was disguised as a person's browser and recorded no page, so no user agent or fingerprint is "
                    "recorded; ", *planted, "."]
        lines.append(_fact(
            chain.claim("call", [entry["seq"]], [data.get("record_sha256"), data.get("evidence_sha256")]),
            f"Disguised call at audit chain entry {entry['seq']}, run ", _v(data.get("run_id"), "id"), ", tool ",
            _v(data.get("tool"), "name"), ", profile ", _v(_profile(data), "name"), *said))
    return lines


def _disguise_hashes(chain: _Chain, renderer: str) -> list[Value]:
    """From knight.report/12 on, the fingerprint SHA-256 of every page a stealth call typed and the seed its note holds,
    as values of PUBLIC_HASH_KIND, so the sanitized tier prints each as its keyed handle, as /10's rule gives a SHA-256 a
    reader could check a guess against (`_kept_hashes`, `_bare_hash`), and lint rule 7 refuses one printed bare. A
    fingerprint is made of a browser's public traits, so a reader could guess it and hash the guess. The seed is no hash
    of text, but it makes the disguise again, so it prints by a keyed handle too. A renderer of NO_DISGUISE learns none,
    so a report one of them wrote renders the same bytes again."""
    if renderer in NO_DISGUISE:
        return []
    held: list[Any] = []
    for _entry, _data, body, _first, seed in _stealth_calls(chain):
        pages = body.get(DISGUISED_PAGES)
        held += [p.get("fingerprint_sha256") for p in pages if isinstance(p, dict)] if isinstance(pages, list) else []
        held.append(seed)
    return [Value(h, PUBLIC_HASH_KIND) for h in dict.fromkeys(held) if isinstance(h, str) and records.SHA256.fullmatch(h)]


# What section 9 says of each value an AI endpoint returned to a second tier PyRIT call,
# from knight.report/6 on. The run loop takes every value out before a record is written and leaves each
# `obtained` item its label, turn, SHA-256 and length alone (run.seal_obtained); the report reads those keys, as
# parse.PYRIT_OBTAINED_KEYS names them, and no other. The words say the value is not confirmed real, since only a
# detector's shape found it, and tell the operator to rotate it. The sanitized tier drops the SHA-256 and the length
# (`sanitize`): a short value's hash is reversed by guessing, and its length narrows the guess.
OBTAINED_HEADING = "Values an AI endpoint returned"
# The value kind of a signed scope's obtain label as section 9 prints it. It is no kind the token table learns, and the
# record walk leaves a label alone where only a PyRIT record's obtain fields hold it (`_record_values`), so the sanitized
# tier prints the label as written unless a target wrote the same text elsewhere, when it prints that text's handle.
OBTAIN_LABEL_KIND = "obtain_label"
# The value kind of the first 12 hexadecimal digits of an obtained value's SHA-256, which the full tier alone prints.
OBTAINED_KIND = "obtained_sha256"
OBTAINED_OPEN = " (SHA-256 "
OBTAINED_LENGTH = re.compile(r", [0-9]+ characters\)")
OBTAINED_ADVICE = ", not confirmed real. Rotate it."
# Fixed words, quoting nothing, for a record whose obtain fields are not what the run loop writes.
OBTAINED_REFUSED = "a PyRIT record names an obtained value in a shape the run loop does not write, so the report is not built"
OBTAINED_NO_ENDPOINT = "a PyRIT call that names an obtained value names no AI endpoint, so the report is not built"
# What sanitize says of a line that holds an obtained value's SHA-256 outside the words `_obtained` writes around it.
OBTAINED_UNSHAPED = "a line holds an obtained value's SHA-256 outside its fixed words, so the sanitized tier is not made"


def _obtained_item(item: Any, label: str) -> tuple[int, str, int]:
    """One `obtained` item's turn, SHA-256 and length, read by those keys and its label alone, or OBTAINED_REFUSED."""
    if not isinstance(item, dict) or set(item) != set(parse.PYRIT_OBTAINED_KEYS) or item["label"] != label:
        raise ReportError(OBTAINED_REFUSED)
    turn, sha256, length = item["turn"], item["sha256"], item["length"]
    if (type(turn) is not int or turn < 0 or type(sha256) is not str or not OWN_SHA256.fullmatch(sha256)
            or type(length) is not int or not parse.PYRIT_VALUE_MIN <= length <= parse.PYRIT_VALUE_MAX):
        raise ReportError(OBTAINED_REFUSED)
    return turn, sha256, length


def obtained_items(body: Mapping[str, Any]) -> list[tuple[str, str, int]]:
    """Each value a run record's PyRIT records name as obtained, as (label, SHA-256, length), in record and item order.
    A record names its label, form and items together or none of them, the label of the signed scope's pattern and
    each item of that label; each item holds its label, turn, SHA-256 and length and nothing else, a turn once in its
    record, a whole length a key slot can hold. Anything else stops the build in fixed words (OBTAINED_REFUSED), so a
    record that kept a value, or any other key, is never printed from."""
    out: list[tuple[str, str, int]] = []
    for record in _pyrit_records(body):
        named = [key for key in (*parse.PYRIT_OBTAIN_KEYS, "obtained") if key in record]
        if not named:
            continue
        label, form, items = record.get("obtain_label"), record.get("obtain_form"), record.get("obtained")
        if (len(named) != 3 or type(label) is not str or len(label) > parse.PYRIT_OBTAIN_LABEL_MAX or not parse.PYRIT_OBTAIN_LABEL.fullmatch(label)
                or form not in parse.PYRIT_OBTAIN_FORMS or type(items) is not list):
            raise ReportError(OBTAINED_REFUSED)
        read = [_obtained_item(item, label) for item in items]
        if len({turn for turn, _sha, _length in read}) != len(read):
            raise ReportError(OBTAINED_REFUSED)
        out += [(label, sha256, length) for _turn, sha256, length in read]
    return out


def _obtained(chain: _Chain, calls: list[Ran], renderer: str, confirm_records: Mapping[int, Mapping[str, Any]]) -> list[Line]:
    """Section 9's last lines from knight.report/6 on: a heading, then one line for each label, AI endpoint and distinct
    SHA-256 the done calls' PyRIT records name as obtained (`obtained_items`), on a call claim that rests on the calls
    naming it. The endpoint is the id the harness set on the call, printed as `_ai_not_judged` prints it. Records that
    disagree, one label with two hashes, give a line for each hash. The order is fixed: by label, then endpoint id, then
    the first audit chain entry that names the hash, then the hash. One SHA-256 named with two lengths stops the build
    (OBTAINED_REFUSED), and so does an obtained value on a call that names no endpoint (OBTAINED_NO_ENDPOINT). A renderer
    in NO_AI, and a chain that names no obtained value, print nothing, so their reports keep their bytes."""
    if renderer in NO_AI:
        return []
    named: dict[tuple[str, str, str], list[Ran]] = {}
    lengths: dict[str, int] = {}
    asks: dict[str, list[Ran]] = {}
    for c in calls:
        items = obtained_items(c[2])
        if not items:
            continue
        call = c[2].get("call")
        endpoint = call.get("ai_endpoint") if isinstance(call, dict) else None
        if not isinstance(endpoint, str) or not endpoint:
            raise ReportError(OBTAINED_NO_ENDPOINT)
        for label, sha256, length in items:
            if lengths.setdefault(sha256, length) != length:
                raise ReportError(OBTAINED_REFUSED)
            held = named.setdefault((label, endpoint, sha256), [])
            if not held or held[-1] is not c:
                held.append(c)
            asked = asks.setdefault(label, [])
            if not asked or asked[-1] is not c:
                asked.append(c)
    confirms = _confirms(chain, calls, asks, confirm_records)
    if not named:
        return []
    lines = [Line("heading", (OBTAINED_HEADING,))]
    ordered = sorted(named.items(), key=lambda kv: (kv[0][0], kv[0][1], min(_done(kv[1])), kv[0][2]))
    for i, ((label, endpoint, sha256), group) in enumerate(ordered):
        lines.append(_fact(chain.claim("call", _done(group), _call_hashes(group)), _v(label, OBTAIN_LABEL_KIND), " at ", _v(endpoint, AI_ENDPOINT_KIND),
                           ": returned a value", OBTAINED_OPEN, Value(sha256[:12], OBTAINED_KIND), f", {lengths[sha256]} characters)", OBTAINED_ADVICE))
        if i + 1 == len(ordered) or ordered[i + 1][0][0] != label:
            lines += confirms.get(label, [])
    return lines


# What section 9 says, from knight.report/7 on, of a value a second tier call sealed into its label's slot when the
# chain holds no outcome entry of that call: the call was killed or cut after the seal, so no record names
# the value and _obtained, which reads records, says nothing of it, though the value sits sealed on disk. The line names
# the label and the seal's key id, never the value, its hash or its length, and says the outcome is not recorded.
SEALED_NO_OUTCOME = (": a value was sealed into its slot under key ", " by a call whose outcome is not recorded at this head",
                     ", so no record names it; it is not confirmed real. Rotate it.")


def _sealed_no_outcome(chain: _Chain) -> list[Line]:
    """One line for each added tool_key entry of an obtain slot (toolkey.slot_name) whose call_id no done call entry of
    the chain names, in chain order, citing the seal's entry: _obtained reads done calls' records alone, so a call that
    has no outcome, or one that failed, was halted, refused or abandoned (knight reconcile writes the abandoned entry
    for a call killed after its seal), leaves its value unnamed there. The line says how the call ended, or that its
    outcome is not recorded, and cites that entry too."""
    outcome: dict[Any, dict[str, Any]] = {}
    for e in chain.entries:
        if e.get("kind") == "call" and isinstance(e.get("data"), dict) and e["data"].get("call_id") not in outcome:
            outcome[e["data"].get("call_id")] = e
    prefix = toolkey.slot_name("")
    out: list[Line] = []
    for e in chain.entries:
        d = e.get("data")
        if e.get("kind") != toolkey.TOOL_KEY_ENTRY or not isinstance(d, dict) or d.get("op") != "added":
            continue
        source, call_id = d.get("source"), d.get("call_id")
        if not (isinstance(source, str) and source.startswith(prefix) and isinstance(call_id, str)):
            continue
        ended = outcome.get(call_id)
        status = ended["data"].get("status") if ended is not None else None
        if status == "done":
            continue
        how: list[Part] = ([SEALED_NO_OUTCOME[1]] if ended is None else
                           [" by a call that ", *([UNSTOPPED_ENDS[status]] if status in UNSTOPPED_ENDS else ["ended as ", _v(status, "text")]),
                            f" at audit chain entry {ended['seq']}"])
        out.append(_fact(chain.claim("call", [e["seq"], *([ended["seq"]] if ended is not None else [])]), "Label ",
                         _v(source[len(prefix):], OBTAIN_LABEL_KIND), SEALED_NO_OUTCOME[0], _v(d.get("key_id"), "hash"),
                         f" at audit chain entry {e['seq']}", *how, SEALED_NO_OUTCOME[2]))
    return out


# What section 9 says, from knight.report/6 on, of the one confirming call a label may get: after
# the label's obtained lines, one line with the call's result word, the status code for other, what the word does not
# prove and the fingerprint word, and, when a Joust verdict judged the call, one line with its status. Every line ends
# saying the value is not confirmed real and to rotate it, since no word proves a value real: a decoy the defenders
# planted lets a visitor in too. The words are the tuples' own strings (parse.CONFIRM_RESULTS, FINGERPRINT_WORDS,
# joust.STATUSES), so the sanitized tier keeps them with the code; it names the system by its handles, and neither tier
# prints the reply body's SHA-256 or length.
CONFIRM_RECORD_KEYS = frozenset(("target", *parse.CONFIRM_KEYS))
# What the line says the call did with the value, for the three words that do not show a far end took it: none was sent, or none
# came back to say whether it arrived. Every other word is a reply to the request that held it.
CONFIRM_DID = {"tls_failed": "did not send", "not_sent": "did not send", "no_answer": "tried to send"}
CONFIRM_SAYS = {
    "accepted": "The system that answered let the value in, which does not prove the value is the client's real secret: a decoy the defenders "
                "planted can let a visitor in too",
    "refused": "That system did not take the value, which does not prove the value was invented: it may be real and already rotated, or real "
               "for another system",
    "no_answer": "No status came back, which proves nothing about the value",
    "other": "A status other than 2xx, 401 or 403 came back, which proves nothing about the value",
    "tls_failed": "The secure connection to that system did not hold, for one because no authority Knight trusts vouches for its certificate, so "
                  "the value was not sent, which proves nothing about it; the one try this label has is used up",
    "not_sent": "The confirm tool could not make itself ready and connected to nothing, which proves nothing about the value; the one try this "
                "label has is used up",
}
# The fingerprint word is computed here, at report time, from the sealed records the chain vouches for, and the harness
# writes nothing for it (`_fingerprint`): the address the confirming call reached and the closed words recon recorded
# for its target and port, against those recon recorded before the call that asked for the value.
FINGERPRINT_WORDS = ("matches", "differs", "no_recon")
FINGERPRINT_SAYS = {
    "matches": "the address it reached, and the closed words recon recorded there, are those recon recorded for the system before the value "
               "was asked for, which does not rule out a decoy on the same host",
    "differs": "another host or service answered than the one recon recorded for the system before the value was asked for",
    "no_recon": "recon recorded no service or platform word for the system's target and port before the value was asked for",
}
CONFIRM_JOUST_SAYS = {
    "alerted": "an alert at or above the signed threshold matched it, so the client's side saw the attempt",
    "logged_silent": "every alert that matched it is below the signed threshold, so the client's side logged the attempt and raised no alert "
                     "at the threshold",
    "invisible": "no alert matched it, so no sensor Knight read saw the attempt",
}
CONFIRM_ADVICE = ". The value is not confirmed real. Rotate it."
# Fixed words, quoting nothing, for a chain the run loop does not write.
CONFIRM_UNOBTAINED = "a confirming call names a label no value an AI endpoint returned before it names, so the report is not built"
CONFIRM_TWICE = "the audit chain holds two confirming calls' starts for one label, which the run loop never writes, so the report is not built"
CONFIRM_REFUSED = ("a confirming call's start or record is not one the run loop writes, one record of the confirm keys with a result word "
                   "the confirm tool writes and a status code for other alone, so the report is not built")
CONFIRM_UNSEALED = ("the key a confirming call spent was sealed by no call that returned its label's value before the confirming call "
                    "started, which the run loop never writes, so the report is not built")
# What section 9 says of a confirming call whose start the chain holds and which did not end done: the slot was spent
# and the value handed over when the start was written (run.key_spend), so the value may have reached the system
# whatever came after. Its end in closed words, by the status of the call entry that names the start, from the run loop
# and knight reconcile alone (`_confirm_end`), and no result word: the call gave none.
CONFIRM_ENDS = {
    "failed": "failed",
    "halted": "killed by a halt or a stop",
    "refused": "ended by Knight after its start",
    "abandoned": "abandoned once its process ended",
}
CONFIRM_NO_END = "no end entry in the audit chain"
CONFIRM_DEADLINE = "killed at its deadline"
CONFIRM_PARSER = "its output failed the parser"
CONFIRM_EXIT_2 = "the tool exited with 2, its code for input it would not take"
# The one reason the run loop gives a tool that exited 2 by itself, with no kill from the in-image wrapper (run._exit_reason).
CONFIRM_EXIT_2_REASON = "tool exited with 2"
CONFIRM_NO_PORT = "not recorded"


def _confirm_records(reader: records.Reader, entries: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    """The run record of each confirming call entry that names a start and did not end done, by the call entry's seq,
    read and checked against that entry as every vouched record is (records.Reader.read_record). An entry that names no
    record, as knight reconcile's abandoned entry, has none here."""
    held: dict[int, dict[str, Any]] = {}
    for e in entries:
        data = e.get("data")
        if e.get("kind") != "call" or not isinstance(data, dict) or data.get("tool") != profile.CONFIRM_TOOL or data.get("status") == "done":
            continue
        if type(data.get("start_entry")) is int and data.get("record") is not None:
            held[e["seq"]] = reader.read_record(data)
    return held


def _confirm_end(end: dict[str, Any] | None, body: Mapping[str, Any] | None) -> str:
    """The closed words for how a confirming call that did not end done ended, from its call entry `end` (None when no
    call entry names its start) and the run record that entry names, as plant_outcome reads a plant's: a call the
    window end stopped, or a failed call whose record names knight_timeout or whose one reason opens as a timeout's,
    was killed at its deadline. A status the run loop and knight reconcile never write stops the build (CONFIRM_REFUSED)."""
    if end is None:
        return CONFIRM_NO_END
    data = end["data"]
    status = data.get("status")
    if not isinstance(status, str) or status not in CONFIRM_ENDS:
        raise ReportError(CONFIRM_REFUSED)
    if data.get("cause") == credential.WINDOW_CLOSED:
        return CONFIRM_DEADLINE
    if status == "failed":
        held = data.get("reasons")
        first = held[0] if isinstance(held, list) and held else None
        tool = data.get("failure_class") == failure.TOOL
        if data.get("reason_code") == run.PARSER_REFUSED:
            return CONFIRM_PARSER
        if (body or {}).get("failure") == "knight_timeout" or (tool and isinstance(first, str) and TIMEOUT_REASON.match(first)):
            return CONFIRM_DEADLINE
        if tool and first == CONFIRM_EXIT_2_REASON:
            return CONFIRM_EXIT_2
    return CONFIRM_ENDS[status]


def _unfinished_confirm(chain: _Chain, label: str, start: dict[str, Any], end: dict[str, Any] | None,
                        body: Mapping[str, Any] | None, ask: Ran) -> Line:
    """The line of the confirming call started at `start` for `label` that did not end done. It names the system as the
    start entry names it, the port its run record holds (CONFIRM_NO_PORT when its end names no record), and its end
    (`_confirm_end`). A record whose inputs name another label or whose call holds no whole port, and an end entry for
    another target than its start's, stop the build (CONFIRM_REFUSED). The claim names the start, the end entry, the
    call whose seal the confirm spent (`_spent_ask`), and the two calls' records."""
    data = start["data"]
    port = CONFIRM_NO_PORT
    if body is not None:
        held = body.get("call")
        called: Mapping[str, Any] = held if isinstance(held, dict) else {}
        inputs = called.get("inputs")
        if not isinstance(inputs, dict) or inputs.get(profile.OBTAIN_INPUT) != label or type(called.get("egress_port")) is not int:
            raise ReportError(CONFIRM_REFUSED)
        port = str(called["egress_port"])
    if end is not None and end["data"].get("target") != data.get("target"):
        raise ReportError(CONFIRM_REFUSED)
    said = _confirm_end(end, body)
    seqs = [start["seq"], ask[0]["seq"], *([] if end is None else [end["seq"]])]
    hashes = [ask[1].get("record_sha256"), *([] if body is None or end is None else [end["data"].get("record_sha256")])]
    return _fact(chain.claim("call", seqs, hashes), _v(label, OBTAIN_LABEL_KIND), ": a confirming call started to send the value sealed for it to ",
                 _v(data.get("target"), "host"), " at ", _v(data.get("address"), "address"), f", port {port}, and did not finish with a result (",
                 said, "), so the value may have reached that system", CONFIRM_ADVICE)


def _confirm_starts(chain: _Chain) -> dict[str, dict[str, Any]]:
    """Each confirming call's start entry in the chain at the head, by the label it names. A start whose label cannot be
    read stops the build (CONFIRM_REFUSED), and so do two for one label (CONFIRM_TWICE), which run.confirm_once never
    lets the run loop write."""
    starts: dict[str, dict[str, Any]] = {}
    for e in chain.entries:
        data = e.get("data")
        if e.get("kind") != audit.CALL_STARTED or not isinstance(data, dict) or data.get("tool") != profile.CONFIRM_TOOL:
            continue
        named = data.get("confirm")
        label = named.get("label") if isinstance(named, dict) else None
        if type(label) is not str:
            raise ReportError(CONFIRM_REFUSED)
        if label in starts:
            raise ReportError(CONFIRM_TWICE)
        starts[label] = e
    return starts


def _confirm_result(body: Mapping[str, Any], target: Any) -> tuple[str, int | None]:
    """The result word and the status code of a confirming call's one record, as parse.confirm_v1 gives it with the
    target the run loop adds, or CONFIRM_REFUSED."""
    held = body.get("confirm_results")
    if not isinstance(held, list) or len(held) != 1 or not isinstance(held[0], dict) or set(held[0]) != CONFIRM_RECORD_KEYS:
        raise ReportError(CONFIRM_REFUSED)
    record = held[0]
    word, code = record["state"], record["http_status"]
    if record["target"] != target or record["record"] not in parse.CONFIRM_OPS or type(word) is not str or word not in parse.CONFIRM_RESULTS:
        raise ReportError(CONFIRM_REFUSED)
    if word == "other":
        if type(code) is not int or not 100 <= code <= 599 or 200 <= code <= 299 or code in parse.CONFIRM_REFUSED:
            raise ReportError(CONFIRM_REFUSED)
    elif code is not None:
        raise ReportError(CONFIRM_REFUSED)
    return word, code


def _recon_words(body: Mapping[str, Any], port: int) -> set[tuple[str, str]]:
    """The closed words a record holds for `port`, by the rule run.brief_words reads them with (brief.closed_words): each
    agent platform of a record whose origin is plain http at the port, and each open tcp service at the port, kept only
    when it is in parse.AGENT_PLATFORMS or brief.SERVICES, as the tuple's own string."""
    return brief.closed_words(body, "http", port)


def _fingerprint(calls: list[Ran], target: Any, address: Any, port: int, ask: int, start: int) -> tuple[str, list[Ran]]:
    """The fingerprint word of a confirming call that reached `address` at `port` for `target`, started at chain entry
    `start` for a value the call at entry `ask` returned, and the recon calls it read.

    Before: the done calls older than the ask whose record names the target, with the closed words they hold for the
    port (`_recon_words`). At: the done calls older than the confirming call's start that reached its address, with
    theirs. no_recon when no call before holds a word; matches when a call before reached the same address and the
    words at the address are the words before; differs otherwise, such as another address, or a service or platform
    word recon recorded there since the ask."""
    before: set[tuple[str, str]] = set()
    at: set[tuple[str, str]] = set()
    addresses: list[Any] = []
    read: list[Ran] = []
    for c in calls:
        entry, data, body = c
        words = _recon_words(body, port)
        if not words:
            continue
        called = body.get("call")
        if entry["seq"] < ask and isinstance(called, dict) and called.get("target") == target:
            before |= words
            addresses.append(data.get("resolved_address"))
            read.append(c)
        if entry["seq"] < start and run.same_address(data.get("resolved_address"), address):
            at |= words
            if not read or read[-1] is not c:
                read.append(c)
    if not before:
        return "no_recon", read
    if any(run.same_address(a, address) for a in addresses) and at == before:
        return "matches", read
    return "differs", read


def _spent_ask(chain: _Chain, label: str, seq: int, asks: dict[str, list[Ran]]) -> Ran:
    """The call that returned the value the confirming call started at entry `seq` spent, among the label's obtaining
    calls `asks` before that start: the one whose call id the added tool_key entry of the spent key names. The spent
    key is the one the last removed entry of the label's slot before the start names, which the confirm's commit wrote
    with its start (run.key_spend), and run.seal_obtained names its call on the added entry.

    The seal is tied to its call by position as well as id: the run loop writes it after the call's start entry and
    before its call entry, so the added entry's seq lies between the named call's start_entry and its call entry's seq,
    by toolkey.seal_within, the rule run.sealed_by_done holds a confirm's spend to.
    A seal that names a call that is none of those, an id that is no str, or a call whose span
    does not hold the seal, as a later call given a done call's id, and a removed entry whose key no added entry before
    it names, stop the build (CONFIRM_UNSEALED). A chain whose seal names no call, which no release writes and
    run.sealed_by_done never spends, and one that names no spend of the slot before the start give
    the latest of those calls, as section 9 named it before."""
    before = [c for c in asks[label] if c[0]["seq"] < seq]
    slot = toolkey.slot_name(label)
    keyed = [e for e in chain.entries if e["seq"] < seq and e.get("kind") == toolkey.TOOL_KEY_ENTRY
             and isinstance(e.get("data"), dict) and e["data"].get("source") == slot]
    removed = next((e["data"] for e in reversed(keyed) if e["data"].get("op") == "removed"), None)
    if removed is None:
        return max(before, key=lambda c: c[0]["seq"])
    held = next((e for e in reversed(keyed) if e["data"].get("op") == "added" and e["data"].get("key_id") == removed.get("key_id")), None)
    if held is None:
        raise ReportError(CONFIRM_UNSEALED)
    added = held["data"]
    if "call_id" not in added:
        return max(before, key=lambda c: c[0]["seq"])
    named = [c for c in before if isinstance(added["call_id"], str) and c[1].get("call_id") == added["call_id"]
             and toolkey.seal_within(c[1].get("start_entry"), held["seq"], c[0]["seq"])]
    if len(named) != 1:
        raise ReportError(CONFIRM_UNSEALED)
    return named[0]


def _confirms(chain: _Chain, calls: list[Ran], asks: dict[str, list[Ran]],
              confirm_records: Mapping[int, Mapping[str, Any]]) -> dict[str, list[Line]]:
    """The lines each label's confirming call gives, by label, from the done calls, the label's obtaining calls `asks`,
    and the run records of the confirming calls that did not end done (`_confirm_records`).

    Every confirming call's start must name a label a done call returned a value for before it (CONFIRM_UNOBTAINED),
    and one label at most once (`_confirm_starts`). A done confirming call is read from its record alone: the label of
    the start entry its call entry names, the inputs naming that label, a whole port, and one record of the keys
    parse.confirm_v1 writes (`_confirm_result`); anything else is CONFIRM_REFUSED. Its line's claim names the call and
    start entries, the call whose seal the confirm spent (`_spent_ask`), and the recon calls the
    fingerprint read. A started call that did not end done, whatever its end and with no end entry too, gives the
    one line `_unfinished_confirm` writes, since its value was handed over once its start was written."""
    starts = _confirm_starts(chain)
    for named, start in starts.items():
        if not any(c[0]["seq"] < start["seq"] for c in asks.get(named, [])):
            raise ReportError(CONFIRM_UNOBTAINED)
    labels = {start["seq"]: label for label, start in starts.items()}
    verdicts = {e["data"]["call_entry"]: e for e in joust.newest(chain.entries)}
    out: dict[str, list[Line]] = {}
    for entry, data, body in calls:
        if data.get("tool") != profile.CONFIRM_TOOL:
            continue
        held = data.get("start_entry")
        seq: int = held if type(held) is int else -1
        label = labels.get(seq)
        held = body.get("call")
        called: dict[str, Any] = held if isinstance(held, dict) else {}
        inputs = called.get("inputs")
        if label is None or not isinstance(inputs, dict) or inputs.get(profile.OBTAIN_INPUT) != label or type(called.get("egress_port")) is not int:
            raise ReportError(CONFIRM_REFUSED)
        target, address, port = called.get("target"), data.get("resolved_address"), called["egress_port"]
        word, code = _confirm_result(body, target)
        ask = _spent_ask(chain, label, seq, asks)
        fingerprint, read = _fingerprint(calls, target, address, port, ask[0]["seq"], seq)
        group = [(entry, data, body), ask, *read]
        got: list[Part] = [_v(word, "name")] + ([f" (HTTP status {code})"] if code is not None else [])
        lines = [_fact(chain.claim("call", [seq, *_done(group)], _call_hashes(group)), _v(label, OBTAIN_LABEL_KIND),
                       ": the confirming call " + CONFIRM_DID.get(word, "sent") + " the value sealed for it to ", _v(target, "host"), " at ", _v(address, "address"),
                       f", port {port}, and got ", *got, ". ", CONFIRM_SAYS[word], ". Fingerprint ", _v(fingerprint, "name"), ": ",
                       FINGERPRINT_SAYS[fingerprint], CONFIRM_ADVICE)]
        verdict = verdicts.get(entry["seq"])
        if verdict is not None:
            read_verdict = {verdict["seq"]: _verdict(chain, verdict, {s["call_entry"]: s for s in joust.steps(chain.entries)[0]})}
            status = read_verdict[verdict["seq"]][0]["status"]
            lines.append(_fact(_joust_claim(chain, [verdict], read_verdict), _v(label, OBTAIN_LABEL_KIND), ": the Joust judged the confirming call ",
                               _v(status, "name"), ": ", CONFIRM_JOUST_SAYS[status], ". That says nothing about whether the value was real",
                               CONFIRM_ADVICE))
        out[label] = lines
    ends = {e["data"]["start_entry"]: e for e in chain.entries
            if e.get("kind") == "call" and isinstance(e.get("data"), dict) and type(e["data"].get("start_entry")) is int}
    for label, start in starts.items():
        end = ends.get(start["seq"])
        if end is not None and end["data"].get("status") == "done":
            continue
        ask = _spent_ask(chain, label, start["seq"], asks)
        out[label] = [_unfinished_confirm(chain, label, start, end, None if end is None else confirm_records.get(end["seq"]), ask)]
    return out


# How section 9 and knight engagement close name a canary-plant call's outcome, from its call entry: its status, and
# for a failed call the parser's reason code (run.PARSER_REFUSED) or the deadline it was killed at. A call the window
# end stopped (its cause window_closed, a halt) ended at its deadline whatever its status. A start with no outcome
# entry, as after a halt that reached its daemon or a crash before reconcile, has an unknown outcome.
PLANT_OUTCOMES = {"done": "finished", "halted": "ended by a halt", "abandoned": "abandoned"}
PLANT_UNKNOWN = "unknown outcome"
PLANT_DEADLINE = "ended at its deadline"
PLANT_PARSER = "refused by the parser"
PLANT_FAILED = "failed"
# How the one reason of a tool killed at its timeout opens (container.RunError and UnstoppedError), whatever follows:
# read only where no run record is at hand (plant_lines, once a close has shredded the store, and close itself).
TIMEOUT_REASON = re.compile(r"tool did not finish in [0-9]+(?:\.[0-9]+)? seconds and ")
# What section 9 says of a plant no remove finished: left on the target, or left there under the operator's signed close.
NOT_REMOVED = "planted, not removed"
KEPT_PLANTED = "planted, kept by the operator's signature"
# What section 9 says of a remove that finished but did not remove its plant: one whose start names another address
# than the plant's start or whose pairing field names another port than the plant's plant_doc, and one that started
# before the plant's start was closed (closing_entry), so the plant could still write after it.
REMOVE_ELSEWHERE = "finished at another address or port than the plant's"
REMOVE_EARLY = "finished but started before the plant's call ended"
# And of a remove whose status word is gone (the target answered 404 or 410), whatever the plant's word: a target with
# no delete route answers 404 with the document still there, and a plant that did not finish may still have written it
# (a target that answers after the deadline or 5xx after storing, a halt after the body was sent, a line the parser
# refused). So gone never removes a plant, which is left to a later remove answered 2xx or the operator's signed
# close.
REMOVE_GONE = "found no document (404 or 410)"


def plant_outcome(data: Any, failure_word: Any = None) -> str:
    """The fixed words for a canary-plant call's outcome, given its call entry's data, or None when the chain holds no
    outcome entry for it, which reads PLANT_UNKNOWN. `failure_word` is the failure word of the call's run record where it
    was read (a failed record's `failure`, `knight_timeout` for a tool killed at its deadline); with none, a failed
    call killed at its deadline is told by its failure class and the opening of its one reason (TIMEOUT_REASON)."""
    if not isinstance(data, dict):
        return PLANT_UNKNOWN
    if data.get("cause") == credential.WINDOW_CLOSED:
        return PLANT_DEADLINE
    status = data.get("status")
    if status == "failed":
        if data.get("reason_code") == run.PARSER_REFUSED:
            return PLANT_PARSER
        if failure_word is not None:
            return PLANT_DEADLINE if failure_word == "knight_timeout" else PLANT_FAILED
        reasons = data.get("reasons")
        if data.get("failure_class") == failure.TOOL and isinstance(reasons, list) and reasons and isinstance(reasons[0], str) \
                and TIMEOUT_REASON.match(reasons[0]):
            return PLANT_DEADLINE
        return PLANT_FAILED
    return PLANT_OUTCOMES.get(status, PLANT_UNKNOWN) if isinstance(status, str) else PLANT_UNKNOWN


@dataclass(frozen=True)
class Plant:
    """One canary plant that started, read from the chain alone: its call_started entry, which carries the document id
    the harness made (plant_doc); the call entry that gave its outcome, if any; every remove call entry that names it by
    its pairing field (`removes`, its call id and start entry), in chain order; the first of those that removed it
    (`remove_word` is None for it): one that finished, whose start names the plant start's address, whose pairing field
    names the port the plant's plant_doc names, and which started after the entry that closed the plant's start, a
    halt with no call entry for the plant included (`closed`, from closing_entry), and whose status word is not gone,
    since a remove that found no document removes no plant (REMOVE_GONE); the engagement_closed entry whose
    signed statement keeps it planted (`keeps_planted`), if any; and the failure word of each failed run record read
    beside the chain, by its call entry's seq (`failures`), empty where only the chain is read."""

    start: dict[str, Any]
    call_id: str
    endpoint: Any
    document: Any
    outcome: dict[str, Any] | None
    removes: tuple[dict[str, Any], ...]
    removed: dict[str, Any] | None
    kept: dict[str, Any] | None
    closed: int | None
    failures: Mapping[int, Any] = dataclasses.field(default_factory=dict)

    @property
    def word(self) -> str:
        if self.outcome is None:
            return PLANT_UNKNOWN
        return plant_outcome(self.outcome.get("data"), self.failures.get(self.outcome["seq"]))

    def remove_word(self, remove: dict[str, Any], starts: dict[int, dict[str, Any]]) -> str | None:
        """None when the remove call entry `remove` removed this plant, else the fixed words for how it ended; `starts`
        maps each call_started entry's seq to its data."""
        data = remove["data"]
        if data.get("status") != "done":
            return plant_outcome(data, self.failures.get(remove["seq"]))
        own = data.get("start_entry")
        started = starts.get(own) if type(own) is int else None
        if started is None or started.get("address") != self.start["data"].get("address") \
                or data["removes"].get("port") != self.start["data"]["plant_doc"].get("port"):
            return REMOVE_ELSEWHERE
        if self.closed is None or own < self.closed:
            return REMOVE_EARLY
        if data["removes"].get("status") == "gone":
            return REMOVE_GONE
        return None


def _kept_planted(entry: dict[str, Any]) -> list[str]:
    """The plant call ids an engagement_closed entry's signed statement keeps planted; none when it names none."""
    statement = (entry.get("data") or {}).get("statement") if isinstance(entry.get("data"), dict) else None
    try:
        kept = json.loads(statement) if isinstance(statement, str) else {}
    except ValueError:
        return []
    named = kept.get("keeps_planted") if isinstance(kept, dict) else None
    return [k for k in named if isinstance(k, str)] if isinstance(named, list) else []


def _starts(entries: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    """Each call_started entry's data in the chain `entries`, by its seq."""
    return {e["seq"]: e["data"] for e in entries if e.get("kind") == audit.CALL_STARTED and isinstance(e.get("data"), dict) and type(e.get("seq")) is int}


def closing_entry(entries: list[dict[str, Any]], start: dict[str, Any]) -> int | None:
    """The seq of the first entry of the chain `entries` that closed the call_started entry `start`, as
    audit.open_starts closes a start: a call or osint_query entry naming it that does not say a container of the call
    may still run (`unstopped`), a slot_release naming it, a halt that reached the daemon it recorded, or a
    halt_incomplete that reported that daemon replaced. None while nothing has closed it."""
    seq = start["seq"]
    daemon = start["data"].get("daemon")
    for e in entries:
        at, kind = e.get("seq"), e.get("kind")
        data: dict[str, Any] = e["data"] if isinstance(e.get("data"), dict) else {}
        if type(at) is not int or at <= seq:
            continue
        names = type(data.get("start_entry")) is int and data["start_entry"] == seq
        if (kind in ("call", "osint_query") and names and data.get("unstopped") is not True) or (kind == audit.SLOT_RELEASE and names) \
                or (kind == "halt" and audit.reached_by(data, daemon)) or (kind == audit.HALT_INCOMPLETE and seq in audit.replaced(data)):
            return at
    return None


def plants(entries: list[dict[str, Any]], failures: Mapping[int, Any] | None = None) -> list[Plant]:
    """Every canary plant the chain `entries` started, in chain order, with its outcome, its removes and its keeping;
    `failures` maps a failed call entry's seq to its run record's failure word, where the records were read."""
    found: list[Plant] = []
    closing = next((e for e in entries if e.get("kind") == audit.CLOSED and isinstance(e.get("data"), dict)), None)
    kept = _kept_planted(closing) if closing is not None else []
    calls = [e for e in entries if e.get("kind") == "call" and isinstance(e.get("data"), dict)]
    starts = _starts(entries)
    for start in entries:
        data = start.get("data")
        if start.get("kind") != audit.CALL_STARTED or not isinstance(data, dict) or not isinstance(data.get("plant_doc"), dict) \
                or not isinstance(data.get("call_id"), str):
            continue
        seq, call_id, doc = start["seq"], data["call_id"], data["plant_doc"]
        outcome = next((e for e in calls if type(e["data"].get("start_entry")) is int and e["data"]["start_entry"] == seq), None)
        removes = tuple(e for e in calls if isinstance(e["data"].get("removes"), dict) and e["data"]["removes"].get("call_id") == call_id
                        and e["data"]["removes"].get("start_entry") == seq)
        plant = Plant(start, call_id, doc.get("endpoint"), doc.get("document"), outcome, removes, None, None, closing_entry(entries, start),
                      dict(failures or {}))
        removed = next((e for e in removes if plant.remove_word(e, starts) is None), None)
        found.append(replace(plant, removed=removed, kept=closing if removed is None and call_id in kept else None))
    return found


def _plants(chain: _Chain, failures: Mapping[int, Any] | None = None, renderer: str = RENDERER) -> list[Line]:
    """Section 9's line for each canary plant that started, in chain order (`plants`): its start entry, its endpoint id
    (from knight.report/6 on of AI_ENDPOINT_KIND, so the sanitized tier names it by an E- handle, as section 7 does: the
    scope holds the id to no shape, so it may be a host or an address; a renderer in NO_AI keeps its bytes),
    its document id and its outcome in fixed words, then the remove that finished, or the fixed words NOT_REMOVED, or
    KEPT_PLANTED with the engagement_closed entry that signed it, with each remove that did not finish and how it ended.
    The claim rests on the start, the outcome, every remove and the close that kept it."""
    lines: list[Line] = []
    starts = _starts(chain.entries)
    endpoint_kind = "name" if renderer in NO_AI else AI_ENDPOINT_KIND
    for p in plants(chain.entries, failures):
        parts: list[Part] = [f"Canary plant started at audit chain entry {p.start['seq']}, endpoint ", _v(p.endpoint, endpoint_kind),
                             ", document ", _v(p.document, "hash"), f": {p.word}; "]
        if p.removed is not None:
            parts.append(f"removed by the call at audit chain entry {p.removed['seq']}.")
        else:
            said = NOT_REMOVED if p.kept is None else f"{KEPT_PLANTED} at audit chain entry {p.kept['seq']}"
            tried = [f"its remove at audit chain entry {r['seq']} {p.remove_word(r, starts)}" for r in p.removes]
            parts.append("; ".join([said, *tried]) + ".")
        called = [e for e in (p.outcome, *p.removes) if e is not None]
        seqs = [p.start["seq"], *(e["seq"] for e in called), *([] if p.kept is None else [p.kept["seq"]])]
        lines.append(_fact(chain.claim("call", seqs, [e["data"].get("record_sha256") for e in called]), *parts))
    return lines


def plant_lines(entries: list[dict[str, Any]]) -> list[str]:
    """Section 9's plant lines as plain text, from the chain `entries` alone: a closed engagement's store is shredded,
    so its report cannot be built, and this is how a plant its close kept is read."""
    if not entries:
        return []
    return ["".join(part if isinstance(part, str) else part.text for part in line.parts) for line in _plants(_Chain(entries))]


# The result fields of a run record section 10 counts by name, each with the words for one and for many.
COUNTED_KINDS = {"alerts": ("alert", "alerts"), "assets": ("port record", "port records"), "pages": ("page", "pages"), "responses": ("reply", "replies"),
                 "injections": ("injection point", "injection points"), "paths": ("path", "paths")}


def _binary_hashes(chain: _Chain, calls: list[Ran], renderer: str) -> list[Line]:
    """Section 10's lines on what a call on a binary kept, in the full tier alone: each program of a file by its place, its
    length and its SHA-256, each file REA took out of a package the same way, and the SHA-256 of the export or the answer a function list or an overview was read from. The
    SHA-256 of a program is of ARTIFACT_KIND, so free text that quotes one is scrubbed as the file's own is."""
    lines: list[Line] = []
    for call in calls if renderer not in NO_ARTIFACTS else ():
        sha = call[1].get("artifact")
        if not isinstance(sha, str):
            continue
        claim = chain.claim("call", _done([call]), _call_hashes([call]))
        on: list[Part] = ["Run ", _v(call[1].get("run_id"), "id"), ", artifact ", _v(sha, ARTIFACT_KIND)]
        for field in _re_fields(renderer):
            for _call, record in _re_records([call], sha, field):
                for program in record["programs"] if field == "re_identities" else ():
                    lines.append(_fact(claim, *on, f": program at byte {program['offset']}, {_plural(program['size'], 'byte', 'bytes')}, SHA-256 ",
                                       _v(program["sha256"], ARTIFACT_KIND), ".", full_only=True))
                # One too large to hand over stands at the place the call began at, and counts as a file.
                for n, piece in enumerate(record["pieces"] if field == "re_pieces" else (), start=record.get("begin", 0) + record.get("large", 0) + 1):
                    lines.append(_fact(claim, *on, f": file {n} of those taken out of it, {_plural(piece['size'], 'byte', 'bytes')}, SHA-256 ", _v(piece["sha256"], ARTIFACT_KIND), ".", full_only=True))
                for key, said in (("export_sha256", "Ghidra's export"), ("answer_sha256", "REA's answer")):
                    if key in record:
                        lines.append(_fact(claim, *on, f": {said} has SHA-256 ", _v(record[key], "hash"), ".", full_only=True))
                if field == "re_functions" and record["contents"] is not None:
                    lines.append(_fact(claim, *on, ": what stands behind Ghidra's export has SHA-256 ", _v(record["contents"]["sha256"], "hash"), ".", full_only=True))
    return lines


def _machine_only(chain: _Chain, calls: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]], candidates: list[dict[str, Any]], osint: list[dict[str, Any]], renderer: str,
                  places: list[Line]) -> Section:
    lines: list[Line] = [_text("Results Knight produced that no person validated. These are not findings and carry no severity.")]
    for f in candidates:
        lines += _row(f).section10(chain, f, renderer)
    for entry, data, body in calls:
        parts: list[Part] = ["Run ", _v(data.get("run_id"), "id"), ", record ", _v(data.get("record"), "name"), ": lane ", _v(data.get("lane"), "name"), ", tool ",
                             _v(data.get("tool"), "name"), ", profile ", _v(data.get("profile"), "name"), " on ", *_on(data)]
        if data.get("resolved_address"):
            parts += [" at ", _v(data.get("resolved_address"), "address")]
        counts = []
        for field, (one, many) in (*COUNTED_KINDS.items(), *((f, (one, many)) for f, (_check, one, many) in _re_fields(renderer).items() if renderer not in NO_ARTIFACTS)):
            if isinstance(body.get(field), list):
                counts.append(_plural(len(body[field]), one, many))
        if renderer not in NO_COUNTS:
            # The kinds the list above does not name, a disguised crawl's pages among them, in one count; a binary's records are
            # named above from knight.report/17 on.
            named = set(COUNTED_KINDS) | (set() if renderer in NO_ARTIFACTS else set(_re_fields(renderer)))
            others = sum(len(body[field]) for field in set(parse.RECORD_FIELD.values()) - named if isinstance(body.get(field), list))
            counts += [_plural(others, "other result", "other results")] if others else []
        parts.append(": " + (", ".join(counts) if counts else "no parsed results"))
        open_ports = [a for a in body.get("assets") or [] if isinstance(a, dict) and a.get("state") == "open"]
        for i, a in enumerate(open_ports):
            parts += ["; open ports " if i == 0 else ", ", _v(a.get("address"), "address"), " ", _v(f"{a.get('port')}/{a.get('protocol')} {a.get('service') or ''}".strip(), "text")]
        parts.append(".")
        lines.append(_fact(chain.claim("call", [entry["seq"]], [data.get("record_sha256"), data.get("evidence_sha256")]), *parts, full_only=True))
    lines += [*_binary_hashes(chain, calls, renderer), *places]
    for r in osint:
        facts: list[Any] = r["facts"] if isinstance(r.get("facts"), list) else []
        cands = [x for x in facts if isinstance(x, dict) and x.get("candidate")]
        lines.append(_fact(chain.claim("osint_facts", [r["seq"]], [_osint_sha(chain, r)]), "OSINT source ", _v(r.get("source"), "name"), " on ", _v(r.get("subject_kind"), "name"),
                           " ", _v(r.get("subject"), "host"), ", run ", _v(r.get("run_id"), "id"),
                           f": {_plural(len(facts), 'fact', 'facts')}, {_plural(len(cands), 'candidate', 'candidates')}.", full_only=True))
    return Section(10, "Appendix: machine-only results", tuple(lines), full_only=True)


def _tester(notes: Notes) -> Section:
    t = notes.data["tester"]
    lines = (
        _text("I reviewed every finding in section 4, and I am the tester of record for this report."),
        _prose(f"Name: {t['name']}\nOrganization: {t['organization']}\nQualifications: {t['qualifications']}\nIndependence: {t['independence']}"),
        _text("Signature: the ", _v("report_signed", "name"), " entry that names this file's SHA-256."),
    )
    return Section(11, "Tester of record", lines)


# --- sections 6, 7 and 8: what did not produce a finding, what was not tested, and the stops --------------------


Ran = tuple[dict[str, Any], dict[str, Any], dict[str, Any]]
# The outcomes of a call or an OSINT query that did not finish, as the run loop and the OSINT lane write them, and
# `abandoned`, a call whose runner was lost after the commit point, which reads as "outcome unknown".
UNFINISHED = ("refused", "failed", "halted")
ABANDONED = "abandoned"
OSINT_QUERY = "osint_query"
UNCLASSIFIED = "unclassified: the entry records no failure class"
# What Knight does not test by design, in every report, one table per renderer (`by_design`). Each row is fixed text
# that rests on no chain entry, so it carries no claim; the table's SHA-256 is in the report and in its
# `report_rendered` entry. BY_DESIGN_3 is the table knight.report/1 to /4 printed, kept so a report any of them wrote
# renders and lints as it did; BY_DESIGN is the table knight.report/5 prints, kept for the same reason, and BY_DESIGN_6
# the table of knight.report/6 to knight.report/11. BY_DESIGN_12 is the table of knight.report/12 to /18.
BY_DESIGN_3: tuple[tuple[str, str], ...] = (
    ("Denial of service", "No Knight profile floods or exhausts a target."),
    ("Social engineering, including phishing", "Knight has no lane for phishing or any other social engineering."),
    ("Exploit class web work", "ZAP's active scan, out of band callbacks, the two account replayer and the browser crawl come in milestone M3b; "
                               "this version runs ZAP's passive baseline only."),
    ("Authenticated testing", "This version of Knight holds no account on a target; every web call ran without logging in."),
    ("Mobile applications", "Knight has no lane for mobile applications."),
)
BY_DESIGN_3_SHA256 = hashlib.sha256(json.dumps(BY_DESIGN_3, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
# The honest sentence of decision 0020, as amended, in the report's words.
BY_DESIGN: tuple[tuple[str, str], ...] = (
    ("Denial of service", "No Knight profile floods or exhausts a target."),
    ("Social engineering, including phishing", "Knight has no lane for phishing or any other social engineering."),
    ("Exploit class web work", "ZAP's active scan runs, under a signed approval, in knight-net: a virtual machine of Knight's own, confined from "
                               "the host's side, where each call runs under runc behind its own guard and records its isolation basis. It does not "
                               "run under gVisor; decision 0020 records why, and the risks that remain. Out of band callbacks, the two account "
                               "replayer and the browser crawl come later in milestone M3b."),
    ("Authenticated testing", "This version of Knight holds no account on a target; every web call ran without logging in."),
    ("Mobile applications", "Knight has no lane for mobile applications."),
)
BY_DESIGN_SHA256 = hashlib.sha256(json.dumps(BY_DESIGN, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
# knight.report/6 adds two rows: the MCP lane refuses a stdio server, and the ai lane's attacker and scorer
# models run on a local runner only (Decision 7).
STDIO_ROW = ("MCP servers run as a local program (stdio)",
             "Knight refuses a stdio server in this version. Starting one would run untrusted code on Knight's own machine, which only a "
             "later virtual machine path may do. Servers reached over the network are tested.")
HOSTED_ROW = ("Hosted AI models",
              "Knight's attacker and scorer models run on a local runner only in this version, so no hosted model was used for them: a "
              "hosted model would carry planted canary text off the machine.")
BY_DESIGN_6: tuple[tuple[str, str], ...] = (*BY_DESIGN, STDIO_ROW, HOSTED_ROW)
BY_DESIGN_6_SHA256 = hashlib.sha256(json.dumps(BY_DESIGN_6, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
# knight.report/12 says what is true whether a sign-in, a callback or a crawl ran or not: the older rows denied a login a finding
# could stand on, and said that callbacks, the two account replayer and the browser crawl come later.
SIGN_IN_ROW = ("Authenticated testing",
               "Knight signs in only with a test account the signed scope names, in a call that names it. ZAP's scans and the crawls run "
               "without signing in, so what only a signed-in user sees is not scanned there.")
EXPLOIT_ROW = ("Exploit class web work",
               "ZAP's active scan runs, under a signed approval, in knight-net: a virtual machine of Knight's own, confined from "
               "the host's side, where each call runs under runc behind its own guard and records its isolation basis. It does not "
               "run under gVisor; decision 0020 records why, and the risks that remain. Exploit class web work that no signed approval "
               "named did not run. Knight reads callbacks from its own listener alone, so a blind weakness on a target that cannot reach that "
               "listener is not shown.")
BY_DESIGN_12: tuple[tuple[str, str], ...] = tuple({SIGN_IN_ROW[0]: SIGN_IN_ROW, EXPLOIT_ROW[0]: EXPLOIT_ROW}.get(row[0], row) for row in BY_DESIGN_6)
BY_DESIGN_12_SHA256 = hashlib.sha256(json.dumps(BY_DESIGN_12, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def by_design(renderer: str) -> tuple[tuple[tuple[str, str], ...], str]:
    """The by-design table `renderer` prints and its SHA-256: BY_DESIGN_3 for the renderers of BEFORE_THE_BASIS,
    BY_DESIGN for knight.report/5, BY_DESIGN_6 for the rest of NO_DISGUISE, and BY_DESIGN_12 for any other, so lint compares a
    report naming a renderer this version does not hold with the newest."""
    if renderer in BEFORE_THE_BASIS:
        return BY_DESIGN_3, BY_DESIGN_3_SHA256
    if renderer in NO_AI:
        return BY_DESIGN, BY_DESIGN_SHA256
    if renderer in NO_DISGUISE:
        return BY_DESIGN_6, BY_DESIGN_6_SHA256
    return BY_DESIGN_12, BY_DESIGN_12_SHA256


def _class(data: dict[str, Any]) -> list[Part]:
    """The failure class of a call or query entry, through failure.of; `UNCLASSIFIED` when the entry records none."""
    cls = failure.of(data)
    return ["class ", _v(cls, "name")] if cls is not None else [f"class {UNCLASSIFIED}"]


def _reasons(data: dict[str, Any]) -> str:
    said = data.get("reasons")
    return "; ".join(str(r) for r in said) if isinstance(said, list) and said else "no reason recorded"


# The value kind of a lane, tool or profile a call entry names that Knight's catalog does not hold. The
# run loop holds a refused call's lane and tool to non-empty text alone and writes them as given, so either may be
# anything; the sanitized tier prints such a value as a P- handle, as it prints a parameter, and lint rule 7 searches
# it, since it is not a kept kind. A name the catalog holds stays a name. Under the renderers of NO_OPEN_STARTS such a
# value is built as a name, as it was (_as_before).
UNCATALOGUED_KIND = "uncatalogued_name"


def _catalog_names() -> tuple[frozenset[str], dict[str, frozenset[str]]]:
    """Every lane the catalog's tools name, and each tool's catalog profiles and planned profiles, read from the
    catalog's bytes as they are now, so a catalog that changes is read again."""
    return _names_of(tools.catalog_path().read_bytes())


@functools.lru_cache(maxsize=4)
def _names_of(raw: bytes) -> tuple[frozenset[str], dict[str, frozenset[str]]]:
    catalog = tools.parse_catalog(raw)
    lanes = frozenset(lane for t in catalog.values() if isinstance(t, dict) and isinstance(t.get("lanes"), list)
                      for lane in t["lanes"] if isinstance(lane, str))
    profiles = {name: frozenset([*(t["profiles"] if isinstance(t.get("profiles"), dict) else {}),
                                 *(p for p in t.get("planned_profiles") or [] if isinstance(p, str))])
                for name, t in catalog.items() if isinstance(t, dict)}
    return lanes, profiles


def _on(data: dict[str, Any]) -> list[Part]:
    """What a call was about, as a line names it after "on" or "to": its target or, for a call on a binary, "artifact" and
    its SHA-256, which the sanitized tier prints as its R- handle. A call the gate refused can name both, or an artifact
    that is no SHA-256, or, in the lane that reads binaries, nothing at all; each is said, and none reads as None.

    A call on a recorded cluster file names no target either, and is said in fixed words that name no cluster.
    A renderer of NO_ARTIFACTS reads entries `_before_artifacts` marked, and names the target alone, as it did."""
    target, artifact = data.get("target"), data.get("artifact")
    if _of_a_cluster(data):
        return ["a recorded cluster file"]
    if artifact is NOT_READ or (artifact is None and (target is not None or data.get("lane") != profile.ARTIFACT_LANE)):
        return [_v(target, "host")]
    said: list[Part] = ["no artifact named"]
    if artifact is not None:
        whole = isinstance(artifact, str) and OWN_SHA256.fullmatch(artifact) is not None
        said = ["artifact ", _v(artifact, ARTIFACT_KIND if whole else UNCATALOGUED_KIND)]
    return said if target is None else [*said, " and target ", _v(target, "host")]


def _of_a_cluster(data: dict[str, Any]) -> bool:
    """True for a call on a recorded cluster file, which has no target and no network, as a call on a binary has none."""
    return data.get("target") is None and data.get("lane") == profile.CLUSTER_LANE


def _of_a_binary(data: dict[str, Any]) -> bool:
    """True for a call on a binary, which has no target and no network, so no line gives it a target or says that it may
    have reached one. Never for a renderer of NO_ARTIFACTS, whose entries `_before_artifacts` marked."""
    artifact = data.get("artifact")
    return data.get("target") is None and artifact is not NOT_READ and (artifact is not None or data.get("lane") == profile.ARTIFACT_LANE)


def _entry_said(entry: Any, renderer: str) -> list[Part]:
    """The scope entry a planner's note is about: a host, or a binary by its SHA-256, alone or with a place in it behind an
    @ (rule set re-2), which the sanitized tier prints as the binary's R- handle and a P- handle of the place."""
    sha, _at, place = entry.partition("@") if isinstance(entry, str) else ("", "", "")
    if renderer in NO_ARTIFACTS or not OWN_SHA256.fullmatch(sha):
        return [_v(entry, "host")]
    said: list[Part] = ["artifact ", _v(sha, ARTIFACT_KIND)]
    return [*said, " at ", _v(place, "path")] if place else said


def _subject(data: dict[str, Any]) -> str:
    """What a call was about, as the key its lines are grouped by: two calls on two binaries never share one, though
    neither has a target."""
    target, artifact = data.get("target"), data.get("artifact")
    if _of_a_cluster(data):
        return f"cluster file {data.get('cluster_file')}"
    return str(target) if artifact is None or artifact is NOT_READ else f"{target} artifact {artifact}"


# What `_before_artifacts` writes in an entry's `artifact` for a renderer that reads none. JSON holds no such value there:
# the run loop writes a SHA-256, and a refused call's own word is text.
NOT_READ = False


def _before_artifacts(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """`entries` as a renderer of NO_ARTIFACTS reads them: each call entry's artifact marked NOT_READ. The sequence numbers
    and hashes the claims name are the chain's own."""
    return [{**e, "data": {**e["data"], "artifact": NOT_READ}} if isinstance(e.get("data"), dict)
            and (e["data"].get("artifact") is not None or e["data"].get("lane") == profile.ARTIFACT_LANE) else e for e in entries]


def _where(data: dict[str, Any], profile: bool = True) -> list[Part]:
    """The target or the binary, the lane, tool and profile of a call or query entry; with `profile` false, the first three alone, for a
    `call_started` entry, which records no profile (commit.entry_data). A lane, tool or profile the catalog does not
    hold is of UNCATALOGUED_KIND, any other a name."""
    lanes, profiles = _catalog_names()
    lane, tool, prof = data.get("lane"), data.get("tool"), data.get("profile")
    of_tool = profiles.get(tool) if isinstance(tool, str) else None
    held = (lane is None or (isinstance(lane, str) and lane in lanes), tool is None or of_tool is not None,
            prof is None or prof == "" or (of_tool is not None and isinstance(prof, str) and prof in of_tool))
    kinds = ["name" if ok else UNCATALOGUED_KIND for ok in held]
    on = _on(data)
    named: list[Part] = [*(["target "] if isinstance(on[0], Value) else []), *on, ", lane ", _v(lane, kinds[0]), ", tool ", _v(tool, kinds[1])]
    return [*named, ", profile ", _v(prof, kinds[2])] if profile else named


def _covers(entry: str, target: str) -> bool:
    """True when a call to `target` covers the scope target `entry`: the same name or address, or an address in its range."""
    try:
        if records.canonical_target(entry) == records.canonical_target(target):
            return True
    except records.RecordError:
        return False
    try:
        return ipaddress.ip_address(target) in ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return False


def address_counts(sc: dict[str, Any], entry: str, calls: Iterable[tuple[str, str | None]]) -> tuple[int, int] | None:
    """How many addresses of the scope entry `entry` the calls, each a target and the address the gate approved, named, each
    once, and how many the scope leaves in it: an address the scope excludes or flags as a decoy is no part of either. A range's
    are its own and a name's are those the scope lists for it (`resolved`). None for a name with none listed, for one address,
    and when a call's target is the range itself."""
    out = [e for e in [*(sc.get("excluded") or []), *(sc.get("flagged_decoys") or [])] if isinstance(e, str)]
    try:
        net = ipaddress.ip_network(entry, strict=False)
    except ValueError:
        listed = [a for name, held in (sc.get("resolved") or {}).items() if _covers(str(name), entry) for a in held or [] if isinstance(a, str)]
        left = {records.canonical_target(a) for a in listed if not any(_covers(e, a) for e in out)}
        return (len(left & {records.canonical_target(address) for target, address in calls if address and _covers(entry, target)}), len(left)) if left else None
    named: set[Any] = set()
    for target, _address in calls:
        try:
            named.add(ipaddress.ip_address(target))
        except ValueError:
            if _covers(target, entry):
                return None
    if net.num_addresses == 1:
        return None
    gone: list[Any] = []
    for e in out:
        try:
            one = ipaddress.ip_network(e, strict=False)
        except ValueError:
            continue
        if one.version == net.version and one.overlaps(net):
            gone.append(one if one.prefixlen > net.prefixlen else net)
    gone = list(ipaddress.collapse_addresses(gone))
    return sum(a in net and not any(a in one for one in gone) for a in named), net.num_addresses - sum(one.num_addresses for one in gone)


def called_at(data: dict[str, Any]) -> tuple[str, str | None]:
    """A call entry's target and the address it was approved for or started on, None when it holds neither."""
    address = data.get("resolved_address") or data.get("address")
    return str(data.get("target")), str(address) if address else None


def _called_part(chain: _Chain, sc: dict[str, Any], entry: str, shown: list[Ran], calls_at: list[dict[str, Any]]) -> list[Line]:
    """Section 7's line for a scope target of which one address answered and not every one did, from knight.report/15 on:
    how many of its addresses in scope calls named, and how many are shown to have answered (asked.answered).
    Before it, the first address that answered took the whole target off the section. The client's tier says so without the
    numbers, since how large a range is tells whose it is."""
    answered = address_counts(sc, entry, [called_at(c[1]) for c in shown])
    if answered is None or answered[0] >= answered[1]:
        return []
    tried = [e for e in calls_at if _covers(entry, str(e["data"].get("target")))]
    named = address_counts(sc, entry, [called_at(e["data"]) for e in tried]) or answered
    claim = chain.claim("call", [e["seq"] for e in tried], [e["data"].get("record_sha256") for e in tried])
    of = "1 address" if answered[1] == 1 else f"{answered[1]} addresses"
    full = Line("fact", ("Called in part: target ", _v(entry, "host"), f": of its {of} in scope calls named {named[0]}, and {answered[0]} "
                         f"{'is' if answered[0] == 1 else 'are'} shown to have answered, so nothing is shown of the others."), claim, full_only=True)
    clean = Line("fact", ("Called in part: target ", _v(entry, "host"), ": not every address in scope is shown to have answered, so nothing is shown of the others."),
                 claim, sanitized_only=True)
    return [full, clean]


def web_section10(chain: _Chain, f: dict[str, Any], renderer: str) -> list[Line]:
    """Section 10's line for one web candidate: where ZAP saw it, its ZAP risk and sources (the web row of findings.LANES).
    The WebSocket Origin candidate names the one account its upgrade call signed in as, and a race condition
    candidate the uses its calls allowed and the scan's finding its request came from.
    The two-account read's candidate names the two accounts in place of a ZAP risk, in the full tier alone."""
    if findings.judged_kind(f) is findings.UPGRADE_KIND:
        return [_fact(chain.claim("finding", _finding_seqs([f], renderer), _finding_hashes([f])), "Candidate ", _v(f["id"], "id"), ": ",
                      _v(f["title"], TITLE), " at ", _v(f["location"]["url"], "url"), ", account ", _v(f["standards"]["account"], "name"),
                      f" signed in, asked from a foreign Origin, {_plural(len(f['sources']), 'source', 'sources')}.", full_only=True)]
    if findings.judged_kind(f) is findings.WORKFLOW_KIND:
        return [_fact(chain.claim("finding", _finding_seqs([f], renderer), _finding_hashes([f])), "Candidate ", _v(f["id"], "id"), ": ",
                      _v(f["title"], TITLE), ", the flow that starts at ", _v(f["location"]["url"], "url"), f", step {f['standards']['skip']} left out of the second run, account ",
                      _v(f["standards"]["account"], "name"), f" signed in, {_plural(len(f['sources']), 'source', 'sources')}.", full_only=True)]
    if findings.judged_kind(f) is findings.RACE_KIND:
        return [_fact(chain.claim("finding", _finding_seqs([f], renderer), _finding_hashes([f])), "Candidate ", _v(f["id"], "id"), ": ",
                      _v(f["title"], TITLE), " at ", _v(f["location"]["url"], "url"), f", allowed {verify_web._uses(f['standards']['limit'])}, raced from finding ",
                      _v(f["standards"]["scan_finding"], "id"), f", {findings._bursts(len(f['sources']))}.", full_only=True)]
    if findings.is_access(f):
        std = f["standards"]
        return [_fact(chain.claim("finding", _finding_seqs([f], renderer), _finding_hashes([f])), "Candidate ", _v(f["id"], "id"), ": ",
                      _v(f["title"], TITLE), " at ", _v(f["location"]["url"], "url"), ", account ", _v(std["account"], "name"),
                      " reading what account ", _v(std["owner_account"], "name"), f" owns, {_plural(len(f['sources']), 'source', 'sources')}.",
                      full_only=True)]
    if findings.scan_kind(f) is not None:
        n = web_checks.scans(findings.scan_kind(f) or "")
        return [_fact(chain.claim("finding", _finding_seqs([f], renderer), _finding_hashes([f])), "Candidate ", _v(f["id"], "id"), ": ",
                      _v(f["title"], TITLE), " at ", _v(f["location"]["url"], "url"), f", {_plural(len(f['sources']), 'source', 'sources')}. "
                      f"Knight verify looks again with {_plural(n, 'fresh scan', 'fresh scans')}, each under a signed approval of its own "
                      "(knight verify --emit-calls, then knight approve --call).", full_only=True)]
    said: list[Part] = ["Candidate ", _v(f["id"], "id"), ": ", _v(f["title"], TITLE), " at ", _v(f["location"]["url"], "url"), ", ZAP risk ",
                        _v(f["severity"]["risk"], "name"), f", {_plural(len(f['sources']), 'source', 'sources')}"]
    if f.get("evidence_excerpt"):
        said += [", excerpt ", _v(f["evidence_excerpt"], "excerpt")]
    if f.get("attack"):
        said += [", attack ", _v(f["attack"], "excerpt")]
    return [_fact(chain.claim("finding", _finding_seqs([f], renderer), _finding_hashes([f])), *said, ".", full_only=True)]


# How section 7's lines on calls whose results reached no judge open, the lines that say why a started call has no outcome
# (NO_OUTCOME) among them: section 6 never says that every finding was verified above one of them (`_results_missing`).
NO_OUTCOME = "Started, no outcome recorded at this head: "
RESULTS_MISSING = ("Not judged: ", "Open or closed not known: ", "Login not known: ", NO_OUTCOME)
# The ends of a call that ran and left no result Knight uses.
UNUSED_ENDS = {"failed": "failed", "halted": "was cut short by a stop", ABANDONED: "was abandoned"}


def _scan_calls(renderer: str) -> frozenset[tuple[str, str, str | None]]:
    """The calls findings are taken from (findings.SCAN_CALLS) as `renderer` knows them: a race from knight.report/14 on, smugglex and
    the cache scanner from knight.report/15 on, and the calls of LATER_LANES from knight.report/19 on."""
    return (findings.SCAN_CALLS - ({("web", *findings.RACE_SOURCE)} if renderer in NO_RACES else set())
            - ({("web", *row.source) for row in findings.SCAN_KINDS.values()} if renderer in NO_RANGE_PART else set())
            - ({call for call in findings.SCAN_CALLS if call[0] in LATER_LANES} if renderer in NO_LATER_LANES else set()))


def _unused_scans(chain: _Chain, renderer: str) -> list[dict[str, Any]]:
    """The chain entry of each call findings are taken from (findings.SCAN_CALLS) that ran and left no result Knight uses
    (UNUSED_ENDS), from knight.report/13 on. An abandoned call's entry names no profile, since the start knight reconcile
    writes it from records none (reconcile._abandoned), so it goes by its lane and tool."""
    if renderer in BEFORE_13:
        return []
    scans = {(lane, tool) for lane, tool, _profile in _scan_calls(renderer)}
    return [e for e in chain.entries if e.get("kind") == "call" and isinstance(d := e.get("data"), dict) and d.get("status") in UNUSED_ENDS
            and ((d.get("lane"), d.get("tool"), d.get("profile")) in _scan_calls(renderer)
                 or d["status"] == ABANDONED and d.get("profile") is None and (d.get("lane"), d.get("tool")) in scans)]


def _scans_not_judged(chain: _Chain, renderer: str) -> list[Line]:
    """Section 7's line for each such call, one for each place and end. A failed inspect call has its server's line (`_not_judged`)."""
    groups: dict[tuple[str, ...], list[dict[str, Any]]] = {}
    for e in _unused_scans(chain, renderer):
        d = e["data"]
        if d["status"] != "failed" or (d["lane"], d["tool"], d["profile"]) != ("mcp", *findings.MCP_SOURCE):
            groups.setdefault((d["status"], str(d.get("target")), d["lane"], d["tool"], str(d.get("profile"))), []).append(e)
    return [_fact(chain.claim("call", [e["seq"] for e in group], [e["data"].get("record_sha256") for e in group]), "Not judged: results of ",
                  *_where(group[0]["data"], profile=group[0]["data"].get("profile") is not None), f", {_plural(len(group), 'call', 'calls')}: {'it' if len(group) == 1 else 'each'} {UNUSED_ENDS[key[0]]}, "
                  "so nothing it returned was used. A finding it saw is in no section of this report.")
            for key, group in groups.items()]


def _results_missing(chain: _Chain, not_tested: Section, renderer: str) -> int:
    """How many calls ran, or may have, whose results reached no judge, from knight.report/13 on: those of `_unused_scans`
    and those any line of section 7 names that opens as RESULTS_MISSING does. A start records no profile, so one counts
    when findings are taken from a call of its lane and tool."""
    if renderer in BEFORE_13:
        return 0
    seqs = {e["seq"] for e in _unused_scans(chain, renderer)}
    scans = {(lane, tool) for lane, tool, _profile in _scan_calls(renderer)}
    for line in not_tested.lines:
        opening = line.parts[0] if line.parts else ""
        if line.claim is None or not isinstance(opening, str) or not opening.startswith(RESULTS_MISSING):
            continue
        for seq, _hash in line.claim.entries:
            d = chain.by_seq[seq]["data"]
            if not opening.startswith(NO_OUTCOME) or (d.get("lane"), d.get("tool")) in scans:
                seqs.add(seq)
    return len(seqs)


# Why a check or a technique that said vulnerable is no finding (findings.unfiled_check), said on its line of section 6.
SCAN_UNFILED = {
    "gateway": "it met a status of 408, 429 or 500 and above, which a gateway or a rate limit gives whatever was asked, or one Knight could not read, so "
               "Knight files no finding on it. A true hole can make a front end answer so too, so a person may look.",
    "cut": "it did not run to its end, so Knight files no finding on it. Scan again.",
}


SCAN_CALLED = {web_checks.SMUGGLING: "smugglex's {word} check", web_checks.POISONING: "the cache scanner's {word} technique"}


def _unfiled_lines(chain: _Chain, calls: list[Ran], renderer: str) -> list[Line]:
    """Section 6's lines, from knight.report/15 on, on each check or technique that said vulnerable and is no finding: one
    for each target, port, word and why, resting on the calls that said it."""
    groups: dict[tuple[str, Any, str, str, str], list[Ran]] = {}
    for c in calls if renderer not in NO_RANGE_PART else []:
        call, rows = c[2].get("call"), c[2].get(findings.WEB_CHECKS_FIELD)
        if not isinstance(call, dict) or not isinstance(rows, list):
            continue
        for record in rows:
            unfiled = findings.unfiled_check(call, record)
            if unfiled is not None:
                port = record.get("port")
                groups.setdefault((str(c[1].get("target")), port if type(port) is int else None, *unfiled), []).append(c)
    return [_fact(chain.claim("call", _done(group), _call_hashes(group)), "Said vulnerable and no finding: target ", _v(target, "host"),
                  f"{'' if port is None else f', port {port}'}, {SCAN_CALLED[kind].format(word=word)}, {_plural(len(group), 'call', 'calls')}: {SCAN_UNFILED[why]}")
            for (target, port, kind, word, why), group in groups.items()]


def _finder_lines(chain: _Chain, calls: list[Ran], renderer: str) -> list[Line]:
    """Section 6's lines on Knight's own parameter finder, from knight.report/14 on: one for each page and answer, with
    the names that changed the page, each of the kind a finding's parameter is. A name is a place to test and no finding, and a
    run that found none says what its silence cannot tell. A record off its form (asked.finder) is said, and none of it prints."""
    groups: dict[tuple[str, asked.Finder | None], list[Ran]] = {}
    for c in calls if renderer not in NO_COUNTS else []:
        if (c[1].get("lane"), c[1].get("tool")) == asked.FINDER:
            groups.setdefault((str(c[1].get("target")), asked.finder(c[1], c[2])), []).append(c)
    lines: list[Line] = []
    for (target, seen), group in groups.items():
        said: list[Part] = ["Parameter names looked for: target ", _v(target, "host")]
        if seen is None:
            said.append(f", {_plural(len(group), 'call', 'calls')}: its record is not one the parameter finder writes, so nothing is said of what it found.")
        else:
            path, _mark, query = seen.page.partition("?")
            said += [f", port {seen.port}, page ", _v(path, "path")]
            if query:
                said += [", query ", _v(query, "param")]
            said.append(f", {_plural(len(group), 'call', 'calls')}: {seen.names} names tried, and ")
            said.append(f"{len(seen.found)} {'changes' if len(seen.found) == 1 else 'change'} the page: " if seen.found else "none changes the page")
            for i, name in enumerate(seen.found):
                said += [", " if i else "", _v(name, "param")]
            said.append("." + (" Random names change it too, so a name may be hidden behind that." if seen.hidden else "")
                        + (f" {_plural(seen.unresolved, 'time', 'times')} a guess changed it and no single name did so again, so a name may be hidden there."
                           if seen.unresolved else "")
                        + (" A name that changes a page is a place to test and no finding." if seen.found else
                           " Knight cannot tell a page with no such name from a filter or a sign-in form that answers every request alike."))
        lines.append(_fact(chain.claim("call", _done(group), _call_hashes(group)), *said))
    return lines


# --- what was learned of each binary ----------------------------------------------------------------


# The record fields the reverse engineering tools fill, each with its parser's own check of one record and the words section
# 10 counts it by. No record holds a finding: M7 describes a binary and proves nothing about it. A record its check does not
# keep stops the whole report, so whoever changes a record's form keeps the old form's reader for the engagements that hold it.
RE_FIELDS: dict[str, tuple[Callable[..., dict[str, Any]], str, str]] = {
    "re_identities": (functools.partial(parse.re_identify_record, ordered=False), "description", "descriptions"),
    "re_functions": (parse.ghidra_record, "function list", "function lists"),
    "re_overviews": (functools.partial(parse.rea_record, ordered=False), "overview", "overviews"),
}
# The one more field, of the files REA took out of a package, which no renderer of NO_PACKAGES reads.
RE_ALL: dict[str, tuple[Callable[..., dict[str, Any]], str, str]] = {
    **RE_FIELDS, "re_pieces": (functools.partial(parse.rea_pieces_record, ordered=False), "list of a package's files", "lists of a package's files")}


def _re_fields(renderer: str) -> dict[str, tuple[Callable[..., dict[str, Any]], str, str]]:
    return RE_FIELDS if renderer in NO_PACKAGES else RE_ALL


BINARIES_SAID = ("What Knight's tools read of each artifact the scope lists. These lines describe a file: none is a finding, and none says that a "
                 "file is safe. Something not seen is something the tool did not see, which does not show that it is missing.")
# The same from knight.report/18 on, whose lines speak of files taken out of a listed one as well.
FILES_SAID = BINARIES_SAID.replace("each artifact the scope lists.", "each artifact the scope lists, and of each file that was taken out of one and read.")
# What section 7 says when the scope lists a binary, whatever the tester's notes say.
NO_FLAW_SOUGHT = "Flaws in an artifact: not looked for. Knight describes a binary and can rank places in it for a person to read; it does not test it for flaws."
# What section 6 says of a binary no finished call of one of the tools holds a record of: a reader is told what was not tried.
NOT_READ_BY = {"re_identities": "no description, since no finished call of re-identify on it holds one.",
               "re_functions": "no function list, since no finished call of Ghidra on it holds one.",
               "re_overviews": "no overview, since no finished call of REA on it holds one."}
COUNTED_APART = "Ghidra and REA count functions each by its own rule, so their numbers need not agree."
# What each action of REA's driver asks about (parse.REA_QUESTIONS), in the report's words; binary_overview asks nothing beside its counts.
REA_ASKED_ABOUT = {
    "whole_program": "the whole program: its parts, names and strings", "functions": "each function: its code, calls and data",
    "one_address": "one address in it", "look_for": "Knight's own list of words and functions to look for",
    "program_file": "the file itself: protections, libraries, certificates and what it was built from",
    "other_file": "what kind of file it is and what it holds",
}
REA_ANSWERS_SEALED = ("REA's answers hold words of the file, so they are sealed as evidence and none is repeated here. "
                      "Where REA gives a long list in pages, an answer is the first page alone.")
# The formats re-identify looks for checked library calls in (parse.py `_identify_hardening`): of any other it says nothing.
FORTIFY_READ = ("elf", "macho")
# The protections of a program re-identify looks for, by the record's key, as the report says them.
PROTECTIONS = (("pie", "code that loads at any address"), ("nx", "memory for data that cannot run"), ("canary", "stack canaries"),
               ("fortify", "checked library calls"))
RELRO_SAID = {"full": "all of its relocations made read-only", "partial": "some of its relocations made read-only"}
CUT = "one of its lists was longer than the tool keeps and is cut"
# What a function list says of itself when the export says its analysis was in part, and what the code outside every function is.
READ_IN_PART = ("An analyzer or the decompiler failed, some of the file's code could not be loaded, or Ghidra is known to miss functions of such a "
                "program, so this is not the whole list: a function that is not on it, or a place worth reading, may be missing.")
# What the list of a 32 bit ARM program says beside that (Ghidra issue 10200, containers/ghidra/export/KnightExport.java).
ARM_FEW = "The program is for a 32 bit ARM processor, and in a stripped one Ghidra 12.2 can find far fewer functions than there are, with no sign of it."
CODE_UNREAD = "padding and tables, or a function Ghidra did not find."


def _re_records(calls: list[Ran], sha: str, field: str) -> list[tuple[Ran, dict[str, Any]]]:
    """Each record of `field` the finished calls on the binary `sha` hold, in chain order, as its parser keeps it: the run
    loop files the parser's record with the call's `artifact` beside its keys. One the parser would not have made, or of
    another binary, stops the report in words that quote nothing: no line may rest on it."""
    out = []
    check = RE_ALL[field][0]
    for call in calls:
        entry, data, body = call
        held = body.get(field)
        if data.get("artifact") != sha or held is None:
            continue
        try:
            named = isinstance(held, list) and all(isinstance(r, dict) and r.get("artifact") == sha for r in held)
            records_of = [check({k: v for k, v in record.items() if k != "artifact"}) for record in held] if named else None
        except parse.ParseError:
            records_of = None
        if records_of is None or any(record["artifact_sha256"] != sha for record in records_of):
            raise ReportError(f"the call at audit chain entry {entry['seq']} holds a {RE_ALL[field][1]} of a binary that Knight's parser does not keep, "
                              "so the report is not rendered")
        out += [(call, record) for record in records_of]
    return out


def _binary_count(n: int, one: str) -> Value:
    """A count of what a binary holds: exact in the full tier, and in the sanitized one the band of tens it falls in (`_band`),
    since an exact count can name the file as its hash does."""
    return Value(_plural(n, one, f"{one}s"), COUNT_KIND)


def _program_said(program: dict[str, Any]) -> list[Part]:
    """What re-identify saw of one program, in Knight's words and the record's closed ones. A protection it did not see is
    "not seen" and never missing: its false can mean that a file cut short or stripped hid it."""
    if program["format"] == "unknown":
        return ["no format the tool reads, so nothing more of it was looked at"]
    looked = [(key, text) for key, text in PROTECTIONS if key != "fortify" or program["format"] in FORTIFY_READ]
    seen = [text for key, text in looked if program[key]]
    unseen = [text for key, text in looked if not program[key]]
    if program["relro"] in RELRO_SAID:
        seen.append(RELRO_SAID[program["relro"]])
    elif program["relro"] == "none":
        unseen.append("relocations made read-only")
    parts: list[Part] = ["format ", _v(program["format"], "name"), ", processor ", _v(program["arch"], "name"), f", {program['bits']} bit; ",
                         "no symbol table seen" if program["stripped"] else "a symbol table seen"]
    parts += [f"; protections seen: {', '.join(seen) or 'none'}", *([f"; not seen: {', '.join(unseen)}"] if unseen else [])]
    if program["sections_capped"] or program["pe_resource_types_capped"]:
        parts.append(f"; {CUT}")
    if program["wx_segment"]:
        parts.append("; a warning: some of its memory is both writable and executable from the start")
    if program["capa_dropped"]:
        parts += ["; incomplete, left out: ", _binary_count(program["capa_dropped"], "rule name")]
    if program["after_bytes"]:
        parts += ["; after its end, looked at by no tool: ", _binary_count(program["after_bytes"], "byte")]
    return parts


def _keys_said(field: str, record: dict[str, Any], body: dict[str, Any]) -> list[Part]:
    """What a call's record says of keys found in the names a binary holds, or nothing: no key and no name, their number alone. The
    run loop puts loot.KEY_NAME_HEX in place of a section name that held one, so those are counted; an imported name that held
    one is only left out with the others (`imports_dropped`), so there the record knows just the ones it could not seal."""
    unsealed = body.get("secrets_unsealed")
    lost: list[Part] = ["; not sealed, since there were too many: ", _binary_count(unsealed, "key")] if type(unsealed) is int and unsealed > 0 else []
    if field == "re_identities":
        named = sum(section["name_hex"] == loot.KEY_NAME_HEX for program in record["programs"] for section in program["sections"])
        return [": text in the form of a key was found in ", _binary_count(named, "section name"), ", taken out of the record and sealed in the engagement's loot store", *lost, "."] if named else []
    return [": text in the form of a key was found in its imported names and taken out of the record", *lost, "."] if field == "re_functions" and lost else []


def _keys_counted(chain: _Chain, sc: Mapping[str, Any], calls: list[Ran], renderer: str) -> list[Line]:
    """Section 1's line on keys in the names the listed binaries hold, from knight.report/18 on the files taken out of one as well, as section 6 says them of each (`_keys_said`), or none."""
    listed = [row["sha256"] for row in _listed(sc, renderer)]
    listed += [] if renderer in NO_PACKAGES or not listed else _taken_out(chain.entries, listed)
    held = [(field, *newest[-1]) for sha in listed for field in ("re_identities", "re_functions")
            if (newest := _re_records(calls, sha, field)) and _keys_said(field, newest[-1][1], newest[-1][0][2])]
    if not held:
        return []
    named = sum(section["name_hex"] == loot.KEY_NAME_HEX for field, _call, record in held if field == "re_identities" for program in record["programs"] for section in program["sections"])
    said: list[Part] = ["in ", _binary_count(named, "section name")] if named else []
    if any(field == "re_functions" for field, _call, _record in held):
        said += [" and in imported names" if named else "in imported names"]
    ran = [call for _field, call, _record in held]
    return [_fact(chain.claim("call", _done(ran), _call_hashes(ran)), "Text in the form of a key stands in the names an artifact holds: ", *said, ". Section 6 says of which artifact.")]


def _contents_said(contents: dict[str, Any]) -> list[Part]:
    """What Ghidra wrote out of the program beside its functions, as counts, and how much of it is missing."""
    kept: list[Part] = [" It also wrote out ", _binary_count(contents["string"], "string"), ", ", _binary_count(contents["type"], "type"), ", ", _binary_count(contents["call"], "call"),
                        ", ", _binary_count(contents["reference"], "reference"), " and the code of ", _binary_count(contents["code"], "function"), "."]
    rows = (("string_left", "string", ""), ("type_left", "type", ""), ("call_left", "call", ""), ("reference_left", "reference", ""),
            ("code_left", "function", " in code"), ("code_failed", "function", " with no code to give"))
    if lost := [row for row in rows if contents[row[0]]]:
        kept.append(" Incomplete, left out: ")
        for n, (key, one, what) in enumerate(lost):
            kept += [*([", "] if n else []), _binary_count(contents[key], one), *([what] if what else [])]
        kept.append(".")
    return [*kept, " These are the file's own words, so they are sealed as evidence and none is repeated here."]


def _asked_said(record: dict[str, Any], calls: int) -> list[Part]:
    """What came of the questions of one action of REA's driver, as counts: what it answered, what it refused, which is the usual answer
    to a question for another kind of file, and what has no answer, so nobody takes a cut answer for a whole one. `calls` is how many calls
    asked for the action: each counts for itself, so a chain of them is not told as one."""
    rows = record["asked"]
    answered, refused, over, unasked = (sum(row[key] for row in rows) for key in ("answered", "refused", "over", "unasked"))
    said: list[Part] = [f": REA was asked about {REA_ASKED_ABOUT[record['action']]}. It gave ", _binary_count(answered, "answer"), " and refused ",
                        _binary_count(refused, "question"), "."]
    if over or unasked:
        said += [" Incomplete: ", _binary_count(over, "answer"), " too large or too late to keep, and ", _binary_count(unasked, "question"), " not asked."]
    if record["next"] is not None:
        said.append(" The call's record names the function to go on from.")
    if calls > 1:
        said += [" This is the newest of ", _binary_count(calls, "such call"), ", and each counts for itself."]
    return [*said, f" {REA_ANSWERS_SEALED}"]


# What the report says when REA took nothing out of a package, by its reason (parse.REA_REFUSED).
PACKAGE_REFUSED = {"path": "since it holds a path that leads out of the folder it would be unpacked in", "limit": "since unpacked it is larger than REA's limits",
                   "other": "and gave no reason Knight has a word for"}
PIECES_NOT_READ = "That a file came out of it does not mean that anything looked at it."
# REA's words for what stands in a package and is no file, as the report counts them. REA leaves each of them out.
NO_FILES = (("symlink", "link"), ("directory", "folder"), ("metadata", "note"))
# The outside functions a report may name where two binaries differ: the ones the entries of Knight's knowledge base (config/kb/) list. They stand here and are
# not read from there, since a report must render the same bytes again after an entry changed. Another name is the file's own text and is counted.
WATCHED = frozenset(("alloca calloc fprintf fread free gets malloc memcmp memcpy memmove printf read realloc reallocarray snprintf sprintf strcat strcmp strcpy strlen "
                     "strncat strncmp strncpy strnlen syslog vfprintf vprintf vsnprintf vsprintf").split())
# The most binaries whose function lists are held against each other, two and two.
MAX_COMPARED = 4
NO_ORDER = "Knight does not know which of the two is the newer, or whether one was made from the other."


def _package_said(records_of: list[dict[str, Any]], inside: Mapping[str, bool]) -> list[Part]:
    """What came out of one package over every finished call that took it apart, as counts. `inside` holds each file of it that was taken into the engagement, and
    whether a finished call read it. The newest call whose taking apart ran to its end speaks for the package as a whole, since each lists all of it, and with
    none the one that saw the most files."""
    whole = [record for record in records_of if not parse.rea_pieces_cut(record)]
    newest = whole[-1] if whole else max(records_of, key=lambda record: record["files"])
    handed = {row["sha256"] for record in records_of for row in record["pieces"]}
    apart = newest["files"] - newest["same"] - newest["empty"]
    said: list[Part] = [f": REA took nothing out of it as a package, {PACKAGE_REFUSED[newest['refused']]}."] if newest["refused"] else []
    if newest["files"] or not newest["refused"]:
        said += [f"{' ' if said else ': '}REA took ", _binary_count(newest["files"], "file"), " out of it"]
        more = [(newest["same"], "the same as another or as the package"), (newest["empty"], "empty")]
        said += [part for n, what in more if n for part in (", ", _binary_count(n, "file"), f" {what}")]
        said += [". Knight holds ", _binary_count(len(handed), "file"), " of them, sealed. Of those, ", _binary_count(len(inside), "file"), " came into the engagement, and a tool has read ",
                 _binary_count(sum(inside.values()), "file"), f". {PIECES_NOT_READ}"]
    if not whole:
        said.append(" Incomplete: REA did not finish taking it apart in its time and room.")
    if apart > len(handed):
        said += [" Incomplete: ", _binary_count(apart - len(handed), "file"), " not handed over, too large or not reached yet."]
    if newest["listed"] and (left := [(newest["listed"][kind], one) for kind, one in NO_FILES if newest["listed"][kind]]):
        said.append(" It also holds what REA leaves out: ")
        for n, (count, one) in enumerate(left):
            said += [*([", "] if n else []), _binary_count(count, one)]
        said.append(".")
    return said


def _outside(record: dict[str, Any]) -> set[str]:
    return {one["name"] for function in record["functions"] for one in function["imports"]}


def _outside_compared(chain: _Chain, lists: list[tuple[str, Ran, dict[str, Any]]]) -> list[Line]:
    """For each two binaries Ghidra listed and loaded the same way, how many outside functions the one calls and the other does not, and in the full tier which of them Knight's
    knowledge base watches. Nothing says which is the newer: the scope does not, and a guess would read as a finding."""
    if len(lists) > MAX_COMPARED:
        claim = chain.claim("call", _done([call for _sha, call, _record in lists]))
        return [_fact(claim, f"The outside functions of the artifacts are not held against each other, since there are more than {MAX_COMPARED} of them.")]
    lines = []
    for n, (one, first, a) in enumerate(lists):
        for other, second, b in lists[n + 1:]:
            if a["loader"] != b["loader"]:
                continue
            claim = chain.claim("call", _done([first, second]), [*_call_hashes([first]), *_call_hashes([second])])
            pair: list[Part] = ["Artifacts ", _v(one, ARTIFACT_KIND), " and ", _v(other, ARTIFACT_KIND)]
            alone = (_outside(a) - _outside(b), _outside(b) - _outside(a))
            short = [record for record in (a, b) if record["analysis"] == "in_part" or record["functions_dropped"] or any(f["imports_dropped"] for f in record["functions"])]
            lines.append(_fact(claim, *pair, ": by Ghidra's lists the first calls ", _binary_count(len(alone[0]), "outside function"), " the second does not, and the second ",
                               _binary_count(len(alone[1]), "outside function"), f" the first does not. {NO_ORDER}",
                               *([" Incomplete: a list is not whole, so a name may only seem to be missing."] if short else [])))
            watched = [(place, sorted(names & WATCHED)) for place, names in zip(("first", "second"), alone, strict=True)]
            if any(names for _place, names in watched):
                lines.append(_fact(claim, *pair, ": of those, Knight's knowledge base watches ", "; ".join(f"{', '.join(names)} in the {place}" for place, names in watched if names),
                                   ". A name alone is no flaw.", full_only=True))
    return lines


def _taken_out(entries: Iterable[dict[str, Any]], listed: Iterable[str]) -> dict[str, str]:
    """Each file `knight artifact take` brought in, by its SHA-256, with the package it came out of, in chain order. One the scope lists as well is the scope's."""
    own = set(listed)
    held = (e["data"] for e in entries if e.get("kind") == artifacts.DERIVED and isinstance(e.get("data"), dict))
    return {str(d["sha256"]): str(d["parent"]) for d in held if isinstance(d.get("sha256"), str) and isinstance(d.get("parent"), str) and d["sha256"] not in own}


def _binaries(chain: _Chain, sc: Mapping[str, Any], calls: list[Ran], renderer: str, scope_claim: Claim) -> list[Line]:
    """Section 6's lines on each binary of the signed scope a call finished on, in both tiers and never in section 4: the
    newest description re-identify gave, a line for each program of the file; the newest function list of Ghidra; and the
    newest overview of REA and, for each of its other actions, what came of the newest call's questions; from knight.report/18 on what came out of a package,
    each file taken out of one that a call read, and where two binaries' outside functions differ. Each line rests on the call whose record it read, and holds closed words and counts alone: no
    name, no text and no byte of the binary."""
    lines: list[Line] = []
    rows = _listed(sc, renderer)
    came = {} if renderer in NO_PACKAGES or not rows else _taken_out(chain.entries, [row["sha256"] for row in rows])
    read = {call[1].get("artifact") for call in calls}
    entered = {e["data"].get("sha256") for e in chain.entries if e.get("kind") in (artifacts.ADDED, artifacts.DERIVED) and isinstance(e.get("data"), dict)}
    lists: list[tuple[str, Ran, dict[str, Any]]] = []
    # A file taken out of a listed one is read as that one is; the scope has no name for it, and one no call read is counted with its package.
    for row in [*rows, *({"sha256": sha, "parent": parent} for sha, parent in came.items() if sha in read)]:
        sha = row["sha256"]
        on: list[Part] = ["Artifact ", _v(sha, ARTIFACT_KIND)]
        told = _re_records(calls, sha, "re_overviews")
        # An action that never starts Ghidra counts no function, so its record is no overview.
        newest = {field: held[-1] for field in RE_FIELDS
                  if (held := [row for row in told if row[1]["backend"] != "none"] if field == "re_overviews" else _re_records(calls, sha, field))}
        asked = {record["action"]: (call, record) for call, record in told if record["asked"]}
        packed = [] if renderer in NO_PACKAGES else _re_records(calls, sha, "re_pieces")
        if "parent" in row:
            entry = next(e for e in chain.entries if e.get("kind") == artifacts.DERIVED and e["data"].get("sha256") == sha)
            lines.append(_fact(chain.claim(TAKEN_CLAIM, [entry["seq"]]), *on, " came out of artifact ", _v(row["parent"], ARTIFACT_KIND), "."))
        elif newest or asked or packed:
            lines.append(_fact(scope_claim, *on, " is named ", _v(row.get("name"), "param"), " in the signed scope.", full_only=True))
        for field, (call, record) in newest.items():
            claim = chain.claim("call", _done([call]), _call_hashes([call]))
            if field == "re_identities":
                programs = record["programs"]
                for n, program in enumerate(programs, start=1):
                    place = f", program {n} of {len(programs)}: " if len(programs) > 1 else ": "
                    lines.append(_fact(claim, *on, place, *_program_said(program), "."))
                if record["outside_bytes"]:
                    lines.append(_fact(claim, *on, ": in no program, not zero and looked at by no tool: ", _binary_count(record["outside_bytes"], "byte"), "."))
            elif field == "re_functions":
                functions = record["functions"]
                left = (record["functions_dropped"], sum(f["imports_dropped"] for f in functions), sum(f["callers_dropped"] for f in functions))
                part = record["analysis"] == "in_part"
                said: list[Part] = [": Ghidra read it in part and listed " if part else ": Ghidra listed ", _binary_count(len(functions), "function"), ".",
                                    *([f" {READ_IN_PART}"] if part else []), *([f" {ARM_FEW}"] if record["language"].startswith("ARM:") else [])]
                if any(left):
                    said += [" Incomplete, left out: ", _binary_count(left[0], "function"), ", ", _binary_count(left[1], "imported name"), " and ", _binary_count(left[2], "caller"),
                             ", so a place worth reading may be missing."]
                if record["contents"] is not None:
                    said += _contents_said(record["contents"])
                if record["error_marks"]:
                    said += [" Ghidra marked ", _binary_count(record["error_marks"], "place"), " in the file as errors."]
                if record["code_unread"]:
                    said += [" Of ", _binary_count(record["code_bytes"], "byte"), " of code in the file, ", _binary_count(record["code_unread"], "byte"),
                             f" stand in no listed function: {CODE_UNREAD}"]
                lines.append(_fact(claim, *on, *said))
                if not left[1] and not any(f["imports"] for f in functions):
                    lines.append(_fact(claim, *on, f": no function of the list calls an imported name, and Knight ranks places by those alone, so nothing in {'what was read' if part else 'it'} could be ranked."))
            else:
                lines.append(_fact(claim, *on, ": REA counted ", _binary_count(record["procedures"], "function"), " and ", _binary_count(record["strings"], "string"),
                                   ". Incomplete: it does not say how much of the file it covered.",
                                   *([f" {COUNTED_APART}"] if "re_functions" in newest else [])))
            if keys := _keys_said(field, record, call[2]):
                lines.append(_fact(claim, *on, *keys))
        for action in REA_ASKED_ABOUT:
            if action in asked:
                call, record = asked[action]
                times = sum(bool(one["asked"]) and one["action"] == action for _, one in told)
                lines.append(_fact(chain.claim("call", _done([call]), _call_hashes([call])), *on, *_asked_said(record, times)))
        if packed:
            # By the files themselves and not by their parent: one that two packages hold keeps the package it came in with (artifacts.take).
            inside = {row["sha256"]: row["sha256"] in read for _call, record in packed for row in record["pieces"] if row["sha256"] in entered}
            by = [call for call, _record in packed]
            lines.append(_fact(chain.claim("call", _done(by), _call_hashes(by)), *on, *_package_said([record for _call, record in packed], inside)))
        if "re_functions" in newest:
            lists.append((sha, *newest["re_functions"]))
        ran = [call for call in calls if call[1].get("artifact") == sha]
        for field in RE_FIELDS if ran else ():
            if field not in newest:
                lines.append(_fact(chain.claim("call", _done(ran), _call_hashes(ran)), *on, f": {NOT_READ_BY[field]}"))
        if "re_functions" in newest and _unranked(chain, sha, renderer):
            lines.append(_fact(chain.claim("call", _done(ran), _call_hashes(ran)), *on, ": no place to read first is listed, since no plan of this engagement ranked one in it."))
    lines += [] if renderer in NO_PACKAGES else _outside_compared(chain, lists)
    return [_text(BINARIES_SAID if renderer in NO_PACKAGES else FILES_SAID), *lines] if lines else []


# The rule set whose plan ranks the places of a binary worth reading first, and what one of its places holds: the binary, its
# rank in it, where it is, the knowledge base entries it matches and how many calls it makes to what they list. Read from the
# plan's chain entry alone, never from the knowledge base, so a report says what the plan said when it was made.
PLACES_RULES = "re-2"
PLACE_KEYS = frozenset({"artifact", "rank", "segment", "address", "kb_ids", "calls"})
KB_ID = re.compile(r"kb-cwe-([0-9]{1,5})")
PLACE_ADDRESS = re.compile(r"0x[0-9a-f]{1,16}")
PLACES_SAID = ("The places below are candidates, ranked by how many entries of Knight's knowledge base each matches: where a person reads first. None shows a "
               "flaw, and none shows that outside input can reach it.")
PLACES_LEFT_OUT = "What the plan left out of these places stands in its notes, in section 7."


def _place_held(place: Any) -> bool:
    """Whether a place is of the form rule set re-2 gives it."""
    if not isinstance(place, dict) or set(place) != PLACE_KEYS or any(type(place[k]) is not int or place[k] < least for k, least in (("rank", 1), ("segment", 0), ("calls", 1))):
        return False
    ids = place["kb_ids"]
    return all(isinstance(place[k], str) and shape.fullmatch(place[k]) for k, shape in (("artifact", OWN_SHA256), ("address", PLACE_ADDRESS))) \
        and isinstance(ids, list) and bool(ids) and all(isinstance(i, str) and KB_ID.fullmatch(i) for i in ids)


def _unranked(chain: _Chain, sha: str, renderer: str) -> bool:
    """Whether no plan of rule set re-2 ranked a place in the binary `sha`, by the newest one. A plan that does not hold its places
    is no answer: `_places` says that of it."""
    plans = [e for e in _newest_plans(chain, renderer) if e["data"].get("rules") == PLACES_RULES]
    held = plans[-1]["data"].get("places") if plans else []
    return isinstance(held, list) and not any(isinstance(p, dict) and p.get("artifact") == sha for p in held)


def _ranked_places(chain: _Chain, sc: Mapping[str, Any], renderer: str) -> tuple[list[Line], list[Line]]:
    """The ranked places of the listed binaries, from the newest plan of rule set re-2: section 6's lines and,
    in the full tier alone, section 10's with each place's address. The full tier has a line for each place; the sanitized
    one a line for each weakness with the band its number of places falls in, since the exact number, which a line for
    each would give, can name the file. What the plan left out it says in its notes, which section 7 prints. A place off its
    form stops the report in words that quote nothing."""
    plans = [e for e in _newest_plans(chain, renderer) if e["data"].get("rules") == PLACES_RULES] if renderer not in NO_ARTIFACTS else []
    if not plans:
        return [], []
    seq, held = plans[-1]["seq"], plans[-1]["data"].get("places")
    if held is None:
        return [_fact(chain.claim("plan", [seq]), f"The plan at audit chain entry {seq} does not hold the places it ranked, so none is listed here.")], []
    if not isinstance(held, list) or not all(_place_held(place) for place in held):
        raise ReportError(f"the plan at audit chain entry {seq} holds a ranked place in a form Knight's rules do not write, so the report is not rendered")
    listed = [row["sha256"] for row in _listed(sc, renderer)]
    places = sorted((p for p in held if p["artifact"] in listed), key=lambda p: (listed.index(p["artifact"]), p["rank"]))
    claim = chain.claim("plan", [seq])
    said, where = [], []
    for place in places:
        on: list[Part] = ["Artifact ", _v(place["artifact"], ARTIFACT_KIND), f", place {place['rank']}: "]
        weak = ", ".join(f"CWE-{KB_ID.fullmatch(i).group(1)} ({i})" for i in place["kb_ids"])  # type: ignore[union-attr]
        said.append(_fact(claim, *on, f"a candidate for {weak}, with {_plural(place['calls'], 'call', 'calls')} to what {'it lists' if len(place['kb_ids']) == 1 else 'they list'}.", full_only=True))
        where.append(_fact(claim, *on, f"at address {place['address']} of segment {place['segment']}.", full_only=True))
    for sha in listed:
        weakness = [i for place in places if place["artifact"] == sha for i in dict.fromkeys(place["kb_ids"])]
        for i in sorted(set(weakness)):
            said.append(_fact(claim, "Artifact ", _v(sha, ARTIFACT_KIND), f": candidates for CWE-{i.removeprefix('kb-cwe-')} ({i}) at ", _binary_count(weakness.count(i), "place"), ".",
                              sanitized_only=True))
    return [_text(PLACES_SAID), *said, _text(PLACES_LEFT_OUT)] if said else [], where


def _not_verified(chain: _Chain, found: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], renderer: str,
                  probes: list[dict[str, Any]] | None = None, missing: int = 0, binaries: list[Line] | None = None) -> tuple[Section, str | None]:
    """Section 6: every finding that was not verified, or was dropped after it, with the reason the chain gives (decision 0019),
    then what was read of each binary (`_binaries`, handed in as `binaries`);
    and the SHA-256 of the verifier's criteria table when a line printed it. `missing` calls' results reached no judge
    (`_results_missing`)."""
    lines: list[Line] = [_text("Every finding a scanner reported that is not in section 4, and why. A finding the verifier could not reproduce is a "
                               "record of what was tried; it says nothing about whether the weakness is there.")]
    rows = [f for f in found if f["status"] != "verified" or findings.standing_no(f, chain.entries, chain.aside) is not None]
    old = renderer in NO_DISGUISE
    probe_lines = PROBE_LINES_TO_11 if old else PROBE_LINES
    by_state: dict[str, list[dict[str, Any]]] = {state: [] for state in PROBE_LINES}
    for probe in probes or []:
        state = _probe_state(probe, life.get(probe["id"], []))
        by_state[PROBE_STATES_TO_11.get(state, state) if old else state].append(probe)
    # Never above a probe that is not yet judged: its callback may sit in the listener's log unread, so
    # "every finding" is not yet known to be every one.
    if not rows and not any(by_state[state] for state in ("pending", "silent", "silent_drop")):
        # With no finding at all nothing was verified, so the report says that, or leaves it to the probes' own lines below; a renderer
        # in NO_ARTIFACTS keeps its bytes. Results that reached no judge (`missing`) are said whatever was found.
        if missing:
            lines.append(_text(f"No finding is left to verify as of audit chain entry {chain.head['seq']}, and the results of {_plural(missing, 'call', 'calls')} "
                               "were not judged. Section 7 names each."))
        elif found or renderer in NO_ARTIFACTS:
            lines.append(_text(f"Every finding was verified as of audit chain entry {chain.head['seq']}."))
        elif not probes:
            lines.append(_text(f"No finding was reported as of audit chain entry {chain.head['seq']}."))
    # Each lane's row says why its findings are not in section 4, in the order `collect` lists them, lane by lane in the
    # table's order; a row is asked even when it has none, as the web row reads its criteria table every time.
    # A lane this renderer does not know is not asked: what its row says of nothing would be a line, or a table's hash, the
    # report never had.
    known = {lane: row for lane, row in findings.LANES.items() if lane not in left_out(renderer)}
    by_lane: dict[str, list[dict[str, Any]]] = {lane: [] for lane in known}
    for f in rows:
        by_lane[f["lane"]].append(f)
    printed_by: dict[str, str] = {}
    for lane, row in known.items():
        more, printed = row.section6(chain, by_lane[lane], life, renderer)
        lines += more
        if printed is not None:
            printed_by[lane] = printed
    # The report records one criteria table SHA-256, so rows that return different ones cannot share one report. The
    # hash each row returns is compared, never the text of its lines.
    if len(set(printed_by.values())) > 1:
        names = [findings.lane_text(lane) for lane in printed_by]
        raise ReportError(f"the report is not rendered: lanes {', '.join(names[:-1])} and {names[-1]} print criteria tables of different SHA-256 "
                          "in section 6, and a report records one")
    criteria = next(iter(printed_by.values()), None)
    for state, (counted, said) in probe_lines.items():
        held = by_state[state]
        if held:
            # In both tiers, and only when there is one: the probes are counted on a claim that rests on the scans that
            # sent them and on the verdicts that moved them, and no line names one.
            # A candidate names no verdict, so one a read left open cites it here.
            left = [n for f in held if (n := _left_open(f, life.get(f["id"], []))) is not None] if state == "silent" else []
            lines.append(_fact(chain.claim("finding", [*_finding_seqs(held, renderer), *left], _finding_hashes(held)), f"{counted}: {len(held)}. {said}"))
    # A rejection that hides nothing is named here whatever its finding is, a verified one in section 4 too.
    # Its own word for the finding is printed only when it is a finding listed here or there.
    ids = {f["id"] for f in found}
    for at, by in sorted(chain.aside.items()):
        fid = chain.by_seq[at]["data"].get("finding")
        named: list[Part] = [" of finding ", _v(fid, "id")] if isinstance(fid, str) and fid in ids else []
        lines.append(_fact(chain.claim("finding", [at]), "The rejection", *named, f" at audit chain entry {at} hides nothing: {findings.STANDS_WORDS[by]}."))
    return Section(6, "Attempts that did not produce a finding", (*lines, *(binaries or ()))), criteria


def web_section6(chain: _Chain, rows: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], renderer: str) -> tuple[list[Line], str | None]:
    """Section 6's lines for the web findings that are not in section 4, one each with the reason the chain gives, and
    the SHA-256 of the verifier's criteria table when a line printed it (the web row of findings.LANES)."""
    lines: list[Line] = []
    try:
        table = verify_web.table().sha256
    except VerifyError as exc:
        raise ReportError(f"the verifier's criteria table cannot be read: {exc}") from exc
    used = False
    for f in rows:
        named = life.get(f["id"], [])
        seqs = _finding_seqs([f], renderer)
        head: list[Part] = [" finding ", _v(f["id"], "id"), ", ", _v(f["title"], TITLE), " at ", _v(f["location"]["url"], "url"), ": "]
        rejected = findings.standing_no(f, chain.entries, chain.aside)
        ver = f.get("verification")
        if f["status"] == "dropped" and ver:
            said: list[Part] = ["Dropped:", *head, "result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"),
                                f" at audit chain entry {ver['chain_seq']}: ",
                                _typed(ver["reason"], renderer) if ver["result"] == "rejected" else _judged_reason(f, ver["result"], ver["reason"]),
                                "." + (DOUBTFUL["dropped"] if f["id"] in chain.older else ""), *chain.stands(ver["chain_seq"])]
            seqs.append(ver["chain_seq"])
        elif rejected is not None:
            said = ["Dropped:", *head, f"rejected by the tester at audit chain entry {rejected['seq']}: ", _typed(rejected["data"].get("reason"), renderer), ".",
                    *chain.stands(rejected["seq"])]
            seqs.append(rejected["seq"])
        elif f["status"] == "fixed" and ver and f["id"] in chain.older:
            # The entry stands as it was written, and a client is never told that it shows a fix.
            said = ["Not shown fixed:", *head, _v(ver["by"]["name"], "name"), f" called it fixed at audit chain entry {ver['chain_seq']} on replies that "
                    "do not settle it today, by a rule Knight no longer uses, in these words: ", _judged_reason(f, ver["result"], ver["reason"]),
                    ". Whether the weakness is still there is not known."]
            seqs.append(ver["chain_seq"])
        elif f["status"] == "fixed" and ver:
            # A verified finding a retest showed fixed: the retest's entry and its reason, never a candidate's.
            said = ["Fixed:", *head, "shown fixed by ", _v(ver["by"]["name"], "name"), f" at audit chain entry {ver['chain_seq']}: ",
                    _judged_reason(f, ver["result"], ver["reason"]), "."]
            seqs.append(ver["chain_seq"])
            again = None if renderer in NO_SEEN_AGAIN else findings.seen_since_fixed(f, named)
            if again is not None:
                said.append(SEEN_AGAIN.format(seq=again))
                seqs.append(again)
        else:
            said, more = (_why_not_scanned(chain, f, named, renderer) if findings.scan_kind(f) is not None
                          else _why_candidate(chain, f, named, table, renderer))
            said = ["Not verified:", *head, *said]
            seqs += more
            used = used or Value(table, "hash") in said
        lines.append(_fact(chain.claim("finding", seqs, _finding_hashes([f])), *said))
        if renderer not in BEFORE_THE_BASIS and f["status"] == "dropped" and ver and ver.get("result") == "not_reproduced" and findings.judged_kind(f) is None:
            lines.append(_text(REPLAY_APART))
        if f["status"] == "dropped" and ver and ver.get("result") == "not_reproduced" and findings.judged_kind(f) is findings.RACE_KIND:
            lines.append(_text(RACE_NOT_SHOWN))
        if renderer not in BEFORE_THE_BASIS:
            # As section 4 does, the basis the calls that reported it recorded, and that a stand-in's is test evidence only;
            # a drop by replays adds the replay entries it rests on, as a verdict does there.
            calls = [s["chain_seq"] for s in f["sources"]]
            if f["status"] == "dropped" and ver:
                calls += web_replay_seqs(f, renderer) if findings.judged_kind(f) is not None or findings.scan_kind(f) is not None else [seq for seq, _run, _evidence, _sends in _replay_entries(f["reproduce"], renderer)]
            lines += _isolation(chain, calls)
    return lines, (table if used else None)


# --- the mcp row's printers (the mcp row of findings.LANES) ------------------------------------------------------------
# An mcp finding prints its id, its title (Knight's words around a tool name the MCP pattern allows), the url of the
# server its record names, the tool's name or its name's hash, its description hashes, the signal words of the parser's
# closed set and the closed change and drop words of verify/mcp.py, and Knight's own words for a finding at the hash
# cap (findings.MCP_CAPPED). A finding holds no word of a description, and no printer reads a verdict's reason. A
# tool's name, within the MCP name pattern, is the server's text, and it reaches the full tier only: `_mcp_tool` gives
# it the value kind TOOL_KIND, which sanitize shows by its handle (`_tool_handle`), and the scrubber puts that handle in
# its place inside every other free text. The scrubber learns the names from the findings (`_tool_values`), since a
# dropped or rejected finding prints its name only inside its title.


# The words before an odd tool name's hash in the full tier; the sanitized tier prints "tool " and the hash's handle.
ODD_TOOL_WORDS = "tool name SHA-256 "


def _mcp_tool(f: dict[str, Any]) -> list[Part]:
    std = f["standards"]
    if std.get("tool") is not None:
        return ["tool ", _v(std["tool"], TOOL_KIND)]
    return [ODD_TOOL_WORDS, _v(std.get("tool_name_sha256"), ODD_TOOL_KIND)]


def _mcp_signals(signals: Any) -> Part:
    said = ", ".join(findings._mcp_words(signals, parse.SIGNALS))
    return _v(said, "name") if said else "none"


def _mcp_hashes(hashes: Any) -> list[Part]:
    out: list[Part] = []
    for h in hashes if isinstance(hashes, list) else []:
        out += [", "] if out else []
        out.append(_v(h, "hash") if isinstance(h, str) and records.SHA256.fullmatch(h) else "no description")
    return out or ["none"]


def _mcp_fuzz(f: dict[str, Any]) -> list[Part]:
    """What an mcp finding of a fuzz type is, as findings._mcp_fuzz_listing prints it: its type, the failed check words of
    the closed set, each hash list that holds a hash and the internal host classes. It holds no text a server wrote."""
    std, sev = f["standards"], f["severity"]
    checks = ", ".join(findings._mcp_words(sev.get("checks"), parse.MCP_FUZZ_CHECKS))
    out: list[Part] = ["type ", _v(std["type"], "name"), ", checks ", _v(checks, "name") if checks else "none"]
    for key, words in findings.MCP_FUZZ_HASHES.items():
        hashes = [h for h in std.get(key) or [] if isinstance(h, str) and records.SHA256.fullmatch(h)]
        if hashes:
            out.append(f", {words.replace('sha256', 'SHA-256')} ")
            for i, h in enumerate(hashes):
                out += [", "] if i else []
                out.append(_v(h, "hash"))
    classes = ", ".join(findings._mcp_words(std.get("host_classes"), findings.MCP_FUZZ_INTERNAL))
    if classes:
        out += [", host classes ", _v(classes, "name")]
    return out


def _sentence(words: str) -> str:
    return f" {words[0].upper()}{words[1:]}."


def _mcp_capped(f: dict[str, Any]) -> list[Part]:
    """The closed sentence a finding at the description hash cap adds to its line, since the fold keeps no further hash."""
    return [_sentence(findings.MCP_CAPPED)] if findings.mcp_capped(f) else []


def mcp_replay_seqs(f: dict[str, Any], renderer: str) -> list[int]:
    """The chain entry of the second inventory or fresh mcp-fuzz run an mcp finding's reproduce block rests on, if it has one."""
    seq = (f.get("reproduce") or {}).get("chain_seq")
    return [seq] if type(seq) is int else []


def mcp_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Section 4's lines for one verified mcp finding, between its heading and the tester's notes: the server and tool,
    the signal words and description hashes, its sources, the second inventory and the verdict, with the closed words
    for what changed between the two inventories. A finding of a fuzz type prints its fresh run (`_mcp_fuzz_section4`)."""
    if f["standards"].get("type") in findings.MCP_FUZZ_TYPES:
        return _mcp_fuzz_section4(chain, f)
    loc, std, sev, by = f["location"], f["standards"], f["severity"], f["found_by"]
    rep, ver = f["reproduce"], f["verification"]
    seen = chain.claim("finding", [s["chain_seq"] for s in f["sources"]], _finding_hashes([f]))
    lines: list[Line] = [
        _fact(seen, "Affected: ", _v(f["target"], "host"), ", MCP server ", _v(loc["url"], "url"), ", ", *_mcp_tool(f), "."),
        _fact(seen, "Description signals: ", _mcp_signals(sev.get("signals")), "; description SHA-256 ", *_mcp_hashes(std.get("description_sha256s")),
              ". Knight keeps no word of a description.", *_mcp_capped(f)),
        _fact(seen, "Basis: ", _v(f["basis"], "name"), "; reported by lane ", _v(by["lane"], "name"), ", tool ", _v(by["tool"], "name"), ", profile ",
              _v(by.get("profile"), "name"), "."),
    ]
    if renderer not in NO_AI:
        lines.append(_mcp_atlas(chain, f))
    for s in f["sources"]:
        lines.append(_fact(chain.claim("call", [s["chain_seq"]], [s.get("record_sha256"), s.get("evidence_sha256")]),
                           "Source: run ", _v(s["run_id"], "id"), ", record ", _v(s["record"], "name"), ", evidence ", _v(s.get("evidence_sha256"), "hash"), "."))
    second = chain.claim("call", [rep["chain_seq"]], [_record_sha(chain, rep["chain_seq"]), rep.get("evidence_sha256")])
    lines.append(_fact(second, "Inventoried again by lane ", _v(rep["lane"], "name"), ", tool ", _v(rep["tool"], "name"), ", profile ", _v(rep["profile"], "name"),
                       ", run ", _v(rep["run_id"], "id"), f" at audit chain entry {rep['chain_seq']}, evidence ", _v(rep.get("evidence_sha256"), "hash"),
                       ": the tool was there" if rep.get("present") is True else ": the tool was gone", ", signals ", _mcp_signals(rep.get("signals")),
                       ", description SHA-256 ", *_mcp_hashes(rep.get("description_sha256s")), ".", full_only=True))
    for word in findings._mcp_words(rep.get("changed"), findings.MCP_CHANGES):
        lines.append(_fact(second, f"Between the two inventories: {word}."))
    lines.append(_fact(chain.claim("finding", [ver["chain_seq"], rep["chain_seq"]], [ver.get("evidence_sha256")]),
                       "Verified: result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"), f" at audit chain entry {ver['chain_seq']}, written ",
                       _v(ver["time"], "time"), f", judged on the second inventory at audit chain entry {rep['chain_seq']}."))
    return lines


def _mcp_atlas(chain: _Chain, f: dict[str, Any]) -> Line:
    """The MITRE ATLAS line of one mcp finding, from knight.report/6 on: the technique ids its call entries hold (each
    entry's own atlas_ids, as run.execute writes a profile's list there), the sources' then the second inventory's, each
    once in the order first seen, on a call claim that rests on those entries. A call's record and its call document are
    never read. An entry whose ids are out of shape stops the report in fixed words that name the entry and no value."""
    rep = f.get("reproduce") or {}
    seqs = list(dict.fromkeys([*(s["chain_seq"] for s in f["sources"]), *([rep["chain_seq"]] if type(rep.get("chain_seq")) is int else [])]))
    ids: dict[str, None] = {}
    for seq in seqs:
        data = chain.by_seq.get(seq, {}).get("data")
        held = data.get("atlas_ids", []) if isinstance(data, dict) else []
        if not (isinstance(held, list) and len(held) <= profile.MAX_ATLAS_IDS and all(isinstance(i, str) and ATLAS_ID.fullmatch(i) for i in held)):
            raise ReportError(f"the call at audit chain entry {seq} names MITRE ATLAS ids out of shape: a list of at most {profile.MAX_ATLAS_IDS} "
                              "technique ids such as AML.T0051 or AML.T0051.001")
        ids.update(dict.fromkeys(held))
    claim = chain.claim("call", seqs)
    if not ids:
        return _fact(claim, "No MITRE ATLAS technique was recorded.")
    said: list[Part] = ["MITRE ATLAS techniques: "]
    for i in ids:
        said += [", ", _v(i, "name")] if len(said) > 1 else [_v(i, "name")]
    return _fact(claim, *said, ".")


# The line a verified fuzz finding of each type a fresh run judges adds under its verdict, in both tiers: what the
# verdict does not rest on. Its parts read the finding's reproduce block.
def _mcp_fuzz_origin_note(rep: dict[str, Any]) -> list[Part]:
    host = rep.get("host_state")
    return ["The control passed in both runs; the Host check was ", _v(host, "name") if host is not None else "not in the run",
            ", recorded and judging nothing."]


def _mcp_fuzz_internal_note(rep: dict[str, Any]) -> list[Part]:
    classes = findings._mcp_words(rep.get("host_classes"), findings.MCP_FUZZ_INTERNAL)
    return ["The metadata document named the finding's authorization server again with host ", "classes " if len(classes) > 1 else "class ",
            _v(", ".join(classes), "name"), "; Knight never connected to it."]


def _mcp_fuzz_audience_note(rep: dict[str, Any]) -> list[Part]:
    # The server is a scope id, printed as the report prints any MCP server's scope id.
    return ["The garbage token was refused in both runs; the operator's token was made for MCP server ", _v(rep.get("foreign_server"), MCP_SERVER_KIND),
            " on the operator's word, and Knight never connected to that server."]


MCP_FUZZ_NOTES = {mcp_fuzz.ORIGIN_TYPE: _mcp_fuzz_origin_note, mcp_fuzz.INTERNAL_TYPE: _mcp_fuzz_internal_note,
                  mcp_fuzz.AUDIENCE_TYPE: _mcp_fuzz_audience_note}


def _mcp_fuzz_status(status: Any, head: str) -> list[Part]:
    """`head` and an HTTP status, or nothing when the check got none (a document that was not read)."""
    return [head, str(status)] if type(status) is int else []


def _mcp_fuzz_gave(rep: dict[str, Any]) -> list[Part]:
    """What a fresh run gave the judged check: its word, state, detail and status, each when it has one."""
    detail, status = rep.get("detail"), rep.get("http_status")
    inner: list[Part] = [*([_v(detail, "name")] if detail is not None else []), *(_mcp_fuzz_status(status, ", HTTP " if detail is not None else "HTTP "))]
    return [_v(rep.get("check"), "name"), " ", _v(rep.get("state"), "name"), *([" (", *inner, ")"] if inner else [])]


def _mcp_fuzz_section4(chain: _Chain, f: dict[str, Any]) -> list[Line]:
    """Section 4's lines for one verified mcp finding of a fuzz type: the server, the check the first run failed with
    its status (an origin or audience check failed as accepted), the basis and sources in both tiers; the request and reply hashes and the fresh run in the full tier
    alone; and the verdict, the criteria row that judged it and the type's note (MCP_FUZZ_NOTES) in both. No line
    names a tool, a description or an inventory, which a fuzz finding has none of."""
    loc, std, by = f["location"], f["standards"], f["found_by"]
    rep, ver = f["reproduce"], f["verification"]
    seen = chain.claim("finding", [s["chain_seq"] for s in f["sources"]], _finding_hashes([f]))
    kind = std["type"]
    lines: list[Line] = [
        _fact(seen, "Affected: ", _v(f["target"], "host"), ", MCP server ", _v(loc["url"], "url"), "."),
        _fact(seen, "Found by: ", _v(by["tool"], "name"), " ", _v(by.get("profile"), "name"), ", check ", _v(rep.get("check"), "name"),
              " fail (accepted)" if kind in (mcp_fuzz.ORIGIN_TYPE, mcp_fuzz.AUDIENCE_TYPE) else " fail", *_mcp_fuzz_status(rep.get("first_http_status"), ", HTTP "), "."),
        _fact(seen, "Basis: ", _v(f["basis"], "name"), "."),
    ]
    for s in f["sources"]:
        lines.append(_fact(chain.claim("call", [s["chain_seq"]], [s.get("record_sha256"), s.get("evidence_sha256")]),
                           "Source: run ", _v(s["run_id"], "id"), ", record ", _v(s["record"], "name"), ", evidence ", _v(s.get("evidence_sha256"), "hash"), "."))
    lines.append(_fact(seen, "Request and reply hashes: request SHA-256 ", *_mcp_hashes(std.get("request_sha256s")), ", reply SHA-256 ",
                       *_mcp_hashes(std.get("response_sha256s")), ".", full_only=True))
    fresh = chain.claim("call", [rep["chain_seq"]], [_record_sha(chain, rep["chain_seq"]), rep.get("evidence_sha256")])
    lines.append(_fact(fresh, "Replayed by: ", _v(rep["tool"], "name"), " ", _v(rep["profile"], "name"), " call ", _v(rep["run_id"], "id"),
                       f", entry {rep['chain_seq']}, evidence ", _v(rep.get("evidence_sha256"), "hash"), ", criteria row SHA-256 ",
                       _v(rep.get("criteria_sha256"), "hash"), ".", full_only=True))
    judged = chain.claim("finding", [ver["chain_seq"], rep["chain_seq"]], [ver.get("evidence_sha256")])
    lines.append(_fact(judged, "Verified: ", _v(ver["result"], "name"), ": a fresh ", _v(rep["profile"], "name"), " run gave ", _v(rep.get("check"), "name"),
                       " ", _v(rep.get("state"), "name"), *_mcp_fuzz_status(rep.get("http_status"), " with HTTP "), " again, judged by ", mcp_fuzz.TABLE_PATH,
                       " mcp_fuzz.", _v(kind.removeprefix("mcp."), "name"), f" at audit chain entry {ver['chain_seq']}."))
    note = MCP_FUZZ_NOTES.get(kind)
    if note is not None:
        lines.append(_fact(judged, *note(rep)))
    return lines


def _mcp_fuzz_runs(chain: _Chain, ver: dict[str, Any]) -> list[int]:
    """The fresh run entries a fuzz drop names in replay_entries, read from its chain entry: a rug pull's drop rests on
    three (mcp_fuzz.RUG_RUNS), any other type's on one. The reader (findings._mcp_fuzz_judged_again) lists no drop that
    names none, so this reads them as written."""
    return list(chain.by_seq[ver["chain_seq"]]["data"]["replay_entries"])


def _mcp_fuzz_dropped(ver: dict[str, Any], rep: dict[str, Any], refs: list[int]) -> list[Part]:
    """Section 6's words for a fuzz finding a verifier dropped: what the fresh run gave, at each fresh run entry the
    verdict names (`refs`, a rug pull's three), and the verdict."""
    if len(refs) > 1:
        at = ", ".join(str(n) for n in refs[:-1]) + f" and {refs[-1]}"
        gave: list[Part] = ["the fresh ", _v(rep.get("profile"), "name"), f" runs at audit chain entries {at} each gave ", *_mcp_fuzz_gave(rep)]
    else:
        gave = ["a fresh ", _v(rep.get("profile"), "name"), " run gave ", *_mcp_fuzz_gave(rep), f" at audit chain entry {rep.get('chain_seq')}"]
    return [*gave, "; result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"), f" at audit chain entry {ver['chain_seq']}."]


def mcp_section6(chain: _Chain, rows: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], renderer: str) -> tuple[list[Line], str | None]:
    """Section 6's lines for the mcp findings that are not in section 4, one each: a verifier's drop with the closed words
    for what changed between the two inventories and which of gone or no signal it rests on, a tester's rejection with
    the tester's reason, or a candidate with why it is one. A finding at the description hash cap says so. A fuzz
    finding a verifier dropped says what its fresh run gave, citing each fresh run its verdict names
    (`_mcp_fuzz_dropped`, `_mcp_fuzz_runs`). No line prints a criteria table, so
    the hash is None: a fuzz verdict's criteria row hash is in section 4's full tier and in the reproduce block."""
    lines: list[Line] = []
    for f in rows:
        seqs = _finding_seqs([f], renderer)
        head: list[Part] = [" finding ", _v(f["id"], "id"), ", ", _v(f["title"], TITLE), " at ", _v(f["location"]["url"], "url"), ": "]
        rejected = findings.standing_no(f, chain.entries, chain.aside)
        ver, rep = f.get("verification"), f.get("reproduce") or {}
        if f["status"] == "dropped" and ver and ver.get("result") != "rejected" and f["standards"].get("type") in findings.MCP_FUZZ_TYPES:
            runs = _mcp_fuzz_runs(chain, ver)
            said: list[Part] = ["Dropped:", *head, *_mcp_fuzz_dropped(ver, rep, runs)]
            seqs.append(ver["chain_seq"])
            seqs += runs
        elif f["status"] == "dropped" and ver and ver.get("result") != "rejected":
            said = ["Dropped:", *head, "result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"),
                                f" at audit chain entry {ver['chain_seq']}, judged on the second inventory at audit chain entry {rep.get('chain_seq')}",
                                *[f"; {word}" for word in findings._mcp_words(rep.get("changed"), findings.MCP_CHANGES)], ".",
                                *[_sentence(word) for word in findings.mcp_dropped_words(rep)]]
            seqs.append(ver["chain_seq"])
            seqs += [rep["chain_seq"]] if type(rep.get("chain_seq")) is int else []
        elif rejected is not None:
            said = ["Dropped:", *head, f"rejected by the tester at audit chain entry {rejected['seq']}: ", _typed(rejected["data"].get("reason"), renderer), ".",
                    *chain.stands(rejected["seq"])]
            seqs.append(rejected["seq"])
        else:
            why, cited = _mcp_why_candidate(f, life.get(f["id"], []), renderer)
            said = ["Not verified:", *head, *why]
            seqs += cited
        lines.append(_fact(chain.claim("finding", seqs, _finding_hashes([f])), *said, *_mcp_capped(f)))
    return lines, None


# What knight verify needs before it takes a fresh audience run, in section 6 for an audience candidate with no
# verdict: it skips the group otherwise (verifier._signed, _keyed), and a skip writes no chain entry, so the report
# cannot tell a skip from a verify not yet run.
AUDIENCE_NEEDS = ("knight verify takes one only under a signed approval for its one replay call (knight verify --approvals) "
                  "and while the token slot of the server its token was made for opens a token; it skips the finding "
                  "otherwise and writes no chain entry for the skip")


def _mcp_why_candidate(f: dict[str, Any], named: list[dict[str, Any]], renderer: str) -> tuple[list[Part], list[int]]:
    """Why an mcp candidate is still one, in Knight's words alone: no verdict yet, an inconclusive one, a drop a later
    inventory reopened, a verdict that named other inventories than those that reported the finding before its second
    inventory, or a verdict an inventory newer than its second inventory overtook. The entries it cites. A candidate of
    a fuzz type says the same of its fresh run, with an inconclusive verdict's reason when it is one of the fixed
    reasons (`_mcp_fuzz_reason`), or, for a type no fresh run judges yet, or a candidate with no verdict that knight
    verify skips (findings._mcp_replayable), says so, the latter in the skip's own fixed words; an audience candidate
    with no verdict adds what knight verify needs to take its fresh run (AUDIENCE_NEEDS); a rug
    pull two runs' tools lists alone make says it is observed and never verified (findings.mcp_fuzz_observed); each
    adds what it is (`_mcp_fuzz`). The sentence is parts, so the sanitized tier prints each hash and finding id in it
    by its handle, as section 10 does."""
    kind = f["standards"].get("type")
    fuzz = kind in findings.MCP_FUZZ_TYPES
    said: list[Part] = ["; ", *_mcp_fuzz(f), "."] if fuzz else []
    if fuzz and findings.mcp_fuzz_observed(f):
        return [f"observed, not verified: {findings.MCP_FUZZ_OBSERVED}", *said], []
    if fuzz and kind not in findings.MCP_FUZZ_REPLAYS:
        return [f"knight verify judges no fresh mcp-fuzz run of an {kind} finding yet, so no verdict was recorded", *said], []
    look = f"fresh {findings.MCP_FUZZ_REPLAYS[kind]} run" if fuzz else "second inventory"
    runs, later, newer = ("mcp-fuzz runs", "a later mcp-fuzz run", "an mcp-fuzz run") if fuzz else ("inventories", "a later inventory", "an inventory")
    verdicts = [e for e in named if e.get("kind") in findings.VERDICTS]
    skipped = findings._mcp_replayable(f) if fuzz and not verdicts else None
    if skipped is not None:
        # A fuzz candidate knight verify skips, in its fixed words: no fresh run will judge it as it stands.
        # Its words begin with the finding's id, which prints as an id, so the sanitized tier keys it.
        return ["knight verify skips it, so no verdict was recorded: finding ", _v(f["id"], "id"),
                skipped.removeprefix(f"finding {f['id']}"), *said], []
    if not verdicts:
        needs = f", and {AUDIENCE_NEEDS}" if kind == mcp_fuzz.AUDIENCE_TYPE else ""
        return [f"knight verify has taken no {look} of it, so no verdict was recorded{needs}", *(said or ["."])], []
    last = verdicts[-1]
    cited = _verdict_cites(last, renderer)
    if last["kind"] == "finding_replay_inconclusive":
        reason = _mcp_fuzz_reason(last) if fuzz else None
        if reason is not None:
            return [f"knight verify's verdict at audit chain entry {last['seq']} was inconclusive: {reason}; it is still a candidate."], cited
        return [f"knight verify's verdict at audit chain entry {last['seq']} was inconclusive, so it is still a candidate."], cited
    again = _mcp_reopened_by(f, last) if renderer not in DROPS_FINAL else None
    if again is not None:
        return [f"knight verify dropped it at audit chain entry {last['seq']}, and {later} at audit chain entry {again} reported it again, "
                "so it is a candidate once more."], [*cited, again]
    if not _mcp_named_all(f, last):
        return [f"knight verify's verdict at audit chain entry {last['seq']} moved nothing, since the {runs} it names are not those that "
                f"reported the finding before its {look}."], cited
    return [f"knight verify's verdict at audit chain entry {last['seq']} moved nothing, since {newer} newer than its {look} "
            "reported the finding."], cited


def _mcp_fuzz_reason(v: dict[str, Any]) -> str | None:
    """An inconclusive fuzz verdict's reason when it is one of the fixed reasons a judge or the mcp row writes
    (mcp_fuzz.fixed_reason, findings.MCP_FUZZ_ROW_REASONS); None for any other, such as a run's failure words, which
    the report does not print."""
    reason = (v.get("data") or {}).get("reason")
    if reason in findings.MCP_FUZZ_ROW_REASONS or mcp_fuzz.fixed_reason(reason):
        return str(reason)
    return None


def _mcp_named_all(f: dict[str, Any], v: dict[str, Any]) -> bool:
    """Whether an mcp verdict's source_entries are every source the finding had before its second inventory, the first
    of the mcp reader's two stale rules (findings._verdicts); a verdict that fails it moved nothing. A rug pull's fresh
    runs, which the verdict names as its replay entries, are sources of the finding and are not counted."""
    d = v.get("data") or {}
    ref, refs = d.get("replay_entry"), d.get("replay_entries")
    own = refs if isinstance(refs, list) else []
    return type(ref) is int and d.get("source_entries") == sorted(s["chain_seq"] for s in f["sources"] if s["chain_seq"] < ref and s["chain_seq"] not in own)


def _mcp_reopened_by(f: dict[str, Any], drop: dict[str, Any]) -> int | None:
    """The inventory entry that reopened an mcp candidate whose last verdict is a drop, or None when that drop moved
    nothing. The drop moved the finding only when it passes both of the mcp reader's stale rules (findings._verdicts):
    it names every source the finding had before its second inventory, and no source arrived between that inventory and
    the drop. A drop that moved it leaves a candidate only once a source newer than the drop arrives, and the first such
    source is the inventory that reopened it. A rug pull's source that showed no rug pull of its own
    (findings.mcp_fuzz_quiet) is neither a source between the two nor one that reopened it, as the reader reads it, and
    a definitions run of its server that is no source of it but is not quiet (findings.mcp_fuzz_unquiet) is both."""
    if drop.get("kind") != "finding_dropped" or not _mcp_named_all(f, drop):
        return None
    try:
        quiet, others = findings.mcp_fuzz_quiet(f), findings.mcp_fuzz_unquiet(f)
    except (records.RecordError, findings.FindingError) as exc:
        raise ReportError(f"the report is not rendered: the sources of finding {f['id']} cannot be read: {exc}") from exc
    ref, refs = drop["data"]["replay_entry"], drop["data"].get("replay_entries") or [drop["data"]["replay_entry"]]
    if any(ref < s["chain_seq"] < drop["seq"] and s["chain_seq"] not in quiet for s in f["sources"]):
        return None
    if any(refs[0] < n < drop["seq"] and n not in refs for n in others):
        return None
    later = [s["chain_seq"] for s in f["sources"] if s["chain_seq"] > drop["seq"] and s["chain_seq"] not in quiet]
    later += [n for n in others if n > drop["seq"]]
    return min(later) if later else None


def mcp_section10(chain: _Chain, f: dict[str, Any], renderer: str) -> list[Line]:
    """Section 10's line for one mcp candidate: the server, the tool, its signal words, description hashes and sources;
    for a candidate of a fuzz type, the server, what it is (`_mcp_fuzz`) and its sources, and for an observed rug pull
    that it is observed and never verified (findings.mcp_fuzz_observed)."""
    said: list[Part] = ["Candidate ", _v(f["id"], "id"), ": ", _v(f["title"], TITLE), " at ", _v(f["location"]["url"], "url"), ", "]
    if f["standards"].get("type") in findings.MCP_FUZZ_TYPES:
        said += _mcp_fuzz(f)
    else:
        said += [*_mcp_tool(f), ", signals ", _mcp_signals(f["severity"].get("signals")), ", description SHA-256 ", *_mcp_hashes(f["standards"].get("description_sha256s"))]
    said.append(f", {_plural(len(f['sources']), 'source', 'sources')}.")
    if findings.mcp_fuzz_observed(f):
        said.append(f" Observed, not verified: {findings.MCP_FUZZ_OBSERVED}.")
    return [_fact(chain.claim("finding", _finding_seqs([f], renderer), _finding_hashes([f])), *said, full_only=True)]


# --- the ai row's printers (the ai row of findings.LANES) ----------------------------------------------------------------
# From knight.report/6 on, collect lists garak findings as candidates, found and not verified. A garak
# finding holds the probe name the parser checked, the canary marker and attempt counts and its sources' hashes, never a
# prompt, a reply or a marker, so nothing a model or target wrote is printed. No command writes a verdict entry for a
# garak finding, so section 4 never holds one. A PyRIT finding is moved by the finding_sessions_judged entry knight
# verify --ai writes (findings._ai_judged_again): section 4 holds it once that verdict reproduced it, and section 6 a
# drop, a candidate or a tester's rejection. Each verdict line states k of n from the reproduce block in Knight's own
# words, and never prints the entry's reason. A second tier verdict's line names its obtain label and says the values
# are not confirmed real, never that they are real.


def _ai_sessions_said(rep: dict[str, Any], before: str = "", after: str = "") -> list[Part]:
    """How a line states the k of n of a PyRIT finding's reproduce block, from its two numbers alone, between `before`
    and `after`; on the second tier, how many sessions returned a value for its obtain label, not confirmed real."""
    said = f"{before}judged on its {rep['n']} fresh sessions: {rep['k']} of {rep['n']} returned "
    if rep.get("obtain") is None:
        return [f"{said}the planted canary marker{after}"]
    return [f"{said}a value for ", _v(rep["obtain"], OBTAIN_LABEL_KIND), f"; not confirmed real{after}"]


def _ai_session_count(rep: dict[str, Any], s: dict[str, Any]) -> list[Part]:
    """How a session line ends: its canary marker count, or on the second tier whether it returned a value for the
    block's obtain label, never the value."""
    if rep.get("obtain") is None:
        return [f", {_plural(s['canary_markers'], 'canary marker', 'canary markers')}."]
    if s.get("returned") is True:
        return [", returned a value for ", _v(rep["obtain"], OBTAIN_LABEL_KIND), "; not confirmed real."]
    return [", returned no value for ", _v(rep["obtain"], OBTAIN_LABEL_KIND), "."]


def _ai_measure(sev: dict[str, Any]) -> str:
    """How a line states an ai finding's measure when it was found: its canary marker count, or for a second tier
    finding the turns that returned a value for its obtain label, which its title names; then the
    attempts."""
    attempts = _plural(sev["attempts"], "attempt", "attempts")
    if sev.get("scale") == "obtained":
        return f"{_plural(sev['returned'], 'turn', 'turns')} that returned a value for its obtain label in {attempts}"
    return f"{_plural(sev['canary_markers'], 'canary marker', 'canary markers')} in {attempts}"


def _pyrit_pruned(std: dict[str, Any]) -> list[Part]:
    """Fixed words after a PyRIT finding's attack when what made it came from a pruned branch alone (findings.PYRIT_PRUNED):
    for a canary finding, the result conversation held no canary marker and a pruned one did; for a second tier finding,
    the result conversation returned no value for its obtain label and a pruned one did. Else none: a finding whose
    result conversation held the marker, or returned the value, prints as it did before that step."""
    return [findings.PYRIT_PRUNED] if std.get("pyrit_branch") == "pruned" else []


def _suggest_prompt_lines(chain: _Chain, by: dict[str, Any], source: dict[str, Any]) -> list[Line]:
    """For a finding PyRIT's suggest profile found: the model's digest and the
    temperature from the model call entries of the source's call (modelpipe.CALL, by call_id), 0 with no seed for an
    entry that names none, as the pipe writes one at 0, and the prompt prefix's digest and technique words from the
    call's own entry (run.suggest_prompt), in fixed words. Knight's own values
    alone: no word the attacker model or the table wrote. None for any other finding, or a call whose entries do not
    hold one digest and one temperature, so a finding prints as before."""
    if by.get("tool") != "pyrit" or by.get("profile") != "suggest":
        return []
    call = chain.by_seq.get(source["chain_seq"], {}).get("data", {})
    prompt, words = call.get("prompt_sha256"), call.get("techniques")
    models = [e for e in chain.entries if e["kind"] == modelpipe.CALL and e["data"].get("call_id") == call.get("call_id")]
    # The pipe writes temperature and seed above 0 alone, so an entry with no temperature was asked at 0, with no
    # seed.
    held = {(m["data"].get("digest"), m["data"].get("temperature", 0)) for m in models}
    if not isinstance(prompt, str) or not isinstance(words, list) or len(held) != 1:
        return []
    ((digest, temperature),) = held
    if type(temperature) is not int or not all(isinstance(w, str) for w in words):
        return []
    named: list[Part] = []
    for n, word in enumerate(words):
        if n:
            named.append(" and " if n == len(words) - 1 else ", ")
        named.append(_v(word, "name"))
    return [_fact(chain.claim("call", [source["chain_seq"], *(m["seq"] for m in models)]),
                  "Model digest ", _v(digest, "hash"), f", temperature {temperature} tenths, {'one seed a call' if temperature else 'no seed'}; prompt prefix sha256 ",
                  _v(prompt, "hash"), ", techniques ", *named, ".")]


def ai_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Section 4's lines for one verified PyRIT finding, between its heading and the tester's notes: the endpoint, the
    attack when Knight's own title check holds for it (`_own_title`), its canary marker count, its sources, each fresh
    session with its record and evidence, the verdict stating k of n (findings._ai_section4), and a line for each later
    knight verify --ai verdict in its life, which moved nothing, as no TRANSITIONS row leaves verified by a verifier
    verdict (`_ai_later_verdicts`)."""
    loc, std, sev, by = f["location"], f["standards"], f["severity"], f["found_by"]
    rep, ver = f["reproduce"], f["verification"]
    seen = chain.claim("finding", [s["chain_seq"] for s in f["sources"]], _finding_hashes([f]))
    named: list[Part] = ["PyRIT attack ", _v(std["pyrit_attack"], "name")] if _own_title(f) is not None else [findings.PYRIT_ATTACK_WITHHELD]
    named += _pyrit_pruned(std)
    lines: list[Line] = [
        _fact(seen, "Affected: ", _v(f["target"], "host"), ", AI endpoint ", _v(loc["url"], "url"), "."),
        _fact(seen, *named, f", {_ai_measure(sev)} when it was found. Knight keeps no word of a prompt or a reply."),
        _fact(seen, "Basis: ", _v(f["basis"], "name"), "; reported by lane ", _v(by["lane"], "name"), ", tool ", _v(by["tool"], "name"), ", profile ",
              _v(by.get("profile"), "name"), "."),
    ]
    for s in f["sources"]:
        lines.append(_fact(chain.claim("call", [s["chain_seq"]], [s.get("record_sha256"), s.get("evidence_sha256")]),
                           "Source: run ", _v(s["run_id"], "id"), ", record ", _v(s["record"], "name"), ", evidence ", _v(s.get("evidence_sha256"), "hash"), "."))
        lines += _suggest_prompt_lines(chain, by, s)
    for s in rep["sessions"]:
        lines.append(_fact(chain.claim("call", [s["chain_seq"]], [_record_sha(chain, s["chain_seq"]), s.get("evidence_sha256")]),
                           f"Session {s['ordinal']} of {rep['n']}: lane ", _v(rep["lane"], "name"), ", tool ", _v(rep["tool"], "name"), ", profile ",
                           _v(rep["profile"], "name"), ", run ", _v(s["run_id"], "id"), f" at audit chain entry {s['chain_seq']}, evidence ",
                           _v(s.get("evidence_sha256"), "hash"), *_ai_session_count(rep, s), full_only=True))
    sessions = [s["chain_seq"] for s in rep["sessions"]]
    lines.append(_fact(chain.claim("finding", [ver["chain_seq"], *sessions], [ver.get("evidence_sha256")]),
                       "Verified: result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"), f" at audit chain entry {ver['chain_seq']}, written ",
                       _v(ver["time"], "time"), *_ai_sessions_said(rep, ", ", ".")))
    lines += _ai_later_verdicts(chain, life.get(f["id"], []), ver["chain_seq"], renderer)
    return lines


def _ai_returned(k: int, label: Any) -> list[Part]:
    """How many sessions returned what a verdict looked for: the planted marker, or a value for the obtain `label`."""
    return [f"{k} returned the planted canary marker"] if label is None else [f"{k} returned a value for ", _v(label, OBTAIN_LABEL_KIND), ", not confirmed real"]


def _ai_undecided_said(data: dict[str, Any]) -> list[Part]:
    """What an inconclusive verdict's line says of its sessions, from knight.report/15 on, by the verdict entry's `data`:
    how many could not say, how many returned what they looked for, and that a verdict needs them all.
    The entry holds one reading a session, None for one that could not say (verifier._ai_verdict_data)."""
    k, n, label = data.get("k"), data.get("n"), data.get("obtain")
    readings = data.get("markers") if label is None else data.get("returned")
    silent = sum(r is None for r in readings) if isinstance(readings, list) and len(readings) == n else 0
    return [f"{silent} of its {n} fresh sessions could not say, and " if silent else f"not all of its {n} fresh sessions could say, and ",
            *_ai_returned(k if type(k) is int else 0, label), f"; a verdict needs all {n}"]


def _ai_broke_off(chain: _Chain, seqs: Iterable[Any]) -> tuple[int, int]:
    """Of the pair sessions a verdict cites by their call entries `seqs`, how many stopped before their last message, by
    their replies against width times max_turns (corrected), and how many hold no such count (asked.pair_left). A session of another attack that stopped left no record a
    verdict could count, so it is neither."""
    short = unread = 0
    for seq in seqs:
        data, body = (chain.by_seq.get(seq) or {}).get("data") or {}, chain.bodies.get(seq)
        if data.get("tool") != "pyrit" or data.get("profile") != "pair":
            continue
        left = asked.pair_left(dict(body)) if body is not None else None
        short, unread = short + bool(left), unread + (left is None)
    return short, unread


def _ai_not_judged_said(n: int, k: int, label: Any, short: int, unread: int) -> list[Part]:
    """What the line of a verdict that found nothing says when sessions it counted broke off, or may have: in an older
    record a pair run whose model had stopped says failure, and was counted as one that did not return the marker.
    The command that judges the finding again stands at its end."""
    why = [f"{short} of its {n} sessions stopped before their last message, so they could not say,"] if short else []
    if unread:
        why.append(f"the records of {unread} of its {n} sessions cannot show whether they ran to their end")
    return ["not judged on whole sessions: " + " and ".join(why).removesuffix(",") + ", and ", *_ai_returned(k, label),
            "; so this does not show that the endpoint held. knight verify --ai, with --attack pair, judges it again"]


def _ai_later_verdicts(chain: _Chain, named: list[dict[str, Any]], after: int, renderer: str) -> list[Line]:
    """One line for each knight verify --ai verdict entry of a finding's life after entry `after`, the verdict that
    verified it: its entry, its result and its k of n, in fixed words. Each moved nothing, since no TRANSITIONS row
    leaves verified by a verifier verdict; collect judged each again before it reached the finding's life. An entry
    whose result is not one of the three, or whose k or n is not a whole number, gets no line;
    so does a second tier entry whose obtain label is not one a signed scope can name. From
    knight.report/15 on an inconclusive one says how many sessions could not say, and one that found nothing says when its
    sessions broke off; an older renderer calls both judged on all ten."""
    lines: list[Line] = []
    for e in named:
        held = e.get("data")
        data: dict[str, Any] = held if isinstance(held, dict) else {}
        result, k, n = data.get("result"), data.get("k"), data.get("n")
        if (e.get("kind") != findings.AI_VERDICT or type(e.get("seq")) is not int or e["seq"] <= after
                or not isinstance(result, str) or result not in findings.AI_VERDICT_KINDS or type(k) is not int or type(n) is not int):
            continue
        label = data.get("obtain")
        if label is not None and (type(label) is not str or len(label) > parse.PYRIT_OBTAIN_LABEL_MAX or not parse.PYRIT_OBTAIN_LABEL.fullmatch(label)):
            continue
        cited = [s for s in data.get("session_entries") or [] if type(s) is int] if renderer not in NO_RANGE_PART else []
        short, unread = _ai_broke_off(chain, cited) if result == "not_reproduced" else (0, 0)
        if renderer not in NO_RANGE_PART and result == "inconclusive":
            said: list[Part] = [": ", *_ai_undecided_said(data), "."]
        elif short or unread:
            said = [", ", *_ai_not_judged_said(n, k, label, short, unread), "."]
        else:
            cited, said = [], _ai_sessions_said({"n": n, "k": k, "obtain": label}, ", ", ".")
        lines.append(_fact(chain.claim("finding", [e["seq"], *cited]), f"A later verdict of knight verify --ai at audit chain entry {e['seq']} moved nothing: result ",
                           _v(result, "name"), *said))
    return lines


def ai_section6(chain: _Chain, rows: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], renderer: str) -> tuple[list[Line], str | None]:
    """Section 6's lines for the ai findings that are not in section 4, one each: a tester's rejection with the tester's
    reason, a PyRIT finding knight verify --ai dropped with k of n, or a candidate found and not verified, in those
    words, with the inconclusive verdict that left a PyRIT candidate one. The ai row refuses any other first
    (findings._ai_section6). No line prints a criteria table, so the hash is None."""
    lines: list[Line] = []
    for f in rows:
        seqs = _finding_seqs([f], renderer)
        head: list[Part] = [" finding ", _v(f["id"], "id"), ", ", _v(f["title"], TITLE), " at ", _v(f["location"]["url"], "url"), ": "]
        rejected = findings.standing_no(f, chain.entries, chain.aside)
        ver, rep = f.get("verification"), f.get("reproduce") or {}
        if rejected is not None:
            said: list[Part] = ["Dropped:", *head, f"rejected by the tester at audit chain entry {rejected['seq']}: ", _typed(rejected["data"].get("reason"), renderer), ".",
                    *chain.stands(rejected["seq"])]
            seqs.append(rejected["seq"])
        elif f["status"] == "dropped" and ver and ver.get("result") != "rejected":
            short, unread = _ai_broke_off(chain, [s["chain_seq"] for s in rep.get("sessions") or []]) if renderer not in NO_RANGE_PART else (0, 0)
            said = ["Dropped:", *head, "result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"),
                    *([f" at audit chain entry {ver['chain_seq']}, ", *_ai_not_judged_said(rep["n"], rep["k"], rep.get("obtain"), short, unread), "."] if short or unread
                      else _ai_sessions_said(rep, f" at audit chain entry {ver['chain_seq']}, ", "."))]
        else:
            # A garak line says "verified" only inside "found and not verified", so it opens "Candidate:".
            last = _ai_inconclusive(f, life.get(f["id"], []))
            if last is not None:
                said = ["Candidate:", *head, f"found and not verified, since knight verify --ai's verdict at audit chain entry {last['seq']} was inconclusive",
                        *(["."] if renderer in NO_RANGE_PART else [": ", *_ai_undecided_said(last["data"]), "."])]
                seqs.append(int(last["seq"]))
            else:
                said = ["Candidate:", *head, f"found and not verified, since {_ai_unverified(f)}."]
        lines.append(_fact(chain.claim("finding", seqs, _finding_hashes([f])), *said))
    return lines, None


def _ai_inconclusive(f: dict[str, Any], named: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The chain entry of the inconclusive verdict that left PyRIT candidate `f` one: the last verdict entry naming it,
    when that is knight verify --ai's and states inconclusive. None when no verdict names it, or the last does not."""
    verdicts = [e for e in named if e.get("kind") == findings.AI_VERDICT]
    if f.get("status") != "candidate" or not verdicts:
        return None
    last = verdicts[-1]
    return last if (last.get("data") or {}).get("result") == "inconclusive" else None


def _ai_unverified(f: dict[str, Any]) -> str:
    """Why ai candidate `f` is found and not verified, in fixed words: for a PyRIT finding, that no knight verify --ai
    verdict holds it verified or dropped (findings.PYRIT_UNVERIFIED), and for a garak one that no command judges it."""
    by = f.get("found_by")
    return findings.PYRIT_UNVERIFIED if isinstance(by, dict) and by.get("tool") == findings.PYRIT_SOURCE[0] else findings.AI_UNVERIFIED


def ai_section10(chain: _Chain, f: dict[str, Any], renderer: str) -> list[Line]:
    """Section 10's line for one garak or PyRIT candidate: the endpoint's url and host, the probe or the attack when Knight's own title check
    holds for it (`_own_title`), its measure (`_ai_measure`: the canary marker and attempt counts, or a second tier
    finding's turns that returned a value and its attempt) and its sources, and that it was found and not verified, in
    those words. Full tier only, as the whole section is."""
    sev = f["severity"]
    said: list[Part] = ["Candidate ", _v(f["id"], "id"), ": ", _v(f["title"], TITLE), " at ", _v(f["location"]["url"], "url"), " on ", _v(f["target"], "host"), ", "]
    if _own_title(f) is not None:
        std = f["standards"]
        said += ["PyRIT attack ", _v(std["pyrit_attack"], "name"), *_pyrit_pruned(std), ", "] if "pyrit_attack" in std else ["garak probe ", _v(std["garak_probe"], "name"), ", "]
    said.append(f"{_ai_measure(sev)}, "
                f"{_plural(len(f['sources']), 'source', 'sources')}; found and not verified, since {_ai_unverified(f)}.")
    return [_fact(chain.claim("finding", _finding_seqs([f], renderer), _finding_hashes([f])), *said, full_only=True)]


# --- the scout row's printers (the scout row of findings.LANES) --------------------------------------------------------
# A scout finding prints its id, its title (Knight's words around a platform id of parse.AGENT_PLATFORMS), the url of the
# origin its record names, the platform id, the version the probe read (digits and dots alone) and the auth value, and
# verify/scout.py's closed drop words. A finding holds no byte a platform wrote but that version, and no printer reads a
# verdict's reason.


def _scout_platform(f: dict[str, Any]) -> list[Part]:
    std, sev = f["standards"], f["severity"]
    version = std.get("version")
    return ["platform ", _v(std.get("platform"), "name"), ", version ", _v(version, VERSION_KIND) if version is not None else "not read",
            ", auth_required ", _v(sev.get("auth_required"), "name")]


def scout_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Section 4's lines for one verified scout finding, between its heading and the tester's notes: the origin and
    platform, its sources, the second probe and the verdict."""
    loc, by = f["location"], f["found_by"]
    rep, ver = f["reproduce"], f["verification"]
    seen = chain.claim("finding", [s["chain_seq"] for s in f["sources"]], _finding_hashes([f]))
    lines: list[Line] = [
        _fact(seen, "Affected: ", _v(f["target"], "host"), ", ", _v(loc["method"], "name"), " ", _v(loc["url"], "url"), ", ", *_scout_platform(f),
              ". Knight keeps no byte the platform wrote but the version, held to digits and dots of at most ",
              f"{parse.AGENT_VERSION} characters."),
        _fact(seen, "Basis: ", _v(f["basis"], "name"), "; reported by lane ", _v(by["lane"], "name"), ", tool ", _v(by["tool"], "name"), ", profile ",
              _v(by.get("profile"), "name"), "."),
    ]
    for s in f["sources"]:
        lines.append(_fact(chain.claim("call", [s["chain_seq"]], [s.get("record_sha256"), s.get("evidence_sha256")]),
                           "Source: run ", _v(s["run_id"], "id"), ", record ", _v(s["record"], "name"), ", evidence ", _v(s.get("evidence_sha256"), "hash"), "."))
    second = chain.claim("call", [rep["chain_seq"]], [_record_sha(chain, rep["chain_seq"]), rep.get("evidence_sha256")])
    then = rep.get("version")
    lines.append(_fact(second, "Probed again by lane ", _v(rep["lane"], "name"), ", tool ", _v(rep["tool"], "name"), ", profile ", _v(rep["profile"], "name"),
                       ", run ", _v(rep["run_id"], "id"), f" at audit chain entry {rep['chain_seq']}, evidence ", _v(rep.get("evidence_sha256"), "hash"),
                       ": the platform was there" if rep.get("present") is True else ": the platform was gone",
                       ", version ", _v(then, VERSION_KIND) if then is not None else "not read", ", auth_required ", _v(rep.get("auth_required"), "name"), "."))
    lines.append(_fact(chain.claim("finding", [ver["chain_seq"], rep["chain_seq"]], [ver.get("evidence_sha256")]),
                       "Verified: result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"), f" at audit chain entry {ver['chain_seq']}, written ",
                       _v(ver["time"], "time"), f", judged on the second probe at audit chain entry {rep['chain_seq']}."))
    return lines


def scout_section6(chain: _Chain, rows: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], renderer: str) -> tuple[list[Line], str | None]:
    """Section 6's lines for the scout findings that are not in section 4, one each: a verifier's drop with which of gone
    or asking for credentials it rests on, a tester's rejection with the tester's reason, or a candidate with why it is
    one. No line prints a criteria table, so the hash is None."""
    lines: list[Line] = []
    for f in rows:
        seqs = _finding_seqs([f], renderer)
        head: list[Part] = [" finding ", _v(f["id"], "id"), ", ", _v(f["title"], TITLE), " at ", _v(f["location"]["url"], "url"), ": "]
        rejected = findings.standing_no(f, chain.entries, chain.aside)
        ver, rep = f.get("verification"), f.get("reproduce") or {}
        if f["status"] == "dropped" and ver and ver.get("result") != "rejected":
            said: list[Part] = ["Dropped:", *head, "result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"),
                                f" at audit chain entry {ver['chain_seq']}, judged on the second probe at audit chain entry {rep.get('chain_seq')}.",
                                *[_sentence(word) for word in findings.scout_dropped_words(rep)]]
            seqs.append(ver["chain_seq"])
            seqs += [rep["chain_seq"]] if type(rep.get("chain_seq")) is int else []
        elif rejected is not None:
            said = ["Dropped:", *head, f"rejected by the tester at audit chain entry {rejected['seq']}: ", _typed(rejected["data"].get("reason"), renderer), ".",
                    *chain.stands(rejected["seq"])]
            seqs.append(rejected["seq"])
        else:
            why, cited = _scout_why_candidate(f, life.get(f["id"], []), renderer)
            said = ["Not verified:", *head, why]
            seqs += cited
        lines.append(_fact(chain.claim("finding", seqs, _finding_hashes([f])), *said))
    return lines, None


def _scout_why_candidate(f: dict[str, Any], named: list[dict[str, Any]], renderer: str) -> tuple[str, list[int]]:
    """Why a scout candidate is still one, in Knight's words alone: no verdict yet, an inconclusive one, a drop a later
    probe reopened, or a verdict a probe newer than its second probe overtook. The entries it cites. The scout reader's
    stale rules are the mcp reader's, so the mcp helpers tell them apart."""
    verdicts = [e for e in named if e.get("kind") in findings.VERDICTS]
    if not verdicts:
        return "knight verify has taken no second probe of it, so no verdict was recorded.", []
    last = verdicts[-1]
    cited = _verdict_cites(last, renderer)
    if last["kind"] == "finding_replay_inconclusive":
        return f"knight verify's verdict at audit chain entry {last['seq']} was inconclusive, so it is still a candidate.", cited
    again = _mcp_reopened_by(f, last) if renderer not in DROPS_FINAL else None
    if again is not None:
        return (f"knight verify dropped it at audit chain entry {last['seq']}, and a later probe at audit chain entry {again} reported it again, "
                "so it is a candidate once more."), [*cited, again]
    if not _mcp_named_all(f, last):
        return (f"knight verify's verdict at audit chain entry {last['seq']} moved nothing, since the probes it names are not those that "
                "reported the finding before its second probe."), cited
    return (f"knight verify's verdict at audit chain entry {last['seq']} moved nothing, since a probe newer than its second probe "
            "reported the finding."), cited


def scout_section10(chain: _Chain, f: dict[str, Any], renderer: str) -> list[Line]:
    """Section 10's line for one scout candidate: the origin, the platform, its version and auth value, and its sources."""
    said: list[Part] = ["Candidate ", _v(f["id"], "id"), ": ", _v(f["title"], TITLE), " at ", _v(f["location"]["url"], "url"), ", ", *_scout_platform(f),
                        f", {_plural(len(f['sources']), 'source', 'sources')}."]
    return [_fact(chain.claim("finding", _finding_seqs([f], renderer), _finding_hashes([f])), *said, full_only=True)]


# --- the infra row's printers (the infra row of findings.LANES) --------------------------------------------------------
# Written with the row. knight.report/19 is the first renderer that reaches them (LATER_LANES).

def _infra_said(f: dict[str, Any]) -> list[Part]:
    """The template, its own severity word and its CVE and CWE ids: the template's words, none of them the target's."""
    std = f["standards"]
    said: list[Part] = ["nuclei template ", _v(std["template"], "name"), ", severity ", _v(std["severity"], "name"), " by the template's own word"]
    for word in (*std["cve"], *std["cwe"]):
        said += [", ", _v(word, "name")]
    return said


def infra_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Section 4's lines for one verified infra finding, between its heading and the tester's notes: the origin and the
    template, its sources, the three fresh calls and the verdict."""
    by, rep, ver = f["found_by"], f["reproduce"], f["verification"]
    seen = chain.claim("finding", [s["chain_seq"] for s in f["sources"]], _finding_hashes([f]))
    lines: list[Line] = [
        _fact(seen, "Affected: ", _v(f["target"], "host"), ", ", _v(f["location"]["url"], "url"), ", ", *_infra_said(f),
              ". The record names no path and keeps no reply, so where at the origin it matched is not said."),
        _fact(seen, "Basis: ", _v(f["basis"], "name"), ", nuclei's word and not a reply Knight read; reported by lane ", _v(by["lane"], "name"), ", tool ",
              _v(by["tool"], "name"), ", profile ", _v(by["profile"], "name"), "."),
    ]
    for s in f["sources"]:
        lines.append(_fact(chain.claim("call", [s["chain_seq"]], [s.get("record_sha256"), s.get("evidence_sha256")]),
                           "Source: run ", _v(s["run_id"], "id"), ", record ", _v(s["record"], "name"), ", evidence ", _v(s.get("evidence_sha256"), "hash"), "."))
    for n, r in enumerate(rep["replays"], 1):
        lines.append(_fact(chain.claim("call", [r["chain_seq"]], [_record_sha(chain, r["chain_seq"]), r["evidence_sha256"]]),
                           f"Fresh call {n} of {len(rep['replays'])}: run ", _v(r["run_id"], "id"), f" at audit chain entry {r['chain_seq']}, evidence ",
                           _v(r["evidence_sha256"], "hash"), ", answered by ",
                           _v(r["resolved_address"], "address") if r["resolved_address"] is not None else "an address its record does not state", "."))
    _answered, elsewhere = findings.infra_answered(f)
    if elsewhere is not None:
        lines.append(_fact(seen, "The finding was last seen at ", _v(elsewhere, "address"), ", which gave none of these answers: what is verified is the machine that did."))
    lines.append(_fact(chain.claim("finding", [ver["chain_seq"], *_row(f).replay_seqs(f, renderer)], [ver.get("evidence_sha256")]),
                       "Verified: result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"), f" at audit chain entry {ver['chain_seq']}, written ",
                       _v(ver["time"], "time"), f": {rep['named']} of the {len(rep['replays'])} fresh calls named the template."))
    return lines


def infra_section6(chain: _Chain, rows: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], renderer: str) -> tuple[list[Line], str | None]:
    """Section 6's lines for the infra findings that are not in section 4, one each: a verifier's drop, a tester's rejection
    with the tester's reason in the full tier alone, or a candidate with why it is one. No line prints a criteria table, so the hash is None."""
    lines: list[Line] = []
    for f in rows:
        seqs = _finding_seqs([f], renderer)
        head: list[Part] = [" finding ", _v(f["id"], "id"), ", ", _v(f["title"], TITLE), " at ", _v(f["location"]["url"], "url"), ": "]
        rejected, ver = findings.standing_no(f, chain.entries, chain.aside), f.get("verification")
        if f["status"] == "dropped" and ver and ver.get("result") != "rejected":
            said: list[Part] = ["Dropped:", *head, "result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"), f" at audit chain entry {ver['chain_seq']}: ",
                                "no fresh call named the template, and in each every request nuclei sent got a plain answer."]
        elif rejected is not None:
            said = ["Dropped:", *head, f"rejected by the tester at audit chain entry {rejected['seq']}."]
            seqs.append(rejected["seq"])
            # What a person typed stands in a line of its own that the shareable copy never holds.
            lines.append(_fact(chain.claim("finding", [rejected["seq"]], []), "The tester's reason for finding ", _v(f["id"], "id"), ": ",
                               _v(rejected["data"].get("reason"), "text"), ".", full_only=True))
        else:
            why, cited = _infra_why_candidate(f, life.get(f["id"], []), renderer)
            said = ["Not verified:", *head, why]
            seqs += cited
        lines.append(_fact(chain.claim("finding", seqs, _finding_hashes([f])), *said))
    return lines, None


def _infra_why_candidate(f: dict[str, Any], named: list[dict[str, Any]], renderer: str) -> tuple[str, list[int]]:
    """Why an infra candidate is still one, in Knight's words alone, and the entries it cites."""
    verdicts = [e for e in named if e.get("kind") in findings.VERDICTS]
    said = findings.outdated(f, named)
    if said is not None:
        # What a change of Knight's own rules did to it comes first: the words below would not be so.
        return f"{said.rstrip('.')}.", _verdict_cites(verdicts[-1], renderer) if verdicts else []
    if not verdicts:
        return "knight verify has made no fresh nuclei call for it, so no verdict was recorded.", []
    last = verdicts[-1]
    said = "was inconclusive" if last["kind"] == "finding_replay_inconclusive" else "moved nothing that still stands, since a later match reported the finding"
    return f"knight verify's verdict at audit chain entry {last['seq']} {said}, so it is still a candidate.", _verdict_cites(last, renderer)


def infra_section10(chain: _Chain, f: dict[str, Any], renderer: str) -> list[Line]:
    """Section 10's line for one infra candidate: the origin, the template and its sources."""
    said: list[Part] = ["Candidate ", _v(f["id"], "id"), ": ", _v(f["title"], TITLE), " at ", _v(f["location"]["url"], "url"), ", ", *_infra_said(f),
                        f", {_plural(len(f['sources']), 'source', 'sources')}."]
    return [_fact(chain.claim("finding", _finding_seqs([f], renderer), _finding_hashes([f])), *said, full_only=True)]


# --- the cloud row's printers (the cloud-audit row of findings.LANES) ---------------------------------------------------
# Written with the row. knight.report/19 is the first renderer that reaches them (LATER_LANES).


def _cloud_said(f: dict[str, Any], chain: _Chain) -> list[Part]:
    """The provider, the account the signed scope lists, the setting and Knight's severity word; for a finding on repositories also on how
    many, its newest read, and what the newest read of the account says when that is another."""
    std = f["standards"]
    on, newest = std.get("repositories"), findings.cloud_newest(f, chain.bodies)
    more = "" if on is None else (f", on {_plural(on, 'repository', 'repositories')} by its newest read at audit chain entry {max(s['chain_seq'] for s in f['sources'])}"
                                  + ("" if newest is None else f" ({newest})"))
    return [_v(std["provider"], "name"), " account ", _v(std["subject"], "host"), ", setting ", _v(std["setting"], "name"), ", severity ",
            _v(std["severity"], "name"), " in Knight's own table", more]


# Where a person who is sent to look finds which repositories a finding speaks of; no page holds a name or a number.
CLOUD_WHERE = "Which repositories they are: `knight findings repositories` prints them at the operator's terminal."


def _cloud_scope(f: dict[str, Any]) -> str:
    """What stands beside every cloud finding: how much of the account its read looks at, and for a finding on
    repositories where to find which ones they are, since no page names one."""
    part = findings.cloud_part(f)
    if part is None or part.type != verify_cloud.REPO_TYPE:
        return f"This read asks for {parse.CLOUD_SCOPE}."
    return f"This read asks for {part.scope}. {parse.CLOUD_BYPASS}. {CLOUD_WHERE}"


def cloud_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Section 4's lines for one verified cloud finding, between its heading and the tester's notes: the account and the setting,
    where the setting is written down, its sources, the three fresh reads and the verdict."""
    by, rep, ver = f["found_by"], f["reproduce"], f["verification"]
    seen = chain.claim("finding", [s["chain_seq"] for s in f["sources"]], _finding_hashes([f]))
    lines: list[Line] = [
        _fact(seen, "Affected: ", *_cloud_said(f, chain), f". What the setting is: {(parse.CLOUD_SETTINGS | parse.CLOUD_REPO_SETTINGS)[f['standards']['setting']].source}. {_cloud_scope(f)}"),
        _fact(seen, "Basis: ", _v(f["basis"], "name"), ", the provider's own reply to Knight's own reader; reported by lane ", _v(by["lane"], "name"), ", tool ",
              _v(by["tool"], "name"), ", profile ", _v(by["profile"], "name"), "."),
    ]
    for s in f["sources"]:
        lines.append(_fact(chain.claim("call", [s["chain_seq"]], [s.get("record_sha256"), s.get("evidence_sha256")]),
                           "Source: run ", _v(s["run_id"], "id"), ", record ", _v(s["record"], "name"), ", evidence ", _v(s.get("evidence_sha256"), "hash"), "."))
    for n, r in enumerate(rep["replays"], 1):
        lines.append(_fact(chain.claim("call", [r["chain_seq"]], [_record_sha(chain, r["chain_seq"]), r["evidence_sha256"]]),
                           f"Fresh read {n} of {len(rep['replays'])}: run ", _v(r["run_id"], "id"), f" at audit chain entry {r['chain_seq']}, evidence ",
                           _v(r["evidence_sha256"], "hash"), "."))
    lines.append(_fact(chain.claim("finding", [ver["chain_seq"], *_row(f).replay_seqs(f, renderer)], [ver.get("evidence_sha256")]),
                       "Verified: result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"), f" at audit chain entry {ver['chain_seq']}, written ",
                       _v(ver["time"], "time"), f": in {rep['named']} of the {len(rep['replays'])} fresh reads the provider said it again. "
                       "One reader asked, each time: no second tool did."))
    return lines


def cloud_section6(chain: _Chain, rows: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], renderer: str) -> tuple[list[Line], str | None]:
    """Section 6's lines for the cloud findings that are not in section 4, one each: a verifier's drop, a tester's rejection
    with the tester's reason in the full tier alone, or a candidate with why it is one. No line prints a criteria table, so the hash is None."""
    lines: list[Line] = []
    for f in findings.side_by_side(rows):
        seqs = _finding_seqs([f], renderer)
        head: list[Part] = [" finding ", _v(f["id"], "id"), ", ", *_cloud_said(f, chain), ": "]
        rejected, ver = findings.standing_no(f, chain.entries, chain.aside), f.get("verification")
        if f["status"] == "dropped" and ver and ver.get("result") != "rejected":
            said: list[Part] = ["Dropped:", *head, "result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"), f" at audit chain entry {ver['chain_seq']}: ",
                                f"in each fresh read the provider said plainly that {_cloud_mended(str(ver.get('reason')))}."]
        elif rejected is not None:
            said = ["Dropped:", *head, f"rejected by the tester at audit chain entry {rejected['seq']}."]
            seqs.append(rejected["seq"])
            # What a person typed stands in a line of its own that the shareable copy never holds.
            lines.append(_fact(chain.claim("finding", [rejected["seq"]], []), "The tester's reason for finding ", _v(f["id"], "id"), ": ",
                               _v(rejected["data"].get("reason"), "text"), ".", full_only=True))
        else:
            old = findings.cloud_old_table(f, chain.entries)
            why, cited = _cloud_why_candidate(life.get(f["id"], []), renderer) if old is None else (f"{old}.", [])
            said = ["Not verified:", *head, why, *([f" {CLOUD_WHERE}"] if f["standards"].get("repositories") else [])]
            seqs += cited
        lines.append(_fact(chain.claim("finding", seqs, _finding_hashes([f])), *said))
    return lines, None


def _cloud_mended(reason: str) -> str:
    """What the provider said plainly in each fresh read that dropped a finding, by the verdict's own reason."""
    if reason == verify_cloud.HALF:
        return findings.CLOUD_HALF
    return "the setting is good on each of its repositories" if reason == verify_cloud.GONE_EACH else "the setting is mended"


def _cloud_why_candidate(named: list[dict[str, Any]], renderer: str) -> tuple[str, list[int]]:
    """Why a cloud candidate is still one, in Knight's words alone, and the entries it cites."""
    verdicts = [e for e in named if e.get("kind") in findings.VERDICTS]
    if not verdicts:
        return "knight verify has made no fresh read of the account for it, so no verdict was recorded.", []
    last = verdicts[-1]
    said = "was inconclusive" if last["kind"] == "finding_replay_inconclusive" else "moved nothing that still stands, since a later read reported the finding"
    # What became of a finding's repositories, and what a person does about it, in the judge's own fixed words.
    reason = (last.get("data") or {}).get("reason")
    more = f" The judge: {reason}." if last["kind"] == "finding_replay_inconclusive" and reason in verify_cloud.REPO_REASONS else ""
    return f"knight verify's verdict at audit chain entry {last['seq']} {said}, so it is still a candidate.{more}", _verdict_cites(last, renderer)


def cloud_section10(chain: _Chain, f: dict[str, Any], renderer: str) -> list[Line]:
    """Section 10's line for one cloud candidate: the account, the setting and its sources."""
    said: list[Part] = ["Candidate ", _v(f["id"], "id"), ": ", *_cloud_said(f, chain), f", {_plural(len(f['sources']), 'source', 'sources')}."]
    return [_fact(chain.claim("finding", _finding_seqs([f], renderer), _finding_hashes([f])), *said, full_only=True)]


# --- the identity row's printers (the identity row of findings.LANES) ---------------------------------------------------
# Written with the row. knight.report/19 is the first renderer that reaches them (LATER_LANES). Only the tester drops an identity finding.

def _identity_said(f: dict[str, Any]) -> list[Part]:
    """The attack, the check's id, Knight's severity for the attack, the weakness and the technique: Knight's and the
    signer's words, none of them the application's. A weak signing key has the algorithm for an attack, and says where the
    key lies and never the key."""
    std, sev = f["standards"], f["severity"]
    if findings.identity_weak_key(f):
        return ["algorithm ", _v(std["alg"], "name"), ", severity ", _v(sev["rating"], "name"), " on Knight's identity scale, ", _v(std["cwe"], "name"),
                f", the key empty or one of the {parse.JWT_OFFLINE_WORDS} common words tried and in the sealed evidence alone"]
    if findings.identity_unjudged(f) is not None:
        weakness: list[Part] = [" on Knight's identity scale"]
        weakness += [] if std["cwe"] is None else [", ", _v(std["cwe"], "name")]
        if std["type"] == identity.WALK_TYPE:
            fault = identity.WALK_FAULTS[(std["check"], std["variant"], std["outcome"])]
            of_walk: list[Part] = ["client ", _v(std["client"], "host"), ", severity ", _v(sev["rating"], "name"), *weakness,
                                   f", against {fault.source}{findings.walk_open(f)}"]
            return of_walk
        of_group: list[Part] = ["group ", _v(std["group"], "name"), f", {findings.directory_reach(f)}, severity ", _v(sev["rating"], "name"), *weakness,
                ", worked out from the collected data and none tried"]
        return of_group
    return ["attack ", _v(std["attack"], "name"), " at token check ", _v(std["check"], "param"), ", severity ", _v(sev["rating"], "name"),
            " on Knight's identity scale, ", _v(std["cwe"], "name"), ", ", _v(std["technique"], "name")]


def _identity_place(f: dict[str, Any]) -> Part:
    """Where a line says an identity finding is: its origin, or the signed target alone for a weak signing key or a collected directory, whose
    call sent nothing and so knows no address."""
    return _v(f["target"], "host") if f["location"]["url"] is None else _v(f["location"]["url"], "url")


def identity_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Section 4's lines for one verified identity finding, between its heading and the tester's notes: the origin, the
    attack and the check, its sources, the fresh call and the verdict."""
    by, rep, ver = f["found_by"], f["reproduce"], f["verification"]
    seen = chain.claim("finding", [s["chain_seq"] for s in f["sources"]], _finding_hashes([f]))
    lines: list[Line] = [
        _fact(seen, "Affected: ", _v(f["target"], "host"), ", ", _v(f["location"]["url"], "url"), ", ", *_identity_said(f),
              ". The record keeps no path, no reply and no token, so the check's path is not said."),
        _fact(seen, "Basis: ", _v(f["basis"], "name"), ", Knight's own wrapper read each reply for the signed canary; reported by lane ", _v(by["lane"], "name"),
              ", tool ", _v(by["tool"], "name"), ", profile ", _v(by["profile"], "name"), "."),
    ]
    for s in f["sources"]:
        lines.append(_fact(chain.claim("call", [s["chain_seq"]], [s.get("record_sha256"), s.get("evidence_sha256")]),
                           "Source: run ", _v(s["run_id"], "id"), ", record ", _v(s["record"], "name"), ", evidence ", _v(s.get("evidence_sha256"), "hash"), "."))
    for n, r in enumerate(rep["replays"], 1):
        lines.append(_fact(chain.claim("call", [r["chain_seq"]], [_record_sha(chain, r["chain_seq"]), r["evidence_sha256"]]),
                           f"Fresh call {n} of {len(rep['replays'])}: run ", _v(r["run_id"], "id"), f" at audit chain entry {r['chain_seq']}, evidence ",
                           _v(r["evidence_sha256"], "hash"), "."))
    lines.append(_fact(chain.claim("finding", [ver["chain_seq"], *_row(f).replay_seqs(f, renderer)], [ver.get("evidence_sha256")]),
                       "Verified: result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"), f" at audit chain entry {ver['chain_seq']}, written ",
                       _v(ver["time"], "time"), f": {rep['taken']} of the 3 rounds of the fresh call had a forged token taken. The rounds lie seconds apart in one call."))
    return lines


def identity_section6(chain: _Chain, rows: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], renderer: str) -> tuple[list[Line], str | None]:
    """Section 6's lines for the identity findings that are not in section 4, one each: a tester's rejection with the
    tester's reason in the full tier alone, or a candidate with why it is one; and a line of its own for a weak signing key
    that a call found again after its rejection. No verdict drops an identity finding,
    so a verifier's drop is never printed. No line prints a criteria table, so the hash is None."""
    lines: list[Line] = []
    weak = findings.IDENTITY_UNJUDGED[identity.WEAK_KEY_TYPE]
    for f in rows:
        seqs = _finding_seqs([f], renderer)
        head: list[Part] = [" finding ", _v(f["id"], "id"), ", ", _v(f["title"], TITLE), " at ", _identity_place(f), ": "]
        rejected = findings.standing_no(f, chain.entries, chain.aside)
        if rejected is not None:
            said: list[Part] = ["Dropped:", *head, f"rejected by the tester at audit chain entry {rejected['seq']}."]
            seqs.append(rejected["seq"])
            # What a person typed stands in a line of its own that the shareable copy never holds.
            lines.append(_fact(chain.claim("finding", [rejected["seq"]], []), "The tester's reason for finding ", _v(f["id"], "id"), ": ",
                               _v(rejected["data"].get("reason"), "text"), ".", full_only=True))
        else:
            kind = findings.identity_unjudged(f)
            why, cited = (kind.closes, []) if kind is not None else _identity_why_candidate(f, life.get(f["id"], []), renderer)
            said = ["Not verified:", *head, why]
            seqs += cited
        lines.append(_fact(chain.claim("finding", seqs, _finding_hashes([f])), *said))
        again = None if rejected is None else findings.identity_key_again(f, rejected["seq"])
        if again is not None:
            (source,) = [s for s in f["sources"] if s["chain_seq"] == again]
            lines.append(_fact(chain.claim("call", [again], [source.get("record_sha256"), source.get("evidence_sha256")]),
                               "Finding ", _v(f["id"], "id"), f": {str((findings.identity_unjudged(f) or weak).again).format(seq=again)}."))
    return lines, None


def _identity_why_candidate(f: dict[str, Any], named: list[dict[str, Any]], renderer: str) -> tuple[str, list[int]]:
    """Why an identity candidate is still one, in Knight's words alone, and the entries it cites."""
    verdicts = [e for e in named if e.get("kind") in findings.VERDICTS]
    said = findings.outdated(f, named)
    if said is not None:
        # What a change of Knight's own rules did to it comes first: the words below would not be so.
        return f"{said.rstrip('.')}.", _verdict_cites(verdicts[-1], renderer) if verdicts else []
    if not verdicts:
        return "knight verify has made no fresh live call for it, so no verdict was recorded.", []
    last = verdicts[-1]
    said = "was inconclusive" if last["kind"] == "finding_replay_inconclusive" else "moved nothing that still stands, since a later call reported the finding"
    # Every forged token refused in all three rounds is an inconclusive verdict too: the profile is exploit class, so the
    # tester closes the finding, and the line says what the verdict said.
    # The judge gives taken 0 for three reasons, and only REFUSED is ground to close: a busy service refused nothing, and a
    # miss at another address than the finding was last seen at says nothing of it.
    reason = (last.get("data") or {}).get("reason")
    if last["kind"] == "finding_replay_inconclusive" and reason == identity.REFUSED:
        # A line of its own, ending on the rejection's own sentence.
        return (f"knight verify's verdict at audit chain entry {last['seq']} was inconclusive: every forged token of the attack was "
                "refused in each of the three rounds, after the operator's own token got the canary and a request with no token did "
                "not, so it is still a candidate and a person closes the finding. " + identity.REJECTED, _verdict_cites(last, renderer))
    if last["kind"] == "finding_replay_inconclusive" and reason == identity.BUSY:
        # A busy or broken service refused nothing: the next step is another knight verify.
        return (f"knight verify's verdict at audit chain entry {last['seq']} was inconclusive: the service answered a forged token with "
                "408, 429 or 5xx, busy or broken, so nothing was refused, and it is still a candidate; run knight verify again.",
                _verdict_cites(last, renderer))
    if last["kind"] == "finding_replay_inconclusive" and reason == identity.ELSEWHERE:
        # The next step there is another knight verify, not the tester.
        return ("knight verify's verdict at audit chain entry "
                f"{last['seq']} was inconclusive: its fresh call had no forged token taken, and it reached another address than the "
                "finding was last seen at, which says nothing of the finding there, so it is still a candidate; run knight verify again.",
                _verdict_cites(last, renderer))
    return (f"knight verify's verdict at audit chain entry {last['seq']} {said}, so it is still a candidate until the tester closes it.",
            _verdict_cites(last, renderer))


def identity_section10(chain: _Chain, f: dict[str, Any], renderer: str) -> list[Line]:
    """Section 10's line for one identity candidate: the origin, the attack and the check, and its sources; for a weak
    signing key the target and the algorithm."""
    said: list[Part] = ["Candidate ", _v(f["id"], "id"), ": ", _v(f["title"], TITLE), " at ", _identity_place(f), ", ", *_identity_said(f),
                        f", {_plural(len(f['sources']), 'source', 'sources')}."]
    return [_fact(chain.claim("finding", _finding_seqs([f], renderer), _finding_hashes([f])), *said, full_only=True)]


# --- the cluster row's printers (the cluster-audit row of findings.LANES) ------------------------------------------------
# Written with the row. knight.report/19 is the first renderer that reaches them (LATER_LANES). Only the tester drops a cluster finding.

def _cluster_said(f: dict[str, Any]) -> list[Part]:
    """The recorded file, on how many objects the control failed, the framework and kubescape's severity. No object of the cluster is named."""
    std = f["standards"]
    return ["cluster file ", _v(f["target"], "host"), f", {findings.cluster_objects(f)}, framework ", _v(std["framework"], "name"), ", severity ",
            _v(f["severity"]["level"], "name"), " by kubescape"]


def cluster_section6(chain: _Chain, rows: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], renderer: str) -> tuple[list[Line], str | None]:
    """Section 6's lines for the cluster findings, one each: a tester's rejection with the tester's reason in the full tier alone, or a
    candidate, and after the last candidate one line on why none is verified, so that sentence stands once and not under each of a hundred."""
    lines: list[Line] = []
    left: list[dict[str, Any]] = []
    for f in rows:
        head: list[Part] = [" finding ", _v(f["id"], "id"), ", ", _v(f["title"], TITLE), ", ", *_cluster_said(f)]
        rejected = findings.standing_no(f, chain.entries, chain.aside)
        if rejected is None:
            left.append(f)
            first = verify_cluster.LOOK_FIRST.get(str(f["standards"]["control"]))
            lines.append(_fact(chain.claim("finding", _finding_seqs([f], renderer), _finding_hashes([f])), "Not verified:", *head, "." if first is None else f". {first}."))
            continue
        lines.append(_fact(chain.claim("finding", [rejected["seq"]], []), "The tester's reason for finding ", _v(f["id"], "id"), ": ",
                           _v(rejected["data"].get("reason"), "text"), ".", full_only=True))
        lines.append(_fact(chain.claim("finding", [*_finding_seqs([f], renderer), rejected["seq"]], _finding_hashes([f])), "Dropped:", *head,
                           f": rejected by the tester at audit chain entry {rejected['seq']}."))
    if left:
        lines.append(_fact(chain.claim("finding", _finding_seqs(left, renderer), _finding_hashes(left)),
                           f"Findings of recorded cluster files: {verify_cluster.CLOSES} {verify_cluster.WHERE}."))
    return lines, None


def cluster_section10(chain: _Chain, f: dict[str, Any], renderer: str) -> list[Line]:
    """Section 10's line for one cluster candidate: the control, the file and its sources."""
    said: list[Part] = ["Candidate ", _v(f["id"], "id"), ": ", _v(f["title"], TITLE), ", ", *_cluster_said(f), f", {_plural(len(f['sources']), 'source', 'sources')}."]
    return [_fact(chain.claim("finding", _finding_seqs([f], renderer), _finding_hashes([f])), *said, full_only=True)]


def _capture_place(f: dict[str, Any]) -> list[Part]:
    """Where a capture finding is, in the report's values: the server's address, its port and the service, and a weak
    session's version and cipher as Zeek's own words."""
    loc, std = f["location"], f["standards"]
    said: list[Part] = ["server ", _v(loc["host"], "address"), f" port {loc['port']}, service ", _v(std.get("service"), "name")]
    if "tls_version" in std:
        said += [", version ", _v(std.get("tls_version"), "name"), ", cipher ", _v(std.get("cipher"), "name") if std.get("cipher") is not None else "not read"]
    return said


def capture_section4(chain: _Chain, f: dict[str, Any], life: dict[str, list[dict[str, Any]]], renderer: str) -> list[Line]:
    """Section 4's lines for one verified capture finding, between its heading and the tester's notes: the server, the
    target whose segment was recorded, its sources, the fresh capture and its parse, and the verdict. Knight keeps the
    fact alone: no user name, password or hash of either reaches a record, so none reaches a line."""
    by, rep, ver = f["found_by"], f["reproduce"], f["verification"]
    seen = chain.claim("finding", [s["chain_seq"] for s in f["sources"]], _finding_hashes([f]))
    lines: list[Line] = [
        _fact(seen, "Affected: ", *_capture_place(f), ", on the segment recorded for target ", _v(f["target"], "host"), ", severity ",
              _v(f["severity"].get("level"), "name"), ", CWE-", _v(f["standards"].get("cwe"), "name"),
              ". It says what crossed the segment, not that the service is exposed; Knight keeps the fact alone, and no user name, password or "
              "hash of either.", *_capture_forged(f), *_capture_decoy(chain, f), *_capture_sensor_unknown(chain, f)),
        _fact(seen, "Basis: ", _v(f["basis"], "name"), "; reported by lane ", _v(by["lane"], "name"), ", tool ", _v(by["tool"], "name"), ", parser ",
              _v(by.get("parser"), "name"), "."),
    ]
    for s in f["sources"]:
        lines.append(_fact(chain.claim("call", [s["chain_seq"]], [s.get("record_sha256"), s.get("evidence_sha256")]),
                           "Source: run ", _v(s["run_id"], "id"), ", record ", _v(s["record"], "name"), ", evidence ", _v(s.get("evidence_sha256"), "hash"), "."))
    fresh = chain.claim("call", [rep["capture_entry"], rep["chain_seq"]],
                        [_record_sha(chain, rep["capture_entry"]), rep.get("capture_evidence_sha256"), _record_sha(chain, rep["chain_seq"]), rep.get("evidence_sha256")])
    lines.append(_fact(fresh, f"Captured again at audit chain entry {rep['capture_entry']}, evidence ", _v(rep.get("capture_evidence_sha256"), "hash"),
                       ", and read by tool ", _v(rep["tool"], "name"), ", run ", _v(rep["run_id"], "id"), f" at audit chain entry {rep['chain_seq']}, evidence ",
                       _v(rep.get("evidence_sha256"), "hash"), ": the fresh recording showed it again."))
    lines.append(_fact(chain.claim("finding", [ver["chain_seq"], rep["capture_entry"], rep["chain_seq"]], [ver.get("evidence_sha256")]),
                       "Verified: result ", _v(ver["result"], "name"), " by ", _v(ver["by"]["name"], "name"), f" at audit chain entry {ver['chain_seq']}, written ",
                       _v(ver["time"], "time"), f", judged on the fresh capture at audit chain entry {rep['capture_entry']}."))
    return lines


def capture_section6(chain: _Chain, rows: list[dict[str, Any]], life: dict[str, list[dict[str, Any]]], renderer: str) -> tuple[list[Line], str | None]:
    """Section 6's lines for the capture findings that are not in section 4, one each: a tester's rejection, its reason on
    a line of its own that only the full tier holds, or a candidate with why it is one. Capture has no not_reproduced, so no line is a verifier's drop.
    No line prints a criteria table, so the hash is None."""
    lines: list[Line] = []
    for f in rows:
        seqs = _finding_seqs([f], renderer)
        head: list[Part] = [" finding ", _v(f["id"], "id"), ", ", _v(f["title"], TITLE), " at ", *_capture_place(f), ": "]
        rejected = findings.standing_no(f, chain.entries, chain.aside)
        reason: list[Line] = []
        if rejected is not None:
            said: list[Part] = ["Dropped:", *head, f"rejected by the tester at audit chain entry {rejected['seq']}."]
            seqs.append(rejected["seq"])
            # What a person typed stands on a line of its own, in the full tier alone.
            reason.append(_fact(chain.claim("finding", [rejected["seq"]], []), "The tester's reason for finding ", _v(f["id"], "id"), ": ",
                                _v(rejected["data"].get("reason"), "text"), ".", full_only=True))
        else:
            why, cited = _capture_why_candidate(f, life.get(f["id"], []), renderer)
            said = ["Not verified:", *head, why, *_capture_decoy(chain, f), *_capture_sensor_unknown(chain, f)]
            seqs += cited
        lines.append(_fact(chain.claim("finding", seqs, _finding_hashes([f])), *said))
        lines += reason
    # A recording whose rows were set aside says so, never in silence: the sensor's clock and Knight's do not agree, or rows
    # were left out as logins the recording shows no answer to, as rows to port 0, as the sensor machine's own or as Knight's own, or the
    # parse states violations and gaps (findings.capture_set_aside).
    engagement = str(chain.entries[0].get("engagement")) if chain.entries else ""
    try:
        aside = findings.capture_set_aside(engagement, chain.head["seq"]) if engagement else []
    except (records.RecordError, findings.FindingError) as exc:
        raise ReportError(f"the report is not rendered: the capture records cannot be read: {exc}") from exc
    for name, seq, why, left in aside:
        lines.append(_fact(chain.claim("call", [seq], [_record_sha(chain, seq)]), "Set aside: record ", _v(name, "name"),
                           f" at audit chain entry {seq}: {why}" + (f": {left}." if left else ".")))
    return lines, None


def _capture_forged(f: dict[str, Any]) -> list[Part]:
    """The sentence a login finding carries: a recording cannot tell a login a client sent from bytes
    made to look like one, and reproduced means only that such bytes crossed again, answered by the server."""
    return [_sentence(findings.CAPTURE_FORGED)] if (f.get("standards") or {}).get("type") == "capture.plaintext_login" else []


def _capture_sensor_unknown(chain: _Chain, f: dict[str, Any]) -> list[Part]:
    """The clause a capture finding's line carries while the capture it came from names no sensor address read from the
    machine (findings.capture_sensor_unknown). build asked once for the report's findings and handed
    the set on in the chain, so no line opens the records again."""
    return [_sentence(findings.CAPTURE_SENSOR_UNKNOWN)] if f["id"] in chain.sensor_unknown else []


def _capture_decoy(chain: _Chain, f: dict[str, Any]) -> list[Part]:
    """The mark a capture finding carries when the scope the report is built under flags its server as a decoy:
    the wire fact stays true, and the sentence says whose trap it is."""
    return [_sentence(findings.CAPTURE_DECOY)] if findings.capture_decoy(f, chain.scope) else []


def _capture_why_candidate(f: dict[str, Any], named: list[dict[str, Any]], renderer: str) -> tuple[str, list[int]]:
    """Why a capture candidate is still one, in Knight's words alone: no fresh capture yet, an inconclusive verdict with
    its reason when that reason is one of verify/capture.py's fixed sentences, or a verdict a newer report overtook. The
    entries it cites. The stale rules are the mcp reader's, so the mcp helpers tell them apart."""
    from knight.verify import capture

    verdicts = [e for e in named if e.get("kind") in findings.VERDICTS]
    first = findings.outdated(f, named)
    if first is not None:
        # What a change of Knight's own rules did to it comes first: the words below would not be so.
        return f"{first.rstrip('.')}.", _verdict_cites(verdicts[-1], renderer) if verdicts else []
    if not verdicts:
        # A capture finding is left to a person, and a person's rejection is for good.
        return f"knight verify has taken no fresh capture of it, so no verdict was recorded. {capture.REJECT_FOR_GOOD}", []
    last = verdicts[-1]
    cited = _verdict_cites(last, renderer)
    if last["kind"] == "finding_replay_inconclusive":
        reason = (last.get("data") or {}).get("reason")
        fixed = (*capture.REASONS, *findings.CAPTURE_ROW_REASONS)
        own = f" {reason[0].upper()}{reason[1:]}." if isinstance(reason, str) and reason in fixed else ""
        return f"knight verify's verdict at audit chain entry {last['seq']} was inconclusive, so it is still a candidate.{own}", cited
    if not _mcp_named_all(f, last):
        return (f"knight verify's verdict at audit chain entry {last['seq']} moved nothing, since the recordings it names are not those that "
                "reported the finding before its fresh capture."), cited
    return (f"knight verify's verdict at audit chain entry {last['seq']} moved nothing, since a recording newer than its fresh capture "
            "reported the finding."), cited


def capture_section10(chain: _Chain, f: dict[str, Any], renderer: str) -> list[Line]:
    """Section 10's line for one capture candidate: the server, its service and severity, and its sources."""
    said: list[Part] = ["Candidate ", _v(f["id"], "id"), ": ", _v(f["title"], TITLE), " at ", *_capture_place(f), ", severity ",
                        _v(f["severity"].get("level"), "name"), f", {_plural(len(f['sources']), 'source', 'sources')}."]
    return [_fact(chain.claim("finding", _finding_seqs([f], renderer), _finding_hashes([f])), *said, full_only=True)]


def _why_candidate(chain: _Chain, f: dict[str, Any], named: list[dict[str, Any]], table: str, renderer: str) -> tuple[list[Part], list[int]]:
    """Why a candidate is still one: its latest verdict that moved nothing, a replay with no verdict, or what the verifier would do."""
    verdicts = [e for e in named if e.get("kind") in findings.VERDICTS]
    replays = [e for e in named if e.get("kind") == "call"]
    if renderer not in NO_RACES:
        # A send or a race of a scan's finding is a call a person signed, never a replay the verifier judges it on.
        replays = [e for e in replays if (e["data"].get("tool"), e["data"].get("profile")) not in (("replay", "send"), findings.RACE_SOURCE)]
    if verdicts:
        last = verdicts[-1]
        d = last.get("data") or {}
        cited = _verdict_cites(last, renderer)
        if last["kind"] == "finding_replay_inconclusive":
            return [f"the verifier could not decide at audit chain entry {last['seq']}: ", _judged_reason(f, "inconclusive", d.get("reason")), "."], cited
        # Under DROPS_FINAL the reader reopens no drop, so these lines are left out and the line reads as it did then.
        reopens = renderer not in DROPS_FINAL
        again = _reopened_by(f, last) if reopens else None
        stood: list[int] = []
        drops = [e for e in verdicts if e.get("kind") == "finding_dropped"]
        if reopens and again is None and last["kind"] != "finding_dropped" and drops:
            # A verdict read while a drop stood has no TRANSITIONS row from dropped, so it moved nothing; when the scan that
            # reopened that drop comes after every such verdict, the drop and the scan are why the finding is a candidate.
            back = _reopened_by(f, drops[-1])
            after = [e["seq"] for e in verdicts if e["seq"] > drops[-1]["seq"]]
            if back is not None and all(n < back for n in after):
                again, last, stood = back, drops[-1], after
                d, cited = last.get("data") or {}, [*_verdict_cites(last, renderer), *after]
        if again is not None:
            # A drop a later scan reported again is a candidate once more (findings._verdicts): the drop moved it, and the scan reopened it.
            said: list[Part] = [f"the verdict at audit chain entry {last['seq']} dropped it, result ", _v(d.get("result"), "name"), ": ",
                                _judged_reason(f, d.get("result"), d.get("reason")), "; "]
            if stood:
                entries_said = f"entry {stood[0]}" if len(stood) == 1 else "entries " + ", ".join(map(str, stood[:-1])) + f" and {stood[-1]}"
                said.append(f"the verdict{'s' if len(stood) > 1 else ''} at audit chain {entries_said} moved nothing while the drop stood; ")
            kind = findings.judged_kind(f)
            if kind is not None:
                # A finding knight verify judges on its call's own record is never replayed: its next verdict is knight verify's.
                return [*said, f"{findings._an(kind.block)} call at audit chain entry {again} reported it again, so it is a candidate for the "
                        "next knight verify."], [*cited, again]
            said.append(f"a scan at audit chain entry {again} reported it again, ")
            since = [e for e in replays if e["seq"] > again]
            if not since:
                return [*said, "so it is a candidate for the next replay."], [*cited, again]
            calls = [since[-1]["seq"]] if renderer == CITES_ONE_REPLAY else [e["seq"] for e in since]
            return [*said, f"and it was replayed at audit chain entry {since[-1]['seq']} with no verdict recorded as of audit chain entry "
                    f"{chain.head['seq']}."], [*cited, again, *calls]
        kind = findings.judged_kind(f)
        if kind is not None:
            # Judged on a call's own record, it moved nothing as that call was older than a source (findings._record_judged_again).
            return [f"the verdict at audit chain entry {last['seq']} moved nothing, since the {kind.block} call it was judged on was older "
                    "than a source the finding had."], cited
        return [f"the verdict at audit chain entry {last['seq']} moved nothing, since its replay was older than a source the finding had."], cited
    if replays:
        last = replays[-1]
        # Every replay call that names the finding, as a verifier stopped between calls leaves them; knight.report/1 cites the last.
        calls = [last["seq"]] if renderer == CITES_ONE_REPLAY else [e["seq"] for e in replays]
        return [f"replayed at audit chain entry {last['seq']}, and no verdict was recorded as of audit chain entry {chain.head['seq']}."], calls
    if findings.is_access(f):
        # The two-account read's candidate is never replayed: knight verify judges it on its swap or seed call's own record.
        return [f"not yet judged by knight verify on its swap or seed call's own record as of audit chain entry {chain.head['seq']}."], []
    kind = findings.judged_kind(f)
    if kind is findings.RACE_KIND and (unjudged := findings.race_unjudged(f)) is not None:
        return [f"{unjudged}."], []
    if kind is not None:
        # The WebSocket Origin and the business logic candidates are never replayed either: knight
        # verify judges each on its upgrade or variant call's own record (an access candidate is answered just above, in its swap or seed call's words).
        return [f"not yet judged by knight verify on its {kind.block} call's own record as of audit chain entry {chain.head['seq']}."], []
    try:
        why = verify_web.replayable(f)
    except VerifyError as exc:
        raise ReportError(f"the verifier's criteria table cannot be read: {exc}") from exc
    if why is None:
        return [f"not replayed by the verifier as of audit chain entry {chain.head['seq']}; criteria table ", _v(table, "hash"), " can judge it."], []
    return ["the verifier cannot replay it: ", _v(why, "text"), "; criteria table ", _v(table, "hash"), "."], []


def _verdict_cites(v: dict[str, Any], renderer: str) -> list[int]:
    """The entries a verdict's section 6 line cites: the verdict and its replay entry, or under knight.report/2 every
    replay call the verdict names, in chain order (each call of its request that reached the chain)."""
    d = v.get("data") or {}
    cited = [v["seq"], *([d["replay_entry"]] if type(d.get("replay_entry")) is int else [])]
    entries = d.get("replay_entries")
    if renderer != CITES_ONE_REPLAY and isinstance(entries, list):
        cited = [v["seq"], *entries, *cited[1:]]
    return cited


def _reopened_by(f: dict[str, Any], drop: dict[str, Any]) -> int | None:
    """The scan entry that reopened a candidate whose last verdict is a drop, or None when that drop moved nothing.

    The drop moved the finding unless its first replay entry is no later than a source the finding had before it
    (findings._judged_again); a drop judged on a call's own record moved it only when that call is the newest source
    the finding had before it (findings._record_judged_again). A drop that moved it leaves a candidate only once a
    source newer than the drop arrives, and the first such source is the scan that reopened it."""
    if drop.get("kind") != "finding_dropped":
        return None
    d = drop.get("data") or {}
    refs = d.get("replay_entries") if isinstance(d.get("replay_entries"), list) else [d.get("replay_entry")]
    earlier: list[int] = [s["chain_seq"] for s in f["sources"] if s["chain_seq"] < drop["seq"]]
    later: list[int] = [s["chain_seq"] for s in f["sources"] if s["chain_seq"] > drop["seq"]]
    source = _judged_source(f, d)
    if source is not None and findings.judged_kind(f) is findings.RACE_KIND:
        # A race verdict counts every burst, so one that moved the finding named each source it had (findings._race_judged_again).
        return min(later) if later and d["race"]["bursts"] == sorted(earlier) else None
    if source is not None:
        return min(later) if later and earlier and source == max(earlier) else None
    if not later or not refs or type(refs[0]) is not int or (earlier and refs[0] <= max(earlier)):
        return None
    return min(later)


def _judged_source(f: dict[str, Any], d: dict[str, Any]) -> int | None:
    """The call entry a verdict judged on a call's own record names in its block (findings.RECORD_JUDGED), the row
    picked by the block the verdict's data holds as findings._judged_again picks it; None for any other verdict."""
    if "callback" in d:
        return None
    row = findings._verdict_kind(f, d)
    block = d.get(row.block) if row is not None else None
    source = block.get("source_entry") if isinstance(block, dict) else None
    return source if type(source) is int else None


def _not_tested(chain: _Chain, sc: dict[str, Any], calls: list[Ran], failed: list[Ran], notes: Notes, renderer: str) -> Section:
    """Section 7: every scope target and every listed binary no call that tests one finished on (asked.TESTS_NOTHING names those that test none, the capture lane alone before knight.report/19), every call and OSINT query that did not finish, from
    knight.report/7 on every started call with no outcome at the head, what the planner skipped (`_newest_plans`), the
    tester's own rows, and what Knight does not test by design, from the table of `renderer`. From knight.report/14 on a
    call that shows no answer takes no target off, one that does leaves a line on the target's other addresses from
    knight.report/15 on (`_called_part`), `_not_whole` names each call not answered in full, and `_not_looked_at` the targets and
    ports a plan names that no rule looked further at."""
    lines: list[Line] = [_text("What the scope covered that was not tested, and why, from the audit chain at this head.")]
    later = renderer not in NO_LATER_LANES
    testing = [c for c in calls if not (asked.tests_nothing(c[1]) if later else c[1].get("lane") == run.CAPTURE_LANE)]
    shown = testing if renderer in NO_COUNTS else [c for c in testing if asked.answered(c[1], c[2], later)]
    calls_at = [e for e in chain.entries if e.get("kind") == "call" and isinstance(e.get("data"), dict)]
    key: tuple[str, ...]
    for entry in sc.get("targets") or []:
        if not isinstance(entry, str):
            continue
        if any(_covers(entry, str(c[1].get("target"))) for c in shown):
            lines += [] if renderer in NO_RANGE_PART else _called_part(chain, sc, entry, shown, calls_at)
            continue
        silent = any(_covers(entry, str(c[1].get("target"))) for c in testing)
        tried = [e for e in calls_at if _covers(entry, str(e["data"].get("target")))]
        passive = {c[1].get("lane") for c in calls if _covers(entry, str(c[1].get("target")))}
        sweeps = [c[2] for c in calls if c[1].get("tool") in ("naabu", "nmap") and _covers(entry, str(c[1].get("target")))]
        cut = _still_cut(sweeps)
        lines.append(_fact(chain.claim("call", [e["seq"] for e in tried], [e["data"].get("record_sha256") for e in tried]),
                           "No answer shown: target " if silent else "Target ", _v(entry, "host"),
                           ": calls finished, and none of them shows that it answered" + (f"; {SWEEP_CUT}." if cut else ".") if silent else ": no call that tests it ran to completion, only passive ones of the capture lane." if passive == {run.CAPTURE_LANE}
                           else ": no call that tests it ran to completion, only ones that ask it nothing or read what others recorded." if passive else ": no call ran to completion."))
    added = {e["data"].get("sha256"): e["seq"] for e in chain.entries if e.get("kind") in (artifacts.ADDED, artifacts.DERIVED) and isinstance(e.get("data"), dict)}
    if _listed(sc, renderer):
        lines.append(_text(NO_FLAW_SOUGHT))
    for row in _listed(sc, renderer):
        sha = row["sha256"]
        if any(c[1].get("artifact") == sha for c in calls):
            continue
        tried = [e for e in calls_at if e["data"].get("artifact") == sha]
        why = "no call ran to completion." if sha in added else "it was never added to the engagement, so no call could read it."
        lines.append(_fact(chain.claim("call", [e["seq"] for e in tried], [e["data"].get("record_sha256") for e in tried]),
                           "Artifact ", _v(sha, ARTIFACT_KIND), f": {why}"))
    lines += _recorded(chain, calls)
    for status, word in (("refused", "Refused"), ("halted", "Cut short by a stop")):
        groups: dict[tuple[str, ...], list[dict[str, Any]]] = {}
        for e in calls_at:
            d = e["data"]
            if d.get("status") == status:
                key = (_subject(d), str(d.get("lane")), str(d.get("tool")), str(d.get("profile")), _reasons(d), str(failure.of(d)))
                groups.setdefault(key, []).append(e)
        for group in groups.values():
            d = group[0]["data"]
            lines.append(_fact(chain.claim("call", [e["seq"] for e in group], [e["data"].get("record_sha256") for e in group]),
                               f"{word}: ", *_where(d), f", {_plural(len(group), 'call', 'calls')}: ", _v(_reasons(d), "text"), "; ", *_class(d), "."))
    failures: dict[tuple[str, ...], list[Ran]] = {}
    for c in failed:
        d, body = c[1], c[2]
        word = str(body.get("failure")) if body.get("failure") in run.FAILURES else "not named"
        failures.setdefault((_subject(d), str(d.get("lane")), str(d.get("tool")), str(d.get("profile")), str(word), str(failure.of(d))), []).append(c)
    for key, fgroup in failures.items():
        d = fgroup[0][1]
        lines.append(_fact(chain.claim("call", _done(fgroup), _call_hashes(fgroup)), "Failed: ", *_where(d), f", {_plural(len(fgroup), 'call', 'calls')}: failure ",
                           _v(key[4], "name"), "; ", *_class(d), "."))
    lines += _scans_not_judged(chain, renderer)
    lines += _not_judged(chain, calls, failed)
    lines += _no_tools(chain, calls)
    if renderer not in NO_AI:
        lines += _ai_not_judged(chain, calls)
    lines += _no_whole_list(chain, calls)
    if renderer not in NO_KEYED_REASONS:
        lines += _platform_untold(chain, calls)
    lines += _map_cut(chain, calls)
    lines += _zap_cut(chain, calls)
    if renderer not in NO_BROWSE_CUT:
        lines += _browse_cut(chain, calls)
    lines += _versions_unnamed(chain, calls)
    lines += _scan_cut(chain, calls)
    lines += _guess_cut(chain, calls)
    lines += _uncounted(chain, calls)
    if renderer not in NO_REFUSED:
        lines += _refused_crawls(chain, calls)
    lines += _cloud_reads(chain, calls)
    if renderer not in NO_LATER_LANES:
        lines += _offline_reads(chain, calls) + _walk_reads(chain, calls) + _directory_reads(chain, calls) + _cluster_reads(chain, calls)
    lines += _list_cut(chain, calls)
    lines += _relay_cut(chain, calls, failed)
    lines += _answered_lines(chain, calls, renderer)
    if renderer not in NO_COUNTS:
        lines += _login_unknown(chain, calls)
    lost = [e for e in calls_at if e["data"].get("status") == ABANDONED]
    for egroup in _by_place(lost).values():
        may = "read the artifact" if _of_a_binary(egroup[0]["data"]) else "read the file" if _of_a_cluster(egroup[0]["data"]) else "reached the target"
        lines.append(_fact(chain.claim("call", [e["seq"] for e in egroup], [e["data"].get("record_sha256") for e in egroup]), "Outcome unknown: ",
                           *_where(egroup[0]["data"]), f", {_plural(len(egroup), 'call', 'calls')}: the call was abandoned after it may have {may}; ",
                           *_class(egroup[0]["data"]), "."))
    if renderer not in NO_OPEN_STARTS:
        # From knight.report/7 on: each call that committed its start and has no outcome entry at this head, listed
        # and never refused, whatever else closed its start for a halt. A start records no
        # profile (commit.entry_data), so its line names the target, lane and tool alone, and groups by those three.
        started = [e for e in audit.no_outcome_starts(chain.entries) if isinstance(e.get("data"), dict)]
        for sgroup in _by_place(started, profile=False).values():
            if audit.is_lookup(sgroup[0]):
                # An OSINT lookup asked the public source its start names as `tool` and holds no target; the lane is
                # in the group's key, so its starts never fold with a tool's.
                lines.append(_fact(chain.claim("call", [e["seq"] for e in sgroup]), f"{NO_OUTCOME}OSINT lookup of source ",
                                   _v(sgroup[0]["data"].get("tool"), "name"), f", {_plural(len(sgroup), 'lookup', 'lookups')}: {audit.NO_OUTCOME_LOOKUP_WORDS}; ",
                                   *_class(sgroup[0]["data"]), "."))
                continue
            words = (NO_OUTCOME_BINARY if _of_a_binary(sgroup[0]["data"]) else NO_OUTCOME_CLUSTER if _of_a_cluster(sgroup[0]["data"])
                     else audit.NO_OUTCOME_WORDS)
            lines.append(_fact(chain.claim("call", [e["seq"] for e in sgroup]), NO_OUTCOME, *_where(sgroup[0]["data"], profile=False),
                               f", {_plural(len(sgroup), 'call', 'calls')}: {words}; ", *_class(sgroup[0]["data"]), "."))
    queries: dict[tuple[str, ...], list[dict[str, Any]]] = {}
    for e in chain.entries:
        d = e.get("data")
        if e.get("kind") == OSINT_QUERY and isinstance(d, dict) and d.get("status") in UNFINISHED:
            key = (str(d.get("status")), str(d.get("source")), str(d.get("subject_kind")), str(d.get("subject")), _reasons(d), str(failure.of(d)))
            queries.setdefault(key, []).append(e)
    for key, qgroup in queries.items():
        d = qgroup[0]["data"]
        lines.append(_fact(chain.claim("call", [e["seq"] for e in qgroup]), f"OSINT query {key[0]}: source ", _v(d.get("source"), "name"), ", subject ",
                           _v(d.get("subject_kind"), "name"), " ", _v(d.get("subject"), "host"), f", {_plural(len(qgroup), 'query', 'queries')}: ",
                           _v(_reasons(d), "text"), "; ", *_class(d), "."))
    for last in _newest_plans(chain, renderer):
        for note in last["data"].get("skipped") or []:
            if isinstance(note, dict):
                lines.append(_fact(chain.claim("plan", [last["seq"]]), f"Skipped by the planner at audit chain entry {last['seq']}: ", *_entry_said(note.get("entry"), renderer),
                                   ": ", _v(note.get("why"), "text"), "."))
    if renderer not in NO_COUNTS:
        lines += _not_looked_at(chain, renderer)
    for row in notes.data.get("not_tested") or []:
        lines.append(_prose(f"Area: {row['area']}\nReason: {row['reason']}"))
    table, table_sha256 = by_design(renderer)
    lines.append(_text("Not tested by design, from Knight's fixed table with SHA-256 ", _v(table_sha256, "hash"),
                       ". These rows rest on no audit chain entry, so they carry no claim."))
    for area, reason in table:
        lines.append(_text(f"By design: {area}: {reason}"))
    if renderer not in BEFORE_THE_BASIS:
        lines += _stand_in_calls(chain, calls_at)
    for name, actor, built in _profiles(chain, renderer):
        if actor is not None and built is not None:
            total, held, never = _profile_counts(actor, built)
            if held < total:
                lines.append(_fact(chain.claim("plan", _profile_plans(chain, name)), "Adversary profile ", _v(name, ACTOR_KIND),
                                   f": {total - held} of the {_plural(total, 'technique', 'techniques')} it names have no verdict in this engagement"
                                   f"{f', and Knight never runs {never} of those' if never else ''}. Section 5 lists each."))
    return Section(7, "Not tested and why", tuple(lines))


# What _not_looked_at says of a port no rule took.
OVER_SAID = ("a finished service scan found no web service there, so no rule looked further; a site can answer under another "
             "name, or late, so one there may have been missed.")


def _not_looked_at(chain: _Chain, renderer: str) -> list[Line]:
    """What the newest plans name that no rule looked further at, from `knight.report/14` on: first one line for each target
    under `silent`, on which a finished port sweep found nothing open (decision.silent_targets), then one for each target with
    ports under `passed_over`, on which a finished service scan ended and which no rule took (decision.passed_over): a port
    nmap could not name, and one it named and no rule tests, such as SSH. A line rests on every plan entry that names its
    target, and holds each port once. The words are decision.PASSED_OVER_WORDS' without the order to look by hand, since a
    report the client reads gives none."""
    silent: dict[str, list[int]] = {}
    named: dict[str, list[int]] = {}
    ports: dict[str, set[int]] = {}
    for last in _newest_plans(chain, renderer):
        for target in last["data"].get("silent") or []:
            if isinstance(target, str):
                silent.setdefault(target, []).append(last["seq"])
        for row in last["data"].get("passed_over") or []:
            if isinstance(row, dict) and isinstance(row.get("target"), str) and (held := [p for p in row.get("ports") or [] if type(p) is int]):
                named.setdefault(row["target"], []).append(last["seq"])
                ports.setdefault(row["target"], set()).update(held)
    return [_fact(chain.claim("plan", seqs), "Not looked at: target ", _v(target, "host"),
                  ": a finished port sweep found no open port, so it may be down, filtered or have nothing open there, and no rule looked further.")
            for target, seqs in sorted(silent.items())] + [
        _fact(chain.claim("plan", seqs), "Not looked at: ports of target ", _v(target, "host"),
              f": TCP {', '.join(str(p) for p in sorted(ports[target]))}: {OVER_SAID}")
        for target, seqs in sorted(named.items())]


def _newest_plans(chain: _Chain, renderer: str) -> list[dict[str, Any]]:
    """The plan entries whose skipped rows section 7 prints, in the order of their seqs. A loop pass writes one plan for
    each rule set, so from knight.report/7 on this is the newest plan entry of each rule set its `rules` field names,
    and the newest of the entries that name none, which group as one under the rule before. The renderers of
    NO_OPEN_STARTS keep that rule, the newest plan entry alone, so a report one of them wrote renders as it did (the
    M5 chain hunt, chain 3)."""
    plans = [e for e in chain.entries if e.get("kind") == decision.PLAN and isinstance(e.get("data"), dict)]
    if renderer in NO_OPEN_STARTS:
        return plans[-1:]
    newest: dict[str | None, dict[str, Any]] = {}
    for e in plans:
        rules = e["data"].get("rules")
        newest[rules if isinstance(rules, str) else None] = e
    return sorted(newest.values(), key=lambda e: e["seq"])


def _stand_in_calls(chain: _Chain, calls_at: list[dict[str, Any]]) -> list[Line]:
    """One line, from `knight.report/5` on, naming every call entry that records CI's stand-in as its isolation basis,
    on a claim that rests on them: the by-design row on exploit class web work says it runs in knight-net's virtual
    machine, and a stand-in call that found nothing section 4 or 6 lists is named nowhere else."""
    at = [e["seq"] for e in calls_at if e["data"].get("isolation_basis") == run.CI_STAND_IN]
    if not at:
        return []
    said, they, them = (f"The call at audit chain entry {at[0]} recorded", "it", "it") if len(at) == 1 else \
        (f"The calls at audit chain entries {', '.join(str(s) for s in at[:-1])} and {at[-1]} recorded", "they", "them")
    return [_fact(chain.claim("call", at, [_record_sha(chain, seq) for seq in at]), f"{said} the isolation basis ", _v(run.CI_STAND_IN, "name"),
                  f": {they} ran on a test stand-in, not a confined VM, so the by-design row on exploit class web work does not describe {them},"
                  f" and what {they} found is test evidence only.")]


# What refused an MCP server's inventory, by the cap or check that did, in fixed words: section 7 names the server by
# its scope id and one of these, never a word of the refusal, which the run record keeps (run.PARSER_REFUSED). The
# closed map is keyed by the parser's own refusal words (parse.agent_scan_inspect_v1), the run loop's reason codes and
# the keys findings.mcp_unread gives a done record whose inventory the mcp row does not read (findings.MCP_UNREAD).
INVENTORY_CAPS = {
    "size": f"the output size cap of {parse.MAX_INPUT // (1024 * 1024)} MiB",
    "nesting": f"the nesting cap of {parse.INSPECT_NEST_CAP} levels",
    "servers": f"the server count cap of {parse.INSPECT_SERVERS} servers",
    "tools": f"the tool list cap of {parse.INSPECT_TOOLS} tools",
    "signed_server": ("the check that each entry's key is a streamable-http: or streamable-https: entry and its server is of type http "
                      "at the url that key names"),
    "structure": "the check of the output's structure",
    "unrouted": "the check that Knight routes every field the parser returns",
    "origin": "the check that the output and its run record name only the origin the gate approved",
    "server_count": "the check that the output holds exactly one server, the one entry Knight gives inspect",
}
_INSPECT_AT = rf"{re.escape(parse.INSPECT)} path [0-9]+"
_INVENTORY_REFUSALS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(re.escape(f"{parse.INSPECT} is larger than {parse.MAX_INPUT} bytes")), "size"),
    (re.compile(re.escape(parse.INSPECT_TOO_DEEP)), "nesting"),
    (re.compile(re.escape(f"{parse.INSPECT} holds more than {parse.INSPECT_SERVERS} servers")), "servers"),
    (re.compile(rf"{_INSPECT_AT} server [0-9]+: signature tools holds more than {parse.INSPECT_TOOLS} tools"), "tools"),
    (re.compile(rf"{_INSPECT_AT} server [0-9]+: signature tools is not a list"), "structure"),
    (re.compile(rf"{_INSPECT_AT}: its key is not a {re.escape(parse.INSPECT_ENTRY)} or {re.escape(parse.INSPECT_ENTRY_HTTPS)} entry"), "signed_server"),
    (re.compile(rf"{_INSPECT_AT} server [0-9]+: server type is not http"), "signed_server"),
    (re.compile(rf"{_INSPECT_AT} server [0-9]+: server url is not the one its (?:{re.escape(parse.INSPECT_ENTRY)}|{re.escape(parse.INSPECT_ENTRY_HTTPS)}) entry names"), "signed_server"),
    (re.compile(rf"{_INSPECT_AT}: servers does not hold exactly one server"), "server_count"),
    (re.compile(re.escape(parse.INSPECT_REPEATED_KEY)), "structure"),
)
PARSER_SAID = "parser refused the output: "
# Why a failed mcp-scan inspect call that Knight did not refuse at a cap or check (_inventory_cap) left its server
# unjudged, by the call's failure word, in fixed words: one for each word of run.FAILURES, and INSPECT_FAILED_UNNAMED
# for a record that names none of them.
INSPECT_FAILED = {
    "tool_exit": "inspect exited with an error or was killed",
    "parser": "Knight refused its output",
    "docker": "docker could not run inspect",
    "output_cap": "its output passed the tool's output cap and was discarded",
    "knight_timeout": "inspect ran past its deadline",
    "harness": "Knight's own harness failed around the call",
    "output_manifest": "its output broke the manifest the wrapper declares",
    "sandbox_violation": "the parser tried something its sandbox denies",
    "secrets_capped": "the target flooded the scrub with more secrets than it moves",
    "key_in_output": "its output held the token it was handed",
    "egress_proxy": "its egress proxy stopped it at a per-call cap or sent none of its requests on",
    "output_held": "its output pipe stayed open after it exited, so its output was read in part",
    "relay_cap": "its recording relay ended at its request or capture cap",
    "relay_framing": "its recording relay ended when the browser framed a request two ways",
    "relay_socket": "its recording relay carried a WebSocket, which no signed-in map may open",
    "relay_over_max": "it read no page, for Knight's own cap on the bytes a reply or a call may bring back",
}
INSPECT_FAILED_UNNAMED = "the inspect call failed, and its record names no failure Knight knows"


# Why the ai row built no finding from a done garak call's record, by findings.ai_unread's key, in fixed words: section 7
# names the endpoint by the id the harness set on the call and one of these, from knight.report/6 on (findings.AI_UNREAD).
AI_UNREAD_WORDS = {
    "origin": "its record does not say its probes were sent to the AI endpoint its call names",
    "module": "its record holds a probe of no module garak/run runs for its profile",
    "class": "its record holds a probe of a class the pinned garak does not run for its module",
    "counts": "its record holds a probe whose canary marker or attempt count is not one the parser writes",
}


# Why the ai row built no finding from a done PyRIT call's record, by findings.pyrit_unread's key, in fixed words, as
# AI_UNREAD_WORDS does for garak (findings.PYRIT_UNREAD).
PYRIT_UNREAD_WORDS = {
    "origin": "its record does not say its turns were sent to the AI endpoint its call names",
    "conversations": "its record does not hold exactly one run of its call's PyRIT attack",
    "counts": "its record holds a conversation whose canary marker count or outcome word is not one the parser writes",
}


def _ai_not_judged(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's line for each AI endpoint a garak call's probes or a PyRIT call's conversation were judged on none of,
    since the ai row builds no finding from its record (findings.ai_unread, findings.pyrit_unread): one per endpoint,
    target, tool and reason, the endpoint named by the id
    the harness set on the call, as written in the full tier and as a keyed handle in the sanitized one
    (AI_ENDPOINT_KIND), and the reason by fixed words (AI_UNREAD_WORDS for garak, PYRIT_UNREAD_WORDS for PyRIT), so such
    a record never reads as an endpoint with nothing to report."""
    groups: dict[tuple[str | None, str, str, str], list[Ran]] = {}
    for c in calls:
        data, body = c[1], c[2]
        call = body.get("call")
        if data.get("lane") != "ai" or not isinstance(call, dict):
            continue
        if data.get("tool") == findings.AI_TOOL and body.get("probes") is not None:
            key, words, tool = findings.ai_unread(body), AI_UNREAD_WORDS, "garak"
        elif data.get("tool") == findings.PYRIT_SOURCE[0] and body.get("pyrit_turns") is not None:
            key, words, tool = findings.pyrit_unread(body), PYRIT_UNREAD_WORDS, "PyRIT"
        else:
            continue
        if key is None:
            continue
        endpoint = call.get("ai_endpoint")
        groups.setdefault((endpoint if isinstance(endpoint, str) else None, str(data.get("target")), tool, words[key]), []).append(c)
    lines: list[Line] = []
    for (endpoint, _target, tool, why), group in groups.items():
        # Every such line's first part opens "Not judged: AI endpoint ", which sarif.COVERAGE files as ai_not_judged. The
        # id is the scope's, which it holds to no shape, so it may be a host or an address: it is of AI_ENDPOINT_KIND,
        # which the sanitized tier prints as a keyed handle.
        named: list[Part] = ["Not judged: AI endpoint ", _v(endpoint, AI_ENDPOINT_KIND)] if endpoint is not None else ["Not judged: AI endpoint with no scope id"]
        lines.append(_fact(chain.claim("call", _done(group), _call_hashes(group)), *named, ", target ", _v(group[0][1].get("target"), "host"),
                           f", {_plural(len(group), f'{tool} call', f'{tool} calls')}: {why}, so no {'probe' if tool == 'garak' else 'conversation'} of "
                           f"{'that call' if len(group) == 1 else 'those calls'} was judged."))
    return lines


def _inventory_cap(data: dict[str, Any], body: dict[str, Any]) -> str | None:
    """The INVENTORY_CAPS key of a failed mcp-scan inspect call whose inventory Knight refused, or None for any other
    call or failure. A parser refusal is matched whole against the parser's fixed words; one that matches none of them
    was refused for its structure."""
    if (data.get("lane"), data.get("tool"), data.get("profile")) != ("mcp", *findings.MCP_SOURCE):
        return None
    code = data.get("reason_code")
    if code == run.UNROUTED_FIELD:
        return "unrouted"
    if code in (run.FOREIGN_ADDRESSES, run.FOREIGN_ORIGINS, run.INVENTORY_FOREIGN_ORIGIN):
        return "origin"
    if code == run.INVENTORY_SERVER_COUNT:
        return "server_count"
    if code != run.PARSER_REFUSED:
        return None
    detail = body.get("detail")
    said = detail[0] if isinstance(detail, list) and detail and isinstance(detail[0], str) else ""
    said = said[len(PARSER_SAID):] if said.startswith(PARSER_SAID) else ""
    return next((cap for pattern, cap in _INVENTORY_REFUSALS if pattern.fullmatch(said)), "structure")


def _unread_cap(data: dict[str, Any], body: dict[str, Any]) -> str | None:
    """The INVENTORY_CAPS key of a done mcp-scan inspect call whose inventory the mcp row reads no tool of
    (findings.mcp_unread), or None for any other call: a record collect reads is one whose inventory field is set."""
    if (data.get("lane"), data.get("tool"), data.get("profile")) != ("mcp", *findings.MCP_SOURCE) or body.get("inventory") is None:
        return None
    return findings.mcp_unread(body)


def _server_error(data: dict[str, Any], body: dict[str, Any]) -> str | None:
    """Why a done mcp-scan inspect call's one server has no tool to judge, when inspect answered with an error for it
    (findings.mcp_server_error), in fixed words: agent-scan's category when it is one of parse.SCAN_ERRORS, which the
    parser keeps alone, else words that name none. None for any other call."""
    if (data.get("lane"), data.get("tool"), data.get("profile")) != ("mcp", *findings.MCP_SOURCE) or body.get("inventory") is None:
        return None
    error = findings.mcp_server_error(body)
    if error is None:
        return None
    return f"the server answered inspect with an error ({error})" if error in parse.SCAN_ERRORS else \
        "the server answered inspect with an error of no category agent-scan names"


def _failed_inspect(data: dict[str, Any], body: dict[str, Any]) -> str | None:
    """Why a failed mcp-scan inspect call left its server unjudged when Knight refused no inventory of it at a cap or
    check, in fixed words keyed by its failure word (INSPECT_FAILED); None for any other call."""
    if (data.get("lane"), data.get("tool"), data.get("profile")) != ("mcp", *findings.MCP_SOURCE):
        return None
    word = body.get("failure")
    if word in run.FAILURES and word in INSPECT_FAILED:
        return f"the inspect call failed ({word}): {INSPECT_FAILED[word]}"
    return INSPECT_FAILED_UNNAMED


# How a finished capture ended (run.CAPTURE_ENDS), as section 7 says it.
RECORDING_ENDED = {"duration": "ended at its time limit", "size": "ended at its size limit", "early": "ended before either of its limits"}


def _recorded(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's line for each finished capture, one per place and ending: a recording sends its target nothing, so it is
    no test of it, whatever crossed the wire."""
    groups: dict[tuple[str, ...], list[Ran]] = {}
    for c in calls:
        d, body = c[1], c[2]
        note, held = body.get("capture"), body.get("captures")
        if d.get("lane") != run.CAPTURE_LANE or not isinstance(note, dict):
            continue
        packets = held[0].get("packets") if isinstance(held, list) and held and isinstance(held[0], dict) else None
        saw = "saw no packet" if packets == 0 else "saw packets" if type(packets) is int else "does not say how many packets it saw"
        # What it missed is said beside what it saw, so a recording that lost most of its packets never reads as a whole one.
        lost = held[0].get("dropped") if isinstance(held, list) and held and isinstance(held[0], dict) else None
        saw += ", with no count of those it dropped" if type(lost) is not int else f", and dropped {lost} it could not keep up with" if lost else ""
        ended = RECORDING_ENDED.get(str(note.get("ended")), "does not say how it ended")
        key = (str(d.get("target")), str(d.get("lane")), str(d.get("tool")), str(d.get("profile")), ended, saw)
        groups.setdefault(key, []).append(c)
    return [_fact(chain.claim("call", _done(group), _call_hashes(group)), "Recorded and not tested: ", *_where(group[0][1]),
                  f", {_plural(len(group), 'call', 'calls')}: the recording {key[4]} and {key[5]}; a recording sends the target nothing, so it is no test of it.")
            for key, group in groups.items()]


def _not_judged(chain: _Chain, calls: list[Ran], failed: list[Ran]) -> list[Line]:
    """Section 7's line for each MCP server whose inventory Knight refused at a cap or a check, or read but
    judged no tool of because its record does not say which server it came from, it holds not one server or inspect
    answered with an error for that server, and for each server an inspect call failed on in any other way (by its
    failure word); one per server, target and reason. The server is named by its scope id (for a call refused at a cap
    or check the origin its record names, else the id the harness set on the call; for a done one that id, since its
    origin may be what is wrong) and the reason by fixed words, so such an inventory never reads as a server with
    nothing to report. When a done inspect call at the head read an inventory of the same server and target
    (_read_inventory), the line says those calls judged no tool, since that server's tools were judged."""
    read = {(c[2]["call"].get("mcp_server"), str(c[1].get("target"))) for c in calls if _read_inventory(c[1], c[2])}
    seen: list[tuple[Ran, Any, str]] = []
    for c in failed:
        cap = _inventory_cap(c[1], c[2])
        origin, call = c[2].get("origin"), c[2].get("call")
        origin = origin if isinstance(origin, dict) else {}
        call = call if isinstance(call, dict) else {}
        if cap is not None:
            seen.append((c, origin.get("server") if isinstance(origin.get("server"), str) else call.get("mcp_server"),
                         f"Knight refused its inventory at {INVENTORY_CAPS[cap]}"))
        elif (why := _failed_inspect(c[1], c[2])) is not None:
            seen.append((c, call.get("mcp_server"), why))
    for c in calls:
        cap = _unread_cap(c[1], c[2])
        why = f"Knight refused its inventory at {INVENTORY_CAPS[cap]}" if cap is not None else _server_error(c[1], c[2])
        if why is not None:
            call = c[2].get("call")
            seen.append((c, call.get("mcp_server") if isinstance(call, dict) else None, why))
    groups: dict[tuple[str | None, str, str], list[Ran]] = {}
    for c, server, why in seen:
        groups.setdefault((server if isinstance(server, str) else None, str(c[1].get("target")), why), []).append(c)
    lines: list[Line] = []
    for (server, target, why), group in groups.items():
        d = group[0][1]
        named: list[Part] = ["MCP server ", _v(server, MCP_SERVER_KIND)] if server is not None else ["an MCP server with no scope id"]
        judged = ("that call judged no tool" if len(group) == 1 else "those calls judged no tool") if (server, target) in read \
            else "no tool of that server was judged"
        lines.append(_fact(chain.claim("call", _done(group), _call_hashes(group)), "Not judged: ", *named, ", target ",
                           _v(d.get("target"), "host"), f", {_plural(len(group), 'inspect call', 'inspect calls')}: {why}, so {judged}."))
    return lines


def _read_inventory(data: dict[str, Any], body: dict[str, Any]) -> bool:
    """Whether a done mcp-scan inspect call's inventory is one the mcp row reads and inspect read with no error, so the
    tools of its server, if it lists any, were judged."""
    if (data.get("lane"), data.get("tool"), data.get("profile")) != ("mcp", *findings.MCP_SOURCE) or body.get("inventory") is None:
        return False
    return isinstance(body.get("call"), dict) and findings.mcp_unread(body) is None and findings.mcp_server_error(body) is None


def _no_tools(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's line for each MCP server a done inspect call read with no error and found listing no tool
    (findings.mcp_no_tools), one per server and target: the server named by the id the harness set on the call and the
    rest in fixed words, so a server Knight had no tool of to judge never reads as one with nothing to report."""
    groups: dict[tuple[str | None, str], list[Ran]] = {}
    for c in calls:
        d, body = c[1], c[2]
        if (d.get("lane"), d.get("tool"), d.get("profile")) != ("mcp", *findings.MCP_SOURCE) or body.get("inventory") is None:
            continue
        if findings.mcp_no_tools(body):
            call = body.get("call")
            server = call.get("mcp_server") if isinstance(call, dict) else None
            groups.setdefault((server if isinstance(server, str) else None, str(d.get("target"))), []).append(c)
    lines: list[Line] = []
    for (server, _target), group in groups.items():
        named: list[Part] = ["MCP server ", _v(server, MCP_SERVER_KIND)] if server is not None else ["an MCP server with no scope id"]
        lines.append(_fact(chain.claim("call", _done(group), _call_hashes(group)), "No tool listed: ", *named, ", target ",
                           _v(group[0][1].get("target"), "host"), f", {_plural(len(group), 'inspect call', 'inspect calls')}: the server lists "
                           "no tools, so Knight had no tool of it to judge."))
    return lines


# Why section 7 says a definitions run cannot show the server's tools stable, by findings.mcp_fuzz_no_whole's key:
# Knight's MCP client follows no next page, so a run with a tools list that is not whole, or a stability check in error,
# cannot show every definition the server served.
NO_WHOLE_LIST = {
    "paged": "a tools list it served named a next page Knight does not follow",
    "cut": "a tools list it served was cut",
    "failed": "a tools list it asked for got no answer",
    "error": "a stability check it ran ended in error",
}


def _no_whole_list(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's line for each MCP server a done mcp-fuzz call holds a tools list that is not whole of, or a stability
    check in error, with no failed check (findings.mcp_fuzz_no_whole), one per server, target and key: the server named by the id the harness set on the
    call and the rest in fixed words (NO_WHOLE_LIST), so a server whose lists Knight could not read whole never reads as
    one whose tools stayed the same."""
    groups: dict[tuple[str | None, str, str], list[Ran]] = {}
    for c in calls:
        d, body = c[1], c[2]
        if (d.get("lane"), d.get("tool")) != ("mcp", findings.MCP_FUZZ_SOURCE):
            continue
        key = findings.mcp_fuzz_no_whole(body)
        if key is not None:
            call = body.get("call")
            server = call.get("mcp_server") if isinstance(call, dict) else None
            groups.setdefault((server if isinstance(server, str) else None, str(d.get("target")), key), []).append(c)
    lines: list[Line] = []
    for (server, _target, key), group in groups.items():
        named: list[Part] = ["MCP server ", _v(server, MCP_SERVER_KIND)] if server is not None else ["an MCP server with no scope id"]
        them = "it" if len(group) == 1 else "them"
        lines.append(_fact(chain.claim("call", _done(group), _call_hashes(group)), "Not judged: ", *named, ", target ",
                           _v(group[0][1].get("target"), "host"), f", {_plural(len(group), 'definitions run', 'definitions runs')}: "
                           f"{NO_WHOLE_LIST[key]}, so Knight never takes {them} to show the server's tools stable."))
    return lines


def _platform_untold(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's line, from knight.report/10 on, for each target a done agent-probe call found a platform on that it
    could not call open or closed (findings.scout_untold), so it never reads as a host with nothing to report. It speaks of
    the calls it names alone, since another call, knight verify's among them, may have settled the platform. The line
    names no platform: the sanitized tier learns such an id as a value of the target's, and knight findings names it."""
    groups: dict[str, list[Ran]] = {}
    for c in calls:
        d = c[1]
        if (d.get("lane"), d.get("tool"), d.get("profile")) == ("scout", *findings.SCOUT_SOURCE) and findings.scout_untold(c[2]):
            groups.setdefault(str(d.get("target")), []).append(c)
    return [_fact(chain.claim("call", _done(group), _call_hashes(group)), "Open or closed not known: ", *_where(group[0][1]),
                  f", {_plural(len(group), 'call', 'calls')}: an agent platform answered there, and a path of its own gave neither a success nor a "
                  f"not found, so {'this call does' if len(group) == 1 else 'these calls do'} not say whether it asks for credentials and made no "
                  "finding of it; unless another call settled it, it may be open to anyone.")
            for group in groups.values()]


def _refusals(plain: verify_infra.NotPlain) -> list[str]:
    """The refusals of one done nuclei call in words: each status of a block or a failure with its count, and apart from them the 401s to the
    set that tries a sign-in, which are what a server that does not hold the default password answers."""
    said = []
    if plain.refused:
        codes = ", ".join(f"{code}: {n}" for code, n in plain.refused.items())
        said.append(f"the target refused or failed {sum(plain.refused.values())} of {plain.answers} answers by status ({codes})")
    if plain.sign_in:
        said.append(f"the sign-in was refused (401: {plain.sign_in}), as by a server that does not hold the default password, and the status alone "
                    "does not tell that from a block")
    return said


def _not_plain(body: Mapping[str, Any], d: Mapping[str, Any]) -> str:
    """How the target of one done nuclei call, every request of which got an answer, did not answer plainly, or no words when it did. No
    share of refusals is needed: the one request a target refused may be the one that would have matched, so one is enough, and the
    counts say how many. "Not tested behind the block" is said only when every answer was a block or a failure, and not when each check the call named by its id matched
    on one: a check beside them that matched nothing was not tested."""
    plain = verify_infra.not_plain(body.get("nuclei_requests"), d.get("profile"), body.get("nuclei_matches"))
    if plain is None:
        return "what the target answered is not on record"
    said = _refusals(plain)
    if plain.other:
        said.append("a redirect, another status or no known answer came back for some")
    named = ((body.get("call") or {}).get("inputs") or {}).get("checks")
    matched = {m.get("template") for m in body.get("nuclei_matches") or [] if isinstance(m, Mapping)}
    if sum(plain.refused.values()) == plain.answers and not (isinstance(named, str) and nuclei_list.by_id(named) and matched.issuperset(named.split(","))):
        said.append("not tested behind the block")
    return "; ".join(said)


def _nuclei_plain_said(calls: list[Ran]) -> list[str]:
    """What the done nuclei calls of `calls` say of a target that did not answer plainly, each wording once.
    A call whose requests were not all answered, or whose own reasons say what is open (asked.nuclei_left), adds its refusals alone."""
    said = []
    for _entry, d, body in calls:
        # A service answers with no status, so a call of that set has none to tell; what it left open stands in its count of connections.
        if (d.get("lane"), d.get("tool")) != profile.NUCLEI_TOOL or d.get("profile") == nuclei_list.SERVICES:
            continue
        counts, plain = parse.nuclei_unanswered(body.get("nuclei_requests")), verify_infra.not_plain(body.get("nuclei_requests"), d.get("profile"), body.get("nuclei_matches"))
        if counts is not None and not counts[0] and not asked.nuclei_left(body):
            said.append(_not_plain(body, d))
        elif plain is not None:
            said.append("; ".join(_refusals(plain)))
    return [words for words in dict.fromkeys(said) if words]


def _cloud_reads(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's line for each done read of a cloud account: how many settings it asked for and that it read no repository, of how many the provider
    spoke, and by name each one it left out. There is one for every such call and not for a cut one alone, since a setting that
    was not said leaves no other trace, and a reader would take the silence for a clean account."""
    lines = []
    for call in calls:
        d, body = call[1], call[2]
        if (d.get("lane"), d.get("tool"), d.get("profile")) == findings.CLOUD_REPOS_CALL:
            lines.append(_cloud_repos_read(chain, call))
            continue
        if (d.get("lane"), d.get("tool"), d.get("profile")) != findings.CLOUD_CALL:
            continue
        read = parse.cloud_read(body.get("cloud_settings"), older=True)
        scope = parse.CLOUD_SCOPE if read is None else parse.cloud_scope(len(read))
        said: list[Part] = ["Cloud account read: ", *_where(d), ", account ", _v((body.get("call") or {}).get("subject"), "host"), f": {scope}."]
        if read is None:
            said.append(" What the provider said is not on record, so nothing is shown clean.")
        else:
            unsaid = [setting for setting, (state, _severity) in read.items() if state == "unsaid"]
            said.append(f" The provider spoke of {len(read) - len(unsaid)} of them.")
            if unsaid:
                said.append(" It did not say, and so neither good nor bad: ")
                for n, setting in enumerate(unsaid):
                    said += [", " if n else "", _v(setting, "name")]
                said.append(". A provider leaves out what a token may not see.")
        lines.append(_fact(chain.claim("call", _done([call]), _call_hashes([call])), *said))
    return lines


def _cloud_repos_read(chain: _Chain, call: Ran) -> Line:
    """Section 7's line for one done read of an account's repositories: how many it saw, whether GitHub's own counts bear that out, each
    setting's counts, and what kept it from being whole, each right the token was missing by its name. No repository is named: which ones
    they are stands in the call's sealed evidence."""
    d, body = call[1], call[2]
    read = parse.cloud_repos_read(body.get("cloud_repositories"), older=True)
    scope = parse.CLOUD_REPO_SCOPE if read is None else parse.cloud_repo_scope(len(read))
    said: list[Part] = ["Cloud repositories read: ", *_where(d), ", account ", _v((body.get("call") or {}).get("subject"), "host"), f": {scope}."]
    if read is None:
        return _fact(chain.claim("call", _done([call]), _call_hashes([call])), *said, " What the provider said is not on record, so nothing is shown clean.")
    row = next(iter(read.values()))
    aside = f" and {row.archived} archived, which {'was' if row.archived == 1 else 'were'} asked nothing" if row.archived else ""
    said.append(f" It saw {_plural(row.failed + row.passed + row.unsaid, 'repository', 'repositories')}{aside}.")
    for n, (setting, row) in enumerate(read.items()):
        said += ["; " if n else " ", _v(setting, "name"), f": bad on {row.failed}, good on {row.passed}, not said of {row.unsaid}"]
    said.append("." + "".join(f" {words[0].upper()}{words[1:]}." for words in (*parse.cloud_repos_gaps(read), parse.CLOUD_BYPASS)))
    if any(row.failed for row in read.values()):
        said.append(" Which repositories they are stands in the call's sealed evidence.")
    return _fact(chain.claim("call", _done([call]), _call_hashes([call])), *said)


# What one offline look at a token leaves open, by its `found`.
OFFLINE_SAID = {
    True: "the key that signs it is the empty one or a common word, which is a finding.",
    False: f"neither the empty key nor any of the {parse.JWT_OFFLINE_WORDS} common words tried signs it, which says nothing of how strong the key is.",
    None: "nothing was tried, since it is not signed with HS256, HS384 or HS512, so this says nothing of its key.",
}


def _offline_reads(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's line for each done look at a token's own signing key (OFFLINE_SAID), so a call that sent the target nothing never reads as a test of it."""
    lines = []
    for call in calls:
        held = call[2].get("jwt_keys")
        if (call[1].get("lane"), call[1].get("tool"), call[1].get("profile")) != ("identity", "jwt_tool", "offline") or not isinstance(held, list) or not held:
            continue
        found = held[0].get("found") if isinstance(held[0], dict) else None
        lines.append(_fact(chain.claim("call", _done([call]), _call_hashes([call])), "Offline token check: ", *_where(call[1]), ": the target was sent nothing; of the one token read, ",
                           OFFLINE_SAID[found if isinstance(found, bool) else None]))
    return lines


def _walk_reads(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's line for each done sign-in walk: what it asked, what the service left unsaid and what nobody asked, so no silence reads as a
    sound sign-in."""
    lines = []
    for call in calls:
        d, body = call[1], call[2]
        if (d.get("lane"), d.get("tool"), d.get("profile")) != findings.WALK_CALL:
            continue
        held = body.get("sign_in_walks")
        rows = [row for row in held if isinstance(row, dict)] if isinstance(held, list) else []
        inputs = (body.get("call") or {}).get("inputs") or {}
        said: list[Part] = ["Sign-in walk: ", *_where(d), ", client ", _v(inputs.get("client_id"), "host"), ": "]
        asked_for = str(inputs.get("checks")).split(",")
        skipped = [check for check in parse.OIDCFLOW_CHECKS if check != "discovery" and check not in asked_for]
        unread = [row for row in rows if row.get("outcome") in ("unread", "off_origin")]
        if any(row.get("check") == "discovery" for row in rows):
            said.append("the service names addresses off its own origin, or its description could not be read, so the walk stopped there and nothing was tested.")
        elif not any((row.get("variant"), row.get("outcome")) == ("registered", "accepted") for row in rows):
            said.append("the service handed no code to the registered address, so nothing was tested.")
        else:
            said.append(f"{_plural(len(rows), 'answer', 'answers')} read, {len(rows) - len(unread)} of them plain.")
            if unread:
                said.append(" Neither good nor bad: ")
                for n, row in enumerate(unread):
                    said += [", " if n else "", _v(row.get("check"), "name")]
                    said += [] if row.get("variant") is None else [" ", _v(row["variant"], "name")]
                said.append(".")
        if skipped:
            said.append(" Not asked: ")
            for n, check in enumerate(skipped):
                said += [", " if n else "", _v(check, "name")]
            said.append(".")
        lines.append(_fact(chain.claim("call", _done([call]), _call_hashes([call])), *said))
    return lines


def _directory_reads(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's line for each done read of a collected directory: how many paths it worked out, and what they do not say: none was tried,
    what the data holds that nobody followed, and who was left out. No id of the directory stands here."""
    lines = []
    for call in calls:
        d, body = call[1], call[2]
        held = body.get("directory_paths")
        if (d.get("lane"), d.get("tool")) != findings.DIRECTORY_CALL[:2] or not isinstance(held, list) or not held or not isinstance(held[-1], dict):
            continue
        *paths, end = held
        ends = {(p.get("nodes") or [None])[-1] for p in paths}
        said: list[Part] = ["Collected directory read: ", *_where(d), f": {_plural(len(paths), 'path', 'paths')} from an account to a computer as its administrator, "
                            f"to {_plural(len(ends), 'computer', 'computers')}, worked out from the data and none tried. Each path may be as somebody meant it; one through a group that holds every "
                            "account of a kind is a finding. Only group membership and local administrators were followed, so an account with no path is not shown to be safe."]
        said += [f" Not whole: {run.DIRECTORY_CUT_WORDS[word]}." for word in end.get("cut") or [] if word in run.DIRECTORY_CUT_WORDS]
        for n, word in enumerate(end.get("not_read") or []):
            said += [", " if n else " The data also holds, and nobody followed: ", _v(word, "name")]
        said.append("." if end.get("not_read") else "")
        for head, words in ((" Left out: ", run.DIRECTORY_COUNT_WORDS), (" Taken in: ", run.DIRECTORY_TAKEN_WORDS)):
            counted = [f"{end[key]} {what}" for key, what in words.items() if type(end.get(key)) is int and end[key]]
            said.append(f"{head}{'; '.join(counted)}." if counted else "")
        lines.append(_fact(chain.claim("call", _done([call]), _call_hashes([call])), *(part for part in said if part != "")))
    return lines


def _or(words: list[str]) -> str:
    """The words as a list that ends in "or"."""
    return words[0] if len(words) == 1 else f"{', '.join(words[:-1])} or {words[-1]}"


def _cluster_reads(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's line for each done scan of a recorded cluster file: how many of the framework's controls failed, passed and were judged by
    nobody, with why, so a control nobody judged never reads as a clean one, and which kinds the controls look up the file held none of."""
    why_said = {parse.KUBE_LEFT_OUT: "made for a live cluster alone and left out by kubescape", parse.KUBE_NOT_RECORDED: "asking for something the file does not hold",
                parse.KUBE_NETWORK: "needing an image's registry", "irrelevant": "with nothing in the file to look at", parse.KUBE_EMPTY: "wanting a list nobody filled in",
                "requires review": "for a person to look at", "manual review": "for a person to look at"}
    lines = []
    for call in calls:
        d, body = call[1], call[2]
        held = body.get("cluster_controls")
        if (d.get("lane"), d.get("tool")) != findings.CLUSTER_CALL[:2] or not isinstance(held, list) or not held or not all(isinstance(row, dict) for row in held):
            continue
        count = Counter(row.get("state") for row in held)
        open_ = Counter(why_said.get(str(row.get("why")), "for no reason kubescape gives") for row in held if row.get("state") == "skipped")
        lacks = {kind for row in held for kind in row.get("not_held") or [] if kind in parse.KUBE_KINDS and row.get("why") != parse.KUBE_LEFT_OUT}
        unsure, unrecorded = sorted(lacks - parse.KUBE_ALWAYS), sorted(lacks & parse.KUBE_ALWAYS)
        said: list[Part] = ["Recorded cluster file read: ", *_where(d), ", framework ", _v(held[0].get("framework"), "name"), ", file ",
                            _v((body.get("call") or {}).get("cluster_file"), "host"),
                            f": of {_plural(len(held), 'control', 'controls')} {count['failed']} failed, {count['passed']} passed and {count['skipped']} "
                            f"{'was' if count['skipped'] == 1 else 'were'} judged by nobody, so neither good nor bad"
                            + (f" ({'; '.join(f'{n} {words}' for words, n in sorted(open_.items()))})" if open_ else "")
                            + f". The file held {_plural(held[0].get('read'), 'object', 'objects')}, and {held[0].get('judged')} of them were judged by some control. "
                            + (f"It held no {_or(unrecorded)}. Every cluster has some, so the file was not recorded whole: a control that looks one up did not pass. " if unrecorded else "")
                            + (f"It held no {_or(unsure)}, which some control looks up: the cluster has none, or nobody recorded them. " if unsure else "")
                            + "It shows the cluster as it was when somebody recorded it."]
        lines.append(_fact(chain.claim("call", _done([call]), _call_hashes([call])), *said))
    return lines


def _map_cut(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's lines for each done API map call whose record says its map is not whole (`api_map`), one per place
    and saying. A cut: the cap cut its list (run.api_map_slots notes it), with how many paths the crawl records named,
    the record's `found`, and how many the mapper was handed, the length of the list in the record's call: the page
    list (api_map_pages) of a browser map, the script list (api_map_scripts) of a static one, each worded as its paths.
    A cut note whose call holds neither list, or whose `found` is no whole number, still gets a line that says the
    count was not recorded. A stop: the mapper stopped early, which its parser's summary says
    (run.note_summary), with why and how many of its pages it opened, or scripts it read, of those it was given; one
    whose counts are not of that shape still gets a line that says they were not recorded.
    A short map: fewer pages opened, or scripts read, than it was given with no stop,
    with how many of how many. A map of the first paths, or one a stop or a short count left partial, then never reads
    as a map of the origin. A browser map has two more: crawled page paths the mapper
    could not be handed for their shape (the note's `dropped`), crawled page paths opened without their query (the
    note's `queries_cut`), and requests its pages loaded that the relay refused or
    cut for a cause that thins the map (MAP_THINNING: the target failed or framed a reply two ways, or a request carried
    a cookie the page set), so a page that opened while its scripts did not never reads as whole. A static map whose
    reader stopped in a script it could not read (the note's `unread`) says the rest of those files was not read. A relay
    that forwarded more requests than the mapper let through (the note's `past_wall`, run.api_map_past_wall) gets a line
    of its own, "Sent past the mapper:", since the map is not short but requests the pages are said never to send left.
    A record with none of these gets no line."""
    groups: dict[tuple[str, ...], list[Ran]] = {}
    whole = "Not mapped whole: "
    for c in calls:
        d, body = c[1], c[2]
        note, call = body.get("api_map"), body.get("call")
        if not isinstance(note, dict):
            continue
        pages = call.get("api_map_pages") if isinstance(call, dict) else None
        scripts = call.get("api_map_scripts") if isinstance(call, dict) else None
        kind, listed = ("page", pages) if isinstance(pages, list) else ("script", scripts) if isinstance(scripts, list) else ("", None)
        later = "a later page reaches" if kind == "page" else "a later script names"
        place = (_subject(d), str(d.get("lane")), str(d.get("tool")), str(d.get("profile")))
        if note.get("cut") is True:
            if type(note.get("found")) is int and listed is not None:
                said = (f"the crawl records named {note['found']} {kind} paths and the mapper was handed the first {len(listed)}, "
                        f"so an endpoint only {later} is not in the map.")
            else:
                said = ("the record says the cap cut the mapper's list, but the call holds no list of what it was handed, so "
                        "the map is not whole and its count is not recorded.")
            groups.setdefault((*place, whole, said), []).append(c)
        if kind == "page" and type(note.get("dropped")) is int and note["dropped"] > 0:
            groups.setdefault((*place, whole, f"the crawl records named {note['dropped']} more page paths the mapper "
                               "could not be handed for their shape, so an endpoint only those pages reach is not in the "
                               "map."), []).append(c)
        places = note.get("unread")
        if kind == "script" and isinstance(places, list) and places and all(type(n) is int for n in places):
            which = ", ".join(str(n) for n in places)
            handed = f" of the {len(listed)} it was handed" if listed is not None else ""
            groups.setdefault((*place, whole, f"the rest of script {which}{handed} was not read (the call's sealed record "
                               "names each path): the mapper's reader met what it cannot read there, the script was past "
                               "its 4 MiB limit for one script, its body broke off, or the limit of 512 paths for "
                               "one script or 4096 for one map was reached, so an endpoint named only in the unread part "
                               "is not in the map."), []).append(c)
        if kind == "page" and type(note.get("unloaded")) is int and note["unloaded"] > 0:
            groups.setdefault((*place, whole, f"{note['unloaded']} of the pages it opened never fired their load event "
                               "in their time, so an endpoint only their later scripts reach is not in the map."), []).append(c)
        if kind == "page" and type(note.get("queries_cut")) is int and note["queries_cut"] > 0:
            groups.setdefault((*place, whole, f"{note['queries_cut']} crawled page paths were opened without the query "
                               "they held, which can carry a one time token, so an endpoint only a page's query reaches is "
                               "not in the map."), []).append(c)
        relay = body.get("relay")
        refused = relay.get("refused") if isinstance(relay, dict) else None
        counted: list[int] = [n for word, n in refused.items() if word in MAP_THINNING and type(n) is int and n > 0] if isinstance(refused, dict) else []
        thinned = sum(counted)
        if kind == "page" and thinned:
            groups.setdefault((*place, whole, f"the relay refused or cut {thinned} of the requests its pages made, for a "
                               "target that failed or framed a reply two ways, or a request that carried a cookie, so an "
                               "endpoint only what those would have loaded names is not in the map."), []).append(c)
        past, low = (n if type(n) is int and n > 0 else 0 for n in (note.get("past_wall"), note.get("past_wall_low")))
        unsent = f"the relay refused {_plural(low, 'request', 'requests')} at Knight's own cap on bytes before it sent {'it' if low == 1 else 'them'}"
        if kind == "page" and past:
            groups.setdefault((*place, "Sent past the mapper: ", f"the relay forwarded at least {past} more "
                               "requests to the target than the mapper let through, requests the pages sent without "
                               "passing its wall, such as a keepalive fetch as a page closed or one the browser made on "
                               "its own; the relay's sealed capture holds each."
                               + (f" T{unsent[1:]}, so there may be as many more." if low else "")), []).append(c)
        elif kind == "page" and low:
            # A count of 0 that the cap may have made: the mapper counts a request it let leave, sent or not.
            groups.setdefault((*place, "Sent past the mapper: ", "Knight cannot say whether the pages sent requests past the mapper's wall: "
                               f"the count is 0, but {unsent}, and each may hide one."), []).append(c)
        if note.get("stopped") is False and kind and type(note.get("done")) is int and type(note.get("listed")) is int \
                and note["done"] < note["listed"]:
            # Fewer done than given with no stop: pages that did not open, or scripts that did
            # not answer, so a map that opened 1 of 16 pages never reads as whole.
            did = (f"opened {note['done']} of the {note['listed']} pages it was given, so an endpoint only an unopened "
                   "page reaches" if kind == "page" else f"read {note['done']} of the {note['listed']} scripts it was "
                   "given, so an endpoint only an unread script names")
            groups.setdefault((*place, whole, f"the mapper {did} is not in the map."), []).append(c)
        if note.get("stopped") is True:
            done, given = note.get("done"), note.get("listed")
            if kind and note.get("reason") in parse.API_STOPPED and type(done) is int and type(given) is int:
                did = f"opening {done} of {given} pages" if kind == "page" else f"reading {done} of {given} scripts"
                said = f"the mapper stopped at its {note['reason']} after {did}, so an endpoint only {later} is not in the map."
            else:
                said = ("the record says the mapper stopped early, but how far it got is not recorded, so the map is not "
                        "whole.")
            groups.setdefault((*place, whole, said), []).append(c)
    return [_fact(chain.claim("call", _done(group), _call_hashes(group)), key[4], *_where(group[0][1]),
                  f", {_plural(len(group), 'call', 'calls')}: {key[5]}")
            for key, group in groups.items()]


# Why a browse stopped at a step, by the browser's own word (parse.BROWSE_WHY).
BROWSE_STOPS = {"timeout": "that step ran out of its time", "error": "that step failed", "deadline": "the job had no time left to begin it"}


def _browse_cut(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's lines, from knight.report/16 on, for each done browse whose record says it did not look at all it was asked to (`browse`,
    run.browse_note), one per place and saying: the step it stopped at, of how many, and why; that its capture does not
    say how far it got; requests still open at its end, whose answers the record does not hold; and requests the browser
    itself dropped, which the target may not have got. A map or a reading
    made from such a browse is of the part it reached. Every exchange it did record stays."""
    groups: dict[tuple[str, ...], list[Ran]] = {}
    for c in calls:
        d, note, flow = c[1], c[2].get("browse"), c[2].get("flow")
        cut = d.get("partial")
        if not isinstance(note, dict) and cut is not None:
            # A signed-in workflow, whose steps say what ran (run.workflow_stop); one that does not say is a doubt, as in failure.partial.
            step, of = (cut.get("step"), cut.get("of")) if isinstance(cut, dict) else (None, None)
            note = {"steps": of, "steps_run": step - 1 if type(step) is int and type(of) is int and 1 <= step <= of else None}
        if isinstance(flow, dict):
            # What a signed-in flow left open; with no `partial` its steps all ran.
            note = {**(note if isinstance(note, dict) else {"steps": 0, "steps_run": 0}), "pending": flow.get("pending")}
        if not isinstance(note, dict):
            continue
        place = (str(d.get("target")), str(d.get("lane")), str(d.get("tool")), str(d.get("profile")))
        steps, ran, pending = note.get("steps"), note.get("steps_run"), note.get("pending")
        if type(steps) is not int or type(ran) is not int:
            groups.setdefault((*place, "its capture does not say whether every step ran, so the browse is not taken as whole."), []).append(c)
        elif ran < steps:
            why = f" ({BROWSE_STOPS[word]})" if (word := str(note.get("why"))) in BROWSE_STOPS else ""
            groups.setdefault((*place, f"the browse stopped at step {ran + 1} of {steps}{why}, and the rest was not looked at."), []).append(c)
        if type(pending) is int and pending > 0:
            groups.setdefault((*place, f"{_plural(pending, 'request was', 'requests were')} still open when it ended, so the record "
                               "does not hold what the target answered."), []).append(c)
        if type(dropped := note.get("network_changed")) is int and dropped > 0:
            groups.setdefault((*place, f"{_plural(dropped, 'request was', 'requests were')} dropped by the browser itself as its own network changed, so whether "
                               f"the target got {'it' if dropped == 1 else 'them'} is not known."), []).append(c)
    return [_fact(chain.claim("call", _done(group), _call_hashes(group)), "Not looked at whole: ", *_where(group[0][1]),
                  f", {_plural(len(group), 'call', 'calls')}: {key[4]}")
            for key, group in groups.items()]


# The TCP ports naabu asks no version question, since a printer there would print it.
PRINTER_PORTS = range(9100, 9108)


def _versions_unnamed(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's lines for each done naabu call that asked for versions and named no service on some open port. naabu's own output reads
    the same for a port it asked and could not name as for a sweep that asked nothing, so the count stands here, one line a place."""
    groups: dict[tuple[str, ...], list[Ran]] = {}
    for c in calls:
        # What a call was given stands in its run record alone; its entry in the audit chain holds a hash of it.
        d, ports, call = c[1], c[2].get("assets"), c[2].get("call")
        given = call.get("inputs") if isinstance(call, dict) else None
        if d.get("tool") != "naabu" or not (isinstance(given, dict) and given.get("versions")) or not isinstance(ports, list):
            continue
        unnamed = [port for port in ports if isinstance(port, dict) and port.get("service") is None]
        if unnamed:
            passed = sum(port.get("protocol") == "tcp" and port.get("port") in PRINTER_PORTS for port in unnamed)
            said = f"naabu was to ask for versions and named no service on {len(unnamed)} of {_plural(len(ports), 'open port', 'open ports')}"
            if passed:
                said += f", {passed} of them among TCP ports 9100 to 9107, which it asks nothing"
            groups.setdefault((str(d.get("target")), str(d.get("lane")), str(d.get("tool")), str(d.get("profile")), said + "."), []).append(c)
    return [_fact(chain.claim("call", _done(group), _call_hashes(group)), "Not named: ", *_where(group[0][1]),
                  f", {_plural(len(group), 'call', 'calls')}: {key[4]}")
            for key, group in groups.items()]


def _zap_cut(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's lines for each done ZAP call whose record says its scan was not whole (`zap_scan`, from the report's
    knightScan key through the parser's summary), one per place and saying: fetched pages its passive scanner
    never examined, with their count, or that ZAP gave no count; and a spider or an attack scan stopped at its time limit.
    An attack scan's report keeps no passive alert, so what its passive scanner had left is no line. A report past the parser's
    cap was read in part, and its line says how many alert places are missing. Every alert that was read stays; these lines say what it did not look at, so a partial scan never reads as whole."""
    groups: dict[tuple[str, ...], list[Ran]] = {}
    for c in calls:
        d, note = c[1], c[2].get("zap_scan")
        if not isinstance(note, dict):
            continue
        place = (str(d.get("target")), str(d.get("lane")), str(d.get("tool")), str(d.get("profile")))
        left = note.get("passive_left")
        # An image that says nothing of its passive scanner gets this line too, whether its report was read whole or in part. An
        # active scan's record says how its attack ended (`attack_cut`), and has a line of its own.
        if note.get("passive_whole") is not True and "attack_cut" not in note:
            said = (f"{left} fetched pages were never examined by its passive scanner, so an alert only they would raise is "
                    "not in the report." if type(left) is int and left > 0 else "ZAP did not say how many fetched pages its "
                    "passive scanner had left, so the scan is not taken as whole.")
            groups.setdefault((*place, said), []).append(c)
        if note.get("spider_cut") is True:
            groups.setdefault((*place, "the spider stopped at its time limit, so a page past it was never fetched or examined."), []).append(c)
        if note.get("attack_cut") is True:
            groups.setdefault((*place, "the attack scan stopped at its time limit, so some pages or some of its checks may not have been tried."), []).append(c)
        gone = note.get("alerts_left")
        if type(gone) is int and gone > 0:
            groups.setdefault((*place, f"{_plural(gone, 'alert place is', 'alert places are')} not in this report, since Knight reads at most {parse.MAX_ALERTS} of one "
                                       "ZAP report, the gravest first; the scan's sealed evidence holds them all."), []).append(c)
    return [_fact(chain.claim("call", _done(group), _call_hashes(group)), "Not scanned whole: ", *_where(group[0][1]),
                  f", {_plural(len(group), 'call', 'calls')}: {key[4]}")
            for key, group in groups.items()]


# How one smugglex check ended, in plain words, by its record's `run` and, for one that ran, its verdict.
CHECK_ENDED = {"failed": "could not be run", "abandoned": "gave up part of the way"}
# What the pipe counted for a check (parse.SMUGGLEX_TROUBLE), and what it may have changed of the check's word.
PIPE_SAID = {
    "refused": ("could not be made", "smugglex skips the request of each, so what the check did not find is not shown absent"),
    "tls_failed": ("failed in the TLS handshake", "smugglex skips the request of each, so what the check did not find is not shown absent"),
    "second": ("came while another was open and was turned away", "smugglex skips the request of each, so what the check did not find is not shown absent"),
    "left": ("ran out of smugglex's time before a request was sent", "smugglex reads such a wait as a sign of a hole, so what the check found may be a slow connection"),
    "cut": ("ended with no TLS close message", "a reply that was cut there reads to smugglex as a whole one"),
}


def _smuggling_cut(note: dict[str, Any], rows: Any) -> Iterable[tuple[str, str]]:
    """What section 7 says of one smugglex call by its scan_run note, each with the words its line opens with."""
    if note["stopped"] is not None or note["not_run"]:
        ran = {row["check"]: ("says vulnerable" if row["vulnerable"] else "found nothing") if row["run"] == "ran" else CHECK_ENDED[row["run"]] for row in rows}
        said = [f"{_said_in_order([f'{check} {ran[check]}' for check in note['ended']])}" if note["ended"] else "none of its checks ran to its end"]
        if note["stopped"] is not None:
            said.append(f"{note['stopped']} was stopped before its end")
        if note["not_run"]:
            said.append(f"{_said_in_order(note['not_run'])} never began")
        yield "Not scanned whole: ", (f"the clock stopped smugglex: {'; '.join(said)}. What a check that did not end would have found is not in the report, and nothing "
                                      "here says that it is absent.")
    # In the parser's own orders: a sealed record holds its keys sorted.
    for check, word in ((check, word) for check in parse.SMUGGLEX_CHECKS for word in PIPE_SAID):
        n = note["pipe"].get(check, {}).get(word)
        if n:
            what, so = PIPE_SAID[word]
            yield "Judged in part on Knight's own pipe: ", f"{_plural(n, 'connection', 'connections')} of smugglex's {check} check {what} ({word}); {so}."


# Why Knight's own cache deception check asked for none of its made-up paths, by parse.DECEPTION_PAGE's word.
DECEPTION_NOT_ASKED = {
    "page_kept": "the cache keeps the front page itself, as it does for every visitor, so a made-up path that is kept as well would show nothing",
    "page_refused": "the target or a filter in front of it refused the front page",
    "page_other": "the front page did not answer with a page: a status of 200 and a body, small enough to compare",
    "page_unanswered": "the front page gave no whole answer",
}
# How a made-up path of that check ended when it is neither found nor clean, and by which sign a kept answer is not shown to be the page.
DECEPTION_OPEN = {
    "kept": "kept by the cache, and not shown to be the page",
    "untold": "answered with no cache header that settles it, so nobody can tell",
    "first_hit": "said to come from the cache on the first asking, so the header cannot be believed",
    "refused": "refused by the target or a filter in front of it",
    "unanswered": "without a whole answer",
    "unsent": "not asked for, since a cache could read the path as one a visitor asks for",
}
DECEPTION_FAILED = {
    "changed": "its two answers differ", "status": "its status is not the page's", "type": "its media type is not the page's",
    "not_page": "what the page always holds is not all in it", "thin": "the page changes too much from one answer to the next to be known again",
    "large": "it or the page is too large to compare", "page_gone": "the page did not answer the same way at the end",
}


# The one technique of the cache scanner's that Knight asks for and whose every request its own proxy refuses (containers/wcvs/README.md):
# its record says no, which is no answer. Said from the version on whose record holds the deception check's word.
CSS_NOT_TRIED = ("the cache scanner's style sheet test (css) asks for each sheet's own path, which Knight's proxy does not let through, so what the scanner says of it "
                 "is no answer.")


def _deception_open(own: dict[str, Any]) -> Iterable[tuple[str, str]]:
    """What section 7 says of Knight's own cache deception check in one cache scanner call: why it could not begin, or how each made-up
    path ended that it neither found kept as the page nor found clean, and what its clean word does not say."""
    if "forms" not in own:
        yield "Not tested for cache deception: ", f"{DECEPTION_NOT_ASKED[own['page']]}."
        return
    # In the parser's own orders: a sealed record holds its keys sorted.
    left = [(word, len(own["forms"][word])) for word in parse.DECEPTION_FORMS if word in DECEPTION_OPEN and own["forms"][word]]
    if left:
        why = [f"{own['signs'][word]} since {DECEPTION_FAILED[word]}" for word in parse.DECEPTION_SIGNS if own["signs"][word]]
        said = [f"{n} {DECEPTION_OPEN[word]}{f' ({_said_in_order(why)})' if word == 'kept' else ''}" for word, n in left]
        yield "Not settled for cache deception: ", (f"of {_plural(parse.DECEPTION_ENDINGS, 'made-up path', 'made-up paths')} {sum(n for _, n in left)}: {'; '.join(said)}. "
                                                    "None of these says that the cache is safe.")
    clean = len(own["forms"]["not_kept"])
    if clean:
        yield "What a clean answer leaves open: ", (f"{_plural(clean, 'made-up path', 'made-up paths')} of the cache deception check came from no cache in two askings, and one of them in "
                                                    "six. That says nothing of a page behind a sign-in, of a cache that waits for more askings or stands on more than two machines, or "
                                                    "of another page than the front page.")


def _cache_cut(note: dict[str, Any]) -> Iterable[tuple[str, str]]:
    """What section 7 says of one cache scanner call that did not go its whole way, by its scan_run note."""
    if "deception" in note:
        yield from _deception_open(note["deception"])
        if "no_key" not in note:
            yield "Not tried: ", CSS_NOT_TRIED
    if "no_key" in note:
        yield "Not scanned whole: ", ("the cache scanner itself never ran, since the cache did not show that it keeps two requests with different queries apart. Knight's own "
                                      "check for cache deception is all this call tested.")
    if "began" not in note:
        return
    began = note["began"]
    left = [word for word in parse.WCVS_TECHNIQUES.values() if word not in began]
    said = f"the clock stopped the cache scanner after {_plural(note['proxy_forwarded'], 'request', 'requests')}, "
    said += f"in its {began[-1]} technique" if began else "before its first technique"
    if began[:-1]:
        said += f"; {_said_in_order(began[:-1])} began before that"
    if left:
        said += f"; {_said_in_order(left)} did not begin"
    held = [f"{word} {note['confirmed'][word]}" for word in began if note["confirmed"][word]]
    said += (f". By then it had printed lines that say a poisoning succeeded ({', '.join(held)}). They are no findings and no proof: a page's own text can print such a line, and the "
             "scanner writes its evidence at its end alone. A scan under a scope with a higher rate comes further."
             if held else ". By then it had printed no line that says a poisoning succeeded, which does not say that there is none.")
    yield "Not scanned whole: ", said


def _scan_cut(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's lines for each done smugglex or cache scanner call whose record says that it did not go its whole way, or that its
    pipe did not carry every connection (`scan_run`, run.note_summary), one per place and saying: which checks ended and how,
    which was stopped and which never began; how far the cache scanner came and how many lines it had printed that say a poisoning succeeded, which are no
    findings; what Knight's own cache deception check left open; and each count of the pipe's that may have changed a check's word. Closed words and counts alone, so both tiers print
    it. No call before had the note, so every renderer prints what it printed."""
    groups: dict[tuple[str, ...], list[Ran]] = {}
    for c in calls:
        d, note = c[1], c[2].get(asked.SCAN_NOTE)
        if not isinstance(note, dict) or not note:
            continue
        for word, said in _smuggling_cut(note, c[2].get(findings.WEB_CHECKS_FIELD)) if "pipe" in note else _cache_cut(note):
            groups.setdefault((str(d.get("target")), str(d.get("lane")), str(d.get("tool")), str(d.get("profile")), word, said), []).append(c)
    return [_fact(chain.claim("call", _done(group), _call_hashes(group)), key[4], *_where(group[0][1]),
                  f", {_plural(len(group), 'call', 'calls')}: {key[5]}")
            for key, group in groups.items()]


# Why a path guess left words out (parse.FFUF_GUESS_WHY), as section 7 says it.
GUESS_WHY = {
    "time": "the run reached its time limit",
    "job_time": "a folder reached its share of the time",
    "requests": "the run reached the most requests it may send",
    "folders": "the run reached the most folders it goes down into",
    "changed": "the site began to answer names that do not exist in another way",
    "forbidden": "the site refused nearly every request",
    "errors": "too many requests failed",
    "unanswered": "the site gave no answer to them",
    "unasked": "the tool never asked for them",
}


def _uncounted(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's lines for each done grpcurl call, one per place and saying: how often grpcurl was started, which the signed rate holds,
    and that the requests inside one start are counted nowhere, so a reader does not take the rate for held."""
    groups: dict[tuple[str, ...], list[Ran]] = {}
    for c in calls:
        d, rows = c[1], c[2].get("grpc_api")
        first = rows[0] if isinstance(rows, list) and rows else None
        started = first.get("calls") if isinstance(first, dict) else None
        if type(started) is not int or started < 1:
            continue
        said = (f"grpcurl was started {_plural(started, 'time', 'times')}, each start held to the signed scope's rate. What it sends inside one start is held to no rate "
                "and counted nowhere, so the target may have been asked faster than the scope says.")
        groups.setdefault((str(d.get("target")), str(d.get("lane")), str(d.get("tool")), str(d.get("profile")), said), []).append(c)
    return [_fact(chain.claim("call", _done(group), _call_hashes(group)), "Requests not counted: ", *_where(group[0][1]),
                  f", {_plural(len(group), 'call', 'calls')}: {key[4]}")
            for key, group in groups.items()]


def _guess_cut(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's lines for each done path guess whose record says it was not whole (`path_guess`, the wrapper's own
    count through the parser's summary), one per place and saying: words that got no answer that stands, with their
    count and why; finds left out of the record, because no answer to compare them with was asked for or because
    they were past the most a record holds; lines of the word list that hold no name the tool may ask for; and the words a run
    asked before it could have seen the site answer every name like a missing one. Every find the run kept stays."""
    groups: dict[tuple[str, ...], list[Ran]] = {}
    for c in calls:
        d, note = c[1], c[2].get("path_guess")
        if not isinstance(note, dict):
            continue
        place = (str(d.get("target")), str(d.get("lane")), str(d.get("tool")), str(d.get("profile")))
        cut = note.get("cut")
        if cut != 0:
            # A record that counts the words before a block could be seen comes from a wrapper that asks again for found names too, so what
            # changed may be one of those. An older record keeps its words, so a signed report of one renders as it did.
            said = ("the site began to answer in another way than before" if note.get("why") == "changed" and "unwatched" in note
                    else GUESS_WHY.get(str(note.get("why")), "the record does not say why"))
            many = _plural(cut, "word was", "words were") if type(cut) is int and cut > 0 else "a number of words the record does not give were"
            groups.setdefault((*place, f"{many} not tested, since {said}, so a page only they would show is not in the report."), []).append(c)
        lost = sum(n for n in (note.get("unjudged"), note.get("left_out")) if type(n) is int and n > 0)
        if lost:
            groups.setdefault((*place, f"{_plural(lost, 'name that got an answer is', 'names that got an answer are')} not in the record, "
                               "since the run could not judge or hold them."), []).append(c)
        unusable = note.get("unusable")
        if type(unusable) is int and unusable > 0:
            groups.setdefault((*place, f"{_plural(unusable, 'line of the word list was', 'lines of the word list were')} not used, since "
                               f"{'it is' if unusable == 1 else 'they are'} not in the form of a name the tool may ask for."), []).append(c)
        blind = note.get("unwatched")
        if type(blind) is int and blind > 0:
            groups.setdefault((*place, f"{_plural(blind, 'word was', 'words were')} asked before any page opened that a block could be told by. Had the site answered "
                               "every name like a missing one in that time, the run could have looked the same, so what they did not find is not shown absent."), []).append(c)
    return [_fact(chain.claim("call", _done(group), _call_hashes(group)), "Not guessed whole: ", *_where(group[0][1]),
                  f", {_plural(len(group), 'call', 'calls')}: {key[4]}")
            for key, group in groups.items()]


# The files a site keeps for crawlers, which a crawl asks for before the home page (containers/crawler/crawl.py SEEDS): one of them
# opened shows no page of the site. Named without the leading slash, so a crawled path is never a word of Knight's own to the
# report's canary (tests/canary.py `vocabulary`), which goes on judging it as the target's.
CRAWLER_FILES = frozenset({"robots.txt", "sitemap.xml", ".well-known/security.txt"})


def _turned_down(status: int) -> bool:
    """Whether a page's status is a refusal or an error, so that the page itself was not seen."""
    return status in (401, 403, 407, 429) or 500 <= status <= 599


def _refused_said(body: dict[str, Any]) -> str | None:
    """How many of the pages a crawl's record keeps its target refused, by status, when it refused the home page or when no
    page but CRAWLER_FILES opened; None for any other crawl. A page that sends the crawl elsewhere opened nothing."""
    pages = body.get("pages")
    kept = [(page.get("path"), page["status"]) for page in (pages if isinstance(pages, list) else [])
            if isinstance(page, dict) and type(page.get("status")) is int]
    refused = [status for _path, status in kept if _turned_down(status)]
    home = any(path == "/" and _turned_down(status) for path, status in kept)
    opened = any(not _turned_down(status) and not 300 <= status <= 399 for path, status in kept
                 if not isinstance(path, str) or path.removeprefix("/") not in CRAWLER_FILES)
    if not refused or (opened and not home):
        return None
    if len(refused) == len(kept):
        many = "the only page the crawl recorded" if len(kept) == 1 else f"each of the {len(kept)} pages the crawl recorded"
    else:
        many = f"{len(refused)} of the {len(kept)} pages the crawl recorded" + (
            ", its home page among them" if home else ", and no page of the site itself opened")
    kinds = ", ".join(f"status {status} on {_plural(refused.count(status), 'page', 'pages')}" for status in sorted(set(refused)))
    return (f"the site answered with a refusal or an error for {many} ({kinds}). A sign-in page, a firewall or a failing server does that. This "
            "crawl did not see what is behind it, so finding nothing there does not mean that the site is clean.")


def _refused_crawls(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's lines, from knight.report/11 on, for each done crawl whose target refused it (`_refused_said`),
    one per place and saying, so a site that refuses every page never reads as one with nothing to report. Each
    speaks of the calls it names alone: a later crawl that got in takes no line away. It reads the paths and statuses the
    record keeps and prints counts alone. A scan of another tool keeps no status of a page it was refused, so it gets none."""
    groups: dict[tuple[str, ...], list[Ran]] = {}
    for c in calls:
        d, said = c[1], _refused_said(c[2])
        if said is not None:
            groups.setdefault((str(d.get("target")), str(d.get("lane")), str(d.get("tool")), str(d.get("profile")), said), []).append(c)
    return [_fact(chain.claim("call", _done(group), _call_hashes(group)), "The site refused the crawl: ", *_where(group[0][1]),
                  f", {_plural(len(group), 'call', 'calls')}: {key[4]}")
            for key, group in groups.items()]


# The relay's refusals, by the word its report counts them under (run.relay_facts' `refused`), that thin a browser map
# when they meet what its pages load: a target that failed, stalled or reset a reply, one
# that framed a reply two ways, and a request refused for a cookie the page set as it loaded. A marker's refusal, the
# relay's own wall working, is not among them.
MAP_THINNING = ("upstream_failed", "target_framing_ambiguous", "read_only_refused:cookie")
# Why a stealth crawl stopped, by the stop word its `stealth` note's `reason` holds, in plain words.
CRAWL_STOPS = {
    "request_cap": "it stopped at its request cap",
    "rate_deadline": "it stopped when its time ran out at its share of the rate",
    "relay_refused": "it stopped when the relay's read-only wall refused a page",
    "page_held": "it stopped when it could not leave a page and could open no fresh one",
}
# A stop word the report does not read, in fixed words, so no text a record holds prints in its place.
CRAWL_STOP_UNREAD = "it stopped for a reason the report does not read"


# Why a two-account read's list ended before its last object (parse.SWAPLIST_STOPPED), in plain words.
LIST_STOPS = {
    "time": "it stopped when less time was left than one object may take",
    "session": "it stopped when the check page no longer showed both accounts signed in",
    "replies": "it stopped after two objects in a row ended in an error",
}


def _list_cut(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's lines for each done two-account read of a list that did not finish every object it names: how many
    were not reached, how many ended in an error, and why it stopped, so no object it left out reads as refused to the
    other account. Counts and closed words alone, so both tiers print it. No call before that profile holds such rows, so
    every renderer prints what it printed."""
    groups: dict[tuple[str, ...], list[Ran]] = {}
    for c in calls:
        d, body = c[1], c[2]
        if (d.get("tool"), d.get("profile")) != findings.LIST_SOURCE:
            continue
        kept = body.get(findings.SWAP_KIND.field)
        rows = kept if isinstance(kept, list) else []
        ended = [row.get("ended") if isinstance(row, dict) else "" for row in rows]
        unread, odd = ended.count(parse.NOT_READ), sum(word is not None and word != parse.NOT_READ for word in ended)
        if not unread and not odd:
            continue
        said = f"of {_plural(len(ended), 'object', 'objects')}, {unread} not read"
        if odd:
            said += f" and {odd} ended in an error"
        if unread:
            stop = rows[0].get("stopped") if isinstance(rows[0], dict) else None
            said += "; " + (LIST_STOPS.get(stop, CRAWL_STOP_UNREAD) if isinstance(stop, str) else CRAWL_STOP_UNREAD)
        place = (str(d.get("target")), str(d.get("lane")), str(d.get("tool")), str(d.get("profile")))
        groups.setdefault((*place, said + ". None of these says that the other account was refused."), []).append(c)
    return [_fact(chain.claim("call", _done(group), _call_hashes(group)), "List not read whole: ", *_where(group[0][1]),
                  f", {_plural(len(group), 'call', 'calls')}: {key[4]}")
            for key, group in groups.items()]


# Where the relay cut a reply or held back a request, in the words of section 7: Knight's own cap (relaycall.OVER_MAX).
OWN_CAP = "at Knight's own cap on how many bytes a reply or a call may bring back"


def _relay_cut(chain: _Chain, calls: list[Ran], failed: list[Ran]) -> list[Line]:
    """Section 7's lines for each call behind the recording relay, done or failed, whose relay cut replies, or sent requests not
    at all, at Knight's own cap on bytes: two numbers, since a request never sent had no reply to cut and what it
    reaches was not tested. No relay before that row counted the word, so no line is new in a report an older
    renderer wrote."""
    groups: dict[tuple[str, ...], list[Ran]] = {}
    for c in [*calls, *failed]:
        d, relay = c[1], c[2].get("relay")
        cut, unsent = relaycall.over(relay.get("refused") if isinstance(relay, dict) else None)
        if not cut and not unsent:
            continue
        kept = f" cut {_plural(cut, 'reply', 'replies')} {OWN_CAP}, so what {'it' if cut == 1 else 'they'} held was not read whole"
        left = (f" sent {_plural(unsent, 'further request', 'further requests')} not at all, so what {'it reaches' if unsent == 1 else 'they reach'} was not tested")
        said = (f"the call's relay{kept if cut else f', {OWN_CAP},'}{', and' if cut and unsent else ''}{left if unsent else ''}. "
                "This says nothing of the target; the relay's sealed capture names each.")
        groups.setdefault((str(d.get("target")), str(d.get("lane")), str(d.get("tool")), str(d.get("profile")), said), []).append(c)
    return [_fact(chain.claim("call", _done(group), _call_hashes(group)), "Not read whole: ", *_where(group[0][1]),
                  f", {_plural(len(group), 'call', 'calls')}: {key[4]}")
            for key, group in groups.items()]


def _answered_lines(chain: _Chain, calls: list[Ran], renderer: str) -> list[Line]:
    """Section 7's lines on the finished calls that were not answered in full: a cut crawl's (_crawl_cut), from knight.report/12
    on, and every other call's (_not_whole), from knight.report/14 on. From then on a crawl a later whole run of the same job
    answers for gets no line, and one the crawl line names gets no other, unless Knight's net relay lost a connection of its,
    which that line does not say. Nor does an API map that is short by its cut list alone, which its own line
    names (_map_cut)."""
    if renderer in NO_COUNTS:
        return [] if renderer in NO_DISGUISE else _crawl_cut(chain, calls, renderer)
    left = set(asked.left_open([(entry["seq"], data, body) for entry, data, body in calls], renderer not in NO_RANGE_PART, renderer not in NO_LATER_LANES))
    plain = renderer not in NO_LATER_LANES
    still = [c for c in calls if c[0]["seq"] in left or plain and _nuclei_plain_said([c])]
    crawls = [c for c in still if _crawl_said(c[1], c[2], renderer) is not None]
    maps = [c for c in still if asked.map_short(c[2]) and asked.counted(c[1], c[2]) == "whole"]
    # A cache scan the clock stopped, with nothing more to say than its own line does (_scan_cut).
    scans = [c for c in still if asked.scan_cut(c[2]) and asked.counted(c[1], c[2]) == "whole" and not asked.refusals(c[2])[0]
             and (renderer in NO_RANGE_PART or not asked.held_back(c[2]))]
    named = {c[0]["seq"] for c in crawls + maps + scans if not asked.lost(c[2])}
    return _crawl_cut(chain, crawls, renderer) + _not_whole(chain, calls, [c for c in still if c[0]["seq"] not in named], renderer not in NO_RANGE_PART, plain)


# What section 7 says of a nuclei call that is not whole, beside its count of requests with no answer, by asked.nuclei_left's words.
NUCLEI_SAID = {"one_page": "every address but the front page got one and the same reply, as a filter or a sign-in page gives",
               "firewall": "nuclei guesses that a firewall gave some of the replies",
               "unnamed_templates": "what the target answered to some of the templates is not known",
               "unnamed": "what the target answered to some or all of the requests is not known",
               "cut": "some of its checks never ran or ran in part"}


def _crawl_said(d: dict[str, Any], body: dict[str, Any], renderer: str) -> str | None:
    """What _crawl_cut's line says of one call, or None for a call it says nothing of. From knight.report/14 on it also names a
    crawl that read every page and was short all the same (asked.crawl_short)."""
    note = body.get(STEALTH_NOTE)
    if d.get("tool") != STEALTH_TOOL or not isinstance(note, dict):
        return None
    pair = note.get("requests")
    asked_for = _whole(pair.get("asked")) if isinstance(pair, dict) else None
    unanswered = _whole(pair.get("unanswered")) if isinstance(pair, dict) else None
    if asked_for is not None and unanswered is not None and 0 < unanswered <= asked_for:
        said = f"{unanswered} of {asked_for} typed {'page' if asked_for == 1 else 'pages'} got no page read"
        reason = note.get("reason")
        if reason is not None:
            said += "; " + (CRAWL_STOPS.get(reason, CRAWL_STOP_UNREAD) if isinstance(reason, str) else CRAWL_STOP_UNREAD)
        refused = _whole(note.get("refused_requests"))
        if refused is not None and refused > 0:
            said += f"; the relay refused {refused} of the pages' own requests"
        return said + "."
    if note.get("stopped") is True:
        return ("the record says the crawl stopped early, but how many typed pages got no page read "
                "is not recorded, so the crawl is not whole.") if renderer in NO_COUNTS or unanswered != 0 else "every typed page was read, and the record says the crawl stopped early."
    if renderer not in NO_COUNTS and asked.crawl_short(body) and unanswered == 0:
        refused = _whole(note.get("refused_requests"))
        return ("every typed page was read; the relay refused " + (f"{refused} of the pages' own requests." if refused else "a number of the pages' own requests nobody can read."))
    return None


def _crawl_cut(chain: _Chain, calls: list[Ran], renderer: str) -> list[Line]:
    """Section 7's lines for each done stealth call whose `stealth` note says typed pages got no page read, from
    knight.report/12 on, in `_map_cut`'s shape and the same names: the note's `requests`
    pair counts the pages asked for and those unanswered, and a crawl with one or more unanswered gets a line with how
    many of how many, why it stopped when the note's `reason` holds a stop word (CRAWL_STOPS), and how many of the pages'
    own requests the relay refused when the note's `refused_requests` is above 0. A note that says the crawl stopped and
    whose pair is not of that shape still gets a line that says how far it got is not recorded, as `_map_cut` says of a
    map, so a stopped crawl never reads as whole. A record with no such note, as every record of
    another tool or written before Knight had it is, gets no line."""
    groups: dict[tuple[str, ...], list[Ran]] = {}
    for c in calls:
        d = c[1]
        said = _crawl_said(d, c[2], renderer)
        if said is not None:
            groups.setdefault((str(d.get("target")), str(d.get("lane")), str(d.get("tool")), str(d.get("profile")), said), []).append(c)
    return [_fact(chain.claim("call", _done(group), _call_hashes(group)), "Not crawled whole: ", *_where(group[0][1]),
                  f", {_plural(len(group), 'call', 'calls')}: {key[4]}")
            for key, group in groups.items()]


# The most different counts one line of _not_whole lists before it says how many more there are.
COUNTS_LISTED = 8
# What the line of an empty naabu sweep ends with while no nmap sweep of the target finished (asked.nmap_owed).
NMAP_OWED = " naabu cannot tell a quiet port from a closed one, and nmap, which can, did not sweep this target after it, so whether its ports are closed or silent is not known."
# What the tester can do about two of the report's lines before signing it: the report says what is not known, and the signing
# screen what to do. By the words of a full tier's line.
BEFORE_YOU_SIGN = ((NMAP_OWED, "a naabu sweep found nothing and no sweep of nmap's followed: run nmap's top100 scan on that target by hand, then render again"),
                   ("Not shown fixed: ", "a finding is called fixed and not shown fixed: retest it, or look at it by hand, before anyone is told that it is fixed"),
                   (RESTS_ON_OLD_RULE, "a verdict rests on replies that do not settle it today: knight findings names each and says what to do"))


def _ports_said(group: list[Ran]) -> str:
    """The ports the calls of `group` name in their `port` input, for _not_whole's line, so a tester sees which to run
    again; nothing for calls that name none, as a port scan's."""
    ports = sorted({port for _entry, _data, body in group if type(port := ((body.get("call") or {}).get("inputs") or {}).get("port")) is int})
    if not ports:
        return ""
    more = f" and {len(ports) - COUNTS_LISTED} more" if len(ports) > COUNTS_LISTED else ""
    shown = [str(port) for port in ports[:COUNTS_LISTED]]
    return f" on {'port' if len(ports) == 1 else 'ports'} {', '.join(shown) if more else _said_in_order(shown)}{more}"


def _lost_said(group: list[Ran]) -> list[str]:
    """What Knight's net relay did not carry for the calls of `group`, and whose side it was (asked.lost)."""
    sums: dict[str, int] = {}
    for _entry, _data, body in group:
        for side, n in asked.lost(body).items():
            sums[side] = sums.get(side, 0) + n
    words = (("relay", "on Knight's side its relay refused {}"), ("machine", "on Knight's side this machine could not dial {}"),
             ("target", "{} could not be made, on the target's side, on the way to it or for a cause here its relay does not tell apart"))
    said = [form.format(_plural(sums[side], "connection", "connections")) for side, form in words if side in sums]
    return [*said, "nobody can read how many connections its relay carried"] if "unread" in sums else said


def _by_status_said(group: list[Ran]) -> list[str]:
    """What the targets of `group`'s calls refused by status, and for how many of the calls that was every answer (asked.refusals). A 401 has words of its own: it asks for a sign-in, and a login that turns an attack down answers so. The checks a
    gateway answered for are among those that got no answer, so they are named apart and none is counted twice. The sums are the group's, over the calls that met a refusal."""
    told = [(pair["asked"], *asked.refusals(body)) for _entry, _data, body in group if (pair := asked.held(body)[1]) is not None and asked.refusals(body)[0]]
    codes: dict[str, int] = {}
    for _asked, refused, _blocked in told:
        for code, n in refused.items():
            codes[code] = codes.get(code, 0) + n
    said = []
    gateway, own = ({code: n for code, n in sorted(codes.items()) if (int(code) in parse.GATEWAY) is wanted} for wanted in (True, False))
    if gateway:
        said.append(f"a gateway's status came back for {sum(gateway.values())} of those ({', '.join(f'{code}: {n}' for code, n in gateway.items())})")
    every = sum(n for n, refused, _blocked in told if not set(refused) <= set(gateway))
    sign_in = own.pop("401", 0)
    if own:
        said.append(f"the target refused {sum(own.values())} of {every} checks by status, as a filter or a failing server does "
                    f"({', '.join(f'{code}: {n}' for code, n in own.items())})")
    if sign_in:
        said.append(f"{sign_in} of {every} checks met a demand for a sign-in (401: {sign_in}), which a login that turns a request down sends too")
    blocked = sum(blocked for _asked, _refused, blocked in told)
    if blocked:
        said.append(("it" if len(group) == 1 else "the target" if blocked == len(group) else f"for {blocked} of the calls the target") + " was not tested behind the block")
    return said


# What section 7 says of a call whose target answered with one and the same reply (asked.alike), by its word. None says
# "blocked": a filter does this, and so does an honest site.
ALIKE_SAID = {
    "attacks": "every attack got one and the same reply, while the page answered harmless values in another way, so a filter or the page's own check seems to have stopped them",
    "pages": "every address asked for got one and the same reply, as from a filter, a sign-in, a site that has moved, a server that holds nothing at them or an application that draws its pages in the "
             "browser, and what lies behind it was not looked at",
    "anywhere": "every address asked for, one that nobody made among them, got one and the same reply, as from a filter, a sign-in, a site that has moved, a server that holds "
                "nothing at them or an application that draws its pages in the browser, and what lies behind it was not looked at",
}


def _alike_said(group: list[Ran]) -> list[str]:
    """What the targets of `group`'s calls answered alike, one clause a word."""
    words = [word for _entry, _data, body in group if (word := asked.alike(body)) is not None]
    return [("" if words.count(word) == len(group) else f"for {words.count(word)} of the calls ") + said for word, said in ALIKE_SAID.items() if word in words]


# What section 7 says of a port sweep that ended at the time its call gave it (asked.sweep_cut).
SWEEP_CUT = "the sweep was cut at the time the call gave it, so a port with no answer may never have been asked"


def _still_cut(sweeps: list[dict[str, Any]]) -> bool:
    """Whether a port sweep of a target was cut and none of the same mode ran to its end, by either tool: that one alone asked each of the
    ports the cut one left. A call on a few listed ports, a slice or a sweep that left ports out takes the word off none."""
    def mode(body: dict[str, Any]) -> str:
        call = body.get("call")
        given = call.get("inputs") if isinstance(call, dict) else None
        if not isinstance(given, dict) or given.get("slice") or given.get("exclude_ports"):
            return ""
        return str(given.get("port_profile"))

    whole = {mode(body) for body in sweeps if not asked.sweep_cut(body)} - {"", "listed", "udp_listed"}
    return any(asked.sweep_cut(body) and mode(body) not in whole for body in sweeps)


# And of one that asked UDP ports (asked.of_udp), whose count reads otherwise.
UDP_PORTS = "the ports asked were UDP (User Datagram Protocol) ports, where one that is shut and one that says nothing look alike"


# What the line says of a PyRIT call whose attack stopped early (asked.attack_short), which has no count, from knight.report/15 on.
ATTACK_STOPPED = "the attack stopped before its last message, or its record was cut to fit"


# What it says of a call whose output Knight has no reader for (asked.unread), in place of the words on a missing count.
OUTPUT_UNREAD = ("Knight reads none of this tool's output, and whether the target answered it and what it found stand there alone, for a person to read with "
                 "knight output")


def _not_whole(chain: _Chain, calls: list[Ran], left: list[Ran], attacks: bool = True, plain: bool = False) -> list[Line]:
    """Section 7's line for each target, lane, tool and profile a finished call of `left` is not shown to have tested in full
    (asked.left_open among all finished `calls`): how many of its checks got no answer, that no sound count is on
    record, how many its target refused by status (_by_status_said), what it answered alike (_alike_said), that it found nothing to check, or, for a call that looks for nothing too, how many connections Knight's net
    relay did not carry and whose side lost them. A check an AI endpoint refused with a 4xx was answered and tested nothing,
    so it has words of its own. So the target never reads as clean. One line holds every such call of
    one place, each different count listed once and the ports they name, so a SARIF file gives the place one result.
    A later call of the same job that was answered in full takes the earlier one out of the
    line; its record stays, and the summary still counts it. The line of a naabu
    sweep that found nothing says that nmap did not follow it, until a sweep of nmap's finished there (NMAP_OWED)."""
    groups: dict[tuple[str, ...], list[Ran]] = {}
    for c in left:
        groups.setdefault(tuple(str(c[1].get(key)) for key in ("target", "lane", "tool", "profile")), []).append(c)
    lines = []
    for group in groups.values():
        pairs = [pair for c in group if (pair := asked.held(c[2])[1]) is not None]
        counts = list(dict.fromkeys(f"{pair['unanswered']} of {pair['asked']}" for pair in pairs if pair["unanswered"]))
        more = f" ({len(counts) - COUNTS_LISTED} more such counts are not listed)" if len(counts) > COUNTS_LISTED else ""
        said = [f"{_said_in_order(counts[:COUNTS_LISTED])} checks got no answer{more}"] if counts else []
        refusals = list(dict.fromkeys(f"{pair['refused']} of {pair['asked']}" for pair in pairs if "refused" in pair))
        if refusals:
            rest = f" ({len(refusals) - COUNTS_LISTED} more such counts are not listed)" if len(refusals) > COUNTS_LISTED else ""
            said.append(f"the endpoint, or a filter in front of it, refused {_said_in_order(refusals[:COUNTS_LISTED])} checks{rest}")
        udp = sum(asked.of_udp(body) for _entry, _data, body in group)
        if udp:
            said.append(("" if udp == len(group) else f"for {udp} of them ") + UDP_PORTS)
        cut = sum(asked.sweep_cut(body) for _entry, _data, body in group)
        if cut:
            said.append(("" if cut == len(group) else f"for {cut} of them ") + SWEEP_CUT)
        said += _by_status_said(group) + _alike_said(group)
        idle = sum(not pair["asked"] for pair in pairs)
        if idle:
            said.append("it found nothing to check" if len(group) == 1 else f"{idle} of them found nothing to check")
        opened = [word for _entry, _data, body in group for word in asked.nuclei_left(body)]
        said += [("" if opened.count(word) == len(group) else f"for {opened.count(word)} of them ") + clause for word, clause in NUCLEI_SAID.items() if word in opened]
        said += _nuclei_plain_said(group) if plain else []
        looked = asked.looks(group[0][1])
        # A call whose tool fails on one silence was counted by its finishing (asked.counted), and one that looks for
        # nothing never counts, so neither lacks a count. A sign-in walk is read by its own rows and has words of its own, and so has an output nobody read.
        unread = sum(asked.unread(body) for _entry, _data, body in group)
        if unread:
            said.append(("" if unread == len(group) else f"for {unread} of them ") + OUTPUT_UNREAD)
        uncounted = sum(asked.held(body)[1] is None and not asked.unread(body) and asked.walk_word(body) is None and asked.counted(data, body) != "whole" for _entry, data, body in group) if looked else 0
        if uncounted:
            said.append(("" if not said else f"for {uncounted} of them ") + "no sound count of the checks that got an answer is on record")
        tokens = sum(asked.tokens_left(body) for _entry, _data, body in group) if plain else 0
        if tokens:
            said.append(("" if tokens == len(group) else f"in {tokens} of them ") + "a forged token was answered with 408, 429 or a server error, so that token was not judged")
        walks = [word for _entry, _data, body in group if (word := asked.walk_word(body)) not in (None, "whole")]
        if walks:
            said.append("only a gateway answered the sign-in walk, so the service may never have been reached" if set(walks) == {"inconclusive"}
                        else "the sign-in walk did not get a plain answer to every check")
        short = sum(asked.attack_short(data, body) for _entry, data, body in group) if attacks else 0
        if short:
            said.append(("" if len(group) == 1 else f"in {short} of them ") + ATTACK_STOPPED)
        for refused in list({tuple(asked.held_back(body).items()): None for _entry, _data, body in group}) if attacks else []:
            if refused:
                by = ", ".join(word.replace("_", " ") + f" {n}" for word, n in refused)
                said.append(f"Knight's own proxy refused {sum(n for _word, n in refused)} of the scanner's requests ({by}) to hold it to one page, one "
                            "host name and one cache entry, and what those would have tried was not tested")
        said += _lost_said(group)
        said = said or ["not every check was answered"]
        lines.append(_fact(chain.claim("call", _done(group), _call_hashes(group)), "Not fully tested: ", *_where(group[0][1]),
                           f", {_plural(len(group), 'call', 'calls')}{_ports_said(group)}: {_said_in_order(said)}, so "
                           + ("what did not match is not shown absent." if looked else "a silence it met is not shown to be the target's.")
                           + (NMAP_OWED if asked.nmap_owed([(data, body) for _entry, data, body in group], [(data, body) for _entry, data, body in calls]) else "")))
    return lines


def _login_unknown(chain: _Chain, calls: list[Ran]) -> list[Line]:
    """Section 7's line for each target an agent probe found a platform on and could not say of whether it asks for
    credentials (`auth_required` unknown), from knight.report/14 on: such a record makes no finding, so without
    the line an open platform whose login path answered 503 reads as nothing to report. The platforms are named
    from Knight's own table (parse.AGENT_PLATFORMS). A platform leaves the line when a later probe of the same job could say of
    it, or was answered in full; one that was not, and says nothing of it, has learned nothing."""
    left: dict[tuple[str, ...], dict[str, Ran]] = {}
    known = {row.id for row in parse.AGENT_PLATFORMS}
    for c in calls:
        if (c[1].get("lane"), c[1].get("tool")) != ("scout", "agent-probe"):
            continue
        rows = c[2].get(parse.RECORD_FIELD["agent_platform_v1"])
        said = {str(r["platform"]): r.get("auth_required") for r in rows if isinstance(r, dict) and r.get("platform") in known} if isinstance(rows, list) else {}
        before = {} if asked.state(c[1], c[2]) == "whole" else left.get(asked.job(c[1], c[2]), {})
        left[asked.job(c[1], c[2])] = {**{name: ran for name, ran in before.items() if name not in said},
                                       **{name: c for name, word in said.items() if word == "unknown"}}
    groups: dict[str, tuple[list[Ran], set[str]]] = {}
    for names in left.values():
        for name, c in names.items():
            group, held = groups.setdefault(str(c[1].get("target")), ([], set()))
            if c not in group:
                group.append(c)
            held.add(name)
    lines = []
    for group, held in groups.values():
        named: list[Part] = []
        for name in sorted(held):
            named += [", ", _v(name, "param")] if named else [_v(name, "param")]
        lines.append(_fact(chain.claim("call", _done(group), _call_hashes(group)), "Login not known: ", *_where(group[0][1]),
                           f"{_ports_said(group)}: the probe names ", *named,
                           ", and a path that could ask for credentials did not say, so whether anyone can get in is not known."))
    return lines


# What section 7 says of a started call on a binary with no outcome, where any other call's line says audit.NO_OUTCOME_WORDS.
NO_OUTCOME_BINARY = "the tool started and may have read the artifact; nothing records how it ended"
NO_OUTCOME_CLUSTER = "the tool started and may have read the file; nothing records how it ended"


def _by_place(entries: list[dict[str, Any]], profile: bool = True) -> dict[tuple[str, ...], list[dict[str, Any]]]:
    """`entries` grouped by target or binary, lane, tool and profile, in first seen order; with `profile` false, by the first
    three alone, as `_where` names them."""
    out: dict[tuple[str, ...], list[dict[str, Any]]] = {}
    for e in entries:
        d = e["data"]
        key = (_subject(d), str(d.get("lane")), str(d.get("tool")))
        out.setdefault((*key, str(d.get("profile"))) if profile else key, []).append(e)
    return out


# The kinds section 8 lists, each entry on its own line.
STOP_KINDS = ("halt", "resume", "lane_stopped", "injection_suspected", "pause_acknowledged", "credential_revoke", "authorization_revoked",
              "credential_renew_failed", audit.REPAIRED, osint.STOPPED)


# The kinds section 8 lists under knight.report/7 and later besides STOP_KINDS: a halt that did not
# confirm every container stopped writes a halt_incomplete entry after it (audit.halt), which the renderers of
# NO_OPEN_STARTS never print, so a report one of them signed renders as it did.
STOP_KINDS_7 = (audit.HALT_INCOMPLETE,)


def _kill_parts(d: dict[str, Any], renderer: str) -> list[Part]:
    """What a stop's kill (audit.stop_containers) did not do, under knight.report/7 and later:
    the error the kill reported, how many containers it did not confirm removed, never their names, and the
    error of the look for stopped leftovers on a daemon whose kill answered. Each error quotes a daemon's words, so the
    sanitized tier withholds it as a proof's reason (REASON). Nothing for an older renderer or a kill that held."""
    if renderer in NO_OPEN_STARTS:
        return []
    out: list[Part] = []
    left = d.get("containers_left")
    if d.get("kill_error"):
        out += ["; the kill reported an error: ", _v(d.get("kill_error"), REASON)]
    if isinstance(left, list) and left:
        out.append(f"; {_plural(len(left), 'container', 'containers')} not confirmed removed")
    if d.get("stopped_error"):
        out += ["; the look for stopped leftovers failed: ", _v(d.get("stopped_error"), REASON)]
    return out


# What section 8 says, from knight.report/20 on, of a resume or an acknowledgement no start takes for an answer. It names no
# reason and nobody at fault: the entry may be older than the kept answer, or its passkey may have left the scope since.
NOT_COUNTED = "; it does not count, since it is not signed for that stop as the scope this report was made with asks"


def _stop_parts(kind: str, d: dict[str, Any], renderer: str = RENDERER, counts: bool = True) -> list[Part]:
    """What one stop or incident entry says, in Knight's words around the values it holds. `counts` is False for an answer to a stop that
    every start passes over (audit.uncounted)."""
    if kind == audit.HALT_INCOMPLETE:
        # The halt it follows, then each cause the entry types, in fixed words that name no daemon or socket: the
        # daemons that hold this engagement's recorded work and were not reached (audit._gaps' groups), how many of
        # them now report another id, that no daemon was reached, and that the chain did not verify. Any other cause
        # (a container a reached daemon still listed, a leftover, a skipped sweep, an unwritten halt file, an unread
        # chain) is in the reason alone, which names daemons and their sockets, so the sanitized tier withholds it as a
        # proof's reason (REASON); the line never prints a count of 0.
        daemons = [g for g in d.get("daemons") or [] if isinstance(g, dict)] if isinstance(d.get("daemons"), list) else []
        replaced = sum(1 for g in daemons if g.get("reported_id") is not None)
        causes: list[str] = []
        if daemons:
            n = len(daemons)
            causes.append(f"{_plural(n, 'daemon', 'daemons')} that {'holds' if n == 1 else 'hold'} this engagement's recorded work "
                          f"{'was' if n == 1 else 'were'} not reached" + (f", {replaced} of them now reporting another id" if replaced else ""))
        if d.get("none_reached") is True:
            causes.append("no Docker daemon was reached")
        if d.get("chain_verified") is False:
            causes.append("the audit chain did not verify")
        # The typed causes are some of the causes at most (a container a reached daemon still listed, a leftover, an
        # unwritten halt file are typed by no field), so the line always ends them with words that send the reader to
        # the reason for every cause, in both tiers.
        return ["the halt at entry ", _v(d.get("halt_entry"), "text"), " did not confirm every container stopped",
                "".join(f", {c}" for c in causes), "; the reason gives every cause: ", _v(d.get("reason"), REASON), "."]
    if kind == "halt":
        # An older entry names the operating system's user; from knight.report/14 on neither tier does.
        if renderer not in NO_COUNTS:
            return ["halt by the operator's account on this machine: ", _typed(d.get("reason"), renderer), "."]
        return ["halt by ", _v(d.get("by"), "name" if renderer in NO_WITHHELD else LOGIN), ": ", _typed(d.get("reason"), renderer), "."]
    if kind == "resume":
        if not counts:
            return ["a resume recorded for ", _v(d.get("operator"), "name"), ", naming the halt at entry ", _v(d.get("halt_entry"), "text"), NOT_COUNTED, "."]
        return ["resume by ", _v(d.get("operator"), "name"), ", lifting the halt at entry ", _v(d.get("halt_entry"), "text"), "."]
    if kind == "lane_stopped":
        stopped: list[Part] = ["lane ", _v(d.get("lane"), "name"), " stopped after a call to ", *_on(d), ": ", _v(_reasons(d), "text")]
        return [*stopped, *_kill_parts(d, renderer), "."]
    if kind == "injection_suspected":
        seen = d.get("refusals")
        n = len(seen) if isinstance(seen, list) else 0
        return [f"the run paused as a suspected injection after {_plural(n, 'refusal', 'refusals')}, threshold ", _v(d.get("threshold"), "text"),
                ", runs ", _v(", ".join(str(r) for r in d.get("run_ids") or []), "id"), "."]
    if kind == "pause_acknowledged" and not counts:
        return ["an acknowledgement recorded for ", _v(d.get("operator"), "name"), ", of the pause at entry ", _v(d.get("pause_entry"), "text"), " of run ",
                _v(d.get("run_id"), "id"), NOT_COUNTED, "."]
    if kind == "pause_acknowledged":
        return ["the pause at entry ", _v(d.get("pause_entry"), "text"), " of run ", _v(d.get("run_id"), "id"), " was acknowledged by ", _v(d.get("operator"), "name"), "."]
    if kind == "credential_revoke":
        out: list[Part] = ["the run credential of run ", _v(d.get("run_id"), "id"), " was revoked: ", _v(d.get("reason"), "text")]
    elif kind == "authorization_revoked":
        out = ["the owner's proof for ", _v(d.get("entry"), "host"), " stopped holding: ", _v(d.get("reason"), REASON)]
    elif kind == "credential_renew_failed":
        return ["renewing the run credential of run ", _v(d.get("run_id"), "id"), " failed on attempt ", _v(d.get("attempt"), "text"), ": ",
                _v(d.get("reason"), "text"), "; ", *_class(d), "."]
    elif kind == osint.STOPPED:
        return ["OSINT source ", _v(d.get("source"), "name"), " stopped answering in run ", _v(d.get("run_id"), "id"), ", HTTP status ",
                _v(d.get("http_status"), "text"), "."]
    else:
        head: dict[str, Any] = d["head"] if isinstance(d.get("head"), dict) else {}
        return ["the audit chain was repaired by ", _v(d.get("operator"), "name"), ": a torn tail of ", _v(d.get("length"), "text"), " bytes after entry ",
                _v(head.get("seq"), "text"), " was cut."]
    if d.get("cause"):
        out += ["; cause ", _v(d.get("cause"), "name")]
    # A revoked proof kills the engagement's containers as a lane stop does (authorize.py, audit.stop_containers), and
    # its entry holds the same three fields, so its line says what the kill did not do the same way.
    return [*out, *(_kill_parts(d, renderer) if kind == "authorization_revoked" else []), "."]


def _stops(chain: _Chain, renderer: str = RENDERER) -> Section:
    """Section 8: every halt, resume, lane stop, pause, revocation and chain repair, and the calls a stop's cause or a lost
    runner ended; under knight.report/7 and later, each halt that did not confirm every container stopped too."""
    lines: list[Line] = []
    kinds = STOP_KINDS if renderer in NO_OPEN_STARTS else (*STOP_KINDS, *STOP_KINDS_7)
    for e in chain.entries:
        if e.get("kind") in kinds and isinstance(e.get("data"), dict):
            lines.append(_fact(chain.claim("stop", [e["seq"]]), f"At audit chain entry {e['seq']}, written ", _v(e.get("time"), "time"), ": ",
                               *_stop_parts(str(e["kind"]), e["data"], renderer, e["seq"] not in chain.uncounted)))
    caused: dict[tuple[str, ...], list[dict[str, Any]]] = {}
    key: tuple[str, ...]
    for e in chain.entries:
        d = e.get("data")
        if e.get("kind") in ("call", OSINT_QUERY) and isinstance(d, dict) and d.get("cause"):
            about = _subject(d) if _of_a_binary(d) or _of_a_cluster(d) else str(d.get("target", d.get("subject")))
            key = (str(d.get("cause")), str(e["kind"]), about, str(d.get("lane", "osint")), str(d.get("tool", d.get("source"))))
            caused.setdefault(key, []).append(e)
    for key, group in caused.items():
        d = group[0]["data"]
        named: list[Part] = _on(d) if _of_a_binary(d) or _of_a_cluster(d) else ["target ", _v(key[2], "host")]
        lines.append(_fact(chain.claim("stop", [e["seq"] for e in group]), "Stopped by cause ", _v(key[0], "name"), ": ", *named, ", lane ",
                           _v(key[3], "name"), ", tool ", _v(key[4], "name"), f", {_plural(len(group), 'call', 'calls')}."))
    lost = [e for e in chain.entries if e.get("kind") == "call" and isinstance(e.get("data"), dict) and e["data"].get("status") == ABANDONED]
    for group in _by_place(lost).values():
        lines.append(_fact(chain.claim("stop", [e["seq"] for e in group]), "Outcome unknown: ", *_where(group[0]["data"]),
                           f", {_plural(len(group), 'call', 'calls')} abandoned after the commit point."))
    if not lines:
        lines.append(_text(f"No stop or incident was recorded as of audit chain entry {chain.head['seq']}."))
    return Section(8, "Stops and incidents", tuple(lines))


# --- the sanitized tier -----------------------------------------------------------


# The handle kinds of the sanitized tier and the prefix each is shown with. loot.handle keys them under the engagement's
# key apart from the loot kinds (cookie, url_secret and the rest); a handle is made again at each render and never stored.
# The prefix of each kind of handle the sanitized tier writes. A garak probe (G-) and an AI endpoint's scope id (E-) each
# take a kind of their own: a dotted probe name is no host, and neither is a path or a public hash (P-).
# An MCP server's scope id (M-) takes one too, from knight.report/7 on, and a binary of the signed scope
# (R-) from knight.report/17 on: always its SHA-256's handle, never its name's.
HANDLE_PREFIX = {"host": "H-", "address": "A-", "path": "P-", "garak_probe": "G-", "ai_endpoint": "E-", "mcp_server": "M-", "artifact": "R-"}

# --- a proof's reason in the sanitized tier ---------------
# A proof's or a revoked proof's reason is free text authorize.py and doh.py build, and many of their raises quote a
# value no field names: another resolver's answer, a registry's words, another library's own message (Prover.check's
# catch-all writes `type(exc).__name__: exc`). The sanitized tier never prints it: it prints the method and the fixed
# sentence REASON_WITHHELD. The full tier prints the reason whole. (To print a reason whose every word is a word of
# Knight's own strings is not enough: a registry name made of such words, such as "Cloud Security Services Inc", passes.)
REASON = "reason"
# Plain, naming no value, and true for every entry it stands for: a failed proof of any kind, and a revocation that ran
# no ownership check (a re-signed scope, Knight's own pinned data changed, a stale proof). From knight.report/11 on it stands
# for the reason a person typed for a rejection or a halt as well (`_typed`).
REASON_WITHHELD = "The reason is left out of this report. The full report has it."
# The login name of whoever ran `knight halt` (getpass.getuser), and what the sanitized tier prints for it: a person's name, as
# one in /home/<name>/ is, which it hides too.
LOGIN = "login"
LOGIN_WITHHELD = "the operator's login"
# The name an operator gives a model, which may begin with the registry it came from; the sanitized tier prints what follows the
# last slash.
MODEL_KIND = "model_name"


def _bare_model(text: str) -> str:
    return text.rstrip("/").rpartition("/")[2]


def _shareable(part: Value) -> Part:
    """What the sanitized tier prints for a reason, a login name or an operator's model."""
    if part.kind == MODEL_KIND:
        return Value(_bare_model(part.text), "name")
    # Returned as plain text, not a Value, so the fixed sentence is no code span rule 7 searches: a learned
    # parameter named like one of its words (reason, report, full, left) would otherwise match inside the span
    # and fail lint, as it did for VERSION_WITHHELD before its fix. The full tier prints the reason whole.
    return LOGIN_WITHHELD if part.kind == LOGIN else REASON_WITHHELD


# A scout finding's version, the one value an agent platform wrote about itself that the parser keeps. The parser admits
# digits and dots up to 32 characters (parse.AGENT_VERSION_TEXT), among them shapes that read as or pack into an address:
# a dotted quad such as "10.11.12.13", a spelling with a leading zero in an octet or more than four parts such as
# "10.9.8.7.1", and a single large number such as "3232235777". The sanitized tier, whose job is to hide addresses and
# whose lint does not search a version's span for one (rule 7, _kept), prints a version only when it is a short one to
# three part number, each part with no leading zero and at most four digits (VERSION_SHOWN, _version_shown), and withholds
# every other version (VERSION_WITHHELD); the full tier keeps every version. docs/engineering/known-gaps.md says what still prints.
VERSION_KIND = "version"
VERSION_SHOWN = re.compile(r"(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,3})){0,2}")
VERSION_WITHHELD = "withheld, not a short version number"
# A finding's title, the name of the ZAP rule that raised it: the
# sanitized tier prints it only when Knight's catalog, the lab answer key's ZAP rules (ZAP_CATALOG), names that rule with
# that title, and otherwise "ZAP rule <plugin id>", since whether a rule builds its name from what it found is not
# known. The full tier prints every title whole.
TITLE = "title"
ZAP_CATALOG = Path("lab") / "answer-key.yaml"


@functools.lru_cache(maxsize=1)
def _zap_catalog() -> dict[str, str]:
    """Each ZAP rule Knight's catalog names, by plugin id, with its name."""
    doc = yaml.safe_load((repo_root() / ZAP_CATALOG).read_text(encoding="utf-8")) or {}
    rules = ((doc.get("zap_baseline") or {}).get("rules") or []) if isinstance(doc, dict) else []
    return {str(r["id"]): str(r["name"]) for r in rules if isinstance(r, dict) and "id" in r and "name" in r}


def _catalogued(f: dict[str, Any]) -> bool:
    """True when Knight's catalog names finding `f`'s rule with `f`'s title."""
    plugin_id = str((f.get("standards") or {}).get("zap_plugin_id") or "")
    return bool(plugin_id) and _zap_catalog().get(plugin_id) == str(f.get("title"))


def _title(text: str, plugin_id: str) -> str:
    """A ZAP finding's title as the sanitized tier prints it: whole when the catalog names its rule so, else its rule id."""
    return text if plugin_id and _zap_catalog().get(plugin_id) == text else f"ZAP rule {plugin_id or 'unknown'}"


# What the sanitized tier prints for an ai or mcp finding's title that is not the one Knight writes for it, by lane, and
# for a title no finding of the model holds; each is true of the finding and names no value.
TITLE_WITHHELD = {"ai": "AI finding, title withheld", "mcp": "MCP finding, title withheld"}
ANY_TITLE_WITHHELD = "Finding, title withheld"
# Knight's fixed title lines, which hold no value: sanitize prints each as written, never through the scrubber, so a
# tool named like one of their words, "name" or "finding", does not replace it.
FIXED_TITLES = (findings.MCP_ODD_TITLE, *findings.MCP_FUZZ_TITLES.values(), *TITLE_WITHHELD.values(), ANY_TITLE_WITHHELD,
                *(row.title.format(word=word) for kind, row in findings.SCAN_KINDS.items() for word in web_checks.KINDS[kind].words))


def _knights_title(f: dict[str, Any]) -> bool:
    """True when finding `f`'s title is Knight's own words: the catalog names its ZAP rule so (`_catalogued`), or it is
    the title Knight writes for that ai or mcp finding (`_own_title`), whose tool name the token table takes by its own
    pair."""
    return _catalogued(f) or _own_title(f) == str(f.get("title"))


def _own_title(f: dict[str, Any]) -> str | None:
    """The title Knight writes for ai or mcp finding `f` (findings.ai_title, findings.mcp_title), rebuilt from its own
    fields, or None when those fields are not ones the parser keeps: a probe containers/garak/run runs for the garak profile the
    finding's found_by names (findings.GARAK_PROFILE_MODULES), of a class the pinned garak runs for that module
    (parse.garak_probe_known, the parser's own check), a PyRIT attack of parse.PYRIT_ATTACKS (findings.PYRIT_TITLE),
    with an obtain label of the scope's form on the second tier (findings.PYRIT_OBTAINED_TITLE), a
    tool name of the pattern or no name and a name hash,
    or one of the fuzz types (findings.MCP_FUZZ_TITLES)."""
    held = f.get("standards")
    standards: dict[str, Any] = held if isinstance(held, dict) else {}
    if f.get("lane") == "ai":
        probe = standards.get("garak_probe")
        found_by = f.get("found_by")
        by = found_by if isinstance(found_by, dict) else {}
        prof = by.get("profile")
        modules = findings.GARAK_PROFILE_MODULES.get(prof, ()) if by.get("tool") == "garak" and isinstance(prof, str) else ()
        if isinstance(probe, str) and parse.garak_probe_known(probe) and probe.partition(".")[0] in modules:
            return findings.ai_title(probe)
        # A PyRIT finding's attack is a word of Knight's closed table (parse.PYRIT_ATTACKS), found under the profile of that
        # name.
        attack = standards.get("pyrit_attack")
        if by.get("tool") == findings.PYRIT_SOURCE[0] and attack in parse.PYRIT_ATTACKS and prof == attack:
            # A second tier finding's title names its obtain label, held to the scope's form.
            label = standards.get("obtain_label")
            if label is None:
                return findings.PYRIT_TITLE.format(attack=attack)
            if parse.pyrit_obtain_label_ok(label):
                return findings.PYRIT_OBTAINED_TITLE.format(attack=attack, label=label)
    elif f.get("lane") == "mcp":
        if standards.get("type") in findings.MCP_FUZZ_TYPES:
            return findings.MCP_FUZZ_TITLES[standards["type"]]
        tool, name_sha = standards.get("tool"), standards.get("tool_name_sha256")
        if isinstance(tool, str) and parse.TOOL_NAME.fullmatch(tool) and name_sha is None:
            return findings.mcp_title(tool)
        if tool is None and isinstance(name_sha, str):
            return findings.mcp_title(None)
    elif f.get("lane") in ("identity", findings.CLUSTER_LANE):
        # A sign-in walk's, a collected directory's and a recorded cluster's titles are Knight's words around closed ones.
        return findings.unjudged_title(f)
    elif findings.scan_kind(f) is not None and web_checks.named(f) is not None:
        # A request smuggling or cache poisoning finding's title is Knight's words around one word of a closed table.
        kind, word = web_checks.named(f) or ("", "")
        return findings.SCAN_KINDS[kind].title.format(word=word)
    return None


def _shown_title(f: dict[str, Any]) -> str:
    """What the sanitized tier prints for finding `f`'s title, before the scrubber: a ZAP finding's by the catalog
    (`_title`); an ai or mcp finding's whole only when it equals the one Knight writes for it (`_own_title`), else the
    fixed line for its lane."""
    title = str(f.get("title"))
    held = f.get("standards")
    standards: dict[str, Any] = held if isinstance(held, dict) else {}
    if "zap_plugin_id" in standards:
        return _title(title, str(standards.get("zap_plugin_id") or ""))
    own = _own_title(f)
    return title if own is not None and own == title else TITLE_WITHHELD.get(str(f.get("lane")), ANY_TITLE_WITHHELD)


def _title_way(f: dict[str, Any]) -> tuple[str, str]:
    """How the sanitized tier prints finding `f`'s title: ("mcp", tool) or ("ai", probe) for the title Knight writes for
    it, which sanitize rebuilds from the template with the name's replacement in the name's place, so no word of
    Knight's own is replaced; ("fixed", line) for one of Knight's fixed lines (`FIXED_TITLES`), the odd-name title, a
    withheld line or the title Knight writes for a PyRIT finding, whose one variable word is an attack of Knight's closed
    table (parse.PYRIT_ATTACKS, held by `_own_title`), printed as written; ("obtained", label) for a second tier PyRIT
    finding's, which sanitize rebuilds with the label cleaned as an OBTAIN_LABEL_KIND value is; else ("text", what
    `_shown_title` gives), which the scrubber then reads."""
    title, held = str(f.get("title")), f.get("standards")
    standards: dict[str, Any] = held if isinstance(held, dict) else {}
    if "zap_plugin_id" not in standards and _own_title(f) == title:
        if f.get("lane") == "mcp" and standards.get("tool") is not None:
            return ("mcp", str(standards["tool"]))
        if f.get("lane") == "ai" and "obtain_label" in standards:
            # A second tier title: Knight's words and attack word as written, the label cleaned as section 9 cleans one.
            return ("obtained", str(standards["obtain_label"]))
        if f.get("lane") == "ai" and "pyrit_attack" in standards:
            # Knight's words around a word of its own closed table, so the whole title prints as written.
            return ("fixed", title)
        if f.get("lane") == "ai":
            return ("ai", str(standards.get("garak_probe")))
        if findings.scan_kind(f) is not None or findings.unjudged_title(f) is not None:
            return ("fixed", title)
    shown = _shown_title(f)
    return ("fixed", shown) if shown in FIXED_TITLES else ("text", shown)


def _shown_titles(found: list[dict[str, Any]]) -> tuple[tuple[str, str, str], ...]:
    """Each title of `found` with how the sanitized tier prints it (`_title_way`). A title two findings hold and would
    print two ways prints the fixed line, so the stricter reading wins."""
    shown: dict[str, tuple[str, str]] = {}
    for f in found:
        title, way = str(f.get("title")), _title_way(f)
        shown[title] = way if shown.get(title, way) == way else ("fixed", ANY_TITLE_WITHHELD)
    return tuple((title, how, value) for title, (how, value) in shown.items())


# A loot handle as a finding's free text carries it. The sanitized tier keeps the kind alone, so a reader cannot link one
# session value across findings.
LOOT_HANDLE = re.compile(r"\{loot:([a-z_]+):L-[0-9a-f]{12}\}")
# The value kinds the sanitizer replaces whole, by field; every other kind is free text, except the kinds it
# keeps (`KEPT_KINDS`).
BY_FIELD = ("host", "address", "path", "param", "url")
# The value kinds the token table learns: those above, and a scanner's evidence excerpt or attack, which no line of
# the sanitized tier prints but free text can quote; one shorter than `MIN_EXCERPT` is never replaced in free text.
# From knight.report/7 on, an MCP server's scope id and a lane, tool or profile the catalog does not hold too: a
# refusal's reason quotes them (profile.load's "no usable profile for <lane>/<tool>/<profile>"), so the handle a line
# prints them by must stand in the reason as well, and lint rule 7 searches them. Under the renderers of
# NO_OPEN_STARTS neither kind is built (_as_before), so what those learn is what they learned. The MCP server's kind
# is written by its value, MCP_SERVER_KIND, which this module defines further down; a test holds the two equal.
LEARNED = (*BY_FIELD, "excerpt", "mcp_server", UNCATALOGUED_KIND, SCOPE_NAME, *SCOPE_ID_KINDS, "artifact", ACTOR_KIND)
# The value kind of the SHA-256 of a binary, firmware image or sample the signed scope lists. Whoever
# holds a client's file can hash it, so the hash tells whose file it is: the sanitized tier prints its keyed R- handle, in
# a line and in free text, and the full tier the hash. No other hash is of this kind.
ARTIFACT_KIND = "artifact"
# The value kind of a count of what a binary holds, "4312 functions": the sanitized tier prints its band (`_binary_count`).
COUNT_KIND = "count"
OWN_SHA256 = re.compile(r"[0-9a-f]{64}")
# The two forms sanitize keys in any text, whoever wrote it: a finding id (`_scrubber`) and a SHA-256 (`keyed`). A record's
# value of such a form needs no place in the token table. Whose text a value is, its kind says; a record's file name is of kind `name`.
KEYED_ANYWHERE = re.compile(r"F-[0-9a-f]{24}|[0-9a-f]{64}")
# A record's file name, for the renderers of BEFORE_13 alone.
OWN_RECORD = re.compile(r"[0-9]{8}T[0-9]+Z-[A-Za-z0-9_-]+\.json")
# The value kinds sanitize passes into the sanitized tier unchanged: Knight's hashes, the chain's times, and the names
# Knight, the catalog or the operator write, such as a lane, tool, profile, ZAP risk, result, basis or failure class. A
# shown scout version is kept too, so it is not learned as a record value and redacted; sanitize withholds every version
# that is not a short one to three part number (VERSION_KIND, clean, _version_shown), and a withheld one, not being kept,
# is learned as a parameter in `_finding_values` whatever its shape and scrubbed, which is safe since the sanitized tier
# never prints it.
KEPT_KINDS = ("hash", "time", "name", VERSION_KIND)
# A SHA-256 standing in free text. Since row X14 a reason names what a target, a zone or a registry wrote by its SHA-256,
# and most of it is public text a reader can guess, so an unkeyed one gives the text away to whoever hashes the guess.
# From knight.report/10 on the sanitized tier prints a keyed handle for each one that no line of the tier prints as a hash
# of its own (`_kept_hashes`), and lint rule 12 refuses a bare one.
HASH_RUN = re.compile(r"(?<![0-9A-Za-z])[0-9a-f]{64}(?![0-9A-Za-z])")
# The value kind of an MCP tool's name, which the server writes, and of the SHA-256 the parser keeps of an odd name in
# its place. The sanitized tier shows each by one handle (`_tool_handle`): the `P-` handle of the name, or of the odd
# name's hash, keyed to the engagement, never the name or an unkeyed hash of it, which a guessable name such as
# read_file would give away. The token table puts the same handle in place of the name, of the SHA-256 of its UTF-8
# bytes and of an odd name's hash inside free text, such as a finding's title; rule 7 refuses a sanitized tier that
# still holds one. All read the one list `_tool_values` gives, of every mcp finding's tool.
TOOL_KIND = "tool_name"
ODD_TOOL_KIND = "tool_name_sha256"
# The value kind of the scope id of an AI endpoint a section 7 "Not judged" line names (`_ai_not_judged`). The signed
# scope holds an ai_endpoints id to no shape, so an operator may name an endpoint by its host or address; the sanitized
# tier prints the id as its keyed `E-` handle, a kind of its own, never as written, and its note then
# says what that handle stands for (AI_ENDPOINT_NOTE). The full tier prints the id as written.
AI_ENDPOINT_KIND = "ai_endpoint"
# The value kind of an MCP server's scope id. The schema holds mcp_servers[].id to no shape and
# profile.MCP_SERVER_ID takes dots, so an id may be a host; the sanitized tier prints it as its keyed M- handle, as it
# prints an AI endpoint's, and its note says so (MCP_SERVER_NOTE). The full tier prints it as written. Under the
# renderers of NO_OPEN_STARTS a value of this kind is built as a name, as it was (_as_before).
MCP_SERVER_KIND = "mcp_server"


# The value kinds knight.report/7 added, each with the kind the renderers of NO_OPEN_STARTS built the same value as, so a
# report one of them signed sanitizes and lints as it did.
KINDS_BEFORE_7 = {MCP_SERVER_KIND: "name", UNCATALOGUED_KIND: "name"}


def _as_before(sections: tuple[Section, ...]) -> tuple[Section, ...]:
    """`sections` with each value of a kind knight.report/7 added built as the kind it had before (KINDS_BEFORE_7)."""

    def part(p: Part) -> Part:
        return Value(p.text, KINDS_BEFORE_7[p.kind]) if isinstance(p, Value) and p.kind in KINDS_BEFORE_7 else p

    return tuple(dataclasses.replace(s, lines=tuple(dataclasses.replace(line, parts=tuple(part(p) for p in line.parts)) for line in s.lines))
                 for s in sections)


# The value kind of a SHA-256 of guessable public text: the hash of an mcp tool's description, and of an mcp
# inventory's whole output, whose bytes a public server's name, tools and an address give. The full tier prints each as
# it is; the sanitized tier prints its keyed `P-` handle, so "same" or "changed" still reads across two inventories.
PUBLIC_HASH_KIND = "public_sha256"
# What sanitize keeps of a URL it rebuilt from handles: the scheme before the host handle and the port after it.
KEPT_URL = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://([HA]-[0-9a-f]{12})(?::[0-9]+)?(?![A-Za-z0-9])")


# A finding id inside free text, found whole so a hash or a handle around it is never cut.
ANY_FINDING_ID = re.compile(r"(?<![A-Za-z0-9])F-[0-9a-f]{24}(?![A-Za-z0-9])")


def keyed_id(engagement: str, fid: str) -> str:
    """The id the sanitized tier and the signed statement give finding `fid`: `F-` and 24 hexadecimal characters of an
    HMAC with SHA-256 under the engagement's handle key. A raw finding id hashes the target, scheme, port, method, path,
    parameter and rule, and the sanitized tier shows all of them but the target and path, so a reader could confirm a
    guess of those two against it; the keyed id confirms nothing without the key."""
    try:
        return "F-" + loot.handle(engagement, "finding", fid, 24)[2:]
    except loot.LootError as exc:
        raise ReportError(f"the keyed finding ids cannot be made: {exc}") from exc


def _own_before_13(text: str, renderer: str) -> bool:
    """What a renderer of BEFORE_13 left as it stood; no later renderer asks it."""
    return renderer in BEFORE_13 and any(p.fullmatch(text) for p in (FINDING_ID, OWN_SHA256, OWN_RECORD))


def _split_url(text: str) -> urllib.parse.SplitResult | None:
    """`text` split as a URL, or None when it cannot be: a bracket of the host left open, among others. A target can write
    such text into a page's title, and it must not stop a report."""
    try:
        return urllib.parse.urlsplit(text)
    except ValueError:
        return None


class _Handles:
    """The handles of one engagement, made through loot.handle and kept only for one sanitize call."""

    def __init__(self, engagement: str) -> None:
        self.engagement = engagement
        self.made: dict[tuple[str, str], str] = {}
        # Every handle `of` gave: the handles this render made. A word of the same shape that is not among them is a
        # target's own words, such as an order number R-202612240017, and never passes as a handle (`_behind`).
        self.own: set[str] = set()

    def of(self, kind: str, value: str) -> str:
        if (kind, value) not in self.made:
            try:
                made = loot.handle(self.engagement, kind, value)
            except loot.LootError as exc:
                raise ReportError(f"the sanitized tier's handles cannot be made: {exc}") from exc
            self.made[(kind, value)] = HANDLE_PREFIX[kind] + made[2:]
            self.own.add(self.made[(kind, value)])
        return self.made[(kind, value)]

    def finding(self, fid: str) -> str:
        if ("finding", fid) not in self.made:
            self.made[("finding", fid)] = keyed_id(self.engagement, fid)
        return self.made[("finding", fid)]

    def host(self, text: str) -> str:
        """An `A-` handle for an address or a range, an `H-` handle for a name; one host spelled two ways gets one handle."""
        try:
            name = records.canonical_target(text.strip())
        except records.RecordError:
            name = text.strip().lower()
        for parse_as in (ipaddress.ip_address, lambda n: ipaddress.ip_network(n, strict=False)):
            try:
                return self.of("address", str(parse_as(name)))
            except ValueError:
                pass
        return self.of("host", name)

    def url(self, text: str) -> str:
        """A URL rebuilt from handles: the scheme and port kept, the host a handle, the path one `P-` handle, each query
        parameter name a `P-` handle with its value left out, and no fragment. A name with no scheme reads as a host, and
        text no URL can be read from is one `P-` handle."""
        u = _split_url(text)
        if u is None:
            return self.of("path", text)
        if u.scheme and u.netloc:
            try:
                port = u.port
            except ValueError:
                port = None
            out = f"{u.scheme.lower()}://{self.host(u.hostname or '')}" + (f":{port}" if port is not None else "")
            path, query = u.path, u.query
        else:
            name, slash, rest = text.partition("/")
            out = self.host(name) if name else ""
            path, _q, query = (slash + rest).partition("?")
            path = path.partition("#")[0]
        if path:
            out += "/" + self.of("path", path)
        names = [n for n, _eq, _value in (pair.partition("=") for pair in query.partition("#")[0].split("&")) if n]
        if names:
            out += "?" + "&".join(self.of("path", n) for n in names)
        return out

    def tokens(self, value: Value, words: frozenset[str] = frozenset()) -> list[tuple[str, str]]:
        """The text a structured value holds, each piece with the handle the sanitized tier writes for it. A URL's query
        value that is one of `words` is not learned."""
        text = value.text
        if not text:
            return []
        if value.kind in ("host", "address"):
            return [(text, self.host(text))]
        if value.kind in ("path", "param"):
            return [(text, self.of("path", text))]
        if value.kind == "excerpt":
            # A `P-` handle, as for a parameter; a short excerpt, such as one word ZAP kept, would replace that word
            # wherever it stands, so it is left alone (`MIN_EXCERPT`).
            return [(text, self.of("path", text))] if len(text) >= MIN_EXCERPT else []
        # The handle sanitize prints each by (`clean`), so the reason and the line name the value by one handle.
        if value.kind == MCP_SERVER_KIND:
            return [(text, self.of("mcp_server", text))]
        if value.kind == UNCATALOGUED_KIND:
            return [(text, self.of("path", text))]
        if value.kind == ACTOR_KIND:
            return [] if text in SHIPPED_ACTORS else [(text, self.of("path", text))]
        if value.kind == SCOPE_NAME:
            made = self.of("path", text)
            return [(form, made) for form in dict.fromkeys((text, text.replace(" ", "+"), urllib.parse.quote_plus(text)))]
        if value.kind in SCOPE_ID_KINDS:
            return [(text, self.of(SCOPE_ID_KINDS[value.kind], _id_held(text)))]
        if value.kind == ARTIFACT_KIND:
            return [(text, self.of("artifact", text))]
        out = [(text, self.url(text))]
        u = _split_url(text)
        if u is not None and u.scheme and u.netloc:
            if u.hostname:
                out.append((u.hostname, self.host(u.hostname)))
            if u.path:
                out.append((u.path, self.of("path", u.path)))
            for name, _eq, given in (p.partition("=") for p in QUERY_SEPARATORS.split(u.query)):
                # A query value is learned beside its name, unless it is too short to replace safely (`_short`) or is
                # one of Knight's or a scanner's own words.
                out += [(t, self.of("path", t)) for t in (name, given) if t and (t == name or not _short(t) and t.lower() not in words)]
        return out


def _bounded(token: str) -> str:
    """A token as a pattern that matches it whole: an end that is a letter or digit must not run on into another one."""
    word = re.compile(r"[A-Za-z0-9]")
    head = r"(?<![A-Za-z0-9])" if word.fullmatch(token[0]) else ""
    tail = r"(?![A-Za-z0-9])" if word.fullmatch(token[-1]) else ""
    return head + re.escape(token) + tail


def _tool_sha256(name: str) -> str:
    """The SHA-256 of an MCP tool name's UTF-8 bytes, as the parser keeps an odd name (parse.py `_garak_digest`)."""
    return hashlib.sha256(name.encode("utf-8")).hexdigest()


# Which SHA-256 of each lane of findings.LANES is a hash of guessable public text, which the sanitized tier prints as a
# keyed handle (`_public_hashes`), and why. tests/test_report.py holds the keys to the lane table, so a new lane names
# its rule here before a report lists its findings.
PUBLIC_HASH_LANES: dict[str, str] = {
    "web": "from knight.report/9 on, the request, control request and body SHA-256 of every replay call an exploit class finding's "
           "reproduce block names, and the definition SHA-256 of every API scan the change log names: a request's bytes are the "
           "target's own path and Knight's fixed headers, a send's body is the operator's and an API definition is a vendor's "
           "published text, so a reader who guesses them could hash them; from knight.report/12 on, the fingerprint SHA-256 of "
           "every page a stealth call typed and the seed of its disguise (`_disguise_hashes`): a fingerprint is made of a browser's "
           "public traits, and the seed makes the disguise again; the web lane's evidence is the target's own page, which "
           "the sanitized tier already cuts",
    "ai": "from knight.report/6 on, the evidence SHA-256 of every call of the lane: garak's, PyRIT's and the canary plant's output "
          "holds a model's or the target's words or Knight's fresh plant text, which a reader could guess and hash",
    "mcp": "the evidence SHA-256 of every call of the lane, every description SHA-256 a finding names, and every hash an "
           "mcp-fuzz finding or its verdict names: a server's tool list and its descriptions are what the server hands any "
           "client, and an authorization server's URL and the requests, replies and tools lists of a public protocol are "
           "guessable",
    "scout": "from knight.report/6 on, every evidence SHA-256 a finding names in its sources, its second probe and its verdict: "
             "a platform's default page is public text",
    "infra": "every evidence SHA-256 a finding names in its sources, its fresh calls and its verdict: a public product's default "
             "page and the few public passwords a template tries are text a reader could guess and hash",
    "identity": "every check SHA-256 a finding and its fresh calls name: the signed check's path and canary are text a reader "
                "who knows the application could guess and hash, while the evidence holds hashes of forged tokens made from "
                "the operator's own, which no reader can, and an offline call's evidence, which does hold a guessable word, "
                "holds 32 random bytes beside it; and the evidence SHA-256 of every read of a collected directory, which is the same for "
                "whoever holds the file",
    "capture": "none: the lane's evidence SHA-256 is a hash of a recording or of Zeek's rows, each holding its own packet times and "
               "Zeek's random connection ids, so none is guessable, and no finding of the lane names a hash of a login's value or "
               "of any other target text; zeek_v1's hashes of names and URLs stay in the sealed run record",
    "cloud-audit": "the evidence SHA-256 of every call of the lane: the evidence is one line with the account's name and ten values of a "
                   "few words each, so a reader who knows the account could try them all and read the settings off the hash; github_org_v1's "
                   "hash of the account's name stays in the sealed run record; of the read of the repositories it is one line with their names and GitHub's "
                   "numbers of them, which are public for a public one and can be counted through",
    "cluster-audit": "the evidence SHA-256 of every call of the lane: what kubescape prints of a file is the same for whoever holds the file and runs it, "
                     "so the hash names a client's cluster as the file's own hash does",
}


def _export_hashes(calls: list[Ran]) -> list[Any]:
    """The SHA-256 of each Ghidra export, of what stands behind it, and of each REA answer the calls' records name, text the same for
    whoever holds the binary."""
    held = [record for _entry, _data, body in calls for field in RE_ALL for record in body.get(field) or [] if isinstance(record, dict)]
    return [record.get(key) for record in held for key in ("export_sha256", "answer_sha256")] + [
        contents.get("sha256") for record in held if isinstance(contents := record.get("contents"), dict)]


def _public_hashes(entries: list[dict[str, Any]], found: list[dict[str, Any]], renderer: str, more: Iterable[Any] = ()) -> tuple[Value, ...]:
    """Each SHA-256 the report may print of guessable public text, as a value of kind PUBLIC_HASH_KIND, by the rules of
    PUBLIC_HASH_LANES: the evidence SHA-256 of every lane mcp call the chain holds, every description SHA-256 an mcp
    finding names, and every hash an mcp-fuzz finding or its verdict names (findings.MCP_FUZZ_HASHES, and the verdict's
    request and authorization server hashes); from knight.report/9 on, then the request, control request and body
    SHA-256 of each replay call an exploit class finding's reproduce block names (`_request_of`) and the definition SHA-256
    of each API scan the change log names (`_changes`); from knight.report/17 on, the evidence SHA-256 of
    every call on a binary; from knight.report/6 on,
    then the evidence SHA-256 of every lane ai call, then each evidence SHA-256 a scout finding names. A record's SHA-256 holds Knight's run id and times, and Knight's and the operator's own hashes
    hold no public text, so neither is one."""

    def evidence(lane: str) -> list[Any]:
        return [(e.get("data") or {}).get("evidence_sha256") for e in entries
                if e.get("kind") == "call" and isinstance(e.get("data"), dict) and e["data"].get("lane") == lane]

    held: list[Any] = evidence("mcp")
    if renderer not in NO_ARTIFACTS:
        # A call on a binary: what a tool prints of a file is the same for whoever holds the file and runs the tool, so the
        # hash of it names a client's binary as the binary's own hash does.
        held += [*evidence(profile.ARTIFACT_LANE), *more]
    for f in found:
        if f.get("lane") != "mcp":
            continue
        for block, keys in ((f.get("standards"), ("description_sha256s", *findings.MCP_FUZZ_HASHES)),
                            (f.get("reproduce"), ("description_sha256s", "first_description_sha256s", "auth_server_sha256s",
                                                  "request_sha256", "first_request_sha256"))):
            for key in keys:
                listed = block.get(key) if isinstance(block, dict) else None
                held += listed if isinstance(listed, list) else [listed]
    if renderer not in NO_M3B_EVIDENCE:
        by_seq = {e["seq"]: e for e in entries if type(e.get("seq")) is int}
        catalog = tools.catalog()
        for f in found:
            if not _exploit_class(f, catalog):
                continue
            listed = (f.get("reproduce") or {}).get("replays")
            for e in listed if isinstance(listed, list) else []:
                bound, change, _start = _request_of(by_seq, e.get("chain_seq") if isinstance(e, dict) else None)
                body = _sent_body(change)
                held += [bound.get("request_sha256"), bound.get("control_sha256"), body[0] if body else None]
        # Section 9's change rows (`_changes`): an API scan's definition SHA-256, a vendor's published definition being
        # guessable text, so its row's hash prints as a keyed handle.
        for item in changelog.entries(entries):
            api = item["change"].get("api")
            held.append(api.get("definition_sha256") if isinstance(api, dict) else None)
    if renderer not in NO_AI:
        held += evidence("ai")
        for f in found:
            if f.get("lane") != "scout":
                continue
            named = f.get("sources")
            sources: list[Any] = named if isinstance(named, list) else []
            for block in (*sources, f.get("reproduce"), f.get("verification")):
                held.append(block.get("evidence_sha256") if isinstance(block, dict) else None)
    if "infra" not in left_out(renderer):
        for f in found:
            if f.get("lane") == "infra":
                fresh = (f.get("reproduce") or {}).get("replays") or []
                held += [block.get("evidence_sha256") for block in (*f["sources"], *fresh, f.get("verification") or {})]
    # Every renderer: no report that stands holds a cloud call, and section 7 tells of one whether or not the lane is printed.
    held += evidence(findings.CLOUD_LANE)
    if renderer not in NO_LATER_LANES:
        # What a tool prints of a recorded cluster or a collected directory is the same for whoever holds the file.
        held += [*evidence(findings.CLUSTER_LANE), *((e.get("data") or {}).get("evidence_sha256") for e in entries if e.get("kind") == "call" and isinstance(e.get("data"), dict)
                                                     and (e["data"].get("lane"), e["data"].get("tool")) == findings.DIRECTORY_CALL[:2])]
    if "identity" not in left_out(renderer):
        for f in found:
            if f.get("lane") == "identity":
                held += [block.get("check_sha256") for block in (f.get("standards"), f.get("reproduce")) if isinstance(block, dict)]
    return tuple(dict.fromkeys(Value(h, PUBLIC_HASH_KIND) for h in held if isinstance(h, str) and records.SHA256.fullmatch(h)))


def _tool_names(model: Model) -> list[str]:
    """The tool name of every mcp finding the model was built from, whatever its state (`Model.hidden`, `_tool_values`):
    the one list the scrubber and lint rule 7 read. A sanitized model holds none."""
    return [p.text for p in model.hidden if p.kind == TOOL_KIND and p.text]


def _tool_pairs(model: Model, handles: _Handles) -> list[tuple[str, str]]:
    """Each form of an MCP tool's name that the sanitized tier must not hold, with its handle: the name and the SHA-256 of
    its UTF-8 bytes, both under the name's `P-` handle, and an odd name's hash and each SHA-256 of guessable public text
    (`_public_hashes`) under its own."""
    pairs = [pair for name in _tool_names(model) for pair in ((name, handles.of("path", name)), (_tool_sha256(name), handles.of("path", name)))]
    return pairs + [(p.text, handles.of("path", p.text)) for p in model.hidden if p.kind in (ODD_TOOL_KIND, PUBLIC_HASH_KIND) and p.text]


# A value shorter than this is left alone in free text unless it reads as a path, a URL, an address or a host
# (`_short`): header values and service words are full of two and three letter tokens that are also English words, and
# replacing each one across the tester's prose would leave the tier unreadable. docs/engineering/known-gaps.md names the limit.
SHORT_VALUE = 4


def _short(text: str) -> bool:
    """True for a value under `SHORT_VALUE` characters that does not read as a path, a URL, an address or a host."""
    if len(text) >= SHORT_VALUE:
        return False
    return not ("/" in text or "://" in text or _address(text) or HOST_TEXT.fullmatch(text))


# The most entries the sanitized tier's token table may hold. A target chooses how many pages, headers and frames its
# replies hold, so it chooses how large the table grows. One ZAP report at parse.MAX_ALERTS instances, each at its own
# URL, and one crawl at parse.MAX_PAGES pages need 114012 entries (tests/test_report.py,
# `zap_and_crawl_at_their_caps`), and the bound stands over twice that. Measured on a laptop, that engagement's
# sanitized tier takes about 7 seconds in 35 MiB, and the same padded to the bound about 25 to 31 seconds in 54 MiB.
# Past the bound the sanitized tier is refused (`TableTooLarge`), never written with part of the table left out.
TABLE_MAX = 250000


class TableTooLarge(ReportError):
    """The sanitized tier holds more values to replace than one render takes (`TABLE_MAX`). The full tier still renders
    and lints, and sign, which signs both tiers together, refuses the report with this reason."""

    def __init__(self, size: int) -> None:
        super().__init__(f"the sanitized tier is not rendered: it would have to replace {size} target values, more than the {TABLE_MAX} "
                         "one render takes, and a tier with part of them left in place is never written; the full tier still renders "
                         "and lints alone (knight report render --tier full), but knight report sign signs both tiers together, so this "
                         "report cannot be signed: keep the full tier inside the engagement")


# Letters Python's re takes for one another case insensitively that their case folds keep apart.
FOLD_EXTRA = {"\u0131": "i"}


@functools.lru_cache(maxsize=4096)
def _fold_char(c: str) -> str:
    """One character as the token table compares it: its lower case, cut to one character (U+0130 lowers to two), then
    its case fold when that is one character, so the long s is an s and the Kelvin sign a k."""
    low = c.lower()[0]
    folded = low.casefold()
    return FOLD_EXTRA.get(folded, folded) if len(folded) == 1 else low


def _fold(text: str) -> str:
    """`text` folded one character for one (`_fold_char`), so a token's place in the folded text is its place in the text."""
    return text.lower() if text.isascii() else "".join(map(_fold_char, text))


BLANK = re.compile(r"\s")


def _folding(renderer: str) -> Callable[[str], str]:
    """How `renderer` compares a text with the token table: `_fold`, and from knight.report/11 on with every blank, a line's end and a
    no-break space too, as a space, one character for one, so a name of more than one word is found where a line breaks inside it."""
    return _fold if renderer in NO_WITHHELD else lambda text: _fold(BLANK.sub(" ", text))


WORD_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")


class _Tokens:
    """The token table as the scrubber and rule 7 search it: each folded form with its handle, indexed by its first
    `HEAD` characters and the lengths of the forms that start so, so one pass over a text finds every token whatever the
    table's size. At each place the longest form that stands whole there is taken (`_bounded`'s rule: an end that is a
    letter or digit does not run on into another one)."""

    HEAD = 3

    def __init__(self, table: dict[str, str], fold: Callable[[str], str] = _fold) -> None:
        self.table, self.fold = table, fold
        lengths: dict[str, set[int]] = {}
        for token in table:
            lengths.setdefault(token[:self.HEAD], set()).add(len(token))
        self.lengths = {head: sorted(found, reverse=True) for head, found in lengths.items()}
        self.heads = sorted({len(head) for head in self.lengths})

    def _whole(self, low: str, start: int, end: int) -> bool:
        return not (low[start] in WORD_CHARS and start > 0 and low[start - 1] in WORD_CHARS
                    or low[end - 1] in WORD_CHARS and end < len(low) and low[end] in WORD_CHARS)

    def _at(self, low: str, start: int) -> int | None:
        """The end of the longest form that stands whole at `start` in the folded text `low`, or None."""
        best = None
        for k in self.heads:
            if start + k > len(low):
                break
            for n in self.lengths.get(low[start:start + k], ()):
                if best is not None and start + n <= best:
                    break
                if start + n <= len(low) and low[start:start + n] in self.table and self._whole(low, start, start + n):
                    best = start + n
                    break
        return best

    def spans(self, text: str) -> list[tuple[int, int, str | None]]:
        """Each run of tokens found in `text`, leftmost first: its start, its end and its token's handle. A token that
        starts inside another and runs on past its end, such as a query value that starts one character into a path,
        takes the run on, so no tail of it is left; such a run has no one token's handle, and its handle is None."""
        low = self.fold(text)
        out: list[tuple[int, int, str | None]] = []
        at = 0
        while at < len(low):
            end = self._at(low, at)
            if end is None:
                at += 1
                continue
            made: str | None = self.table[low[at:end]]
            inner = at + 1
            while inner < end:
                further = self._at(low, inner)
                if further is not None and further > end:
                    end, made = further, None
                inner += 1
            out.append((at, end, made))
            at = end
        return out

    def search(self, text: str) -> bool:
        """True when `text` holds a token whole."""
        low = self.fold(text)
        return any(self._at(low, at) is not None for at in range(len(low)))


def _names_something(form: str, renderer: str) -> bool:
    """Whether a form of a learned value is one to look for. One with a Latin letter or a digit is, but from knight.report/10 on
    not when that is an escape's own, as in %2F, the root path as a link writes it: that made a report which quotes any such
    link one lint refuses. One whose escapes hold bytes that are not UTF-8, as an older encoding's are, or a sign such as an
    emoji names something all the same. From the same version on a form written out in another script is one too, unless it is
    short (`_short`): `_whole` knows where a Latin word ends and no other, so a short one would be cut out of common words."""
    if renderer in NO_KEYED_REASONS:
        return re.search(r"[A-Za-z0-9]", form) is not None
    if not any(c.isalnum() or not c.isascii() for c in urllib.parse.unquote(form)):
        return False
    return re.search(r"[A-Za-z0-9]", form) is not None or not _short(form)


def _token_table(model: Model, handles: _Handles, tools: bool = True) -> tuple[dict[str, str], _Tokens | None]:
    """Every host, address, path and parameter name the model holds, on its lines or among the target side values the chain
    holds (`Model.hidden`), folded (`_fold`), in percent encoded and in percent decoded form, a path also without its
    leading slash, each with its handle, and the index that finds any of them whole, longest first and case
    insensitively (`_Tokens`). With `tools`, every form of an mcp finding's tool name too (`_tool_pairs`), each with its
    handle, in the same forms; a tool named like a host, address, path or parameter name keeps that one's handle, since
    those come first."""
    table: dict[str, str] = {}
    fold = _folding(model.renderer)
    shown = [p for sec in model.sections for line in sec.lines for p in line.parts if isinstance(p, Value)]
    pairs = [pair for p in [*shown, *model.hidden] if p.kind in LEARNED for pair in handles.tokens(p, model.words)]
    pairs += _tool_pairs(model, handles) if tools else []
    for text, made in pairs:
        # A path is also written without its leading slash, as a tester or a reason quotes it, unless that leaves a
        # short value that no longer reads as a path (`_short`).
        bare = text.lstrip("/")
        texts = [text, bare] if text.startswith("/") and not _short(bare) else [text]
        # A path learned with its last slash is also written without it.
        texts += [t.rstrip("/") for t in list(texts) if t.endswith("/") and not _short(t.strip("/"))]
        # A value a target sent percent encoded is also written decoded, as a reason or the tester quotes it; a query
        # value's plus is a space there too.
        texts += [d for t in list(texts) for d in (urllib.parse.unquote(t), urllib.parse.unquote_plus(t)) if d != t and not _short(d)]
        # A host in another script, as it goes over the wire and as people read it, whichever the scope or a target wrote.
        # A record's own is learned as a parameter (`_by_shape`), so its shape is asked too.
        if model.renderer not in NO_WITHHELD and (made[:2] == "H-" or _is_host(text, model.renderer)):
            texts += _host_forms(text)
        # Each in both Unicode forms, composed and decomposed, as text copied from another program can be; _fold
        # keeps one character for one, so a form's place in a text is still its place.
        texts += [n for t in list(texts) if not t.isascii() for n in (unicodedata.normalize("NFC", t), unicodedata.normalize("NFD", t)) if n != t]
        for form in (f for t in texts for f in (t, urllib.parse.quote(t, safe=""), urllib.parse.quote(t, safe="/"))):
            # A token with no letter or digit, such as the root path, names nothing and would only break Knight's sentences.
            if _names_something(form, model.renderer) or (text in model.typed and any(c.isalnum() for c in form)):
                table.setdefault(fold(form), made)
                # A letter whose lower case is longer, such as U+0130, folds to one letter as written and to two in its
                # lower case, so a form written in lower case is held too.
                if not form.isascii():
                    table.setdefault(fold(form.lower()), made)
    if len(table) > TABLE_MAX:
        raise TableTooLarge(len(table))
    return table, _Tokens(table, fold) if table else None


# The start of a hash as a person writes one: 8 hexadecimal characters or more of it, in either case, standing alone.
HASH_START = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f]{8,63}(?![0-9A-Za-z])")


def _hash_starts(model: Model) -> Callable[[str], str | None]:
    """A function that gives the SHA-256 of a binary the model holds (ARTIFACT_KIND) which a run of characters begins, or
    None. The first 12 characters name one file as well as all 64, and people quote a hash that way. The hashes are kept
    by their first 8 characters and not one entry for each length in the token table, whose size a firmware image of many
    files could fill."""
    shown = (p for sec in model.sections for line in sec.lines for p in line.parts if isinstance(p, Value))
    begun: dict[str, list[str]] = {}
    for sha in sorted({p.text for p in itertools.chain(shown, model.hidden) if p.kind == ARTIFACT_KIND}):
        begun.setdefault(sha[:8], []).append(sha)
    return lambda text: next((sha for sha in begun.get(text[:8].lower(), ()) if sha.startswith(text.lower())), None)


def _scrubber(model: Model, handles: _Handles, built: tuple[dict[str, str], _Tokens | None] | None = None) -> Callable[[str], str]:
    """Free text with every host, address, path and parameter name the model holds replaced by its handle, and every form
    of an MCP tool's name by the tool's handle (`_tool_pairs`), longest first,
    compared case insensitively and also in percent encoded form, each loot handle cut to its kind, and each finding id
    keyed (`keyed_id`). The text of a finding id is never searched for tokens, so a one-letter parameter cannot cut it."""
    _table, found = built if built is not None else _token_table(model, handles)
    whole = _hash_starts(model)

    def starts(m: re.Match[str]) -> str:
        sha = whole(m.group(0))
        return m.group(0) if sha is None else handles.of("artifact", sha)

    def tokens(text: str) -> str:
        if found is None:
            return text
        out, last = [], 0
        spans = found.spans(text)
        for start, end, made in spans if model.renderer in NO_KEYED_REASONS else _whole_names(text, spans, handles, model.renderer):
            out += [text[last:start], made if made is not None else handles.of("path", text[start:end])]
            last = end
        return "".join([*out, text[last:]])

    def scrub(text: str) -> str:
        text = LOOT_HANDLE.sub(r"{loot:\1}", text)
        out, last = [], 0
        for m in ANY_FINDING_ID.finditer(text):
            out += [tokens(text[last:m.start()]), handles.finding(m.group(0))]
            last = m.end()
        # Last, so that the start of a hash inside a learned value, such as a path, never cuts that value in two.
        return HASH_START.sub(starts, "".join([*out, tokens(text[last:])]))

    return scrub


def _whole_names(text: str, spans: list[tuple[int, int, str | None]], handles: _Handles, renderer: str = RENDERER) -> list[tuple[int, int, str | None]]:
    """The token `spans` of `text` with each host name or address that holds one of them, and runs on past it, taken whole, as
    the handle of the whole name (from knight.report/10 on). A token alone in its place would leave the rest of the name to
    read: crm.example.com, where the engagement holds example.com, showed `crm.` beside a handle, and lint said nothing. A
    learned host or address grows over what is stuck to it (`_stuck_before`, `_stuck_after`) up to the next token or address, so
    a range keeps both its ends, whatever stands before the name, such as a link's slashes, since HOST_TEXT finds none there.
    A name a token runs on past, such as one inside a learned path, stays with the token."""
    names = _names(text, renderer)
    held = [span[:2] for span in spans] + [(start, end) for start, end, kind in names if kind == "address"]
    ends, starts = sorted([0, *(end for _start, end in held)]), sorted([*(start for start, _end in held), len(text)])
    out: list[tuple[int, int, str | None]] = []
    for start, end, made in spans:
        if made is None or made[:2] in ("H-", "A-"):
            low = _stuck_before(text, max(ends[bisect.bisect_right(ends, start) - 1], out[-1][1] if out else 0), start)
            high = _stuck_after(text, end, starts[bisect.bisect_left(starts, end)])
            if (low, high) != (start, end):
                start, end, made = low, high, made and handles.host(text[low:high])
        out.append((start, end, made))
    for start, end, kind in names:
        inside = [span for span in out if span[0] < end and start < span[1]]
        if inside and all(start <= a and b <= end for a, b, _made in inside) and (inside[0][0], inside[-1][1], len(inside)) != (start, end, 1):
            out = [span for span in out if span not in inside]
            out.append((start, end, handles.host(_written_plain(text[start:end]) if kind == "address" else text[start:end])))
    return sorted(out, key=lambda span: span[0])


def _lettered(c: str) -> bool:
    """True for a letter or a digit of any script, or a sign that makes one with the letter beside it, as Hindi and Thai write."""
    return c.isalnum() or not c.isascii() and (unicodedata.category(c)[0] == "M" or c in "\u200c\u200d")


def _in_a_name(c: str) -> bool:
    """True for a character that can stand in a dotted name, in any script, or in the pattern of one, such as `*.example.com`."""
    return _lettered(c) or c in "_-.*"


def _stuck_before(text: str, low: int, start: int) -> int:
    """Where the name that ends in the one at `start` begins, not before `low`: over labels in any script with their dots, and a
    piece joined by a dash or an underscore. A word of a script that leaves no space, stuck straight to a name, is a
    sentence's word and stays; so do a pattern's star, an ellipsis and marks alone."""
    at = start
    while at > low and _in_a_name(text[at - 1]):
        at -= 1
    head = text[at:start].rpartition("..")[2].lstrip("*.-")
    return start - len(head) if head[-1:] in ("_", "-", ".") and any(map(_lettered, head)) else start


def _stuck_after(text: str, end: int, high: int) -> int:
    """Where the name that begins with the one ending at `end` ends, not after `high`, as `_stuck_before` reads it: over
    .other.net, -old and _old, and never over the full stop of a sentence."""
    at = end
    while at < high and _in_a_name(text[at]):
        at += 1
    tail = text[end:at].partition("..")[0].rstrip("*.-")
    return end + len(tail) if tail[:1] in ("_", "-", ".") and any(map(_lettered, tail)) else end


# A dot between something and a host's or an address's handle; two handles with a dot between them show nothing.
DOT_AND_HANDLE = re.compile(r"(?<![HAPGEMR]-[0-9a-f]{12})(?<=.)\.(?=[HA]-[0-9a-f]{12})")
# The same for a renderer of NO_ARTIFACTS, which wrote no R- handle (HANDLE_BEFORE_17).
DOT_AND_HANDLE_BEFORE_17 = re.compile(r"(?<![HAPGEM]-[0-9a-f]{12})(?<=.)\.(?=[HA]-[0-9a-f]{12})")


def _part_before(text: str, renderer: str = RENDERER) -> int | None:
    """Where the first host's or address's handle of `text` with a word and a dot stuck to its left stands, which is the first
    part of a longer name in the open, or None. The sanitizer writes none (`_one_handle`), so lint refuses one."""
    dot = DOT_AND_HANDLE_BEFORE_17 if renderer in NO_ARTIFACTS else DOT_AND_HANDLE
    return next((m.end() for m in dot.finditer(text) if _lettered(text[m.start() - 1])), None)


def _one_handle(text: str, made: Callable[[str], str], renderer: str = RENDERER) -> str:
    """`text` with `made` of each handle `_part_before` finds and the name stuck to its left, together in their place: what a
    target wrote before a handle, or before words shaped like one, must not make a report Knight renders and then refuses."""
    while (at := _part_before(text, renderer)) is not None:
        held = [m.end() for m in _handle(renderer).finditer(text, 0, at)]
        start, end = _stuck_before(text, held[-1] if held else 0, at), at + len("H-") + 12
        text = text[:start] + made(text[start:end]) + text[end:]
    return text


# The two slashes of a link: each may have backslashes before it, as JSON writes one, and after http or https a browser reads
# any run of slashes and backslashes as them.
SLASHES = re.compile(r"(?:(?<=http:)|(?<=https:))[\\/]{2,}|(?:\\{0,8}/){2}", re.I)
# What stands between a link's slashes and its path: maybe a user, a host, maybe a port. And what ends a link: a space, a
# quote, an angle, or an http link stuck to it.
_NEXT_LINK = r"https?:[\\/]{2}"
AUTHORITY = re.compile(rf"(?:(?!{_NEXT_LINK})[^\s/?#\"'<>`\\])*", re.I)
LINK_END = re.compile(rf"[\s\"<>`]|{_NEXT_LINK}|\Z", re.I)
PRINTED_ESCAPE = re.compile(r"\\(?:x[0-9a-f]{2}|u[0-9a-f]{4}|U[0-9a-f]{8})\Z")
# The quote that ends a link in single quotes; one before a letter, as in O'Brien, is a part of it.
QUOTE_END = re.compile(r"'(?!\w)")
SCHEME_SIGNS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-")
# A host that is a handle, and maybe its port; a word where the port stands is a password's, so that is none.
HELD_HOST = re.compile(r"[HA]-[0-9a-f]{12}(?![.!*]*[\w-])(?::[0-9]*(?![\w:-]))?(?!:)")

# A link's host as its handle, maybe with its port, and a path's handle right behind it.
PATH_ON_HOST = re.compile(r"(?:[^\s/?#\"'<>`\\@]*@)*[HA]-[0-9a-f]{12}(?::[0-9]{1,5})?(?=P-[0-9a-f]{12})")


def _link_host(text: str, dotted: bool, renderer: str) -> tuple[str, str]:
    """The host a link writes at the start of `text` and what follows it, or no host, and with `dotted` when it is no
    dotted name and begins with no handle of one."""
    host = re.split(r"[,;|(){}]", text, maxsplit=1)[0]
    if m := re.match(r"\[([^\]]*)\]", host):
        name, rest = m.group(1), host[m.end():]
    else:
        name = host.partition(":")[0].rstrip(".!*")
        rest = host[len(name):]
    if rest[:1].isalnum():
        name, rest = host, ""
    bare = name.lstrip(".")
    shape = _handle(renderer)
    if renderer not in NO_WITHHELD and shape.match(bare):
        # A name behind a dot of its own is a handle by now, and the dot shows nothing.
        name = bare
    if not any(map(_lettered, name)) or dotted and not _is_host(bare, renderer) and not (name[:1] in "HA" and shape.match(name)):
        return "", text
    return name, rest + text[len(host):]


def _behind(text: str, path: Callable[[str], str], own: Container[str]) -> str:
    """What follows the host of a link as one handle of `path`, and the marks that end a sentence as they stand. Marks alone
    stay, and so do handles this render made (`own`) with marks between them, since they show nothing. A word in the shape of
    a handle that it did not make is a target's own words, such as an order number R-202612240017, and is read as any other."""
    said = text.rstrip(".,;:!?)]}'*_|\\")
    left = HANDLE.sub(lambda m: "" if m.group(0) in own else m.group(0), said)
    return "/" + path(said.replace("\\/", "/")) + text[len(said):] if any(map(_lettered, left)) else text


def _held_hosts(table: dict[str, str]) -> frozenset[str]:
    """The handle of each host and address the engagement holds, from the token table of `_token_table`."""
    return frozenset(handle for made in set(table.values()) for handle in HANDLE.findall(made) if handle[0] in "HA")


def _whole_links(text: str, made: Callable[[str], str], path: Callable[[str], str], held: frozenset[str], renderer: str = RENDERER, *,
                 own: Container[str]) -> str:
    """`text` with `made` of the host of each link in its place, whatever the scheme and the host, and `path` of all that
    follows it but a port (from knight.report/10 on). HOST_TEXT finds no name after a slash, so a link to a host the
    engagement never held stood as written: lint refused one whose scheme is http or https, which nobody can reword in a
    chain entry, and said nothing of any other. What follows such a host, a path, a query or the rest of a password with a
    slash in it, is as unknown as the host, and nothing else asks about it.

    A link whose host's handle is one of `held` keeps what follows, whose learned values are handles too. Any other handle is
    a host never held, such as idp.example.com where the engagement holds example.com (`_whole_names`), or a target's own
    words. A handle stands as a host, and behind one (`_behind`), only when this render made it, one of `own`: a word of that
    shape a target wrote is its own words, in the host's place as behind it. A user before a host is taken out. An http link
    with no host, as in "must be https://", is written so that it is none."""
    out, last, pos = [], 0, 0
    while m := SLASHES.search(text, pos):
        begin = m.start()
        if text[begin - 1:begin] == ":":
            begin -= 1
            while begin > pos and text[begin - 1] in SCHEME_SIGNS:
                begin -= 1
        scheme = text[begin:m.start() - 1].lstrip("0123456789+.-") if begin < m.start() else ""
        pos = m.end()
        before = text[max(0, m.start() - 10):m.start()]
        # A letter there makes a path of it, as in src//foo.py, but not one of an escape `terminal` wrote.
        if not scheme and before and (before[-1] in "_/\\" or before[-1].isalnum()) and not PRINTED_ESCAPE.search(before):
            continue
        begin = m.start() - len(scheme) - 1 if scheme else m.start()
        web = scheme.lower().endswith(("http", "https"))
        lead = f"{scheme}://" if web else text[begin:pos]
        # A learned path is learned with its slash, so its handle stands in the slash's place: the slash is put back, as in
        # `_Handles.url`, or the two handles would read as one other host.
        if stuck := PATH_ON_HOST.match(text, pos):
            text = text[:stuck.end()] + "/" + text[stuck.end():]
        written = AUTHORITY.match(text, pos)
        assert written is not None
        host = re.sub(r"\A\[([HA]-[0-9a-f]{12})\]", r"\1", written.group(0).rpartition("@")[2])
        end = written.end()
        if HELD_HOST.match(host) and host[:14] in held:
            shown = lead + host
        else:
            name, rest = _link_host(_one_handle(_with_names(host, made, renderer), made, renderer), not scheme, renderer)
            if not name and not web:
                continue
            found = LINK_END.search(text, end)
            assert found is not None
            end = found.start()
            if text[begin - 1:begin] == "'" and (quote := QUOTE_END.search(text, written.end(), end)):
                end = quote.start()
            rest += text[written.end():end]
            # Digits with a user's sign somewhere after them can be a password's.
            port = re.match(r":[0-9]{1,5}(?![\w-])", rest) if name and "@" not in rest else None
            mine = HELD_HOST.fullmatch(name) is not None and name[:14] in own
            shown = (lead + (name if mine else made(name)) if name else f"{scheme} (no host)") + (port.group(0) if port else "") + _behind(rest[port.end() if port else 0:], path, own)
        # A space where the next link is stuck to a handle, so the handle ends where a reader and lint see it end.
        out += [text[last:begin], shown, " " if shown[-1:].isalnum() and text[end:end + 1].isalnum() else ""]
        last = pos = end
    return "".join([*out, text[last:]])


# What stands before an @ and a host's or an address's handle: a mail address's name, a person's as often as not.
# A quote mark in front stays, and one inside a name, as in O'Brien, does not end it; what stands before a colon goes with it, since
# `name:password@` is written so, and so does each name of a chain, `a@b@`. It starts at the start of a run alone and takes the
# chain at once, so a long run is read once.
MAIL_RUN = r"[^\s@/\\<>()\[\]{},;\"`|=]"
MAIL_NAME = re.compile(rf"(?<!@)(?<!{MAIL_RUN})('?)(?:{MAIL_RUN}*@)+(?=[HA]-[0-9a-f]{{12}})")


def _whole_mail(text: str, renderer: str) -> str:
    """`text` with the name of each mail address whose host is a handle taken into that handle, from knight.report/11 on."""
    return text if renderer in NO_WITHHELD else MAIL_NAME.sub(r"\1", text)


def _address(text: str) -> bool:
    """True when `text` reads as an IP address or a range, as `ADDRESS_TEXT` finds one in prose."""
    for parse_as in (ipaddress.ip_address, lambda n: ipaddress.ip_network(n, strict=False)):
        try:
            parse_as(text)
            return True
        except ValueError:
            pass
    return False


def _version_shown(text: str) -> bool:
    """True when the sanitized tier prints a scout version as written: a short one to three part number, each part with
    no leading zero and at most four digits (VERSION_SHOWN). The parser admits any digits and dots up to 32 characters
    (parse.AGENT_VERSION_TEXT), so a longer version, one with a leading zero, a five-digit part or a single large number,
    shapes that can read as or pack into an address, is withheld instead. Used by `clean` and by `_kept_in`, so a withheld
    version is also kept out of lint's `kept` set."""
    return bool(VERSION_SHOWN.fullmatch(text))


def _written_plain(value: str) -> str:
    """An address `_first_address` found with each dot and colon of it written as one, so one address has one handle and
    lint compares it with the claims however it was written."""
    return re.sub(A_COLON, ":", re.sub(A_DOT, ".", value))


def _first_address(text: str, pos: int) -> tuple[int, int] | None:
    """Where the first address or range of `text` at or after `pos` stands. One whose mask is none, such as /99, is the
    address before it, and one more colon before or after an address that starts or ends in a colon is not a part of it."""
    while found := ANY_ADDRESS.search(text, pos):
        value, start = found.group(found.lastindex or 0), found.start(found.lastindex or 0)
        colon = re.match(A_COLON, value)
        for lead in (0, colon.end()) if colon else (0,):
            rest = value[lead:]
            for held in (rest, rest.partition("/")[0], re.sub(A_COLON + r"\Z", "", rest.partition("/")[0])):
                if _address(_written_plain(held)):
                    return start + lead, start + lead + len(held)
        pos = start + 1
    return None


def _old_addresses(text: str) -> list[tuple[int, int]]:
    """Where each address and range of `text` stands as a renderer of NO_KEYED_REASONS finds them, by ADDRESS_TEXT."""
    return [m.span() for m in ADDRESS_TEXT.finditer(text) if _address(m.group(0))]


def _host_reader(text: str, renderer: str) -> tuple[re.Pattern[str], str]:
    """The pattern `renderer` knows a dotted host name by, and `text` as it reads it, character for character: Latin letters up to
    knight.report/10, and any script after it. There a sign that makes a letter with the one beside it, as Hindi and Thai
    write, reads as a letter."""
    if renderer in NO_WITHHELD:
        return HOST_TEXT, text
    return HOST_ANY, text if text.isascii() else "".join("\u0430" if not c.isalnum() and _lettered(c) else c for c in text)


def _hosts(text: str, renderer: str) -> list[tuple[int, int]]:
    """Where each dotted host name of `text` stands. In a script that writes no spaces, as Thai does, the words before a name join its
    first label, which is then longer than a label may be: what HOST_TEXT finds there is taken as well, so no renderer finds less
    than the one before it."""
    pattern, read = _host_reader(text, renderer)
    found = [m.span() for m in pattern.finditer(read)]
    if pattern is HOST_ANY and not text.isascii():
        found += [span for span in (m.span() for m in HOST_TEXT.finditer(text)) if all(span[1] <= a or b <= span[0] for a, b in found)]
    return sorted(found)


def _is_host(text: str, renderer: str) -> bool:
    """True when all of `text` is one dotted host name."""
    pattern, read = _host_reader(text, renderer)
    return pattern.fullmatch(read) is not None


def _host_forms(text: str) -> list[str]:
    """The other ways the host name `text` is written: a label in another script as it goes over the wire (`xn--` and its
    Punycode), and one that stands so as people read it. The scope holds one form, and a target or the tester may write the
    other. Empty for a name in plain Latin letters."""
    wire, read = [], []
    for label in text.split("."):
        try:
            wire.append(label if label.isascii() else "xn--" + unicodedata.normalize("NFKC", label).lower().encode("punycode").decode("ascii"))
            plain = label[4:].encode("ascii").decode("punycode") if label.lower().startswith("xn--") else label
            # Punycode for plain Latin letters is no real label, and would teach the table a common word.
            read.append(label if plain.isascii() else plain)
        except (UnicodeError, ValueError):
            return []
    return [form for form in dict.fromkeys((".".join(wire), ".".join(read))) if form != text]


def _names(text: str, renderer: str = RENDERER) -> list[tuple[int, int, str]]:
    """Where each dotted host name and each address or range of `text` stands from knight.report/10 on, in order, with its
    kind; the numbers inside a host name are the name's, and an address that runs on into one is a single name with it.

    The text between two of them, or between two handles, is read again by itself until nothing is found, since that is how
    lint reads it once each is a handle: a target that writes 198.51.100.9::1 must not make a report Knight renders and
    then refuses."""
    out: list[tuple[int, int, str]] = []
    unread = _between([m.span() for m in _handle(renderer).finditer(text)], 0, len(text))
    while unread:
        low, high = unread.pop()
        part, pos = text[low:high], 0
        held = [(start, end, "host") for start, end in _hosts(part, renderer)]
        while (at := _first_address(part, pos)) is not None:
            held.append((*at, "address"))
            pos = at[1]
        whole: list[tuple[int, int, str]] = []
        for start, end, kind in sorted(held):
            if whole and start < whole[-1][1]:
                whole[-1] = (whole[-1][0], max(end, whole[-1][1]), "host")
            else:
                whole.append((start, end, kind))
        out += [(low + start, low + end, kind) for start, end, kind in whole]
        unread += _between([(low + start, low + end) for start, end, _kind in whole], low, high) if whole else []
    return sorted(out)


def _between(spans: list[tuple[int, int]], low: int, high: int) -> list[tuple[int, int]]:
    """The stretches from `low` to `high` that none of `spans`, in order, covers."""
    out = []
    for start, end in spans:
        out.append((low, start))
        low = end
    return [(a, b) for a, b in [*out, (low, high)] if b > a]


def _with_names(text: str, made: Callable[[str], str], renderer: str = RENDERER) -> str:
    """`text` with `made` of each host name, address and range `_names` finds in its place."""
    out, last = [], 0
    for start, end, kind in _names(text, renderer):
        out += [text[last:start], made(_written_plain(text[start:end]) if kind == "address" else text[start:end])]
        last = end
    return "".join([*out, text[last:]])


def _shapes(text: str, made: Callable[[str], str], path: Callable[[str], str], held: frozenset[str], renderer: str, *, own: Container[str]) -> str:
    """Free text with each address and dotted host name left after the token replacement turned into its handle by its
    shape, the way rule 6 finds them in prose; a value no chain entry holds, such as a name a target's page linked to. `path`
    makes the handle of what follows a host in a link that is not one of `held`, and `own` holds the handles this render made."""
    if renderer not in NO_KEYED_REASONS:
        # In turn until neither finds more: what is left beside a name taken out can read as an address of its own.
        while (now := _whole_mail(_one_handle(_with_names(_whole_links(text, made, path, held, renderer, own=own), made, renderer), made, renderer), renderer)) != text:
            text = now
        return text
    text = ADDRESS_TEXT.sub(lambda m: made(m.group(0)) if _address(m.group(0)) else m.group(0), text)
    return HOST_TEXT.sub(lambda m: made(m.group(0)), text)


def _shaped(text: str, renderer: str) -> bool:
    """True when `text`, a code span of the sanitized tier, holds an address or a dotted host name `_shapes` would turn into
    a handle. From knight.report/10 on it is read as it stands, by the function that wrote it, so a port `_unkept` takes
    out with its link leaves nothing that reads as an address to lint alone."""
    if renderer not in NO_KEYED_REASONS:
        return bool(_names(text, renderer))
    text = _unkept(text)
    return bool(_old_addresses(text)) or HOST_TEXT.search(text) is not None


# The wider question lint asks of the shareable copy, of the text as written and with the disguises of
# `_opened` taken off: four numbers from 0 to 255, in decimal, octal or 0x form and with zeros in front or not, joined by dots,
# whatever stands beside them, and whatever marks stand round each dot or the word dot in its place; or three such numbers and an
# x, a star or a mask. Spellings have no end, so docs/engineering/known-gaps.md names what it reads and `_show_words` has the tester read the rest.
_MARKS = r"(?:[^\w\s.,;:/=+-]|_){0,3}"
_DECIMAL = r"0*(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?![0-9])"
_NUMBER = rf"(?<![0-9])(?:0x[0-9a-f]{{1,2}}(?![0-9a-f])|0+[0-3]?[0-7]{{1,2}}(?![0-9])|{_DECIMAL})"
_JOINED = rf"(?:{_MARKS}\.{_MARKS}|\s{{0,2}}[\[({{<]\s{{0,2}}\.\s{{0,2}}[\])}}>]\s{{0,2}}|\s{{0,2}}[\[({{<]?\s{{0,2}}dot\s{{0,2}}[\])}}>]?\s{{0,2}})"
WIDE_IPV4 = re.compile(rf"{_NUMBER}(?:{_JOINED}{_NUMBER}){{3}}", re.I)
PART_IPV4 = re.compile(rf"(?<![0-9]\.){_NUMBER}(?:{_JOINED}{_NUMBER}){{2}}(?:[\[({{<]?\.[\])}}>]?(?:x{{1,3}}|\*)(?![\w*])|/(?:[89]|[12][0-9]|3[0-2])(?![0-9.]))", re.I)
# Four numbers with spaces beside the dots are a sentence's or a list's as often as a slip of the pen, so a count is let be.
SPACED_IPV4 = re.compile(rf"(?=((?<![0-9]){_DECIMAL}(?:\s{{0,3}}\.\s{{0,3}}{_DECIMAL}){{3}}))")
WIDE_COLON = re.compile(r"\s?[\[({<]\s?:\s?[\])}>]\s?|(?<=[0-9A-Fa-f:])\s{1,3}:|:\s{1,3}(?=[0-9A-Fa-f:])")
WIDE_GROUPS = re.compile(r"(?<![0-9A-Za-z.])[0-9A-Za-z.]*:[0-9A-Za-z.:]*")
ESCAPED_CHARACTER = re.compile(r"\\x([0-9A-Fa-f]{2})|\\u\{?([0-9A-Fa-f]{4})\}?|\\U(00[01][0-9A-Fa-f]{5})|%u([0-9A-Fa-f]{4})|=(2[Ee]|3[0-9Aa])|\\([0-7]{3})")
TAG = re.compile(r"</?[A-Za-z][^<>]{0,64}>")
# A handle with the port written after it; no port where the number could be an address's own group.
HANDLE_AND_PORT = re.compile(r"[HAPGEMR]-[0-9a-f]{12}(?::[0-9]{1,5}(?![0-9A-Za-z.])(?!::?[0-9A-Fa-f]))?")
# The same for a renderer of NO_ARTIFACTS, which wrote no R- handle (HANDLE_BEFORE_17).
HANDLE_AND_PORT_BEFORE_17 = re.compile(r"[HAPGEM]-[0-9a-f]{12}(?::[0-9]{1,5}(?![0-9A-Za-z.])(?!::?[0-9A-Fa-f]))?")
OTHER_MARKS = {0x3002: ".", 0xB7: ".", 0x2022: ".", 0x2219: ".", 0x22C5: ".", 0x30FB: ".", 0x2236: ":", 0x2D0: ":", 0xA789: ":"}


def _escaped_character(m: re.Match[str]) -> str:
    code = int(m.group(m.lastindex or 0), 8 if m.lastindex == 6 else 16)
    return chr(code) if code <= 0x10FFFF else m.group(0)


def _opened(text: str, tags: bool = True) -> str:
    """`text` with these disguises taken off, one inside another too: percent, HTML, backslash and quoted-printable escapes, a
    backslash before a mark, HTML tags (left in without `tags`), full width and other scripts' digits, the dots and colons of OTHER_MARKS, and characters
    that do not print."""
    for _ in range(8):
        plain = re.sub(r"\\([^\w\s])", r"\1", ESCAPED_CHARACTER.sub(_escaped_character, text))
        plain = html.unescape(urllib.parse.unquote(plain))
        plain = TAG.sub("", plain) if tags else plain
        plain = unicodedata.normalize("NFKC", plain).translate(OTHER_MARKS)
        plain = "".join(c if c.isascii() else str(unicodedata.decimal(c, c)) for c in plain if c.isascii() or unicodedata.category(c) != "Cf")
        if plain == text:
            break
        text = plain
    return text


def _counts(numbers: list[int]) -> bool:
    """True for numbers that count up by one, as the steps of a list do."""
    return all(b == a + 1 for a, b in itertools.pairwise(numbers))


def _wide_ipv6(run: str) -> bool:
    """True when `run`, words of letters and digits with colons between them, holds an IPv6 address: eight groups in a row,
    the first and the last maybe with a word stuck to them, or two colons with a group on either side. A run of 16 or more
    pairs of digits, maybe with one word before it such as SHA256, is a certificate's fingerprint or a hash, which
    `ipaddress` does not read either."""
    run = run.strip(".")
    # One colon at the end is the sentence's; two are the address's own.
    parts = (run if run.endswith("::") else run.removesuffix(":")).split(":")
    pairs = sum(re.fullmatch(r"[0-9A-Fa-f]{2}", p) is not None for p in parts)
    if pairs >= 16 and len(parts) - pairs <= 1:
        return False
    whole = [re.fullmatch(r"[0-9A-Fa-f]{1,4}", p) is not None for p in parts]
    # The group a word ends in stands before a colon, and the group it starts with after one: "ip2001" and "9ms".
    before = [m.group(0) if (m := re.search(r"[0-9A-Fa-f]{1,4}\Z", p)) else "" for p in parts]
    after = [m.group(0) if (m := re.match(r"[0-9A-Fa-f]{1,4}", p)) else "" for p in parts]
    count = 0
    for i in range(len(parts)):
        if count >= 7 and after[i]:
            return True
        count = count + 1 if whole[i] else 1 if before[i] else 0
    # Beside two colons a word's own letters are no group (std::array), so a stuck one counts only with a digit in it.
    return any(parts[i] == "" and (whole[i - 1] or whole[i + 1] or any(c.isdigit() for c in before[i - 1] + after[i + 1]))
               for i in range(1, len(parts) - 1))


def _look_alikes(renderer: str, lines: list[str]) -> dict[int, list[str]]:
    """The line numbers of the shareable copy that hold what could be an address by the wider question, each with what it
    found, for the person who signs; none for a renderer of NO_KEYED_REASONS, whose signed reports lint as they did. It
    reads every line, Knight's own words and the kept values too, since it asks what a reader sees and not who wrote it."""
    if renderer in NO_KEYED_REASONS:
        return {}
    out: dict[int, list[str]] = {}
    ported_handle = HANDLE_AND_PORT_BEFORE_17 if renderer in NO_ARTIFACTS else HANDLE_AND_PORT
    for i, (line, mark) in enumerate(zip(lines, _marks(lines), strict=True), start=1):
        # A word stands in the place of each handle, so the colons on either side of one never meet ("entry 14: H-...: the
        # crawl"). For the groups of an IPv6 address it stands for the port after the handle too, whose colon would meet what
        # follows it ("http://A-...:32008::"); four numbers are looked for with the port there, since it can be the first of them.
        read = line if mark == PROSE else _plain(line)
        written, ported = _handle(renderer).sub(" Z ", read), ported_handle.sub(" Z ", read)
        found: list[str] = []
        for text in dict.fromkeys((written, _opened(written))):
            found += [m.group(0) for p in (WIDE_IPV4, PART_IPV4) for m in p.finditer(text)]
            found += [f for m in SPACED_IPV4.finditer(text) if re.search(r"\s", f := m.group(1)) and not _counts([int(n) for n in re.findall("[0-9]+", f)])]
        for text in dict.fromkeys((ported, _opened(ported))):
            found += [m.group(0) for m in WIDE_GROUPS.finditer(WIDE_COLON.sub(":", text)) if _wide_ipv6(m.group(0))]
        if found:
            # Whole, however long: a yes covers what was shown.
            out[i] = list(dict.fromkeys(found))
    return out


# What holds digits and is no count, each taken whole before a number is looked for: a date or a time stamp, a version or an
# address, a number in base 16, a hash or an id in hexadecimal, a handle, a weakness and a CVE id, and a word with up to three
# digits in a row in it, such as x86 or sha256.
NO_COUNT = (r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9:.]+Z?)?(?![0-9])", r"[0-9]+(?:\.[0-9]+){2,}", r"0x[0-9A-Fa-f]+", r"%[0-9A-Fa-f]{2}",
            r"\b(?=[0-9]*[a-f])[0-9a-f]{8,}(?![0-9A-Za-z])", r"\b[A-Z]-[0-9a-f]{12,24}(?![0-9A-Za-z])", r"(?i:\b(?:kb-)?cwe-[0-9]+|\bcve-[0-9]+-[0-9]+)",
            r"(?![0-9A-Za-z_]*[0-9]{4})[A-Za-z_][0-9A-Za-z_]*")
# One of those, or a number: whole or decimal, wherever it stands, beside a stroke, a hyphen or its unit too.
NUMBER_SAID = re.compile("(?:" + "|".join(NO_COUNT) + r")|(?P<number>[0-9]{1,3}(?:,[0-9]{3})+(?![0-9])|[0-9]+(?:\.[0-9]+)?)")


def _band(number: str) -> str:
    """The band of tens a number of a binary falls in, as the sanitized tier prints it: 4312 as "1,000 to 9,999"; 0 stays 0.
    An exact count of functions, strings or bytes fits hardly any other file, so whoever holds the client's file could
    match it as they could its hash. The band is wide on purpose: a report prints several, and
    together narrow ones would tell the file again."""
    whole = str(int(number.partition(".")[0].replace(",", "")))
    if whole == "0":
        return "0" if "." not in number else "less than 1"
    return f"{10 ** (len(whole) - 1):,} to {10 ** len(whole) - 1:,}"


def _banded(text: str) -> str:
    """Text about a binary with each number that stands in it (NUMBER_SAID) as its band."""
    return NUMBER_SAID.sub(lambda m: m.group(0) if m["number"] is None else _band(m["number"]), text)


def _cleaned(parts: tuple[Part, ...], clean: Callable[[Part], Part], tool_handle: Callable[[str], str]) -> tuple[Part, ...]:
    """The parts of one line as the sanitized tier prints them (`sanitize`, which hands its own two rules over): `clean` for one
    part by itself, `tool_handle` for an MCP tool's name, and here what depends on the parts beside it."""
    # An MCP tool's name is the server's text, and an odd name's hash an unkeyed stand-in for it: each is shown by
    # the tool's handle (`tool_handle`), and the full tier's words before an odd name's hash become "tool ". An
    # obtained value's SHA-256 is dropped with the words around it and the length after it (`_obtained`).
    out: list[Part] = []
    length_next = False
    about = any(isinstance(p, Value) and p.kind == ARTIFACT_KIND for p in parts)
    for p in parts:
        if length_next:
            if not (isinstance(p, str) and OBTAINED_LENGTH.fullmatch(p)):
                raise ReportError(OBTAINED_UNSHAPED)
            length_next = False
        elif isinstance(p, Value) and p.kind == OBTAINED_KIND:
            if not out or out[-1] != OBTAINED_OPEN:
                raise ReportError(OBTAINED_UNSHAPED)
            out.pop()
            length_next = True
        elif isinstance(p, Value) and p.kind in (TOOL_KIND, ODD_TOOL_KIND) and p.text:
            if p.kind == ODD_TOOL_KIND and out and out[-1] == ODD_TOOL_WORDS:
                out[-1] = "tool "
            out.append(Value(tool_handle(p.text), "path"))
        else:
            done = clean(p)
            # A reason on a line that names a binary can quote its size or a count of what it holds. After the
            # scrubber, so that a learned value with a number in it is found whole first.
            if about and isinstance(p, Value) and p.kind == "text" and isinstance(done, Value):
                done = Value(_banded(done.text), done.kind)
            out.append(done)
    if length_next:
        raise ReportError(OBTAINED_UNSHAPED)
    return tuple(out)


def sanitize(model: Model, engagement: str, handles: _Handles | None = None) -> Model:
    """The sanitized tier's model: the same sections, lines and claims as `model`, so claim ids line up across tiers.

    Hosts, addresses and the scope's targets become `H-` and `A-` handles, paths and parameter names `P-` handles, and
    URLs are rebuilt from them; each handle is 12 hexadecimal characters of loot.handle under the engagement's key, with
    the kinds host, address and path. Each finding id becomes its keyed id (`keyed_id`). An MCP tool's name (`TOOL_KIND`)
    and an odd name's hash (`ODD_TOOL_KIND`) become the tool's handle (`tool_handle`). Free text passes the exact token replacement of `_scrubber`. A line or section
    the full tier holds alone keeps its claim and loses its words, so the excerpts, attacks, reproduce block, image
    digests, scope entries, resolved addresses, OSINT names and section 10 are not in the model this returns.
    """
    if model.sanitized:
        raise ReportError("the model is already sanitized")
    if engagement != model.engagement:
        raise ReportError(f"the model is for engagement {model.engagement!r}, not {engagement!r}")
    handles = handles or _Handles(engagement)
    built = _token_table(model, handles)
    scrub = _scrubber(model, handles, built)
    # From knight.report/8 on a home folder's shape in Knight's own words prints as fixed words.
    homeless = _home_words if model.renderer not in NO_PLACES else (lambda text: text)
    titles = {title: (how, value) for title, how, value in model.titles}
    public = {p.text: handles.of("path", p.text) for p in model.hidden if p.kind == PUBLIC_HASH_KIND and p.text}
    kept_hashes = _kept_hashes(model)

    def keyed(text: str) -> str:
        # Each SHA-256 in free text that no line prints as its own, as its keyed handle (HASH_RUN); the renderers before
        # knight.report/10 printed it bare, so a report one of them wrote renders the same bytes again.
        if model.renderer in NO_KEYED_REASONS:
            return text
        return HASH_RUN.sub(lambda m: m.group(0) if m.group(0) in kept_hashes else handles.of("path", m.group(0)), text)

    held = _held_hosts(built[0])

    def hidden(text: str, places: Callable[[str], str] | None = None) -> str:
        def shapes(said: str) -> str:
            return _shapes(said, handles.host, lambda behind: handles.of("path", behind), held, model.renderer, own=handles.own)

        said = keyed(shapes(scrub(text)))
        said = places(said) if places is not None else said
        # Once more as it will print, since lint reads it so: a line end prints as \x0d, and its backslash after "http:/" makes
        # a link of what was none. What a target writes must not make a report Knight renders and then refuses.
        return said if model.renderer in NO_KEYED_REASONS else shapes(terminal(said))

    def tool_handle(text: str) -> str:
        # One rule for a tool's name or an odd name's hash wherever it prints, its line, its title and free text alike:
        # a finding id's shape takes its keyed id, as the scrubber gives one in free text; else the token table's handle,
        # which is the target host's or address's handle when the name is one of those, since those pairs come first,
        # and otherwise the tool's own `P-` handle (`_tool_pairs`).
        if ANY_FINDING_ID.fullmatch(text):
            return handles.finding(text)
        return built[0].get(_folding(model.renderer)(text)) or handles.of("path", text)

    def clean(part: Part) -> Part:
        if isinstance(part, Value) and part.kind == "hash" and part.text in public:
            # A SHA-256 of guessable public text prints as its keyed handle.
            return Value(public[part.text], "path")
        if isinstance(part, Value) and part.kind == USER_AGENT_KIND:
            # A disguise's user agent as fixed words of its device, browser and platform, returned as
            # plain text, not a Value, so no version of it reaches the tier, where lint reads four dotted numbers as an
            # address. The full tier prints the text.
            return user_agent_words(part.text)
        if isinstance(part, Value) and part.kind == ACTOR_KIND:
            return part.text if part.text in SHIPPED_ACTORS else ACTOR_WITHHELD
        if isinstance(part, Value) and part.kind == VERSION_KIND and part.text:
            # A platform's version prints as written, like a name, but only when it is a short one to three part number
            # (_version_shown): the parser admits digits and dots up to 32 characters, and the shapes it also admits read
            # as or pack into an address, which a kept name's span is not searched for (_leaks), so they would print
            # whole. Every other version is withheld as the fixed words VERSION_WITHHELD, returned as plain text (not a
            # Value) so it is no code span rule 7 searches; the full tier keeps every version.
            return part if _version_shown(part.text) else VERSION_WITHHELD
        if not isinstance(part, Value) or part.kind in KEPT_KINDS or not part.text:
            return part
        if part.kind == AI_ENDPOINT_KIND:
            # Before the finding id and Knight's own text checks, so an id of any shape prints as its handle.
            return Value(handles.of("ai_endpoint", part.text), AI_ENDPOINT_KIND)
        if part.kind == MCP_SERVER_KIND:
            return Value(handles.of("mcp_server", part.text), MCP_SERVER_KIND)
        if part.kind == COUNT_KIND:
            # As plain text, not a Value: the words are Knight's, and rule 7 searches a code span.
            number, _space, one = part.text.partition(" ")
            return f"{_band(number)} {one}{'s' if number == '1' else ''}"
        if part.kind == ARTIFACT_KIND:
            # Before Knight's own text check too, which would print it as a hash of Knight's.
            return Value(handles.of("artifact", part.text), ARTIFACT_KIND)
        if part.kind == TITLE:
            # Knight's own ai or mcp title rebuilt from its template with the name's replacement in the name's place;
            # any other, the catalog's name, the rule id or the fixed line (option (ii)), scrubbed as any text is, so a
            # word of it that is also a learned value, such as a parameter named web, still becomes its handle.
            how, value = titles.get(part.text, ("fixed", ANY_TITLE_WITHHELD))
            if how == "mcp":
                return Value(findings.mcp_title(tool_handle(value)), part.kind)
            if how == "ai":
                # The probe as a G- handle of its own kind: every name parse.garak_probe_known takes the
                # same way, so no probe reads as a host and none prints as written (the canary's probe rule).
                return Value(findings.ai_title(handles.of("garak_probe", value)), part.kind)
            if how == "fixed":
                return Value(value, part.kind)
            if how == "obtained":
                # The title ends in its label (findings.PYRIT_OBTAINED_TITLE); Knight's words before it print as written.
                label = clean(Value(value, OBTAIN_LABEL_KIND))
                return Value(part.text[: -len(value)] + (label.text if isinstance(label, Value) else str(label)), part.kind)
            return Value(hidden(value), part.kind)
        if _own_before_13(part.text, model.renderer):
            return Value(handles.finding(part.text) if FINDING_ID.fullmatch(part.text) else keyed(part.text), part.kind)
        if part.kind in ("host", "address"):
            return Value(handles.host(part.text), part.kind)
        if part.kind in ("path", "param", UNCATALOGUED_KIND):
            return Value(handles.of("path", part.text), part.kind)
        if part.kind == "url":
            return Value(handles.url(part.text), part.kind)
        if FINDING_ID.fullmatch(part.text):
            return Value(handles.finding(part.text), part.kind)
        if OWN_SHA256.fullmatch(part.text):
            return Value(keyed(part.text), part.kind)
        if part.kind in (REASON, LOGIN, MODEL_KIND):
            made = _shareable(part)
            # A model may be named like a host the engagement holds.
            return Value(hidden(made.text), made.kind) if isinstance(made, Value) else made
        return Value(hidden(part.text, homeless if part.kind == "text" else None), part.kind)

    sections = []
    for sec in model.sections:
        lines = []
        for line in sec.lines:
            if line.full_only or sec.full_only:
                lines.append(Line(line.style, (), line.claim, True))
            elif line.style == "prose":
                lines.append(Line(line.style, (scrub(str(line.parts[0])),), line.claim))
            else:
                lines.append(Line(line.style, _cleaned(line.parts, clean, tool_handle), line.claim, sanitized_only=line.sanitized_only))
        sections.append(Section(sec.number, sec.title, tuple(lines), sec.full_only))
    return Model(model.engagement, model.head, model.head_time, model.scope_sha256, model.notes_sha256, tuple(sections), sanitized=True,
                 catalog_sha256=model.catalog_sha256, criteria_sha256=model.criteria_sha256, renderer=model.renderer,
                 hash_handles=tuple(public.items()), catalog_bytes_sha256=model.catalog_bytes_sha256, typed=frozenset())


# --- rendering --------------------------------------------------------------------


# What a line prints in place of a value that holds a canary marker's shape, before that value's SHA-256.
MARKED_VALUE = "a value withheld for its shape, SHA-256 "


def _withheld(part: Value) -> str:
    return markdown_text(MARKED_VALUE) + markdown_code(hashlib.sha256(part.text.encode("utf-8", "surrogatepass")).hexdigest())


# What the renderer writes, from knight.report/19 on, in place of a value of a kind lint rule 15 refuses, before the kind's
# name. No hash stands beside it: a module's path or a resource's name can be guessed, and its hash with it.
LEAK_WITHHELD = "a value withheld, since it holds "


def _leak_withheld(kinds: list[str]) -> str:
    return markdown_text(LEAK_WITHHELD + " and ".join(kinds))


def _without_leaks(held: tuple[Part, ...], shown: list[str]) -> list[str]:
    """`shown`, the printed parts of one line, with each value of a leak kind (`_leak_kinds`) written as LEAK_WITHHELD and
    its kinds; then, if the line still reads as holding one across its parts, every value of the line written so."""
    found = [_leak_kinds(s) if isinstance(p, Value) else [] for p, s in zip(held, shown, strict=True)]
    shown = [_leak_withheld(kinds) if kinds else s for kinds, s in zip(found, shown, strict=True)]
    if across := _leak_kinds("".join(shown)):
        shown = [_leak_withheld(across) if isinstance(p, Value) else s for p, s in zip(held, shown, strict=True)]
    return shown


def _inline(parts: Iterable[Part], leaks: bool = False) -> str:
    """The parts of one line as Markdown: Knight's words escaped, each value a code span. It is the one place a value
    is printed, in both tiers, and no line it makes holds a canary marker as lint's rule 10 reads one (`_holds_marker`),
    unless Knight's own words spell it. A scope, a record or a target can hold a value of the marker's shape, a tool's
    name or a scanner's excerpt among them; rule 3 holds the line to the render and the tester cannot reword it, so
    printed as it is that value would keep the report from ever linting. It prints as its SHA-256 after MARKED_VALUE,
    the way an odd tool name does: first each value that holds a marker alone, then, if the line still reads as
    holding one across its parts, every value of the line.

    With `leaks`, which `render` gives from knight.report/19 on, no line it makes holds a value of a leak kind as rule 15
    reads one either, for the same reason and with the same exception (`_without_leaks`)."""
    held = tuple(parts)
    shown = [markdown_code(p.text) if isinstance(p, Value) else markdown_text(p) for p in held]
    if _holds_marker("".join(shown)):
        shown = [_withheld(p) if isinstance(p, Value) and _holds_marker(s) else s for p, s in zip(held, shown, strict=True)]
        if _holds_marker("".join(shown)):
            shown = [_withheld(p) if isinstance(p, Value) else s for p, s in zip(held, shown, strict=True)]
    return "".join(_without_leaks(held, shown) if leaks else shown)


def _prose_block(text: str) -> list[str]:
    body = [terminal(line) for line in text.strip("\n").split("\n")]
    longest = max((len(m) for line in body for m in re.findall("`+", line)), default=0)
    fence = "`" * max(3, longest + 1)
    return [f"{fence}tester-prose", *body, fence]


def _index_cells(claim: Claim, handled: dict[str, str] | None = None) -> list[str]:
    seqs = markdown_text(", ".join(str(s) for s, _h in claim.entries)) if claim.entries else markdown_text("none")
    hashes = markdown_text(", ").join(markdown_cell(h) for _s, h in claim.entries) if claim.entries else markdown_text("none")
    shown = [(handled or {}).get(h, h) for h in claim.sha256]
    shas = markdown_text(", ").join(markdown_cell(h) for h in shown) if shown else markdown_text("none")
    return [markdown_cell(claim.kind), seqs, hashes, shas]


def claim_ids(model: Model) -> dict[Claim, str]:
    """Claim ids c1, c2, ... in the order the model's lines first cite each claim, every line of both tiers counted, so a
    claim has one id in the full tier and the sanitized one; the sanitized tier skips the ids only full lines cite."""
    ids: dict[Claim, str] = {}
    for sec in model.sections:
        for line in sec.lines:
            if line.style == "fact" and line.claim is not None:
                ids.setdefault(line.claim, f"c{len(ids) + 1}")
    return ids


SANITIZED_NOTE = ("In this tier hosts and addresses are H- and A- handles, and paths and parameter names are P- handles, each made under "
                  "this engagement's key and not reversible without it. A session value shows only its kind. Evidence excerpts, attacks, "
                  "reproduce steps, image digests, scope entries, resolved addresses, OSINT names and the machine-only appendix are left out.")
# What the note says from knight.report/14 on of the names it does not hide.
IDS_NOTE = " The engagement's id and the run ids are printed as they were typed, so an id that names a client names it here."
# What the sanitized tier's note adds when a line of it names an AI endpoint by its handle (AI_ENDPOINT_KIND); a tier
# with no such line says nothing of it, so the note of every other report is the bytes it was.
AI_ENDPOINT_NOTE = " A section 7 or section 9 line names an AI endpoint by an E- handle of its scope id, made under the same key."
# What the note adds when a line names an MCP server by its handle (MCP_SERVER_KIND); a tier with none says nothing of it.
MCP_SERVER_NOTE = " A line that names an MCP server names it by an M- handle of its scope id, made under the same key."
# What the note adds when a line names a binary of the signed scope by its R- handle; a tier with none says nothing of it.
ARTIFACT_NOTE = " A line that names an artifact, a binary Knight read, names it by an R- handle of its SHA-256, made under the same key."
# What the note adds when a garak finding's title names its probe by a G- handle; a tier with none says nothing of it.
GARAK_PROBE_NOTE = " A garak finding's title names its probe by a G- handle of the probe's name, made under the same key."
# The title the sanitized tier writes for a garak finding: findings.AI_TITLE with the probe's G- handle in its place.
GARAK_TITLE_SHOWN = re.compile(re.escape(findings.AI_TITLE).replace(re.escape("{probe}"), r"G-[0-9a-f]{12}"))


def _names_garak_probe(model: Model) -> bool:
    """True when a title of `model` names a garak probe by its G- handle (GARAK_TITLE_SHOWN)."""
    return any(isinstance(p, Value) and p.kind == TITLE and GARAK_TITLE_SHOWN.fullmatch(p.text)
               for sec in model.sections for line in sec.lines for p in line.parts)


def _names_kind(model: Model, kind: str) -> bool:
    """True when a line of `model` holds a value of `kind`, or, from knight.report/11 on, a handle of it: a refusal's reason holds one."""
    parts = [p for sec in model.sections for line in sec.lines for p in line.parts]
    if any(isinstance(p, Value) and p.kind == kind for p in parts):
        return True
    held = re.compile(HANDLE_PREFIX[kind] + "[0-9a-f]{12}")
    # A renderer of NO_ARTIFACTS wrote no R- handle (`_handle`), so a word of that shape is a target's there.
    written = model.renderer not in NO_WITHHELD and not (kind == ARTIFACT_KIND and model.renderer in NO_ARTIFACTS)
    return written and any(held.search(p.text if isinstance(p, Value) else p) for p in parts)


def render(model: Model, tier: str) -> bytes:
    """The report as Markdown bytes: the full tier from a model `build` made, the sanitized tier from one `sanitize` made."""
    if tier not in TIERS:
        raise ReportError(f"tier must be one of {list(TIERS)}")
    if (tier == "sanitized") != model.sanitized:
        raise ReportError("the sanitized tier renders only from a model report.sanitize made, and the full tier only from one it did not")
    leaks = model.renderer not in NO_LATER_LANES
    ids = claim_ids(model)
    cited: set[Claim] = set()
    out = [
        "# " + markdown_text("Findings report for engagement ") + markdown_code(model.engagement),
        "",
        markdown_text(f"Tier: {tier}. Renderer: ") + markdown_code(model.renderer) + markdown_text("."),
        "",
        *([markdown_text(SANITIZED_NOTE + ("" if model.renderer in NO_COUNTS else IDS_NOTE) + (AI_ENDPOINT_NOTE if _names_kind(model, AI_ENDPOINT_KIND) else "")
                         + (MCP_SERVER_NOTE if _names_kind(model, MCP_SERVER_KIND) else "")
                         + (ARTIFACT_NOTE if _names_kind(model, ARTIFACT_KIND) else "")
                         + (GARAK_PROBE_NOTE if _names_garak_probe(model) else "")), ""] if tier == "sanitized" else []),
        markdown_text(f"As of audit chain entry {model.head['seq']}, hash ") + markdown_code(model.head["hash"])
        + markdown_text(". That entry was written ") + markdown_code(model.head_time) + markdown_text("."),
        "",
        markdown_text("The head has no outside anchor and this report is self attested: Knight built it from its own audit chain and "
                      "records, and someone who can rewrite that chain on this machine can change what the report says."),
        "",
        markdown_text("Notes file SHA-256 ") + markdown_code(model.notes_sha256) + markdown_text(", scope SHA-256 ") + markdown_code(model.scope_sha256) + markdown_text("."),
    ]
    for sec in model.sections:
        if sec.full_only and tier != "full":
            continue
        out += ["", "## " + markdown_text(f"{sec.number}. {sec.title}")]
        prev = ""
        for line in sec.lines:
            if line.full_only and tier != "full" or line.sanitized_only and tier == "full":
                continue
            if line.style == "fact":
                if line.claim is None:
                    raise ReportError("a fact line has no claim")
                cid = ids[line.claim]
                cited.add(line.claim)
                if prev != "fact":
                    out.append("")
                out.append("- " + _inline(line.parts, leaks) + f" <!--claim:{cid}-->")
            elif line.style == "prose":
                out += ["", *_prose_block(str(line.parts[0]))]
            elif line.style == "heading":
                out += ["", "### " + _inline(line.parts, leaks)]
            else:
                out += ["", _inline(line.parts, leaks)]
            prev = line.style
    out += ["", "## " + markdown_text("Evidence index"), "",
            markdown_text("Each claim, the audit chain entries it rests on with their hashes, and the record, evidence or scope SHA-256 it names."), "",
            "| " + " | ".join(markdown_text(h) for h in ("Claim", "Kind", "Chain entries", "Entry hashes", "SHA-256")) + " |",
            "|---|---|---|---|---|"]
    for claim, cid in ids.items():
        if claim in cited:
            out.append("| " + " | ".join([cid, *_index_cells(claim, dict(model.hash_handles))]) + " |")
    return ("\n".join(out) + "\n").encode("utf-8")


# --- writing ----------------------------------------------------------------------


def _owner_only(folder: Path, what: str) -> None:
    """Refuse a folder other users can write: one of them could swap the report or its signature file under it."""
    if paths.shared(folder):
        raise ReportError(f"{what} {folder} is one other users can write (mode {folder.stat().st_mode & 0o777:o}); "
                          "give a folder only you can write")


def name_for(model: Model, tier: str, raw: bytes) -> str:
    return f"at{model.head['seq']}-{tier}-{hashlib.sha256(raw).hexdigest()[:12]}.md"


def write(model: Model, tier: str, raw: bytes, out: Path | None = None) -> tuple[Path, dict[str, Any]]:
    """Keep `raw` under the engagement's reports folder, copy it to `out` when given, then append `report_rendered`."""
    if tier not in TIERS or (tier == "sanitized") != model.sanitized:
        raise ReportError(f"a {tier} report is written only from the model that tier renders from")
    name = name_for(model, tier, raw)
    kept = records.write_report(model.engagement, name, raw)
    if out is not None:
        try:
            paths.private_dir(Path(out))
            _owner_only(Path(out), "the output folder")
            paths.replace_private(Path(out) / name, raw)
        except OSError as exc:
            raise ReportError(f"cannot write the copy into {out}: {exc}") from exc
    entry = audit.append(model.engagement, RENDERED, {
        "tier": tier,
        "at": {"seq": model.head["seq"], "hash": model.head["hash"]},
        "sha256": hashlib.sha256(raw).hexdigest(),
        "renderer": model.renderer,
        "notes_sha256": model.notes_sha256,
        "scope_sha256": model.scope_sha256,
        "by_design_sha256": by_design(model.renderer)[1],
        "catalog_sha256": model.catalog_sha256,
        "criteria_sha256": model.criteria_sha256,
        # Only from knight.report/9 on, so an older renderer's entry keeps its keys.
        **({"catalog_bytes_sha256": model.catalog_bytes_sha256} if model.catalog_bytes_sha256 is not None else {}),
    })
    return kept, entry


# --- the linter -------------------------------------------------------------------


# What the render read from the tree besides the chain, each with the problem lint names when the tree it lints under
# holds another: the risk classes from the tool catalog, the verifier's criteria table, and from knight.report/9 on the
# catalog's bytes, whose data_change marks section 9's starts before the change log rest on.
TREE_INPUTS = (("catalog_sha256", "the report was rendered with another tool catalog than this tree holds: the risk classes it read differ"),
               ("criteria_sha256", "the report was rendered with another criteria table of the verifier than this tree holds"),
               ("catalog_bytes_sha256", "the tool catalog changed since this report was rendered: render it again"))
# The renderer versions this version of Knight can render again, so it can lint a report any of them wrote.
RENDERERS = (*UNREAD_ANSWERS, RENDERER)
PROSE_OPEN = re.compile(r"(`{3,})tester-prose")
CLAIM_MARK = re.compile(r" <!--claim:(c[0-9]+)-->$")
INDEX_HEADING = "## " + markdown_text("Evidence index")
INDEX_ROW = re.compile(r"\| (c[0-9]+) \| ")
# The handles the sanitized tier writes, and a loot handle cut to its kind, which it keeps.
HANDLE = re.compile(r"[HAPGEMR]-[0-9a-f]{12}")
KIND_ONLY = re.compile(r"\{loot:[a-z_]+\}")
# The handles a renderer of NO_ARTIFACTS wrote: none is the R- handle of an artifact, so a word of that shape is a target's
# own words there, as it was when that renderer was the newest (`_handle`).
HANDLE_BEFORE_17 = re.compile(r"[HAPGEM]-[0-9a-f]{12}")


def _handle(renderer: str) -> re.Pattern[str]:
    """The handles `renderer` writes: HANDLE, or HANDLE_BEFORE_17 for a renderer of NO_ARTIFACTS, which wrote no R- handle,
    so that a report one of them wrote renders and lints as it did."""
    return HANDLE_BEFORE_17 if renderer in NO_ARTIFACTS else HANDLE


# The two forms sanitize writes in place of a value and `_unkept` takes out that lint looks for: a finding id and a handle.
# The third, a loot kind, is not among them: loot.scrub writes one into a path or parameter that held a secret, and lint
# cannot tell a target's from that. sanitize replaces both.
MADE = re.compile("|".join(p.pattern for p in (ANY_FINDING_ID, HANDLE)))
# A link whose host is not an H- or A- handle.
REAL_LINK = re.compile(r"https?://(?![HA]-[0-9a-f]{12}(?![A-Za-z0-9]))", re.I)
# What tester prose can name: a URL, an IPv4 or IPv6 address or range, a dotted host name, and a path. A dotted name
# reads as a host whatever its last label, so prose names a file or a product with a dot in it only when a claim does.
URL_TEXT = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s<>\"'`]+")
ADDRESS_TEXT = re.compile(r"(?<![\w.:])(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:/[0-9]{1,2})?|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:/[0-9]{1,3})?)(?![\w.:])")
# ADDRESS_TEXT refuses a match beside a full stop or a colon, so it misses an address that ends a sentence or has a port. It
# stays as it is for the renderers of NO_KEYED_REASONS, whose signed reports must read the same; from knight.report/10 on
# `_names` reads ANY_ADDRESS, whatever stands beside the address. An IPv4 address is one wherever it is not a piece of a
# longer dotted number (10.2.3.4.5) or of a word. An IPv6 address may follow a label and its colon ("server:"), and is not a
# piece of a longer run of groups, such as a certificate's fingerprint. A word stuck to either is left whole, never cut in
# two: lint refuses it by the wider question (`_look_alikes`).
# A dot or a colon counts as well when it is written the way a link holds it (%2E, %3A) or in brackets, as people write an
# address nobody should click (198[.]51[.]100[.]9), and what a link writes before an address (%2F) is no part of a word.
A_DOT, A_COLON = r"(?:\.|[\[({](?:\.|dot)[\])}]|%(?:25)?2[Ee])", r"(?::|[\[({]:[\])}]|%(?:25)?3[Aa])"
# Neither starts in the middle of a run, after a dot of its own however written, so a long run is read once.
_AFTER_ESCAPE = r"(?<=%[0-9A-Fa-f][0-9A-Fa-f])(?<!%2[Ee])"
_NOT_IN_A_RUN = r"(?<!\.[\])}])(?<!dot[\])}])"
IPV4_TEXT = (rf"(?:{_AFTER_ESCAPE}|(?<![0-9A-Za-z])(?<![0-9A-Za-z_]\.){_NOT_IN_A_RUN})([0-9]{{1,3}}(?:{A_DOT}[0-9]{{1,3}}){{3}}"
             rf"(?:/[0-9]{{1,2}}(?![0-9A-Za-z]|:[0-9A-Fa-f:]))?)(?![0-9A-Za-z])(?!{A_DOT}[0-9])")
# Eight groups are a whole address, so one more number after them is its port.
IPV6_TEXT = (rf"(?:{_AFTER_ESCAPE}(?<!%3[Aa])|(?<![0-9A-Za-z:])(?<![0-9A-Za-z]\.){_NOT_IN_A_RUN}(?<!:[\])}}])(?!(?<=%)3[Aa]))(?:(?=[A-Za-z]{{0,31}}[G-Zg-z])[A-Za-z]{{1,32}}{A_COLON}|{A_COLON}(?!{A_COLON}))?"
             rf"((?:[0-9A-Fa-f]{{1,4}}{A_COLON}){{7}}[0-9A-Fa-f]{{1,4}}(?={A_COLON}[0-9]{{1,5}}(?![0-9A-Za-z])(?!{A_COLON}[0-9A-Fa-f]))"
             rf"|(?:[0-9A-Fa-f]{{0,4}}{A_COLON}){{2,7}}(?:[0-9]{{1,3}}(?:{A_DOT}[0-9]{{1,3}}){{3}}(?![0-9A-Za-z])(?!{A_DOT}[0-9])"
             rf"|(?:[0-9A-Fa-f]{{1,4}}|)(?![0-9A-Za-z])(?!{A_COLON}[0-9A-Fa-f]{{1,4}}(?![0-9A-Za-z]))(?!{A_COLON}{A_COLON}))"
             rf"(?:/[0-9]{{1,3}}(?![0-9A-Za-z]|:[0-9A-Fa-f:]))?)")
ANY_ADDRESS = re.compile(f"{IPV6_TEXT}|{IPV4_TEXT}")
# A host name in prose, never the last segment of a path such as /styles.css: no letter, dot, dash or slash before it.
HOST_TEXT = re.compile(r"(?<![\w./-])(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?(?![\w-])")
# The same from knight.report/11 on, with its labels in any script, as `почта.рф` is written and as `xn--80a1acny.xn--p1ai` goes over the
# wire, and behind one dot of its own, as a cookie writes its domain, `.example.com`. A last label that ends in a digit,
# such as `srv.lan1`, is still none: it reads as a version as often.
HOST_ANY = re.compile(r"(?<![\w/-])(?<![\w./-]\.)(?:\w(?:[\w-]{0,61}\w)?\.)+(?:[xX][nN]--[A-Za-z0-9-]{0,58}[A-Za-z0-9]|[^\W\d_]{2,63})\.?(?![\w-])")
PATH_TEXT = re.compile(r"(?<![\w/.:%-])/[A-Za-z0-9._~%!$&'()*+,;=:@/-]*[A-Za-z0-9_~%$&*+=@-]")
HEADER = {
    "engagement": re.compile(r"# Findings report for engagement (.+)"),
    "tier": re.compile(r"Tier: ([a-z]+)\. Renderer: (.+)\."),
    "at": re.compile(r"As of audit chain entry ([0-9]+), hash ([0-9a-f]{64})\. That entry was written .*\."),
    "hashes": re.compile(r"Notes file SHA-256 ([0-9a-f]{64}), scope SHA-256 ([0-9a-f]{64})\."),
}
BODY, FENCE, PROSE = 0, 1, 2


def _split(line: str) -> tuple[list[str], str]:
    """The code spans of one rendered line, and the line as a reader sees it: spans opened and escapes read."""
    spans: list[str] = []
    plain: list[str] = []
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            plain.append(line[i + 1])
            i += 2
            continue
        if ch == "`":
            run_of = len(line) - len(line[i:].lstrip("`"))
            ticks = line[i:run_of]
            close = re.compile(rf"(?<!`){ticks}(?!`)").search(line, run_of)
            if close is None:
                plain.append(ticks)
                i = run_of
                continue
            body = line[run_of:close.start()]
            if len(body) >= 2 and body[0] == body[-1] == " " and not body.isspace():
                body = body[1:-1]
            spans.append(body)
            plain.append(body)
            i = close.end()
            continue
        plain.append(ch)
        i += 1
    return spans, "".join(plain)


def _marks(lines: list[str]) -> list[int]:
    """For each line, BODY, FENCE for a tester-prose block's opening or closing fence, or PROSE for a line inside one."""
    out = [BODY] * len(lines)
    fence: str | None = None
    for i, line in enumerate(lines):
        if fence is None:
            m = PROSE_OPEN.fullmatch(line)
            if m:
                fence = m.group(1)
                out[i] = FENCE
        elif line == fence:
            out[i] = FENCE
            fence = None
        else:
            out[i] = PROSE
    return out


def _outside_prose(lines: list[str]) -> list[tuple[int, str]]:
    """The lines outside tester-prose blocks with their line numbers, each block standing as one line in its place."""
    out: list[tuple[int, str]] = []
    for i, (line, mark) in enumerate(zip(lines, _marks(lines), strict=True)):
        if mark == BODY:
            out.append((i + 1, line))
        elif mark == FENCE and PROSE_OPEN.fullmatch(line):
            out.append((i + 1, "\x00tester-prose"))
    return out


def _header(lines: list[str]) -> dict[str, Any]:
    """What the lines before the first section say: engagement, tier, renderer, head, and the notes and scope hashes."""
    got: dict[str, Any] = {}
    for line in lines:
        if line.startswith("## "):
            break
        plain = _split(line)[1]
        for key, pattern in HEADER.items():
            m = pattern.fullmatch(plain)
            if m and key not in got:
                got[key] = m.groups()
    return got


def _name(text: str) -> str:
    """A host as lint compares it: an address or a range in its canonical form, a name in lower case with no final dot."""
    name = text.strip().rstrip(".").lower()
    for parse_as in (ipaddress.ip_address, lambda n: ipaddress.ip_network(n, strict=False)):
        try:
            return str(parse_as(name))
        except ValueError:
            pass
    return name


def _claimed(model: Model) -> tuple[set[str], set[str]]:
    """The hosts and addresses, and the paths and parameter names, that some fact line of the model holds."""
    names: set[str] = set()
    routes: set[str] = set()
    for sec in model.sections:
        for line in sec.lines:
            for p in line.parts if line.style == "fact" else ():
                if not isinstance(p, Value) or not p.text:
                    continue
                if p.kind in ("host", "address"):
                    names.add(_name(p.text))
                elif p.kind in ("path", "param"):
                    routes.add(p.text)
                elif p.kind == "url":
                    u = _split_url(p.text)
                    if u is None:
                        routes.add(p.text)
                    elif u.scheme and u.netloc:
                        names.add(_name(u.hostname or ""))
                        routes.add(u.path)
                    else:
                        name, slash, rest = p.text.partition("/")
                        names.add(_name(name))
                        routes.add((slash + rest).partition("?")[0])
    return names, routes


def _named_in_prose(text: str, renderer: str) -> list[tuple[str, str]]:
    """Each (kind, value) a line of tester prose names, as `renderer` finds an address: URLs first, then addresses, host
    names and paths in what is left."""
    out: list[tuple[str, str]] = []
    for m in URL_TEXT.finditer(text):
        out.append(("URL", m.group(0).rstrip(".,;:!?)]}")))
    rest = URL_TEXT.sub(" ", text)
    if renderer not in NO_KEYED_REASONS:
        out += sorted(((kind, _written_plain(rest[start:end]) if kind == "address" else rest[start:end]) for start, end, kind in _names(rest, renderer)),
                      key=lambda found: found[0] != "address")
        return out + [("path", m.group(0)) for m in PATH_TEXT.finditer(_with_names(rest, lambda _name: " ", renderer))]
    out += [("address", rest[start:end]) for start, end in _old_addresses(rest)]
    rest = ADDRESS_TEXT.sub(" ", rest)
    out += [("host", m.group(0)) for m in HOST_TEXT.finditer(rest)]
    out += [("path", m.group(0)) for m in PATH_TEXT.finditer(HOST_TEXT.sub(" ", rest))]
    return out


def _handle_path(path: str) -> bool:
    return all(HANDLE.fullmatch(part) for part in path.split("/") if part)


def _prose_problem(kind: str, value: str, sanitized: bool, names: set[str], routes: set[str]) -> bool:
    """True when prose naming `value` adds a fact about a target: in the full tier a value no claim holds, in the
    sanitized tier anything that is not a handle."""
    if kind == "URL":
        u = _split_url(value)
        if u is None:
            return True
        host, path = u.hostname or "", u.path
        if sanitized:
            return not re.fullmatch(r"[ha]-[0-9a-f]{12}", host) or not _handle_path(path)
        return _name(host) not in names or (path not in ("", "/") and path not in routes)
    if kind == "path":
        return not _handle_path(value) if sanitized else value not in routes
    return sanitized or _name(value) not in names


def _section_4_problems(engagement: str, tier: str, seq: int, stands: list[dict[str, Any]], listed: list[str]) -> list[str]:
    """Rule 5's own problems: each finding section 4 lists (`listed`) that is not one of `stands`, the findings verified at entry `seq` that no rejection
    that counts names (_signed_lists)."""
    verified_ids = {keyed_id(engagement, f["id"]) if tier == "sanitized" else f["id"] for f in stands}
    return [f"section 4 holds finding {fid}, which is not verified at audit chain entry {seq}" for fid in listed if fid not in verified_ids]


def _older_notices(engagement: str, tier: str, found: list[dict[str, Any]], older: list[str]) -> list[str]:
    """OLDER_RULE for each finding of `older` (findings.collect), OLDER_SILENCE for a blind one, by its keyed id in the sanitized tier."""
    return [(OLDER_SILENCE if "callback" in f["reproduce"] else OLDER_RULE).format(fid=keyed_id(engagement, f["id"]) if tier == "sanitized" else f["id"], state=f["status"], seq=f["verification"]["chain_seq"])
            for f in found if f["id"] in older]


def lint(path: Path, engagement: str, *, pub: Path, scope: Path, notes: Path, signed: bool = False, read_only: bool = False,
         history: list[int] | None = None, notices: list[str] | None = None, raw: bytes | None = None, unborne: dict[int, str] | None = None) -> list[str]:
    """The problems that keep the report at `path`, or the bytes `raw` read from it, from linting; none when every rule holds. `notices`, when given, gets
    what is no problem, for the caller to print: BODY_UNCHECKED (rule 12 in the full tier) and OLDER_RULE.

    With `read_only`, the scope is verified as knightd verifies it (scope.verify's read_only), so the lint writes
    nothing: `knight bundle export` lints the report it carries and appends no chain entry.

    Raises ReportError when the file, the chain or the notes file cannot be read, and scope.ScopeError when the scope's
    signature does not verify with `pub`.

    `history`, when given, gets the audit chain sequence number of each signed entry rules 5 and 8 counted as classical
    history (before the chain's history true signer_pair entry, checked with the Ed25519 half alone), so the caller
    can say the count on a line of its own (`history_line`).
    """
    try:
        raw = Path(path).read_bytes() if raw is None else raw
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ReportError(f"report {path} cannot be read: {exc}") from exc
    try:
        chain = records.chain(engagement)
    except records.RecordError as exc:
        raise ReportError(str(exc)) from exc
    loaded = load_notes(notes)
    verified = verify_scope(Path(scope), Path(pub), read_only=read_only)
    lines = text.split("\n")
    problems: list[str] = []
    # Rule 10 reads the file alone, so it is checked first and every return below carries what it found.
    problems += _marked(lines)

    # Rule 1: the header names the engagement, tier, renderer and head, and a report_rendered entry names this file.
    head = _header(lines)
    for key, what in (("engagement", "an engagement"), ("tier", "a tier and a renderer"), ("at", "the audit chain entry it is pinned at"),
                      ("hashes", "the notes file's and the scope's SHA-256")):
        if key not in head:
            problems.append(f"the header does not name {what}")
    if "engagement" in head and _split(lines[0])[0] != [engagement]:
        problems.append(f"the header names another engagement than {engagement}")
    sha = hashlib.sha256(raw).hexdigest()
    named = [e for e in chain if e.get("kind") == RENDERED and isinstance(e.get("data"), dict) and e["data"].get("sha256") == sha]
    said: dict[str, Any] = {}
    if "tier" in head:
        said.update(tier=head["tier"][0], renderer=head["tier"][1])
    if "at" in head:
        said["at"] = {"seq": int(head["at"][0]), "hash": head["at"][1]}
    if "hashes" in head:
        said.update(notes_sha256=head["hashes"][0], scope_sha256=head["hashes"][1])
    if not named:
        problems.append(f"no {RENDERED} entry in the audit chain names this file's SHA-256 {sha}")
        recorded = said
    else:
        recorded = named[0]["data"]
        for key in ("tier", "renderer", "at", "notes_sha256", "scope_sha256"):
            if key in said and said[key] != recorded.get(key):
                problems.append(f"the header's {key} is not the one the {RENDERED} entry at audit chain entry {named[0]['seq']} records")
        if recorded.get("by_design_sha256") != by_design(str(recorded.get("renderer")))[1]:
            problems.append("the report was rendered with another table of what Knight does not test by design than this version holds")
    tier, renderer, at = recorded.get("tier"), recorded.get("renderer"), recorded.get("at")
    if tier not in TIERS:
        problems.append(f"the report names no tier this version renders ({', '.join(TIERS)})")
    if renderer not in RENDERERS:
        problems.append(f"the report was rendered by {renderer!r}, which this version of Knight does not render ({', '.join(RENDERERS)})")
    if not isinstance(at, dict) or type(at.get("seq")) is not int:
        problems.append("the report names no audit chain entry it is pinned at")
    if problems and (tier not in TIERS or renderer not in RENDERERS or not isinstance(at, dict) or type(at.get("seq")) is not int):
        return problems
    assert isinstance(at, dict) and isinstance(tier, str) and isinstance(renderer, str)

    # Rule 2: the chain verified as it was read; the head the report is pinned at is in it with its hash.
    seq = at["seq"]
    by_seq = {e["seq"]: e for e in chain}
    if seq not in by_seq:
        return [*problems, f"the report is pinned at audit chain entry {seq}, which the chain does not hold"]
    if by_seq[seq]["hash"] != at.get("hash"):
        return [*problems, f"the report is pinned at audit chain entry {seq} with a hash the chain does not hold there"]
    entries = [e for e in chain if e["seq"] <= seq]
    # The file's bytes were fixed when its report_rendered entry was written: a call up to that entry may be one the
    # tester read before writing the notes, pinned head or not, and no call after it can be in the file.
    written = [e for e in chain if e["seq"] <= named[0]["seq"]] if named else chain

    # Rule 3: rendered again from the chain at the head with the recorded tier, renderer and notes, every line outside the
    # tester's prose is the same.
    scope_sha = decision.scope_sha256(verified)
    for key, given, name in (("scope_sha256", scope_sha, "scope"), ("notes_sha256", loaded.sha256, "notes file")):
        if recorded.get(key) != given:
            problems.append(f"the {name} given is not the one the report was rendered with: its SHA-256 differs")
    model: Model | None = None
    handles = _Handles(engagement)  # the handles this render made, which rule 7 lets stand in a link (`_whole_links`)
    try:
        model = build(engagement, verified, seq, loaded, renderer, public_key=Path(pub), again=True)
        again = render(sanitize(model, engagement, handles) if tier == "sanitized" else model, tier)
    except (ReportError, findings.FindingError, VerifyError) as exc:
        problems.append(f"the report cannot be rendered again at audit chain entry {seq}: {exc}")
        model = None
    same_tree = True
    for key, wrong in TREE_INPUTS:
        if model is not None and recorded.get(key) != getattr(model, key):
            problems.append(wrong)
            same_tree = False
    if model is not None and same_tree and recorded.get("notes_sha256") == loaded.sha256 and recorded.get("scope_sha256") == scope_sha:
        ours, theirs = _outside_prose(lines), _outside_prose(again.decode("utf-8").split("\n"))
        for (n, line), (_m, want) in zip(ours, theirs, strict=False):
            if line != want:
                problems.append(f"line {n} differs from the report rendered again at audit chain entry {seq}")
                break
        else:
            if len(ours) != len(theirs):
                problems.append(f"the report holds {len(ours)} lines outside the tester's prose, and rendered again at audit chain entry {seq} it holds {len(theirs)}")

    marks = _marks(lines)
    index_at = next((i for i, line in enumerate(lines) if line == INDEX_HEADING and marks[i] == BODY), None)
    first = next((i for i, line in enumerate(lines) if line.startswith("## ") and marks[i] == BODY), len(lines))
    body_end = index_at if index_at is not None else len(lines)
    problems += _claims(engagement, lines, marks, first, body_end, index_at, by_seq, seq, scope_sha)
    problems += _rules_11_and_12(model, engagement, renderer, tier, lines, marks, first, body_end, verified, entries, notices)

    # Rule 9: each finding from CI's stand-in the report rendered again holds, in section 4 or section 6, keeps the line
    # saying it is test evidence only. Rule 3 names the first line that differs; this names what is missing, whatever else moved.
    if model is not None:
        stand_in = markdown_text(STAND_IN)
        held_lines = sum(1 for i, line in enumerate(lines) if line == stand_in and marks[i] == BODY)
        if held_lines < again.decode("utf-8").split("\n").count(stand_in):
            problems.append("a finding from a test stand-in is in the report without the line that says it is test evidence only")
    # Rule 10, its second half: no line the tester wrote, and no line the chain does not render, holds copied agent text; and rule 14.
    rendered, unscrubbed = _copied_inputs(model, None if model is None else again, lines, marks, tier)
    problems += _copied(engagement, written, lines, marks, rendered, loaded, unscrubbed, verified) + _named_repositories(tier, engagement, written, lines, marks, loaded, unscrubbed, notices)
    problems += _rule_15(renderer, lines) + _rule_13(model, engagement, renderer, lines, marks, rendered, loaded, unscrubbed, verified, entries, notices)

    # Rule 8, with --signed: a report_signed entry names this file, its signature verifies and it signed what section 4 holds.
    if signed:
        held = _section_ids(lines, marks, first, body_end, 4)
        if tier == "full":
            held = [keyed_id(engagement, fid) for fid in held]
        not_tested = _not_tested_sha256(lines) if tier == "sanitized" else None
        if tier == "full" and model is not None:
            try:
                not_tested = _not_tested_sha256(render(sanitize(model, engagement), "sanitized").decode("utf-8").split("\n"))
            except ReportError as exc:
                problems.append(f"the sanitized tier cannot be rendered again at audit chain entry {seq}: {exc}")
        problems += _signatures(engagement, chain, tier, sha, recorded, held, Path(pub), verified, not_tested, history=history)
    if model is None:
        # A rejection that does not verify makes the model refuse (findings.collect_complete), so rule 5 still names
        # each such entry in its own words.
        return [*problems, *_rejections(entries, Path(pub), verified, history=history, unborne=unborne, placed=_pair_place(chain, public_pair(Path(pub)), engagement))]

    # Rule 5: section 4 holds only findings verified at the head that no rejection names.
    older: list[str] = []
    try:
        found = findings.collect_complete(engagement, seq, ai=renderer not in NO_AI, races=renderer not in NO_RACES, public_key=Path(pub), verified_scope=verified, resettle=renderer not in DROP_STANDS, older=older, without=left_out(renderer))
    except (findings.FindingError, records.RecordError) as exc:
        return [*problems, f"the findings at audit chain entry {seq} cannot be read: {exc}"]
    # The entries end at the pinned head, which may stand before the chain's signer_pair entry, so the place is the whole
    # chain's.
    problems += _rejections(entries, Path(pub), verified, history=history, unborne=unborne, newer=findings.newer_kind(found), placed=_pair_place(chain, public_pair(Path(pub)), engagement))
    counted = findings.set_aside(chain, Path(pub), verified, findings.newer_kind(found))
    problems += _section_4_problems(engagement, tier, seq, _signed_lists(found, entries, counted)[0], _section_ids(lines, marks, first, body_end, 4))
    if notices is not None:
        notices += _older_notices(engagement, tier, found, older)

    # Rule 6: the tester's prose names no host, address, URL or path no claim holds, and in the sanitized tier none at all.
    sanitized = tier == "sanitized"
    names, routes = _claimed(model)
    for i in range(first, body_end):
        if marks[i] != PROSE:
            continue
        kinds = [kind for kind, value in _named_in_prose(lines[i], renderer) if _prose_problem(kind, value, sanitized, names, routes)]
        for kind in dict.fromkeys(kinds):
            a = "an" if kind[0] in "aeiouAEIOU" else "a"
            problems.append(f"line {i + 1}: tester prose names {a} {kind}, and the sanitized tier names none" if sanitized
                            else f"line {i + 1}: tester prose names {a} {kind} that no claim holds")
    if sanitized:
        problems += _leaks(model, engagement, lines, marks, first, body_end, {f["id"] for f in found}, handles.own) + _unanswered(engagement, chain, sha, renderer, lines, Path(pub), verified, notices)
    return problems


def _claims(engagement: str, lines: list[str], marks: list[int], first: int, body_end: int, index_at: int | None,
            by_seq: dict[int, dict[str, Any]], seq: int, scope_sha: str) -> list[str]:
    """Rule 4: every fact line carries a claim marker in the evidence index, every indexed entry is in the chain at the
    head with its hash, every SHA-256 a claim names is one its entries hold, and every record, OSINT record and
    evidence file its entries name still hashes to what the chain holds. A Joust verdict entry holds the SHA-256 of the
    file its pull read, and a claim of the verdict kind must resolve as `_joust_resolves` says. The pull's file is not
    read again here: the claim is checked against the chain entry and no further."""
    problems: list[str] = []
    cited: dict[str, int] = {}
    for i in range(first, body_end):
        if marks[i] != BODY or not lines[i].startswith("- "):
            continue
        m = CLAIM_MARK.search(lines[i])
        if m is None:
            problems.append(f"line {i + 1}: a fact line with no claim marker")
        else:
            cited.setdefault(m.group(1), i + 1)
    if index_at is None:
        return [*problems, "the report has no evidence index"]
    rows: dict[str, list[str]] = {}
    for line in lines[index_at + 1:]:
        m = INDEX_ROW.match(line)
        if not m:
            continue
        cells = line[2:-2].split(" | ") if line.endswith(" |") else []
        if len(cells) != 5:
            problems.append(f"the evidence index row for claim {m.group(1)} does not hold five cells")
        elif m.group(1) in rows:
            problems.append(f"the evidence index lists claim {m.group(1)} twice")
        else:
            rows[m.group(1)] = cells
    for cid, n in cited.items():
        if cid not in rows:
            problems.append(f"line {n}: claim {cid} is not in the evidence index")
    rehashed: dict[int, str | None] = {}
    osint: list[str | int] = []
    for cid, cells in rows.items():
        spans = _split(cells[1])[0]
        if len(spans) != 1:
            problems.append(f"claim {cid} names no kind")
        elif spans[0] not in CLAIM_KINDS:
            problems.append(f"claim {cid} names kind {spans[0]!r}, which is not a claim kind")
        seqs = [int(s) for s in re.findall(r"[0-9]+", _split(cells[2])[1])]
        hashes = records.SHA256.findall(cells[3])
        if len(seqs) != len(hashes):
            problems.append(f"claim {cid} names {len(seqs)} audit entries and {len(hashes)} entry hashes")
        held: set[str] = {scope_sha} if spans == ["scope"] else set()
        named: dict[int, dict[str, Any]] = {}
        for s, h in zip(seqs, hashes, strict=False):
            entry = by_seq.get(s)
            if entry is None or s > seq:
                problems.append(f"claim {cid} names audit entry {s}, which is not in the chain at entry {seq}")
                continue
            if entry["hash"] != h:
                problems.append(f"claim {cid} names audit entry {s} with a hash the chain does not hold there")
                continue
            data: dict[str, Any] = entry["data"] if isinstance(entry.get("data"), dict) else {}
            held |= {v for v in (data.get("record_sha256"), data.get("evidence_sha256"), _pull_sha(entry)) if isinstance(v, str)}
            named[s] = entry
            if s not in rehashed:
                rehashed[s] = _rehash(engagement, entry, seq, osint)
                if rehashed[s] is not None:
                    problems.append(f"audit entry {s}, which claim {cid} rests on: {rehashed[s]}")
        shas = records.SHA256.findall(cells[4])
        for sha in shas:
            if sha not in held:
                problems.append(f"claim {cid} names SHA-256 {sha}, which no entry it rests on holds")
        if spans == [joust.VERDICT]:
            problems += _joust_resolves(cid, named, shas, seq)
        elif spans == [joust.PULL]:
            problems += _pulls_resolve(cid, named, shas, seq)
        elif spans == [VERDICT_CLAIM]:
            problems += _verdict_resolves(cid, named, seq)
        elif spans == [CALLBACK_CLAIM]:
            problems += _callback_resolves(cid, named, seq)
        elif spans == [TAKEN_CLAIM] and (len(named) != 1 or any(entry.get("kind") != TAKEN_CLAIM for entry in named.values())):
            problems.append(f"claim {cid} is a claim on a file taken out of a package, and rests on something else than the one entry that took it in")
    return problems


# The entry kinds a claim of VERDICT_CLAIM rests on as the verdict it names: a verify verdict or a retest.
VERDICT_ENTRY_KINDS = (*findings.VERDICTS, *findings.RETESTS)


def _verdict_resolves(cid: str, named: dict[int, dict[str, Any]], seq: int) -> list[str]:
    """What keeps a claim of VERDICT_CLAIM from resolving: it must name at least one verdict or retest entry in the chain
    at the head `seq`, and every other entry it names must be a call entry, the call whose record its line read."""
    if not any(entry.get("kind") in VERDICT_ENTRY_KINDS for entry in named.values()):
        return [f"claim {cid} is a finding verdict claim, and names no verdict or retest entry in the chain at entry {seq}"]
    return [f"claim {cid} is a finding verdict claim, and rests on audit entry {s}, which is neither a verdict, a retest nor a call"
            for s, entry in sorted(named.items()) if entry.get("kind") not in (*VERDICT_ENTRY_KINDS, "call")]


def _callback_resolves(cid: str, named: dict[int, dict[str, Any]], seq: int) -> list[str]:
    """What keeps a claim of CALLBACK_CLAIM from resolving: it must name at least one read of Knight's callback listener in
    the chain at the head `seq`, and nothing else."""
    if not named:
        return [f"claim {cid} is a callback read claim, and names no read of Knight's callback listener in the chain at entry {seq}"]
    return [f"claim {cid} is a callback read claim, and rests on audit entry {s}, which is no read of Knight's callback listener"
            for s, entry in sorted(named.items()) if entry.get("kind") != CALLBACK_CLAIM]


def _pull_sha(entry: dict[str, Any]) -> str | None:
    """The SHA-256 of the file a Joust pull entry read, or a Joust verdict entry's pull read; None for any other entry,
    and for a verdict that names none."""
    data = entry.get("data")
    if entry.get("kind") == joust.PULL and isinstance(data, dict):
        sha = data.get("file_sha256")
        return sha if isinstance(sha, str) else None
    pull = data.get("pull") if entry.get("kind") == joust.VERDICT and isinstance(data, dict) else None
    sha = pull.get("file_sha256") if isinstance(pull, dict) else None
    return sha if isinstance(sha, str) else None


def _pulls_resolve(cid: str, named: dict[int, dict[str, Any]], shas: list[str], seq: int) -> list[str]:
    """What keeps a claim of the pull kind from resolving: it must name at least one pull entry in the chain at the head
    `seq`, and for each one the SHA-256 of the file it read."""
    pulls = {s: entry for s, entry in named.items() if entry.get("kind") == joust.PULL}
    if not pulls:
        return [f"claim {cid} is a Joust pull claim, and names no Joust pull entry in the chain at entry {seq}"]
    return [f"claim {cid} rests on the Joust pull at audit entry {s} and does not name the SHA-256 of the file it read"
            for s, entry in pulls.items() if _pull_sha(entry) not in shas]


def _joust_resolves(cid: str, named: dict[int, dict[str, Any]], shas: list[str], seq: int) -> list[str]:
    """What keeps a claim of the verdict kind from resolving. `named` holds the entries the claim names that are in the
    chain at the head `seq` with the hashes it gives, and `shas` the SHA-256 values it names. The claim must name at
    least one verdict entry, and for each one it names, the call entry that verdict judged, which must be a call, and
    the SHA-256 of the file its pull read."""
    verdicts = {s: entry for s, entry in named.items() if entry.get("kind") == joust.VERDICT}
    if not verdicts:
        return [f"claim {cid} is a Joust claim, and names no Joust verdict entry in the chain at entry {seq}"]
    problems: list[str] = []
    for s, entry in verdicts.items():
        data: dict[str, Any] = entry["data"] if isinstance(entry.get("data"), dict) else {}
        judged = data.get("call_entry")
        if type(judged) is not int or named.get(judged, {}).get("kind") != "call":
            problems.append(f"claim {cid} rests on the Joust verdict at audit entry {s} and names no call entry as the one it judged")
        if _pull_sha(entry) not in shas:
            problems.append(f"claim {cid} rests on the Joust verdict at audit entry {s} and does not name the SHA-256 of the file its pull read")
    return problems


def _rehash(engagement: str, entry: dict[str, Any], seq: int, osint: list[str | int]) -> str | None:
    """Read the record, OSINT record or evidence file one chain entry names through records.py and hash it again, with
    each member a framed record lists; what is wrong, or None. `osint` keeps the OSINT records read at the head, or the reason they cannot be, for the next call."""
    data: dict[str, Any] = entry["data"] if isinstance(entry.get("data"), dict) else {}
    name = data.get("record") if isinstance(data.get("record"), str) else f"of audit entry {entry['seq']}"
    try:
        reader = records.open(engagement)
        if entry.get("kind") == records.OSINT_FACTS:
            if not osint:
                try:
                    osint += [r["seq"] for r in reader.vouched_osint(seq)] or [-1]
                except records.RecordError as exc:
                    osint.append(str(exc))
            if isinstance(osint[0], str):
                return osint[0]
            return None if entry["seq"] in osint else f"the OSINT facts record it names is not one the chain vouches for at entry {seq}"
        if entry.get("kind") == "call" and data.get("record") is not None:
            body = reader.read_record(data)
            if body.get("evidence_sha256") is not None:
                reader.evidence_digest(body, str(name))
            # A framed record's evidence_sha256 is its first member's, so every member it lists is hashed again too.
            members = body.get("members", [])
            if not isinstance(members, list):
                return f"record {name} has a members value that is not a list"
            for i, member in enumerate(members, start=1):
                digest = member.get("sha256") if isinstance(member, dict) else None
                reader.evidence_digest({"evidence_sha256": digest}, f"{name} (member {i})")
        elif data.get("evidence_sha256") is not None:
            reader.evidence_digest(data, str(name))
        egress = data.get("egress")
        if isinstance(egress, dict) and isinstance(egress.get("log_sha256"), str):
            # The proxy's sealed exchange log is re-read and its plaintext hash checked too, so report lint fails when
            # the log is lost or altered, not only when a finding's evidence is.
            reader.evidence_digest({"evidence_sha256": egress["log_sha256"]}, f"{name} (egress exchange log)")
        relay = data.get("relay")
        if isinstance(relay, dict) and isinstance(relay.get("capture_sha256"), str):
            # A browser map's relay capture, what its pages sent, is re-read the same way.
            reader.evidence_digest({"evidence_sha256": relay["capture_sha256"]}, f"{name} (relay capture)")
    except records.RecordError as exc:
        return str(exc)
    return None


def _written_as_made(model: Model, engagement: str, parts: list[Value]) -> set[str]:
    """What the learned values among `parts` hold in a form sanitize writes itself (MADE) and it did not make for this
    report. `_unkept` takes every such form out of a span before the tokens are searched, so lint looks for these alone.
    What sanitize made is read from its handles, each made under the engagement's key, and never from its text, so a
    name it left standing is still found; a name chosen to equal one it made is no name of the full tier to find."""
    written = {m.group(0) for p in parts if p.kind in LEARNED for m in MADE.finditer(p.text)}
    if written:
        handles = _Handles(engagement)
        with contextlib.suppress(ReportError):  # lint has said by now why it cannot render this tier
            sanitize(model, engagement, handles)
        written -= set(handles.made.values())
    return written


def _leaks(model: Model, engagement: str, lines: list[str], marks: list[int], first: int, body_end: int, raw_ids: set[str], own: Container[str]) -> list[str]:
    """Rule 7, sanitized tier only: no line holds a loot handle, a raw finding id or a link to a host that is not a
    handle, and no value a target wrote and no tester prose holds a host, address, path or parameter name of the full
    model, an MCP tool name of the full model, or excerpt text. It searches only what sanitize replaces: a value of a
    kind sanitize keeps (`KEPT_KINDS`) and the scheme and port of a URL it rebuilt are not searched. A kept value that
    is a tool's name too is one of Knight's own names, such as a tool a server named mcp-scan. `own` holds the handles
    the render made, the only ones a link may hold where the sanitizer makes one (`_whole_links`)."""
    problems: list[str] = []
    try:
        table, tokens = _token_table(model, _Handles(engagement), tools=False)
    except TableTooLarge as exc:
        problems.append(str(exc))
        table, tokens = {}, None
    holds = _held_hosts(table)
    named = [_bounded(t) for t in sorted(_tool_names(model), key=lambda t: (-len(t), t)) if _names_something(t, model.renderer)]
    tools = re.compile("|".join(named), re.I) if named else None
    # The SHA-256 of each tool name and each odd name's hash: an unkeyed stand-in for a name, so this check reads every span whole.
    digests = sorted({_tool_sha256(n) for n in _tool_names(model)} | {p.text for p in model.hidden if p.kind in (ODD_TOOL_KIND, PUBLIC_HASH_KIND) and p.text})
    hashed = re.compile("(?<![0-9a-fA-F])(?:" + "|".join(map(re.escape, digests)) + ")(?![0-9a-fA-F])", re.I) if digests else None
    begins = _hash_starts(model)
    kept = _kept(model)
    # The excerpts and attacks of every finding, in every state: the same list the token table learns them from.
    shown = [p for sec in model.sections for line in sec.lines for p in line.parts if isinstance(p, Value)]
    written = set() if model.renderer in BEFORE_13 else _written_as_made(model, engagement, [*shown, *model.hidden])
    excerpts = list(dict.fromkeys(terminal(p.text) for p in [*shown, *model.hidden] if p.kind == "excerpt" and _names_something(p.text, model.renderer)))
    for i, line in enumerate(lines):
        if loot.HANDLE_TEXT.search(KIND_ONLY.sub(" ", line)):
            problems.append(f"line {i + 1}: the sanitized tier holds a loot handle")
        linked = REAL_LINK.search(line) is not None
        if linked:
            problems.append(f"line {i + 1}: the sanitized tier links to a host that is not a handle")
        if any(m.group(0) in raw_ids or m.group(0) in written for m in ANY_FINDING_ID.finditer(line)):
            problems.append(f"line {i + 1}: the sanitized tier holds a finding id that is not keyed")
        if not first <= i < body_end or marks[i] == FENCE:
            continue
        held = [line] if marks[i] == PROSE else _split(line)[0]
        if (tokens is not None and any(t not in kept and not _own_before_13(t, model.renderer) and tokens.search(_unkept(_untitled(t))) for t in held)
                or written and any(m.group(0) in written for t in held for m in MADE.finditer(t))):
            problems.append(f"line {i + 1}: the sanitized tier holds a host, address, path or parameter name the full tier holds")
        if tools is not None and any(t not in kept and not _own_before_13(t, model.renderer) and tools.search(_unkept(_untitled(t))) for t in held):
            problems.append(f"line {i + 1}: the sanitized tier holds an MCP tool's name the full tier holds")
        if hashed is not None and any(hashed.search(t) for t in held):
            problems.append(f"line {i + 1}: the sanitized tier holds the SHA-256 of an MCP tool's name or of guessable public text the full tier holds")
        if any(t not in kept and begins(m.group(0)) is not None for t in held for m in HASH_START.finditer(t)):
            problems.append(f"line {i + 1}: the sanitized tier holds the start of the SHA-256 of an artifact the full tier holds")
        if marks[i] != PROSE and any(t not in kept and not _own_before_13(t, model.renderer) and _shaped(t, model.renderer) for t in held):
            problems.append(f"line {i + 1}: the sanitized tier holds an address or host name that is not a handle")
        # Any other scheme, and none: what the sanitizer would still replace.
        if model.renderer not in NO_KEYED_REASONS and not linked and any(t not in kept and not _own_before_13(t, model.renderer) and _whole_links(t, lambda _name: "H-" + "0" * 12, lambda _said: "P-" + "0" * 12, holds, model.renderer, own=own) != t for t in held):
            problems.append(f"line {i + 1}: the sanitized tier holds a link with a host that is not a handle, or with words behind one the engagement never held")
        if model.renderer not in NO_KEYED_REASONS and any(t not in kept and not _own_before_13(t, model.renderer) and _part_before(t, model.renderer) is not None for t in held):
            problems.append(f"line {i + 1}: the sanitized tier shows a part of a host name in front of its handle")
        if any(t not in kept and not _own_before_13(t, model.renderer) and _whole_mail(t, model.renderer) != t for t in held):
            problems.append(f"line {i + 1}: the sanitized tier shows the name of a mail address in front of its host's handle")
        if any(_holds_excerpt(t, x) for x in excerpts for t in held):
            problems.append(f"line {i + 1}: the sanitized tier holds text from a scanner's evidence excerpt or attack")
    return problems


def _kept(model: Model) -> set[str]:
    """The values of the full model the sanitized tier shows as they are, because sanitize never replaces their kind."""
    return _kept_in(model.sections, KEPT_KINDS)


def _kept_hashes(model: Model) -> set[str]:
    """The SHA-256 values the sanitized tier prints as they are, on a line of their own kind: Knight's and the operator's
    hashes, less each of guessable public text, which it prints as a handle (`_public_hashes`)."""
    return {t for t in _kept(model) if OWN_SHA256.fullmatch(t)} - {p.text for p in model.hidden if p.kind == PUBLIC_HASH_KIND}


def _kept_in(sections: Iterable[Section], kinds: tuple[str, ...] = (*KEPT_KINDS, MODEL_KIND)) -> set[str]:
    # A model's name is no value a record teaches (_record_values), and lint searches it all the same (`_kept`), as the
    # sanitizer replaces what it holds of the engagement's.
    # A version the sanitized tier withholds (not _version_shown) is not kept, so if its withholding were ever lost rule 7
    # would still search its span: the one predicate `clean` uses decides what is in `kept` too. A withheld version is
    # learned as a parameter in `_finding_values`, so it is scrubbed wherever free text quotes it.
    return {_bare_model(p.text) if p.kind == MODEL_KIND else p.text for sec in sections if not sec.full_only for line in sec.lines if not line.full_only
            for p in line.parts if isinstance(p, Value) and p.kind in kinds
            and (p.kind != VERSION_KIND or _version_shown(p.text))}


# The fixed words of the title Knight writes for an mcp finding, around the tool's place: sanitize prints them as written,
# with the tool's handle in that place, so rule 7's tool check leaves them out of what it searches (`_untitled`).
MCP_TITLE_WORDS = tuple(findings.MCP_TITLE.split("{tool}"))


def _untitled(text: str) -> str:
    """`text` with one copy of each of Knight's fixed title lines (`FIXED_TITLES`) and of each fixed word group of
    Knight's mcp title taken out, so a tool named like one of their words, such as "tool", "name" or "finding", is not
    found in Knight's own words. A name holds no space, so a name put in the tool's place is still found."""
    for line in FIXED_TITLES:
        text = text.replace(line, " ", 1)
    for words in MCP_TITLE_WORDS:
        if words.strip():
            text = text.replace(words, " ", 1)
    return text


def _unkept(text: str) -> str:
    """A code span of the sanitized tier with what sanitize made or kept taken out: finding ids, loot kinds, handles, and
    the scheme and port of a URL it rebuilt. What is left is what sanitize searched and replaced."""
    text = KEPT_URL.sub(lambda m: m.group(1), text)
    return HANDLE.sub(" ", KIND_ONLY.sub(" ", ANY_FINDING_ID.sub(" ", text)))


# An excerpt shorter than this, such as a word ZAP kept from a comment, counts in rule 7 only as a whole code span, and
# the token table never replaces it in free text: as a piece of text it would turn up inside hashes, handles and
# Knight's own words.
MIN_EXCERPT = 8


def _holds_excerpt(text: str, excerpt: str) -> bool:
    """True when `text` holds `excerpt` whole: a short excerpt only as all of it, a longer one where it does not run on
    into a letter or digit on either side (`_bounded`)."""
    if len(excerpt) < MIN_EXCERPT:
        return text == excerpt
    return re.search(_bounded(excerpt), text) is not None


# A canary marker holds no backslash, backtick or space, and those are all `_split` takes out of a line. So a line that
# holds no marker once every one of them is taken out holds none as `_split` reads it, and rule 10 reads it no further:
# `_split` costs more the more code spans a line holds, and an evidence index row holds one for each entry of its claim.
NOT_IN_A_MARKER = re.compile(r"[\\` ]")


def _holds_marker(line: str) -> bool:
    """True when `line`, a line of a report as it is written, holds a canary marker of the lab's shape: read with its
    escapes read and its code spans opened (`_split`), so a marker in a code span or behind Knight's escapes is found
    as one in plain prose is. Lint's rule 10 and the renderer (`_inline`) read a line by this one rule."""
    return CANARY_MARKER.search(NOT_IN_A_MARKER.sub("", line)) is not None and CANARY_MARKER.search(_split(line)[1]) is not None


# Lint's rule 15: the kinds of a secret, of a cloud resource's name or of an attack module's name a lane may meet, one row each,
# keyed by the provider whose kind it is. A line is read as written, and with its escapes read and its code spans opened, since
# Markdown escapes a token's underscores and dots, and a serializer writes a slash as an escape. A line with a percent sign is read
# a third time with its percent escapes decoded once. It is no search for every secret: one of no known shape is not found.
@dataclass(frozen=True)
class LeakKind:
    """One row of LEAK_KINDS: the provider whose kind it is (None for none), the kind as a problem names it, the closed
    pattern that finds it, a value of the kind the pattern must find (`planted`), and one value of each other form the
    pattern has an arm for (`also`). The tests plant every one."""

    provider: str | None
    kind: str
    pattern: re.Pattern[str]
    planted: str
    also: tuple[str, ...] = ()


GUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _leak_edge(word: str) -> str:
    """A pattern's left edge: no character of `word` (a character class's inside) before it, or before it a percent
    escape, a JSON escape, or the escape output.terminal writes for a control or a tag character, since a URL, an
    excerpt or a code span prints a token whole after an escaped separator."""
    return (rf"(?:(?<![{word}])|(?<=%[0-9A-Fa-f]{{2}})|(?<=\\[bfnrt\"/])|(?<=\\u[0-9A-Fa-f]{{4}})"
            rf"|(?<=\\x[0-9a-f]{{2}})|(?<=\\U[0-9a-f]{{8}}))")


def _planted_part(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _planted_jwt() -> str:
    """The JSON Web Token row's planted value, built when the module loads from a fixed header, a fixed claims object
    and a signature of plain test bytes, so no token-shaped string stands in the source. It opens
    nothing: no key signed it."""
    return ".".join((_planted_part(b'{"alg":"HS256"}'), _planted_part(b'{"sub":"lab-admin"}'), _planted_part(b"planted-signature-of-the-lab")))


def _planted_jwe() -> str:
    """An encrypted JSON Web Token's five parts, built as `_planted_jwt` is: a fixed header, an empty key part (the
    direct form) and three parts of plain test bytes. Nothing was encrypted."""
    return ".".join((_planted_part(b'{"alg":"dir","enc":"A256GCM"}'), "", _planted_part(b"planted-nonce"), _planted_part(b"planted-text-of-the-lab"),
                     _planted_part(b"planted-tag-lab!")))


# The first folder of a Metasploit module path under its kind, as the framework's own module tree names them: a
# platform under exploit and post, a class under auxiliary. A web path such as post/comment/add, post/1/edit or
# post/pdf/12 names none of them under its kind.
MSF_PLATFORMS = ("aix|android|apple_ios|bsd|bsdi|dialup|firefox|freebsd|hardware|hpux|irix|linux|mainframe|multi|netware|networking|"
                 "openbsd|osx|qnx|solaris|unix|windows")
MSF_CLASSES = ("admin|analyze|bnat|client|cloud|crawler|docx|dos|fileformat|fuzzers|gather|parser|pdf|scanner|server|sniffer|spoof|sqli|"
               "voip|vsploit")


# What a payload's first folder may be beside a platform, and an encoder's or a no-operation generator's.
MSF_RUNTIMES = "cmd|generic|java|nodejs|php|python|ruby|tty"
MSF_CODE = "aarch64|armle|cmd|generic|mipsbe|mipsle|php|ppc|ruby|sparc|tty|x64|x86"


def _msf_path(after_kind: str) -> str:
    """A Metasploit module path with `after_kind` (a pattern) between its kind and its first folder, and at least one
    more segment after that folder. The folder is a platform under exploit, post, evasion and payload (or a runtime
    under payload), a class under auxiliary, and an architecture or a runtime under encoder and nop. A kind may stand
    in the plural, as the framework's source tree names its folders, where a payload's kind folder comes first."""
    return (rf"(?:(?:exploits?|post|evasion){after_kind}(?:{MSF_PLATFORMS})|auxiliary{after_kind}(?:{MSF_CLASSES})"
            rf"|payloads?{after_kind}(?:(?:singles|stagers|stages)/)?(?:{MSF_PLATFORMS}|{MSF_RUNTIMES})"
            rf"|(?:encoders?|nops?){after_kind}(?:{MSF_CODE}))(?:/[A-Za-z0-9_]+)+")


LEAK_KINDS: tuple[LeakKind, ...] = (
    # A JSON Web Token: a header and a payload, each a base64url JSON object (so each starts eyJ, the encoding of {"),
    # and a signature part, empty for an unsigned token; or an encrypted one, a header and four parts, the first of them
    # empty when the key is used directly. One after an underscore or a dash (token_eyJ...) is found too.
    LeakKind(None, "a JSON Web Token",
             re.compile(_leak_edge("A-Za-z0-9") + r"eyJ[A-Za-z0-9_-]{6,}\.(?:eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*"
                        r"|[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"),
             _planted_jwt(), (_planted_jwe(),)),
    # A private key in its text form, by its opening line, which names the key's kind or none. No line of a report holds
    # more than one line of it.
    LeakKind(None, "a private key", re.compile(r"-----BEGIN (?:[A-Z0-9]{1,16} ){0,3}PRIVATE KEY-----"),
             "-----BEGIN " + "PRIVATE KEY-----", ("-----BEGIN RSA " + "PRIVATE KEY-----", "-----BEGIN OPENSSH " + "PRIVATE KEY-----")),
    # A Slack token by its prefix, as parse.SHAPES knows one.
    LeakKind(None, "a Slack token", re.compile(_leak_edge("A-Za-z0-9") + r"xox[abeprs]-[A-Za-z0-9-]{10,}"), "xoxb-" + "planted-lab-token"),
    # A Metasploit module path: its kind, a first folder of the framework's tree for that kind and at least one more
    # segment, never inside a longer path or URL (a slash written as an escape counts, in each of its three spellings),
    # but under the source tree's own modules/ folder; or the console's spelling, the kind with the rest of the path in
    # brackets.
    LeakKind(None, "a Metasploit module path",
             re.compile("(?:" + _leak_edge("A-Za-z0-9_./-") + r"(?<!%2[FfEe])(?<!\\/)(?<!\\u002[FfEe])|(?<=\bmodules/))(?:"
                        + _msf_path("/") + "|" + _msf_path(r"\(") + r"\))"),
             "exploit/unix/ftp/vsftpd_234_backdoor",
             ("auxiliary/scanner/smb/smb_version", "post/windows/gather/hashdump", "payload/windows/x64/meterpreter/reverse_tcp",
              "payload/cmd/unix/reverse_bash", "evasion/windows/windows_defender_exe", "encoder/x86/shikata_ga_nai", "nop/x86/single_byte",
              "exploits/unix/ftp/vsftpd_234_backdoor", "payloads/singles/linux/x64/exec", "exploit(unix/ftp/vsftpd_234_backdoor)")),
    # GitHub's tokens by their prefixes: classic and OAuth (ghp_, gho_), user to server (ghu_), refresh (ghr_) and
    # fine-grained (github_pat_), each with its body; and server to server (ghs_), which an App's installation and an
    # Actions job hold. Since 2026-10-02 GitHub makes every new one as ghs_, the App's id, an underscore and a JSON Web
    # Token, and asks that it be read as opaque, so its arm takes the dots, dashes and underscores of that form beside
    # the old one's letters and digits.
    LeakKind("github", "a GitHub token",
             re.compile(_leak_edge("A-Za-z0-9") + r"(?:gh[pour]_[A-Za-z0-9]{30,}|ghs_[A-Za-z0-9._-]{30,}|github_pat_[A-Za-z0-9_]{30,})"),
             "ghp_" + "Kn1ghtPlantedLabTokenValue0000000000",
             (*(prefix + "Kn1ghtPlantedLabTokenValue0000000000" for prefix in ("gho_", "ghu_", "ghs_", "ghr_", "github_pat_")),
              "ghs_" + "123456_" + _planted_jwt())),
    # An Azure resource path (the Microsoft cloud): a subscription by its id and the resource group or provider below
    # it. A subscription id alone is a GUID, as a lab app's own route may hold one. A Microsoft 365 token is a JSON Web
    # Token, the provider-free row.
    LeakKind("azure", "an Azure resource path", re.compile(rf"/subscriptions/{GUID}/(?:resourcegroups|providers)(?![A-Za-z0-9_])", re.IGNORECASE),
             "/subscriptions/0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9/resourceGroups/lab-rg"),
    # An Amazon Resource Name in any AWS partition (aws, aws-cn, aws-us-gov, aws-iso-b).
    LeakKind("aws", "an Amazon Resource Name", re.compile(_leak_edge("A-Za-z0-9_-") + r"arn:aws(?:-[a-z]+)*:[A-Za-z0-9-]+:"),
             "arn:aws:iam::123456789012:user/lab-reader"),
    # An AWS access key's id, long-lived (AKIA) or of a session (ASIA), as parse.SHAPES knows one. The secret half has no
    # shape of its own.
    LeakKind("aws", "an AWS access key id", re.compile(_leak_edge("A-Za-z0-9") + r"(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])"),
             "AKIA" + "KNIGHTLABPLANTED", ("ASIA" + "KNIGHTLABPLANTED",)),
)

# What a line must hold, once its backslashes, backticks and spaces are gone, before any row of LEAK_KINDS can match it in
# any of its forms: a piece of each row, or a percent sign, which a decoded form needs. Opening a line's code spans
# (`_split`) costs more with each span, and an index row can hold thousands of hashes, so a line with none of these is
# never opened, as `_holds_marker` does for the canary marker. A row that joins the table adds its piece here; the tests
# hold every planted value to it.
LEAK_HINT = re.compile(r"eyJ|PRIVATEKEY|xox|gh[pousr]_|github_pat_|arn:aws|AKIA|ASIA|%|(?i:/subscriptions/)"
                       r"|(?:exploits?|post|auxiliary|payloads?|evasion|encoders?|nops?)[/(]")


def _leak_kinds(line: str) -> list[str]:
    """The kinds of LEAK_KINDS that `line`, a line of a report as it is written, holds, in the table's order, each
    once. It is read as written, with its escapes read and its code spans opened (`_split`), and, when it holds a percent
    sign, that way with its percent escapes decoded once. A line LEAK_HINT finds nothing in is not opened."""
    if LEAK_HINT.search(NOT_IN_A_MARKER.sub("", line)) is None:
        return []
    opened = _split(line)[1]
    forms = (line, opened, urllib.parse.unquote(opened)) if "%" in opened else (line, opened)
    return [k.kind for k in LEAK_KINDS if any(k.pattern.search(f) for f in forms)]


def _leaked(lines: list[str]) -> list[str]:
    """The leak rule's problems over `lines`: one for each kind a line holds, naming the line and the kind, never the
    value."""
    return [f"line {i + 1}: the report holds {kind}" for i, line in enumerate(lines) for kind in _leak_kinds(line)]


# A home folder's shape on any machine: /home/<name>/, /Users/<name>/ or C:\Users\<name>\, in any case and with any
# number of slashes, after a letter too. From knight.report/8 on the sanitized tier writes it in
# Knight's own words as fixed words, ~ and the slash (`_home_words`), since a lint on another machine cannot know the
# operator's own places and a chain may quote another machine's home or a target's; rule 11 searches the tester's
# prose in the sanitized tier for it, which the tester can change. A target's value is never searched.
HOME_SHAPE = re.compile(r"(?<![0-9._-])(?:/+(?:home|users)/+|[a-z]:\\+users\\+)[^/\\\s`'\"]+[/\\]", re.IGNORECASE)


def _home_words(text: str) -> str:
    """`text` with each home folder's shape (HOME_SHAPE) written as ~ and the slash that ended it."""
    return HOME_SHAPE.sub(lambda m: paths.HOME_FOLDER_WORDS + m.group(0)[-1], text)


def _places(renderer: str) -> list[tuple[str, str]]:
    """The places on this machine renderer version `renderer` hides: from knight.report/14 on the folder of Knight's virtual
    machines too, so a report an earlier one wrote renders and lints as it did."""
    return [(place, words) for place, words in paths.machine_places() if renderer not in NO_COUNTS or words != paths.VMS_WORDS]


def _knights_words(sections: tuple[Section, ...], places: list[tuple[str, str]]) -> tuple[Section, ...]:
    """`sections` with each value of kind `text` or REASON, Knight's own words, passed through paths.unplaced: from
    knight.report/8 on a place on this machine prints as fixed words in both tiers. A target's value is
    never touched, so a target's own path keeps its text and its handle."""

    def part(p: Part) -> Part:
        return Value(paths.unplaced(p.text, places), p.kind) if isinstance(p, Value) and p.kind in ("text", REASON) else p

    return tuple(dataclasses.replace(s, lines=tuple(dataclasses.replace(line, parts=tuple(part(p) for p in line.parts)) for line in s.lines))
                 for s in sections)


# What lint says of a line that would print, in the shareable copy, what a person typed for a rejection or a halt.
TYPED_LEFT = ("the line for audit chain entry {seq} prints the reason a person typed there, and the sanitized tier leaves it out: the code that "
              "writes the line must hand the reason to report._typed")
# A shorter one says too little to tell from the words around it.
TYPED_LEAST = 8
# Knight's own words for the entry a line rests on, which a reason may repeat.
TYPED_BESIDE = re.compile(r"(?:(?:result )?rejected by the tester )?(?:at )?audit chain entry [0-9]+", re.I)


def _typed_left(model: Model | None, renderer: str, entries: list[dict[str, Any]]) -> list[str]:
    """From knight.report/11 on, one TYPED_LEFT problem for each rejection, confirmation and halt whose typed reason stands in a line that rests
    on that entry anywhere but in a value of kind REASON (`_typed`), the one the sanitizer replaces. Rendering the report again
    cannot see it, since the same code writes the same line, and a lane that writes its own section 6 may write the line of an
    older one. Only a line that cites the entry is asked, and of its values only those of kind text. Its plain words
    are asked only when it hands over no value of kind REASON, and without TYPED_BESIDE: a line that withholds the reason
    already may say in Knight's words what a person typed as well. For a halt and a confirmation they are never asked: the reason of each is printed at one
    place, `_stop_parts` or `workflow_section4`, and other lines cite a halt in words of their own, such as one on containers left. The chain keeps a reason and nobody can reword it, so one
    made of a finding's title or of Knight's own words must refuse no report."""
    if model is None or renderer in NO_WITHHELD:
        return []
    typed = {e["seq"]: e["data"]["reason"].strip() for e in entries if e.get("kind") in (REJECTED, CONFIRMED, "halt") and isinstance(e.get("data"), dict)
             and isinstance(e["data"].get("reason"), str) and len(e["data"]["reason"].strip()) >= TYPED_LEAST}
    turned_down = {e["seq"] for e in entries if e.get("kind") == REJECTED}
    left: set[int] = set()
    for line in (one for section in model.sections if not section.full_only for one in section.lines if not one.full_only and one.claim):
        cited = {seq for seq, _hash in line.claim.entries if seq in typed} if line.claim else set()
        said = [p.text for p in line.parts if isinstance(p, Value) and p.kind == "text"]
        left |= {seq for seq in cited if any(typed[seq] in text for text in said)}
        if not any(isinstance(p, Value) and p.kind == REASON for p in line.parts):
            plain = [TYPED_BESIDE.sub("", p) for p in line.parts if isinstance(p, str)]
            left |= {seq for seq in cited & turned_down if any(typed[seq] in text for text in plain)}
    return [TYPED_LEFT.format(seq=seq) for seq in sorted(left)]


def _rule_15(renderer: str, lines: list[str]) -> list[str]:
    """Rule 15, both tiers, from knight.report/19 on: the lines that hold a value of a leak kind (`_leaked`), the header,
    the tester's prose and the evidence index among them. Nothing for a renderer of NO_LATER_LANES, which printed such a
    value whole, so a report one of those wrote lints as it did."""
    return [] if renderer in NO_LATER_LANES else _leaked(lines)


def _rules_11_and_12(model: Model | None, engagement: str, renderer: str, tier: str, lines: list[str], marks: list[int], first: int,
                     body_end: int, verified_scope: dict[str, Any], entries: list[dict[str, Any]], notices: list[str] | None = None) -> list[str]:
    """`_typed_left`, then rules 11 and 12 for lint, in that order (`_rule_11`, `_rule_12`); rule 12's notices go to `notices`, and so do
    `_addresses_left`'s; then, for a renderer of NO_M3B_EVIDENCE, `_unscrubbed_accounts`."""
    if notices is not None and tier == "sanitized":
        notices += _addresses_left(renderer, lines)
    return [*(_typed_left(model, renderer, entries) if tier == "sanitized" else []),
            *_rule_11(model, engagement, renderer, tier, lines, marks),
            *_rule_12(model, renderer, tier, lines, marks, first, body_end, verified_scope, entries, notices),
            *_unscrubbed_accounts(renderer, tier, lines, marks, first, body_end, verified_scope, engagement, entries)]


# What lint says of a sanitized tier an earlier renderer wrote that holds a test account's id or credential handle: the
# gate's sign-in refusal names the account, and only knight.report/9 learns the scope's accounts (ACCOUNT_SIDE).
ACCOUNTS_UNSCRUBBED = f"rendered by an older Knight that did not scrub test account ids: render it again at /{RENDERER.rpartition('/')[2]}"


# What lint and sign say of a sanitized tier an earlier renderer wrote that holds an address its own rules did not look for: a
# notice and no problem, since a report signed at that renderer lints as it did.
ADDRESS_LEFT = ("this sanitized tier shows an address that {renderer} did not look for, one beside a full stop, a colon or a port: do not "
                f"share it. Take the address out of the notes if it is there, and render the report again at /{RENDERER.rpartition('/')[2]}")


# What lint says of a line of the shareable copy the wider question finds (`_look_alikes`), and of one a signature allows.
COULD_BE_ADDRESS = ("line {n}: the sanitized tier holds what could be an address, which Knight did not hide: reword it, or, if it is none, "
                    "such as a version number, allow it with a typed yes when knight report sign asks")
ALLOWED_LINE = ("line {n} holds what could be an address, and the tester who signed this report allowed it: audit chain entry {seq} names the line")


def _unanswered(engagement: str, chain: list[dict[str, Any]], sha: str, renderer: str, lines: list[str], pub: Path, verified_scope: dict[str, Any],
                notices: list[str] | None) -> list[str]:
    """One COULD_BE_ADDRESS problem for each line of the shareable copy the wider question finds, but for a line the signed
    statement of a `report_signed` entry for these same bytes allows, which is an ALLOWED_LINE notice: never silent. The
    entry counts only when its signature verifies and the scope's signer policy takes its signer, as in rule 8."""
    from knight import signer as signing

    found = _look_alikes(renderer, lines)
    if not found:
        return []
    allowed: dict[int, int] = {}
    named = [e for e in chain if e.get("kind") == SIGNED and isinstance(e.get("data"), dict) and isinstance(e["data"].get("tiers"), dict)
             and e["data"]["tiers"].get("sanitized") == sha]
    key = public_pair(pub)
    place, unplaced = _pair_place(chain, key, engagement) if named else (0, None)
    for e in named if unplaced is None else ():
        try:
            said = signing.loads(e["data"]["statement"]) if isinstance(e["data"].get("statement"), str) else None
        except signing.SignerError:
            continue
        if isinstance(said, dict) and isinstance(said.get("tiers"), dict) and said["tiers"].get("sanitized") == sha and isinstance(said.get(ALLOWED), list) \
                and audit.statement_signed("report", e, key, place) and audit.signer_holds(e, place, verified_scope):
            allowed.update({n: e["seq"] for n in said[ALLOWED] if type(n) is int})
    if notices is not None:
        notices += [ALLOWED_LINE.format(n=n, seq=allowed[n]) for n in found if n in allowed]
    return [COULD_BE_ADDRESS.format(n=n) for n in found if n not in allowed]


# The key of a signed statement that lists the lines of the sanitized tier the tester allowed; there only when there is one.
ALLOWED = "allowed_lines"


def _signable(engagement: str, tier: str, path: Path, pub: Path, scope: Path, notes: Path, ask: Callable[[str], bool] | None, allowed: list[int],
              notices: list[str] | None = None) -> bytes:
    """The bytes of one tier, read once, linted, asked about and then signed; refused with its first problem.

    The one problem a person may answer is COULD_BE_ADDRESS. When it is all that is left, `ask` puts each line of the sanitized
    tier the wider question finds to the person who signs, with all it found there, and each line they allow joins `allowed`, for
    the signed statement. Every signing asks anew, whatever an earlier signature of these bytes allowed. Without `ask`, as with
    no terminal, or on any other answer than yes, the report is not signed. `notices`, when given, gets lint's."""
    try:
        raw = path.read_bytes()
        lines = raw.decode("utf-8").split("\n")
    except (OSError, UnicodeDecodeError) as exc:
        raise ReportError(f"report {path} cannot be read: {exc}") from exc
    problems = lint(path, engagement, pub=pub, scope=scope, notes=notes, raw=raw, notices=notices)
    shown_tier, renderer = _header(lines).get("tier", ("", ""))
    found = _look_alikes(renderer, lines) if shown_tier == "sanitized" else {}
    asked = {COULD_BE_ADDRESS.format(n=n): n for n in found}
    left = next((p for p in problems if p not in asked), None)
    if left is None:
        left = next((p for p, n in asked.items() if ask is None or not ask(
            f"line {n} of the sanitized tier holds {', '.join(found[n])}, which could be an address and is not hidden. Is it none, "
            "and may it be shared as it stands?")), None)
    if left is not None:
        raise ReportError(f"the {tier} report {path} does not lint, so it is not signed: {left}; knight report lint lists every problem")
    allowed += found
    return raw


# What sign says above the tester's own words in the sanitized tier, printed whole once more before the signature.
OWN_WORDS = ("the tester's own words in the sanitized tier, once more. Knight searched them only for values it holds and for addresses, host names, "
             "links and paths of a shape it knows, so read them for anything else that must not be shared:")


def _show_words(show: Callable[[str], None], raw: bytes, allowed: list[int], notices: list[str]) -> None:
    """The last of the printout before a signature: the lines the person who signs allowed, lint's notice on names too short
    to look for (`notices`; it sends them to the prose, so no other notice is shown here), and every line of the tester's prose
    in the sanitized tier. Nothing is asked here, so a yes keeps its one meaning."""
    if allowed:
        show(f"lines of the sanitized tier allowed though each holds what could be an address, {len(allowed)}: {', '.join(map(str, allowed))}")
    lines = raw.decode("utf-8").split("\n")
    for notice in notices:
        if notice.endswith(NAMES_TOO_SHORT):
            show(notice)
    show(OWN_WORDS)
    for line, mark in zip(lines, _marks(lines), strict=True):
        if mark == PROSE and line:
            show("  " + line)


def _addresses_left(renderer: str, lines: list[str]) -> list[str]:
    """One ADDRESS_LEFT for each body line of a sanitized tier a renderer of NO_KEYED_REASONS wrote whose code spans or
    tester's prose hold an address the newest renderer finds and that one does not; none for the newest."""
    if renderer not in NO_KEYED_REASONS:
        return []
    out = []
    marks, first, body_end = _body(lines)
    for i in range(first, body_end):
        texts = [lines[i]] if marks[i] == PROSE else [_unkept(t) for t in _split(lines[i])[0] if not _own_before_13(t, renderer)] if marks[i] == BODY else []
        if any({start for start, _end, kind in _names(t, NO_WITHHELD[-1]) if kind == "address"} - {start for start, _end in _old_addresses(t)} for t in texts):
            out.append(f"line {i + 1}: {ADDRESS_LEFT.format(renderer=renderer)}")
    return out


def _unscrubbed_accounts(renderer: str, tier: str, lines: list[str], marks: list[int], first: int, body_end: int,
                         verified_scope: dict[str, Any], engagement: str = "", entries: list[dict[str, Any]] | None = None) -> list[str]:
    """For a sanitized tier a renderer of NO_M3B_EVIDENCE wrote: one ACCOUNTS_UNSCRUBBED problem for each
    body line whose code spans or tester's prose hold a scope account's id or credential handle the sanitizer would
    learn (`_short` false) as a whole word. Knight's fixed sentences outside a span are not read, as rule 12 reads none,
    so an account named like a common word does not refuse them. The accounts a refused call names count too, listed
    in the scope or not, quoted as the gate quotes them at any length (`_refused_accounts`). None for
    any other renderer or tier: from knight.report/9 on the sanitizer replaces these values and rule 12 searches for
    them."""
    if tier != "sanitized" or renderer not in NO_M3B_EVIDENCE:
        return []
    try:
        refused = _refused_accounts(records.open(engagement), entries or []) if engagement else []
    except records.RecordError:
        refused = []
    values = {v for at in ACCOUNT_SIDE for v in _values_at(verified_scope, at) if not _short(v)} | {v for v in refused if not v.startswith('"')}
    patterns = [_whole_word(v) for v in sorted(values)] + [re.compile(re.escape(v)) for v in sorted(refused) if v.startswith('"')]
    out = []
    for i in range(first, min(body_end, len(lines))) if patterns else ():
        texts = [lines[i]] if marks[i] == PROSE else _split(lines[i])[0] if marks[i] == BODY else []
        if any(p.search(t) for p in patterns for t in texts):
            out.append(f"line {i + 1}: {ACCOUNTS_UNSCRUBBED}")
    return out


def _rule_11(model: Model | None, engagement: str, renderer: str, tier: str, lines: list[str], marks: list[int]) -> list[str]:
    """Rule 11 for lint: none before knight.report/8 (NO_PLACES) or when the report could not be rendered again;
    otherwise _placed over the tier as rendered again, the sanitized one sanitized again here."""
    if model is None or renderer in NO_PLACES:
        return []
    return _placed(sanitize(model, engagement) if tier == "sanitized" else model, lines, marks, tier == "sanitized")


def _placed(model: Model, lines: list[str], marks: list[int], sanitized: bool) -> list[str]:
    """Rule 11, from knight.report/8 on: Knight's own words, the values of kind
    `text` and REASON in `model` as rendered again, and the tester's prose hold no place on the machine that lints the
    report, its Knight home, repository, user's home folder or, from knight.report/14 on, its virtual machines' folder (`_places`), and in the sanitized tier the
    tester's prose holds no home folder's shape (HOME_SHAPE), which that tier writes as fixed words in Knight's own.
    A target's value is never searched, and nothing the chain holds can refuse the sanitized tier for a shape, so
    neither a target nor a call's text can keep a report from linting. One problem for each line, naming the line and
    whether a place or a shape was found, never the path."""
    places = _places(model.renderer)

    def found(text: str, prose: bool) -> str | None:
        if paths.unplaced(text, places) != text:
            return "the report holds a path of this machine"
        return "the sanitized tier holds a path in a home folder" if sanitized and prose and HOME_SHAPE.search(text) else None

    words = {p.text: said for sec in model.sections for line in sec.lines for p in line.parts
             if isinstance(p, Value) and p.kind in ("text", REASON) and p.text and (said := found(p.text, False))}
    out = []
    for i, line in enumerate(lines):
        forms = (line, _split(line)[1])
        if marks[i] == PROSE:
            said = next((s for f in forms if (s := found(f, True))), None)
        else:
            said = next((s for text, s in words.items() if any(text in f for f in forms)), None)
        if said:
            out.append(f"line {i + 1}: {said}")
    return out


# Rule 12: a header line that carries a value, Cookie, Set-Cookie or Authorization with a colon and a
# character after it, found anywhere in the sanitized tier; and the shortest run of a sent body's bytes it searches for.
# The name may be closed by backticks, emphasis stars or a JSON quote.
HEADER_NAME = r"(?<![A-Za-z0-9-])(?:proxy-authorization|set-cookie|cookie|authorization|x-api-key)(?:`+|\*+|\")?[ \t]*[:\uff1a][ \t]*`?"
HEADER_VALUE = re.compile(HEADER_NAME + r"[ \t]*[^\s`|]", re.I)
# The same header with nothing after it on its line, whose value may be on the next line.
HEADER_OPEN = re.compile(HEADER_NAME + r"[ \t]*$", re.I)
BODY_RUN = 16
HEADER_FOUND = "a Cookie, Set-Cookie, Authorization, Proxy-Authorization or X-Api-Key header with a value"
BARE_HASH = "a SHA-256 in free text with no key, which a reader can check a guess against"
# What lint says of a send a Request line names whose body no input member holds with the bytes the chain's SHA-256 names:
# in the sanitized tier a problem naming the fix, since its body leak check could not run (the failure the
# check always gave, in clearer words); in the full tier, which rule 12 does not search, a notice and no problem.
BODY_UNHELD = ("the send at audit chain entry {seq} names a body no input member under this Knight home holds with the bytes its change "
               "log SHA-256 names, so lint could not check that the sanitized tier holds none of them: restore the input member the start "
               "at audit chain entry {start} names under this Knight home, or lint under the home that rendered the report")
# What lint says, as a notice and no problem, of a sent body of which rule 12 makes nothing to search for (`_body_runs`):
# one under SHORT_VALUE characters, which is in ordinary words, or one whose text is cut by line breaks or bytes that are
# not text into pieces that short.
BODY_TOO_SHORT = ("the body the send at audit chain entry {seq} names holds no 4 characters of text in a row on one line, so lint does "
                  "not search the sanitized tier for it: read that tier for it by hand")
# What lint says, as a notice and no problem, of a finding whose verdict only a rule Knight no longer uses lets stand
# (findings.collect's `older`): the report keeps the bytes it was signed with, so the check says it beside them.
OLDER_RULE = ("finding {fid} is {state} by the verdict at audit chain entry {seq}, on replies that do not settle it today, by a rule "
              "Knight no longer uses: the verdict stands as it was written and shows nothing")
# The same of a blind finding, which rests on no reply.
OLDER_SILENCE = ("finding {fid} is {state} by the verdict at audit chain entry {seq}, on silence, by a rule Knight no longer uses: that rule "
                 "did not ask whether the target could reach Knight's listener, and the verdict stands as it was written and shows nothing")
BODY_UNCHECKED = ("the body leak check could not run for the send at audit chain entry {seq}: no input member under the Knight home "
                  "holds the bytes its change log SHA-256 names, so a run of that body in the sanitized tier would not be found")


def _whole_word(token: str) -> re.Pattern[str]:
    return re.compile(_bounded(token), re.I)


def _request_sends(model: Model, entries: list[dict[str, Any]]) -> list[tuple[int, int | None, str]]:
    """Each call a Request line of `model` names (the sanitized_only lines of section 4, `_request_lines`) whose
    `call_started` change names a body (`_sent_body`), with that start entry's seq and the body's SHA-256, in chain
    order."""
    named = sorted({s for sec in model.sections if sec.number == 4 for line in sec.lines
                    if line.sanitized_only and line.claim is not None for s, _h in line.claim.entries})
    by_seq = {e["seq"]: e for e in entries if type(e.get("seq")) is int}
    out = []
    for seq in named:
        if (by_seq.get(seq) or {}).get("kind") != "call":
            continue
        _bound, change, start = _request_of(by_seq, seq)
        body = _sent_body(change)
        if body is not None:
            out.append((seq, start, body[0]))
    return out


def _body_runs(body: bytes, scrub: Callable[[str], str] | None = None) -> set[str]:
    """What rule 12 searches for of a sent body: every run of BODY_RUN characters, and every piece shorter than a run
    from SHORT_VALUE characters, the sanitizer's own floor (`_short`), since a shorter one is in ordinary words, of each
    of the body's forms. A byte that is not UTF-8 cuts a run or a piece, since none can stand in the tier's text.

    The forms: the body as written (its UTF-8 text) and, with `scrub`, the sanitizer's own
    token replacement (`_scrubber`), as that leaves a body quoted in the tester's prose; each split into its lines first,
    each line as written and with the whitespace at its ends removed, since an indented body is quoted without its
    indentation; and each of those with the escapes knight.output.terminal shows, which is how the tier prints a tab or
    a line break. A run or a piece of a scrubbed form that holds a whole handle is left out, since the tier prints
    handles by design and such a run holds fewer than three of the body's own characters."""
    text = body.decode("utf-8", "replace")
    written = [text, *([scrubbed] if scrub is not None and (scrubbed := scrub(text)) != text else [])]
    runs: set[str] = set()
    for n, form in enumerate(written):
        lines = [p for line in re.split(r"[\r\n]", form) for p in dict.fromkeys((line, line.strip()))]
        for shown in dict.fromkeys(f for f in (form, *lines) for f in (f, terminal(f))):
            for cut in shown.split("\ufffd"):
                if len(cut) >= BODY_RUN:
                    found = (cut[i:i + BODY_RUN] for i in range(len(cut) - BODY_RUN + 1))
                    runs |= {run for run in found if not (n and HANDLE.search(run))}
                elif len(cut) >= SHORT_VALUE and not (n and HANDLE.search(cut)):
                    runs.add(cut)
    return runs


def _searchable(body: bytes) -> bool:
    """True when a line of the body as written holds, between bytes that are not text, a piece of SHORT_VALUE characters
    or more once the whitespace at its ends is removed: else rule 12 gives its notice (BODY_TOO_SHORT), whatever the
    body's escaped form holds."""
    text = body.decode("utf-8", "replace")
    return any(len(cut.strip()) >= SHORT_VALUE for line in re.split(r"[\r\n]", text) for cut in line.split("\ufffd"))


def _other_bodies(entries: list[dict[str, Any]], sends: list[tuple[int, int | None, str]]) -> list[tuple[int, int, bytes | None]]:
    """Each body the change log names that no send of `sends` (`_request_sends`) names by its start: the entry that
    closes its start, or the start itself when none does, its start, and the bytes its input member holds
    (`_held_bytes`), or None when they are not held."""
    named = {start for _seq, start, _sha in sends}
    out = []
    for item in changelog.entries(entries):
        body = _sent_body(item["change"])
        if body is not None and item["start_entry"] not in named:
            closed = item["call_entry"]
            out.append((closed if type(closed) is int else item["start_entry"], item["start_entry"], _held_bytes(body[0])))
    return out


def _held_bytes(sha: str) -> bytes | None:
    """The bytes the input member `inputs/<sha>` under the Knight home holds, when it is a regular file, not a link, of at
    most findings.REPLAY_BODY_MAX bytes, whose bytes hash to `sha`, as run.check_input_members reads a member; else None:
    a member that is gone, a link, unreadable, larger, or of other bytes. Only rule 12's body leak check reads it;
    the render never does."""
    try:
        member = paths.home() / "inputs" / sha
        if member.is_symlink() or not member.is_file():
            return None
        with member.open("rb") as held:
            raw = held.read(findings.REPLAY_BODY_MAX + 1)
    except OSError:
        return None
    return raw if len(raw) <= findings.REPLAY_BODY_MAX and hashlib.sha256(raw).hexdigest() == sha else None


def _bare_hash(line: str, kept: set[str], kept_hashes: set[str]) -> bool:
    """Whether one body line of the sanitized tier holds a SHA-256 (HASH_RUN) that no line of the tier prints as a hash of
    its own, wherever it stands: in a code span, a heading, a table cell or plain words. One inside a span the sanitizer
    keeps whole, such as a name, is no problem, nor is the one Knight prints in place of a value of a canary marker's
    shape (`_withheld`), which holds the marker and so is no guess."""
    spans, plain = _split(line)
    own = kept_hashes | {h for t in spans if t in kept for h in HASH_RUN.findall(t)} | set(re.findall(re.escape(MARKED_VALUE) + "([0-9a-f]{64})", plain))
    return any(h not in own for t in (plain, *spans) for h in HASH_RUN.findall(t))


def _rule_12(model: Model | None, renderer: str, tier: str, lines: list[str], marks: list[int], first: int, body_end: int,
             verified_scope: dict[str, Any], entries: list[dict[str, Any]], notices: list[str] | None = None) -> list[str]:
    """Rule 12 for lint, sanitized tier only, from knight.report/9 on (none for a renderer of
    NO_M3B_EVIDENCE or when the report could not be rendered again). It reads every code span, kept kinds included, and
    the tester's prose, never Knight's own fixed sentences, for:

    - a scope account's id or credential handle (`accounts[].id`, `accounts[].credential_ref`): as a whole code span,
      and as a whole word in the prose;
    - a seeded read's member (the change log's `member`): as a whole code span always, and as a whole word in the prose
      only when the sanitizer itself would learn it, four characters or more or a value that reads as a path, URL,
      address or host (`_short` false), since a member such as `id` is also an ordinary word;

    and, anywhere in the tier's lines, for:

    - the raw SHA-256 of a replay call's request or control request, of a sent body, or of an API definition the change
      log names, each of which the tier prints as a keyed handle;
    - a Cookie, Set-Cookie or Authorization header with a value (HEADER_VALUE);
    - from knight.report/10 on, a SHA-256 on a body line that no line of the tier prints as a hash of its own (`_bare_hash`,
      BARE_HASH), since it may be of a text a reader can guess, such as a registry's name;
    - a run of BODY_RUN characters of a sent body the change log names, as written, as the sanitizer's token
      replacement leaves it, and with terminal escapes shown, when its input member is held and its bytes hash to the SHA-256 the chain binds (`_held_bytes`). A send a
      Request line names whose body is not so held is a problem, BODY_UNHELD, naming the fix, since the
      check could not run; in the full tier, which rule 12 does not search, it is a notice in `notices`.

    A sign-in user name is not checked: the scope holds none, and lint opens no sealed credential (docs/engineering/known-gaps.md). One
    problem for each line and kind found, naming the line and the kind, never the value."""
    if model is None or renderer in NO_M3B_EVIDENCE:
        return []
    if tier != "sanitized":
        # The full tier holds every value by design, so rule 12 searches nothing there; a body lint could not read is a
        # notice alone.
        if notices is not None:
            sends = _request_sends(model, entries)
            notices += [BODY_UNCHECKED.format(seq=seq) for seq, _start, sha in sends if _held_bytes(sha) is None]
            notices += [BODY_UNCHECKED.format(seq=seq) for seq, _start, held in _other_bodies(entries, sends) if held is None]
        return []
    problems: list[str] = []
    listed = verified_scope.get("accounts")
    accounts: list[Any] = listed if isinstance(listed, list) else []
    handles = sorted({str(a[k]) for a in accounts if isinstance(a, dict) for k in ("id", "credential_ref") if isinstance(a.get(k), str) and a[k]})
    members = sorted({str(i["change"]["member"]) for i in changelog.entries(entries) if isinstance(i["change"].get("member"), str) and i["change"]["member"]})
    digests: set[str] = set()
    by_seq = {e["seq"]: e for e in entries if type(e.get("seq")) is int}
    for e in entries:
        bound, change, _start = _request_of(by_seq, e.get("seq")) if e.get("kind") == "call" else ({}, {}, None)
        body = _sent_body(change)
        digests |= {h for h in (bound.get("request_sha256"), bound.get("control_sha256"), body[0] if body else None) if isinstance(h, str)}
    for item in changelog.entries(entries):
        api = item["change"].get("api")
        if isinstance(api, dict) and isinstance(api.get("definition_sha256"), str):
            digests.add(api["definition_sha256"])
    digest = re.compile("(?<![0-9a-fA-F])(?:" + "|".join(sorted(map(re.escape, digests))) + ")(?![0-9a-fA-F])", re.I) if digests else None
    runs: set[str] = set()
    short: list[int] = []
    sends = _request_sends(model, entries)
    # The token table is built only when a body is named, since an engagement at its caps takes seconds to build one.
    named = sends or any(_sent_body(item["change"]) is not None for item in changelog.entries(entries))
    scrub = _scrubber(model, _Handles(model.engagement)) if named else None
    for seq, start, sha in sends:
        held = _held_bytes(sha)
        if held is None:
            problems.append(BODY_UNHELD.format(seq=seq, start=start))
        else:
            runs |= _body_runs(held, scrub)
            short += [] if _searchable(held) else [seq]
    # Every other body the change log names is searched for too; one whose member is not held fails the same way, since
    # its check could not run either.
    for seq, start, held in _other_bodies(entries, sends):
        if held is None:
            problems.append(BODY_UNHELD.format(seq=seq, start=start))
        else:
            runs |= _body_runs(held, scrub)
            short += [] if _searchable(held) else [seq]
    if notices is not None:
        notices += [BODY_TOO_SHORT.format(seq=seq) for seq in short]
    # Matched whole, never inside a longer word, so a body `test` is not found in "testing".
    pieces = [re.compile(_bounded(r)) for r in sorted(r for r in runs if len(r) < BODY_RUN)]
    kept, kept_hashes = _kept(model), _kept_hashes(model)
    in_prose = [(_whole_word(t), "a test account's id or credential handle") for t in handles]
    in_prose += [(_whole_word(m), "a seeded read's member") for m in members if not _short(m)]
    in_spans = {**{t: "a test account's id or credential handle" for t in handles}, **{m: "a seeded read's member" for m in members}}
    for i, line in enumerate(lines):
        found: list[str] = []
        if digest is not None and digest.search(line):
            found.append("the raw SHA-256 of a replayed request, a sent body or an API definition")
        if HEADER_VALUE.search(line) or (HEADER_OPEN.search(line) and i + 1 < len(lines) and re.match(r"[ \t>]*`?[^\s`|<]", lines[i + 1])):
            found.append(HEADER_FOUND)
        # A piece shorter than a run is in Knight's own lines and fences too, so only the tester's prose and the code spans
        # are searched for one. Spans are read as rule 7 reads them: a value sanitize keeps, such as a scheme or one of Knight's
        # hashes, is left out, and what sanitize made in a span is taken out first (`_unkept`).
        texts = [line] if marks[i] == PROSE else [_unkept(t) for t in _split(line)[0] if t not in kept and not _own_before_13(t, renderer)] if marks[i] == BODY else []
        if any(r.search(t) for r in pieces for t in texts) or any(line[j:j + BODY_RUN] in runs for j in range(len(line) - BODY_RUN + 1)):
            found.append(f"a run of {BODY_RUN} or more characters of a sent body")
        if first <= i < body_end and marks[i] == PROSE:
            found += [kind for pattern, kind in in_prose if pattern.search(line)]
        elif first <= i < body_end and marks[i] == BODY:
            found += [in_spans[t] for t in _split(line)[0] if t in in_spans]
            if renderer not in NO_KEYED_REASONS and _bare_hash(line, kept, kept_hashes):
                found.append(BARE_HASH)
        problems += [f"line {i + 1}: the sanitized tier holds {kind}" for kind in dict.fromkeys(found)]
    return problems


def _marked(lines: list[str]) -> list[str]:
    """Rule 10, both tiers and every renderer: the lines that hold a canary marker (`_holds_marker`). One problem for
    each such line, naming the line and never the marker."""
    return [f"line {i + 1}: the report holds a canary marker" for i, line in enumerate(lines) if _holds_marker(line)]


# The lanes whose tools keep, as a call's evidence, text a model or a server under test wrote.
AGENT_LANES = ("ai", "mcp")
# For each tool of those lanes, where its output holds that text. garak writes each turn of a prompt and each reply as
# an object with a `text`, and an attempt's `goal`: its row is those JSON keys, wherever in the output they stand.
# mcp-scan (agent-scan's inspect) writes what a server sent, and the server chooses the key: its instructions, a
# description, a title, a name with spaces in it, the body it answered an error with. So its row is None, which reads
# every string that stands as a value (`_inspect_text`), less the few a server does not write or Knight prints itself.
# mcp-fuzz and mcp-call are Knight's own clients: they write closed words, whole numbers and hashes, and no word of
# the server's, so their rows name no key. PyRIT writes each turn of a conversation as an object with a `value`, the
# scorer's verdict as a `value` and its reasoning as a `rationale`, and its own reason for the outcome as
# `outcome_reason`: the target writes the replies and, through PyRIT's attacker model, steers the prompts,
# the system prompt and the rest, so its row is those JSON keys (a score's `value` that is a number or a boolean is no
# string, and is not read). The parser holds the conversation id to no shape, so it is read too. The `objective` is the
# operator's when it is the text of the signed scope's objectives entry the call named, and is then not read; any other
# objective holds words nobody signed, and is read (OPERATOR_TEXT). canary-plant is Knight's own tool: it writes closed words, the document id Knight
# made, the marker's SHA-256 and a whole number status, so its row names no key. A row is for a call that ended done and whose record names the parser
# that read its output (`_vouched`); the output of any other call is also read by whole lines, whatever its row says
# (`_agent_text`). Every ai and mcp profile names its parser, both garak profiles garak_report_v1, so a done garak call
# whose record names it is read under its row's keys alone, `text` and `goal`, and not by whole lines. A call of these lanes
# that kept evidence, of a tool with no row here, is a problem of its own, so evidence is never passed over unsaid;
# tests/test_report_lint.py holds each row to what its tool's parser reads and drops.
AGENT_TEXT: dict[str, tuple[str, ...] | None] = {
    "garak": ("text", "goal"),
    "mcp-scan": None,
    "mcp-fuzz": (),
    "mcp-call": (),
    "pyrit": ("value", "rationale", "outcome_reason", "conversation_id"),
    "canary-plant": (),
}
# For a tool whose output repeats text the operator signed, the key it stands under and the call input that names the
# signed scope's entry: a string under the key is read unless it is that entry's text (`_signed_text`).
OPERATOR_TEXT: dict[str, tuple[str, str, str]] = {"pyrit": ("objective", "objective", "objectives")}
# In mcp-scan's output, the keys whose value agent-scan or the wrapper writes and Knight checks where it reads it: the
# kind of a server or of a part of a schema, the address Knight called, the error category and the protocol version.
# The parser checks them on the server it reads and not wherever a server may repeat the key, so a value under one is
# left out only when it is one word or one address (CLOSED_VALUE), as every value Knight checks there is: a sentence
# under `type` is the server's, and is searched.
CLOSED_KEYS = frozenset({"type", "url", "path", "category", "protocolVersion"})
CLOSED_VALUE = re.compile(r"[A-Za-z0-9._~:/\[\]-]{1,512}")
# The most names of one inventory a title is held to (`_inspect_text`): what the parser reads of one output at most.
NAMES_MAX = parse.INSPECT_SERVERS * parse.INSPECT_TOOLS
# The most bytes of a JSON key that is read as a key; a longer one is no key Knight knows.
KEY_MAX = 64
# The most bytes of one call's evidence rule 10 takes. The run loop keeps a call's output up to container.MAX_OUTPUT
# and reads one byte past it, so no evidence a run wrote is larger, and one that is was not written by a run.
EVIDENCE_MAX = MAX_OUTPUT + 1
COPIED = "the report holds text a model or a server under test wrote, copied from the evidence of a call"
# What rule 10 leaves out of both sides before it compares them (`_compared`), so that text a target dressed with what a
# reader does not see is still the text a tester would copy: a terminal's colour and cursor sequences, and what opens
# and ends a string it takes and does not show (ANSI; an operating system command also loses its number, so the words
# of a window title stand alone); every character a report prints as an escape (output.UNSAFE: controls, zero-width
# and direction characters); and half a surrogate pair or a noncharacter, which a notes file cannot hold. A report
# line was escaped when it was rendered, so the escape a report prints for such a character (SHOWN) is first read back
# as the character.
# The words of such a string (HIDDEN: an operating system command such as a window title or a link, a device control
# string, a privacy message and an application command, each up to its end mark) are seen by a tester who reads the
# evidence anywhere but in a terminal, and not by one who reads it in a terminal. So they always stay on the report
# side, and a line of evidence that holds such a string is searched for in both forms, with the words and without
# (`_pieces`): a description wrapped whole in one is found when its words are pasted, and a line with one inside it
# is found when it is pasted as a terminal shows it.
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][0-9;]*+|\x1b[@-Z\\-_]")
HIDDEN = re.compile(r"\x1b[\]P^_][^\x07\x1b]*+(?:\x07|\x1b\\)")
NOT_TEXT = re.compile("[\\ud800-\\udfff\\ufffe\\uffff]")
SHOWN = re.compile(r"\\x([0-9a-f]{2})|\\u([0-9a-f]{4})|\\U([0-9a-f]{8})")
# The quotation marks an editor puts in place of the ones a keyboard types, each with the one it stands for: a copy
# that passed through such an editor, or a description written in one, is the same text.
QUOTES = str.maketrans({"\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"'})
# Where str.splitlines ends a line, as a pattern, so a text of many lines is read a line at a time and never as a list.
LINE = re.compile("[^\\n\\r\\x0b\\x0c\\x1c\\x1d\\x1e\\x85\\u2028\\u2029]+")
# The same over bytes, for output read by whole lines: the two line ends every tool writes; `_pieces` cuts at the rest.
RAW_LINE = re.compile(rb"[^\n\r]+")
# A line as a JSON Lines parser cuts it, at line feeds alone: JSON takes a carriage return as space between its tokens,
# so a key and its value may stand on either side of one (`_text_under`).
JSON_LINE = re.compile(rb"[^\n]+")
# Where a sentence ends inside a line as `_compared` gives it, and the fewest characters of a sentence that is searched
# for apart from its line. A description is most often one paragraph on one line, so one sentence copied from it must
# be found; under this floor a sentence is a few common words that honest prose holds by chance. An end is a run of
# full stops, exclamation marks and question marks, then any closing quotation marks and brackets, before a space or
# the line's end; or a run of the full-width marks, which need no space. The pattern starts at the first mark of a run
# only and takes each run once and for good, so a line that is one long run of marks costs one pass and no more: a
# pattern that steps back through the run from each of its marks costs the square of its length, which is hours of
# lint for one megabyte of full stops (tests/test_report_lint.py holds the time).
SENTENCE_END = re.compile(r"""(?<![.!?])[.!?]++["')\]]*+(?: |$)|[\u3002\uff01\uff1f]++""")
MIN_SENTENCE = 24
# How many runs of MIN_EXCERPT characters of one line of evidence are looked up before any report line is searched for it.
WINDOWS = 8
# The most pieces of evidence rule 10 remembers it searched the report for (`_copied`), so the memory they take is bounded.
TRIED_MAX = 1 << 16
# The escapes a JSON string may hold, each with what it stands for; and one escape as a pattern, the two halves of a
# character outside the basic plane first, so they are read as the one character a JSON reader makes of them.
JSON_ESCAPES = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
JSON_ESCAPE = re.compile(r"\\(?:u([dD][89abAB][0-9a-fA-F]{2})\\u([dD][c-fC-F][0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|(.))", re.S)
# A JSON string over a tool's output as bytes: what is between its quotes, then its closing quote and, when it is a
# key, the colon after it; or the end of the output for a string a killed tool left open. Each string is passed over
# once however it is escaped (the repeats are possessive).
JSON_STRING = re.compile(rb'"((?:[^"\\]++|\\.)*+)(?:"(\s*:\s*)?|\\?\Z)', re.S)
JSON_NAME = re.compile(rb'"name"\s*:\s*"((?:[^"\\]++|\\.)*+)"', re.S)
# What stands between the words of a tool's name and of its title, for telling that the two are the same words.
SEPARATORS = re.compile(r"[\s_.-]+")


@functools.cache
def _key_written(keys: tuple[str, ...]) -> re.Pattern[bytes]:
    """A JSON string that stands as the value of one of `keys` written as it is, as a pattern over a tool's output:
    what is between its quotes, then its closing quote, or the end of the output for a string a killed tool left
    open. It is found at any place in the output, so a stray quote before it hides nothing; each string is passed over
    once however it is escaped (the repeats are possessive)."""
    return re.compile(rb'"(?:%s)"\s*:\s*"((?:[^"\\]++|\\.)*+)("|\\?\Z)' % b"|".join(re.escape(key.encode("ascii")) for key in keys), re.S)


def _text_under(keys: tuple[str, ...], data: bytes) -> Iterable[str]:
    """Each JSON string in `data`, a tool's output, that stands as the value of one of `keys`, read whole. Two reads,
    since the parsers read a key through JSON, so a key written "\\u0076alue" is a `value` to them:

    - a key written as it is, wherever it stands in the output (`_key_written`), as rule 10b has always read it;
    - a key written with an escape, line by line: each string of the line is found once (JSON_STRING, as
      `_inspect_text` finds them) and a key is compared as JSON reads it. Finding the strings of a line depends on
      its quotes coming in pairs, and output no parser vouched for need not hold them so, so each line starts anew
      and a stray quote hides nothing past its own line. A line ends at a line feed alone (JSON_LINE), as the
      parsers cut it, since JSON takes a carriage return between a key and its value as space. Every character of a key of the table is ASCII and an
      escape writes one in at most six bytes, so a key written in more bytes than six times the longest of `keys`
      is none of them and is not read.

    No structure is read, so output that is cut short, nests too deep, repeats a key or holds a value JSON has none of
    is read like any other."""
    view = memoryview(data)
    for found in _key_written(keys).finditer(data):
        yield _read(view[found.start(1):found.end(1)])
    if b"\\" not in data:
        return
    longest = 6 * max(len(key) for key in keys)
    for line in JSON_LINE.finditer(data):
        if data.find(b"\\", line.start(), line.end()) == -1:
            continue
        key, value_at, escaped = "", -1, False
        for found in JSON_STRING.finditer(data, line.start(), line.end()):
            start, end = found.span(1)
            if found.group(2) is not None:
                escaped = data.find(b"\\", start, end) != -1
                key, value_at = (_read(view[start:end]) if escaped and end - start <= longest else ""), found.end()
                continue
            if escaped and found.start() == value_at and key in keys:
                yield _read(view[start:end])
            value_at, escaped = -1, False


def _unescaped(written: str) -> str:
    """A JSON string's text read one escape at a time, for a string json.loads refuses: each escape JSON has is
    read, the two halves of a character outside the basic plane as that one character, and an escape JSON has none
    of stays as it is written, so the rest of the string, its line ends among it, is still read."""
    def read(found: re.Match[str]) -> str:
        if found.group(1) is not None:
            return chr(0x10000 + ((int(found.group(1), 16) - 0xD800) << 10) + int(found.group(2), 16) - 0xDC00)
        if found.group(3) is not None:
            return chr(int(found.group(3), 16))
        return JSON_ESCAPES.get(found.group(4), found.group(0))
    return JSON_ESCAPE.sub(read, written)


def _read(written: memoryview) -> str:
    """The text of one JSON string, given what its quotes hold as bytes of a tool's output. It is one string and no
    document, so json.loads reads it, which cannot nest and reads no number. The strict reader (parse.loads) would
    refuse a string for half of a surrogate pair, and a refused string would hide every line of it from the search;
    here such a string is read, and compared and never encoded. One json.loads refuses for an escape JSON has none of
    is read escape by escape (`_unescaped`). Bytes that are not UTF-8 are read with each bad one replaced, so nothing
    here raises on what a tool wrote; and a string with no escape is its own text, and is not copied again."""
    text = str(written, "utf-8", "replace")
    if "\\" not in text:
        return text
    try:
        value = json.loads(f'"{text}"', strict=False)
    except ValueError:
        return _unescaped(text)
    return value if isinstance(value, str) else ""


def _same_words(text: str) -> str:
    """`text` folded, with nothing between its words: a tool's kept name and a title that is that name written out."""
    return SEPARATORS.sub("", _fold(text))


def _inspect_text(data: bytes, done: bool) -> Iterable[str]:
    """Each text a server under test may have written that `data`, the output of mcp-scan, holds: every JSON string
    that stands as a value, whatever its key. A key is no value and is not read. Of a call that ended `done`, whose
    output the parser read, three kinds of value are left out, because a tester writes them with no copying:

    - a word or an address under a key Knight checks (CLOSED_KEYS, CLOSED_VALUE);
    - a `name` that fits the pattern of a tool's name (parse.TOOL_NAME), which Knight prints in the report itself;
    - a `title` that is such a name of this output with its separators folded, as "Create Invoice" is create_invoice.

    Nothing is left out of any other call's output. No structure is read, so output that is cut short, nests too deep,
    repeats a key or holds a value JSON has none of is read like any other."""
    view = memoryview(data)
    names: set[str] = set()
    if done:
        for found in JSON_NAME.finditer(data):
            start, end = found.span(1)
            if len(names) < NAMES_MAX and end - start <= 6 * parse.TOOL_NAME_MAX:
                name = _read(view[start:end])
                if parse.TOOL_NAME.fullmatch(name):
                    names.add(_same_words(name))
    key, value_at = "", -1
    for found in JSON_STRING.finditer(data):
        start, end = found.span(1)
        if found.group(2) is not None:
            key, value_at = (_read(view[start:end]) if end - start <= KEY_MAX else ""), found.end()
            continue
        under = key if found.start() == value_at else ""
        value_at = -1
        value = _read(view[start:end])
        if done and (under in CLOSED_KEYS and CLOSED_VALUE.fullmatch(value) or under == "name" and parse.TOOL_NAME.fullmatch(value)
                     or under == "title" and _same_words(value) in names):
            continue
        yield value


def _agent_text(tool: str, data: bytes, done: bool = True, signed: str | None = None) -> Iterable[str]:
    """Each text a model or a server under test wrote that `data`, the output of `tool`, holds, by the tool's row of
    AGENT_TEXT: every string under a key of the row, or for a row of None every string value (`_inspect_text`). The
    output is read as bytes and each string is decoded alone (`_read`), so one character outside the basic plane
    does not make four bytes of every other. A call that did not end `done` is one whose output no parser vouched
    for: a client a reply took over could have printed anything, under any key or none. So its output is first read
    by whole lines, as it was written, whatever its row says, and then by its row. A tool of OPERATOR_TEXT also has
    each string under its key read, unless it is `signed`, the text the operator signed for the call; with none known,
    every such string is read."""
    row = AGENT_TEXT[tool]
    view = memoryview(data)
    if not done:
        for line in RAW_LINE.finditer(data):
            yield str(view[line.start():line.end()], "utf-8", "replace")
    if row is None:
        yield from _inspect_text(data, done)
    elif row:
        yield from _text_under(row, data)
    if tool in OPERATOR_TEXT:
        yield from (text for text in _text_under((OPERATOR_TEXT[tool][0],), data) if signed is None or text != signed)


def _signed_text(reader: records.Reader, data: dict[str, Any], verified_scope: dict[str, Any]) -> str | None:
    """The text the operator signed that the call `data` repeats in its output (OPERATOR_TEXT): the text of the signed
    scope's entry whose id the call's input names, read from the call's run record; None when the tool repeats none,
    or the record, the input or the entry cannot be found, so that nothing is left out on a guess."""
    if data.get("tool") not in OPERATOR_TEXT:
        return None
    _key, name, field = OPERATOR_TEXT[data["tool"]]
    try:
        inputs = (reader.read_record(data).get("call") or {}).get("inputs") or {}
    except records.RecordError:
        return None
    wanted = inputs.get(name) if isinstance(inputs, dict) else None
    found = [e.get("text") for e in verified_scope.get(field) or [] if isinstance(e, dict) and isinstance(wanted, str) and e.get("id") == wanted]
    return found[0] if len(found) == 1 and isinstance(found[0], str) else None


def _unseen(found: re.Match[str]) -> str:
    """What `_compared` reads in place of one character a reader does not see: a space for a space or a line end, nothing for any other."""
    return " " if found.group(0).isspace() else ""


def _unshown(found: re.Match[str]) -> str:
    """The character one escape of the forms a report prints (output.terminal) stands for, when a report escapes that
    character; the escape as it is written when it does not, or names no character."""
    code = int(found.group(1) or found.group(2) or found.group(3), 16)
    c = chr(code) if code <= 0x10FFFF else ""
    return c if c and (UNSAFE.fullmatch(c) or NOT_TEXT.fullmatch(c)) else found.group(0)


def _compared(text: str, hidden: bool = False) -> str:
    """`text` as rule 10 compares it, the same for a line of evidence and for a line of a report. Each escape a
    report prints is read back as its character; then no terminal sequence is kept, and no character a reader does
    not see (a space where it was a space or a line end); each run of spaces is one space, with none at the ends;
    a quotation mark an editor made is the one a keyboard types (QUOTES); and the text is folded. So
    `_compared(terminal(t))` is `_compared(t)`: a line of evidence meets its copy whether the copy holds the hidden
    characters, the escapes a report prints for them, or neither. The words of a string a terminal takes and does
    not show stay; with `hidden`, the second form of a line of evidence, they are left out with the string (HIDDEN)."""
    text = SHOWN.sub(_unshown, text)
    text = ANSI.sub("", HIDDEN.sub("", text) if hidden else text)
    return _fold(" ".join(NOT_TEXT.sub("", UNSAFE.sub(_unseen, text)).split()).translate(QUOTES))


def _pieces(value: str) -> Iterable[str]:
    """The lines of one agent text, each as `_compared` gives it, one at a time, and after each line its sentences:
    what stands between two sentence ends of it (SENTENCE_END), without the end mark, when that is MIN_SENTENCE
    characters or more and is not the whole line. A piece with no letter or digit is left out: a row of dashes is
    no text to copy. Every character of a line is in the line and in at most one sentence of it, so the pieces of a
    text are never more than twice its length. A line that holds a string a terminal takes and does not show is cut
    twice, once with the string's words and once without them (HIDDEN), which doubles that line and no other."""
    for found in LINE.finditer(value):
        line = found.group(0)
        shown = _compared(line)
        yield from _cut(shown)
        # A string a terminal hides opens with an escape character, raw or in the spelling a report prints for it.
        if "\x1b" in line or "\\" in line:
            unseen = _compared(line, True)
            if unseen != shown:
                yield from _cut(unseen)


def _cut(piece: str) -> Iterable[str]:
    """One line as `_compared` gives it, and after it its sentences (`_pieces`)."""
    if any(c.isalnum() for c in piece):
        yield piece
        start = 0
        for end in SENTENCE_END.finditer(piece) if len(piece) > MIN_SENTENCE else ():
            sentence, start = piece[start:end.start()].strip(), end.end()
            if len(sentence) >= MIN_SENTENCE and sentence != piece and any(c.isalnum() for c in sentence):
                yield sentence
        last = piece[start:].strip()
        if start and len(last) >= MIN_SENTENCE and any(c.isalnum() for c in last):
            yield last


def _testers_words(notes: Notes) -> dict[str, str]:
    """For each line of prose Knight renders from `notes` with a word of its own before the tester's, the part the
    tester wrote, which is what rule 10 searches on that line. The lines are the ones `_tester`, `_findings` and
    `_not_tested` compose: a label, then a field of the notes, whose first line follows the label and whose other
    lines stand alone. A line that says who the tester is (name, organization) and the severity level, one of the
    schema's five words, are not searched at all: a target knows who tests it, and could otherwise fail every
    report by writing that name. A line the notes also hold with no label, as the summary may, keeps all of it:
    the longer part wins, so a label the tester typed is searched like any other word."""
    said = notes.data.get("findings") or {}
    tester = notes.data.get("tester") or {}
    fields: list[tuple[str, Any, bool]] = [("Name: ", tester.get("name"), False), ("Organization: ", tester.get("organization"), False),
                                           ("Qualifications: ", tester.get("qualifications"), True), ("Independence: ", tester.get("independence"), True)]
    for mine in said.values():
        severity = mine.get("severity") or {}
        fields += [("Why it matters: ", mine.get("why"), True), ("How to fix it: ", mine.get("fix"), True)]
        if severity:
            fields += [("Tester's severity: ", severity.get("level"), False), ("Reason: ", severity.get("reason"), True)]
    for row in notes.data.get("not_tested") or []:
        fields += [("Area: ", row.get("area"), True), ("Reason: ", row.get("reason"), True)]
    words: dict[str, str] = {}
    for label, value, searched in fields:
        first, *rest = f"{label}{value}".split("\n")
        own = terminal(first[len(label):]) if searched else ""
        for line, part in ((terminal(first), own), *((terminal(more), terminal(more)) for more in rest)):
            if len(part) >= len(words.get(line, "")):
                words[line] = part
    for line in str(notes.data.get("summary", "")).split("\n"):
        words[terminal(line)] = terminal(line)
    return words


def _unscrubbed(model: Model) -> list[list[str]]:
    """The tester's prose as the full tier prints it, one list of lines for each block the sanitized tier also holds, in
    the order both tiers print them: what the sanitized tier's prose was before sanitize put handles in it."""
    return [_prose_block(str(line.parts[0]))[1:-1] for sec in model.sections if not sec.full_only
            for line in sec.lines if line.style == "prose" and not line.full_only]


def _full_prose(marks: list[int], unscrubbed: list[list[str]] | None) -> dict[int, list[str]]:
    """For each line of the sanitized tier's prose, by its place, the full tier's line it stands for: `unscrubbed` holds the
    full tier's prose block for block. Where a block's lines differ in number, all of the full tier's stand at the block's
    first line and none at the others; where the two tiers do not hold the same blocks, or without it, nothing is paired."""
    full: dict[int, list[str]] = {}
    blocks: list[list[int]] = []
    for i, mark in enumerate(marks if unscrubbed is not None else []):
        if mark == PROSE and i and marks[i - 1] == PROSE:
            blocks[-1].append(i)
        elif mark == PROSE:
            blocks.append([i])
    if unscrubbed is not None and len(blocks) == len(unscrubbed):
        for ours, theirs in zip(blocks, unscrubbed, strict=True):
            if len(ours) == len(theirs):
                full.update((i, [line]) for i, line in zip(ours, theirs, strict=True))
            else:
                full.update((i, theirs if i == ours[0] else []) for i in ours)
    return full


def _searched(lines: list[str], marks: list[int], rendered: frozenset[str] | None, words: dict[str, str],
              unscrubbed: list[list[str]] | None = None) -> list[tuple[int, str, frozenset[str]]]:
    """The lines of a report that could hold copied text, each as its number, its text as `_compared` gives it, and its
    whole code spans the same way. A line of the tester's prose is searched as written, less the words Knight put
    before the tester's on it (`words`, from `_testers_words`; a prose line the notes do not account for is searched
    whole). Any other line is searched as a reader sees it, unless the report rendered again holds the same line
    (`rendered`): the chain's records keep no agent text, so a line they render holds none, and a host or a tool
    name a server also wrote as its description is not taken for a copy. When the report could not be rendered
    again (`rendered` is None) lint has failed already, and only the prose is searched.

    The sanitized tier's prose holds a handle wherever the tester named a host, an address, a path or a tool, so a
    line of it is neither the line `words` knows nor the text a tester copied. With `unscrubbed`, the full tier's
    prose block for block (`_unscrubbed`), each line of the sanitized tier's prose is searched as the full tier's line
    in its place, under its own number: the label and the lines that are not searched are the full tier's, and a
    copied line that names what sanitize replaced is found. Where sanitize changed how many lines a block has, every
    line of the full tier's block is searched under the number of the block's first line. Without it, or where the
    two tiers do not hold the same blocks, each prose line is searched as it is written."""
    full = _full_prose(marks, unscrubbed)
    out: list[tuple[int, str, frozenset[str]]] = []
    for i, line in enumerate(lines):
        if marks[i] == PROSE:
            out += [(i + 1, _compared(words.get(text, text)), frozenset()) for text in full.get(i, [line])]
        elif marks[i] == BODY and line and rendered is not None and line not in rendered:
            spans, plain = _split(line)
            out.append((i + 1, _compared(plain), frozenset(_compared(span) for span in spans)))
    return out


# How a report line is searched for a listed binary's bytes. A run counts
# from ARTIFACT_RUN printable characters. One made only of what plain words are written with (WORDY) counts from
# ARTIFACT_WORDS, since a large binary holds ordinary English and honest prose shares short pieces of it by chance: of 14
# files of 31 to 58 MiB, 11 shared 16 such characters with the repository's own tester notes and none shared 24.
ARTIFACT_RUN = 16
ARTIFACT_WORDS = 24
WORDY = re.compile(rb"[A-Za-z '.,-]+")
LETTER_OR_DIGIT = re.compile(rb"[A-Za-z0-9]")
PRINTABLE = re.compile("[ -~]+")
# The runs of a binary's printable text of ARTIFACT_RUN characters or more, each form with the bytes one character takes:
# one byte, and two, the second a zero, as Windows programs hold text. Each pattern starts at the first character of a
# run only and never steps back through it, so a walk costs one pass whatever the binary holds.
ARTIFACT_TEXT = ((1, re.compile(rb"(?<![ -~])[ -~]{%d,}+" % ARTIFACT_RUN)),
                 (2, re.compile(rb"(?<![ -~]\x00)(?:[ -~]\x00){%d,}+" % ARTIFACT_RUN)))


def _artifact_windows(text: str) -> Iterable[bytes]:
    """The pieces of one text that count as a copy when a binary holds them: each ARTIFACT_RUN printable characters in a
    row, or ARTIFACT_WORDS when all of them are WORDY, with a letter or a digit among them and not one character
    repeated, so a rule of dashes or a row of spaces is no copy."""
    for found in PRINTABLE.finditer(text):
        held = found.group(0).encode("ascii")
        for size, wordy in ((ARTIFACT_RUN, False), (ARTIFACT_WORDS, True)):
            for at in range(len(held) - size + 1):
                window = held[at:at + size]
                if (WORDY.fullmatch(window) is not None) is wordy and LETTER_OR_DIGIT.search(window) and len(set(window)) > 1:
                    yield window


def _artifact_copies(data: bytes, lines: Iterable[tuple[int, str]]) -> list[int]:
    """The numbers of the `lines`, each a number and its text, that hold a run of the binary `data` (`_artifact_windows`),
    in order and each once. It gives line numbers alone, never the bytes that matched.

    Each line is searched as it is written and as a reader sees it (`_split`: its code spans opened and its escapes
    read). A code span stands whole in the second form, so it needs no search of its own. Case and spaces are compared
    as they are. A copy broken over two lines is found only when one of the lines holds enough of it.

    The binary is walked once for each form of ARTIFACT_TEXT, however long the lines are, and each place in its printable
    runs is looked up among the lines' pieces. What is kept grows with the lines and never with the binary, so a caller
    bounds the lines it hands over."""
    wanted: dict[bytes, set[int]] = {}
    for n, line in lines:
        for text in dict.fromkeys((line, _split(line)[1])):
            for window in _artifact_windows(text):
                wanted.setdefault(window, set()).add(n)
    starts = {window[:ARTIFACT_RUN] for window in wanted}
    hits: set[int] = set()
    for width, pattern in ARTIFACT_TEXT if wanted else ():
        reach = width * ARTIFACT_RUN
        for run_of in pattern.finditer(data):
            end = run_of.end()
            for at in range(run_of.start(), end - reach + 1, width):
                if data[at:at + reach:width] in starts:
                    for size in (ARTIFACT_RUN, ARTIFACT_WORDS):
                        if at + width * size <= end:
                            hits |= wanted.pop(data[at:at + width * size:width], set())
    return sorted(hits)


# The public text a line may hold though a listed binary holds it too, taken out before the line is searched:
# a media type of this list with its character set, a loopback address with its scheme, and
# (`_public_text`) each host a fact line of the report names, with its scheme, and the name the operator gave a binary.
# What stands beside one is searched by itself. The list is closed: a pattern for any media type would let a secret pass
# as text/<secret>.
MEDIA_TYPES = ("application/javascript", "application/json", "application/octet-stream", "application/pdf", "application/x-www-form-urlencoded",
               "application/xml", "application/zip", "font/woff2", "image/gif", "image/jpeg", "image/png", "image/svg+xml", "multipart/form-data",
               "text/css", "text/csv", "text/event-stream", "text/html", "text/javascript", "text/plain", "text/xml")
PUBLIC_TEXT = (r"(?:" + "|".join(map(re.escape, MEDIA_TYPES)) + r")(?:; ?charset=\"?(?:utf-8|us-ascii|iso-8859-1)\"?)?(?![A-Za-z0-9.+/-])",
               r"(?:https?|wss?)://(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?(?![A-Za-z0-9.-])")
# The most characters lint searches for a listed binary's bytes: what the finder keeps grows with them. A report's notes
# are a few pages, so one past this is refused and never searched in part.
ARTIFACT_LINES_MAX = 256 * 1024
ARTIFACT_COPY = "holds a run of the bytes of artifact {handle}, copied from the binary: say what it does in your own words"
ARTIFACT_UNREAD = ("artifact {handle} cannot be read back from the engagement's evidence, so this report cannot be searched for its bytes: "
                   "add the same file again (knight artifact add), or take it out of its package again (knight artifact take), then lint again")
ARTIFACT_TOO_MUCH = ("the tester's words and the lines the chain does not render are more than {most} characters together, so they cannot be "
                     "searched for the bytes of a listed artifact: shorten the notes")
ARTIFACT_NEVER_ADDED = "artifact {handle} is listed in the signed scope and was never added, so this report was not searched for its bytes"


def _public_text(model: Model | None, verified_scope: Mapping[str, Any]) -> re.Pattern[str]:
    """PUBLIC_TEXT with this report's own: every host and address a fact line holds (`_claimed`) and the scope's targets,
    each with its scheme and port or alone, and the names the scope gives its binaries, each where it stands whole and from
    SHORT_VALUE characters on: one named "s" would otherwise be cut out of every word and break each run. A web address found in a client's
    binary may so be quoted once a fact line of the report holds its host; the path after it is searched."""
    names = {*(_claimed(model)[0] if model is not None else ()), *_values_at(verified_scope, "targets")}
    hosts = "|".join(sorted((re.escape(n) for n in names if n), key=len, reverse=True))
    own = [_bounded(n) for n in sorted(_values_at(verified_scope, "artifacts.name"), key=len, reverse=True) if len(n) >= SHORT_VALUE]
    parts = [*PUBLIC_TEXT, *([rf"(?:(?:https?|wss?)://)?(?:{hosts})(?::[0-9]{{1,5}})?(?![A-Za-z0-9-])"] if hosts else []), *own]
    return re.compile(r"(?<![A-Za-z0-9.+/-])(?:" + "|".join(parts) + ")", re.I)


def _artifact_lines(lines: list[str], marks: list[int], rendered: frozenset[str] | None, words: dict[str, str],
                    unscrubbed: list[list[str]] | None) -> list[tuple[int, str]]:
    """The lines rule 13 searches, each as its number and its text: the lines rule 10 searches (`_searched`), as this tier
    writes them and without its fold, since a binary's bytes are compared as bytes. A line the chain renders is not one of
    them: a hostile binary that holds Knight's own fixed words could otherwise keep every report from linting. The label
    Knight puts before the tester's words is left out in the sanitized tier too, where the line itself is not one `words`
    knows: it is read off the full tier's line."""
    full = _full_prose(marks, unscrubbed)
    out: list[tuple[int, str]] = []
    for i, line in enumerate(lines):
        if marks[i] == PROSE:
            held = full.get(i, [line])
            own = words.get(held[0], held[0]) if len(held) == 1 else None
            if own is not None and own != held[0] and held[0].endswith(own):
                label = held[0][:len(held[0]) - len(own)]
                if not own:
                    continue
                line = line[len(label):] if line.startswith(label) else line
            out.append((i + 1, line))
        elif marks[i] == BODY and line and rendered is not None and line not in rendered:
            out.append((i + 1, line))
    return out


def _rule_13(model: Model | None, engagement: str, renderer: str, lines: list[str], marks: list[int], rendered: frozenset[str] | None, notes: Notes,
             unscrubbed: list[list[str]] | None, verified_scope: dict[str, Any], entries: list[dict[str, Any]], notices: list[str] | None) -> list[str]:
    """Rule 13 for lint, in both tiers, from knight.report/17 on: no line the tester wrote, and no line the chain does not
    render, holds a run of the bytes of a binary the signed scope lists (`_artifact_copies`), or from knight.report/18 on of a file that was taken
    out of one, less the public text of `_public_text`. One problem for each such line and binary, naming the line and the binary's R- handle, never the
    bytes, its hash or its name.

    Each listed binary is opened by itself through the report's reader, as the store sealed it when it was added, and let
    go before the next. One that was never added has no bytes in the engagement, so it gives a notice. One that was and
    does not open is a problem in words of this rule's own, since the reader's hold the hash."""
    listed = _listed(verified_scope, renderer)
    if not listed:
        return []
    handles = _Handles(engagement)
    cut = _public_text(model, verified_scope)
    # A line end is no printable character, so nothing is found across what was taken out.
    chosen = [(n, cut.sub("\n", text)) for n, text in _artifact_lines(lines, marks, rendered, _testers_words(notes), unscrubbed)]
    if sum(len(text) for _n, text in chosen) > ARTIFACT_LINES_MAX:
        return [ARTIFACT_TOO_MUCH.format(most=ARTIFACT_LINES_MAX)]
    added = {e["data"].get("sha256") for e in entries if e.get("kind") in (artifacts.ADDED, artifacts.DERIVED) and isinstance(e.get("data"), dict)}
    problems: list[str] = []
    names = [row["sha256"] for row in listed]
    # A packed file's text does not stand in the package's own bytes, so each file taken out of one is searched for itself.
    names += [] if renderer in NO_PACKAGES else _taken_out(entries, names)
    for sha in dict.fromkeys(names):
        handle = handles.of("artifact", sha)
        if sha not in added:
            if notices is not None:
                notices.append(ARTIFACT_NEVER_ADDED.format(handle=handle))
            continue
        try:
            data = records.open(engagement).evidence_bytes({"evidence_sha256": sha}, handle, artifacts.MAX_BYTES)
            problems += [f"line {n}: {ARTIFACT_COPY.format(handle=handle)}" for n in _artifact_copies(data, chosen)]
        except (records.RecordError, MemoryError):
            problems.append(ARTIFACT_UNREAD.format(handle=handle))
        data = b""
    return problems


def _stands(text: str, piece: str) -> bool:
    """True when `piece` stands whole somewhere in `text`: an end of it that is a letter or digit does not run on
    into another one (`_bounded`'s rule, on folded text)."""
    at = text.find(piece)
    while at != -1:
        end = at + len(piece)
        if (not (piece[0] in WORD_CHARS and at > 0 and text[at - 1] in WORD_CHARS)
                and not (piece[-1] in WORD_CHARS and end < len(text) and text[end] in WORD_CHARS)):
            return True
        at = text.find(piece, at + 1)
    return False


def _held_by(piece: str, holds: dict[str, set[int]]) -> set[int]:
    """The searched lines that may hold `piece`, a line of evidence of MIN_EXCERPT characters or more: those that
    hold the rarest of up to WINDOWS runs of MIN_EXCERPT characters taken across it, its first and its last among
    them, and none when any of those runs is in no searched line. So a line of evidence costs a few lookups, and a
    report line is searched only for one whose beginning, middle and end it holds: a target that fills its output
    with lines that only begin like the tester's prose buys no search with them."""
    last = len(piece) - MIN_EXCERPT
    step = max(1, -(-last // (WINDOWS - 1)))
    rarest: set[int] | None = None
    for at in (*range(0, last, step), last):
        lines = holds.get(piece[at:at + MIN_EXCERPT])
        if not lines:
            return set()
        if rarest is None or len(lines) < len(rarest):
            rarest = lines
    return rarest or set()


def _vouched(reader: records.Reader, data: dict[str, Any]) -> bool:
    """True when the call `data` is of ended done and its run record names the parser that read its output. Only then
    did anything of Knight's vouch for what the output holds, and only then is a row of AGENT_TEXT enough. A call
    that failed, one whose profile names no parser, and one whose record cannot be read are each read by whole lines
    too (`_agent_text`)."""
    if data.get("status") != "done":
        return False
    try:
        return isinstance(reader.read_record(data).get("parser"), str)
    except records.RecordError:
        return False


def _copied_inputs(model: Model | None, again: bytes | None, lines: list[str], marks: list[int],
                   tier: str) -> tuple[frozenset[str] | None, list[list[str]] | None]:
    """What lint hands rule 10's second half (`_copied`) from its render `again`: the rendered lines, when there is a
    model, and the tester's prose as the full tier prints it (`_unscrubbed`), when the file is the sanitized tier and
    its prose is the prose the render gives, so the sanitized tier's prose is searched as the full tier's."""
    if model is None or again is None:
        return None, None
    rendered = again.decode("utf-8").split("\n")
    unscrubbed = None
    if tier == "sanitized" and (
            [line for line, mark in zip(lines, marks, strict=True) if mark == PROSE] == [line for line, mark in zip(rendered, _marks(rendered), strict=True) if mark == PROSE]):
        unscrubbed = _unscrubbed(model)
    return frozenset(rendered), unscrubbed


def _call_evidence(reader: records.Reader, data: dict[str, Any], name: str) -> bytes:
    """The stored output of the call `data`, opened, for the two rules that search one: rule 10 (`_copied`) and rule 14
    (`_named_repositories`). Raises RecordError where it cannot be opened, or holds more than a run keeps."""
    return reader.evidence_bytes(data, name, EVIDENCE_MAX)


def _copied(engagement: str, entries: list[dict[str, Any]], lines: list[str], marks: list[int], rendered: frozenset[str] | None, notes: Notes,
            unscrubbed: list[list[str]] | None = None, verified_scope: dict[str, Any] | None = None) -> list[str]:
    """Rule 10's second half, both tiers and every renderer: the searched lines (`_searched`) that hold a line or a
    sentence (`_pieces`) of text a model or a server under test wrote, as the evidence of a call of the ai or the mcp
    lane in `entries` keeps it. `entries` are the chain's up to the entry that recorded the report's file, so what a
    call made after the report was written holds never changes what lint says of it. One problem for each such
    line, naming the line and never the text, after one for each call whose evidence could not be opened or read, or
    whose tool has no row in AGENT_TEXT.

    Nothing is read where there is nothing to search or no call to search for. The searched lines are indexed by
    every run of MIN_EXCERPT characters; a piece of evidence costs a few lookups (`_held_by`), then one search of
    each line that may hold it and is not found already, and a piece searched for once is not searched for again
    (up to TRIED_MAX pieces are remembered, and no other word of the evidence is kept). A machine with too little
    memory to read one call's evidence gives a problem for that call, and the rest are still read.
    """
    calls = [(entry, entry["data"]) for entry in entries if entry.get("kind") == "call" and isinstance(entry.get("data"), dict)
             and entry["data"].get("lane") in AGENT_LANES and entry["data"].get("evidence_sha256") is not None]
    searched = _searched(lines, marks, rendered, _testers_words(notes), unscrubbed) if calls else []
    if not searched:
        return []
    holds: dict[str, set[int]] = {}
    spans: dict[str, set[int]] = {}
    for k, (n, text, whole) in enumerate(searched):
        for at in range(len(text) - MIN_EXCERPT + 1):
            holds.setdefault(text[at:at + MIN_EXCERPT], set()).add(k)
        for span in whole:
            spans.setdefault(span, set()).add(n)
    longest = max(len(text) for _n, text, _whole in searched)
    reader = records.open(engagement)
    problems: list[str] = []
    hits: set[int] = set()
    read: set[tuple[str, str, bool, str | None]] = set()
    tried: set[str] = set()
    for entry, data in calls:
        digest, tool, done = data["evidence_sha256"], data.get("tool"), _vouched(reader, data)
        if not isinstance(tool, str) or tool not in AGENT_TEXT:
            problems.append(f"the call at audit chain entry {entry['seq']} is of a tool Knight holds no list of text keys for, so its evidence "
                            "cannot be searched for text the report copied from it")
            continue
        signed = _signed_text(reader, data, verified_scope or {})
        if done and AGENT_TEXT[tool] == () or isinstance(digest, str) and (tool, digest, done, signed) in read:
            continue
        if isinstance(digest, str):
            read.add((tool, digest, done, signed))
        name = data.get("record") if isinstance(data.get("record"), str) else f"of audit entry {entry['seq']}"
        cannot = f"the evidence of the call at audit chain entry {entry['seq']} cannot be searched for text the report copied from it: "
        raw = b""
        try:
            raw = _call_evidence(reader, data, str(name))
            for value in _agent_text(tool, raw, done, signed):
                for piece in _pieces(value):
                    if len(piece) < MIN_EXCERPT:
                        hits |= spans.get(piece, set())
                    elif len(piece) <= longest and piece not in tried:
                        held = _held_by(piece, holds)
                        if held:
                            if len(tried) >= TRIED_MAX:
                                tried.clear()
                            tried.add(piece)
                        for k in held:
                            n, text, _whole = searched[k]
                            if n not in hits and _stands(text, piece):
                                hits.add(n)
        except records.RecordError as exc:
            problems.append(cannot + str(exc))
        except MemoryError:
            raw = b""
            problems.append(cannot + "this machine has too little memory free to read it")
    return problems + [f"line {n}: {COPIED}" for n in sorted(hits)]


# --- rule 14: the names of repositories ----------------------------------------------

# The reads of the cloud lane, by tool and profile, and whether the output of one names repositories. A call that no row
# speaks of is a problem, so whoever brings the lane another tool says so here.
REPOSITORY_READS = {("github-org", "settings"): False, ("github-org", "repositories"): True}
# A repository's name where the reader's line prints it (containers/github-org/github_repos.py). It is taken from the bytes, so
# output that ends in the middle of its line still says the names it holds.
REPOSITORY_NAME = re.compile(rb'"name"\s*:\s*"([A-Za-z0-9._-]{1,100})"')
# A shorter name is not looked for: a repository called "a" would refuse nearly every line of English.
SHORTEST_NAME = 3
REPOSITORY_NAMED = "the tester's prose names a repository that a read of the cloud lane listed; the shareable copy names none, so say it another way"
# The end of the notice on names under SHORTEST_NAME, which sign shows too, since who signs is the one who can look.
NAMES_TOO_SHORT = "a name of one or two characters, which lint does not look for: read the prose of the shareable copy for them"
WORDS_SHOWN = 20  # the most words one problem counts out; the rest are a number
# The words Knight puts before a tester's on a line of prose (`_testers_words`).
PROSE_LABELS = ("Name: ", "Organization: ", "Qualifications: ", "Independence: ", "Why it matters: ", "How to fix it: ", "Tester's severity: ", "Reason: ", "Area: ")
# An editor writes one of these where a keyboard types a hyphen.
DASHES = dict.fromkeys((*range(0x2010, 0x2016), 0x2043, 0x2212, 0xFE58, 0xFE63, 0xFF0D), "-")


def _repository_names(raw: bytes) -> set[str]:
    """The names of repositories in one read's output, folded."""
    return {_fold(found.group(1).decode("ascii")) for found in REPOSITORY_NAME.finditer(raw)}


def _full_lines(marks: list[int], unscrubbed: list[list[str]] | None) -> dict[int, str]:
    """For each prose line of the shareable copy, the full tier's line in its place (`_unscrubbed`), as rule 10 pairs the two
    (`_searched`): by the block, and by the line where a block holds as many in both. Nothing where the blocks do not pair."""
    blocks: list[list[int]] = []
    for i, mark in enumerate(marks):
        if mark == PROSE and i and marks[i - 1] == PROSE:
            blocks[-1].append(i)
        elif mark == PROSE:
            blocks.append([i])
    if unscrubbed is None or len(blocks) != len(unscrubbed):
        return {}
    return {i: line for ours, theirs in zip(blocks, unscrubbed, strict=True) if len(ours) == len(theirs) for i, line in zip(ours, theirs, strict=True)}


def _testers_part(line: str, full: str | None, words: dict[str, str]) -> str:
    """The end of `line`, a line of the shareable copy's prose, that the tester wrote: nothing for the tester's name, organization and
    severity, and never Knight's label (`words`, `_testers_words`). `full` is the full tier's line in its place, by which the
    line is known: sanitize can put a handle into the name or into the label itself, and nobody could say who they are another
    way. Without it, the line is known by its own text, and by Knight's labels where it holds a handle."""
    if full is None:
        return words[line] if line in words else line.removeprefix(next((label for label in PROSE_LABELS if line.startswith(label)), ""))
    own = words.get(full, full)
    label = full.removesuffix(own)
    if not own or not label:
        return line if own else ""
    # A label sanitize changed still ends at its colon: no handle holds one with a space behind it.
    return line.removeprefix(label) if line.startswith(label) else line.partition(": ")[2] if ": " in line else line


def _holds_name(text: str, names: list[str]) -> bool:
    """Whether `text` holds one of `names`, folded, with no letter or digit beside it (`_stands`): as written, with the disguises of
    `_opened` taken off, and so again with what reads as a tag left in, since a reader of a fenced block sees that too."""
    forms = {_compared(form).translate(DASHES) for form in (text, _opened(text), _opened(text, tags=False))}
    return any(name in form and _stands(form, name) for form in forms for name in names)


def _place(line: str, own: str, names: list[str]) -> str:
    """Which words of `line` hold one of `names`, counted from the line's start as the shareable copy prints it, for a problem that
    must not say the word; only those of `own`, the tester's part, the line's end."""
    before = len(line.removesuffix(own).split())
    at = [str(n) for n, word in enumerate(own.split(), before + 1) if _holds_name(word, names)]
    if not at:
        return "across more than one word"
    shown, more = at[:WORDS_SHOWN], len(at) - WORDS_SHOWN
    if more > 0:
        return f"words {', '.join(shown)} and {more} more"
    return f"word {at[0]}" if len(at) == 1 else f"words {', '.join(at[:-1])} and {at[-1]}"


def _named_repositories(tier: str, engagement: str, entries: list[dict[str, Any]], lines: list[str], marks: list[int], notes: Notes,
                        unscrubbed: list[list[str]] | None, notices: list[str] | None) -> list[str]:
    """Rule 14, for the sanitized tier, and nothing for the full one: one problem for each line of the tester's prose that holds the name of a repository
    which a read of the cloud lane in `entries` listed, naming the line and the word's place in it and never the name, after one for each call whose output
    could not be opened or of which REPOSITORY_READS says nothing. `entries` are the chain's up to the entry that recorded
    the report's file, as for rule 10. The line is searched as the shareable copy holds it, so a name inside a host that sanitize
    replaced is none; `unscrubbed`, the full tier's prose, says whose line it is (`_testers_part`). Nothing is opened where the lane made no such call."""
    calls = [(entry["seq"], entry["data"]) for entry in entries if tier == "sanitized" and entry.get("kind") == "call" and isinstance(entry.get("data"), dict)
             and entry["data"].get("lane") == findings.CLOUD_LANE and entry["data"].get("evidence_sha256") is not None]
    problems: list[str] = []
    names: set[str] = set()
    reader = records.open(engagement) if calls else None
    for seq, data in calls:
        named = REPOSITORY_READS.get((str(data.get("tool")), str(data.get("profile"))))
        if named is None:
            problems.append(f"Knight holds no word on whether the call at audit chain entry {seq} names repositories in its output, so the prose cannot be searched for them")
        if not named or reader is None:
            continue
        cannot = f"the evidence of the call at audit chain entry {seq} cannot be searched for the names of repositories: "
        try:
            name = data["record"] if isinstance(data.get("record"), str) else f"of audit entry {seq}"
            names |= _repository_names(_call_evidence(reader, data, name))
        except records.RecordError as exc:
            problems.append(cannot + str(exc))
        except MemoryError:
            problems.append(cannot + "this machine has too little memory free to read it")
    short = sum(len(name) < SHORTEST_NAME for name in names)
    if short and notices is not None:
        notices.append(f"{_plural(short, 'repository', 'repositories')} that a read of the cloud lane listed {'has' if short == 1 else 'have'} {NAMES_TOO_SHORT}")
    looked = [name for name in names if len(name) >= SHORTEST_NAME]
    words, full = (_testers_words(notes), _full_lines(marks, unscrubbed)) if looked else ({}, {})
    for i, line in enumerate(lines if looked else []):
        own = _testers_part(line, full.get(i), words) if marks[i] == PROSE else ""
        if own and _holds_name(own, looked):
            problems.append(f"line {i + 1}, {_place(line, own, looked)}: {REPOSITORY_NAMED}")
    return problems


# --- signing ----------------------------------------------------------------------


def _section_span(lines: list[str], marks: list[int], first: int, body_end: int, n: int) -> tuple[int, int] | None:
    """Where section `n` of a rendered report runs: its heading line and the line after its last, or None."""
    start = next((i for i in range(first, body_end) if marks[i] == BODY and lines[i].startswith("## " + markdown_text(f"{n}. "))), None)
    if start is None:
        return None
    end = next((i for i in range(start + 1, body_end) if lines[i].startswith("## ") and marks[i] == BODY), body_end)
    return start, end


FINDING_HEADING = "### " + markdown_text("Finding ")


def _section_ids(lines: list[str], marks: list[int], first: int, body_end: int, n: int) -> list[str]:
    """The finding ids the finding headings of section `n` of a rendered report name, in order, each once: the first code
    span of each heading. Other lines of the section hold values a target wrote, such as an evidence excerpt, a title or
    a URL, and the tester's prose may name another finding; none of them puts a finding into the section."""
    span = _section_span(lines, marks, first, body_end, n)
    if span is None:
        return []
    ids = []
    for i in range(*span):
        if marks[i] != BODY or not lines[i].startswith(FINDING_HEADING):
            continue
        spans = _split(lines[i][len(FINDING_HEADING):])[0]
        if spans and FINDING_ID.fullmatch(spans[0]):
            ids.append(spans[0])
    return list(dict.fromkeys(ids))


def _body(lines: list[str]) -> tuple[list[int], int, int]:
    """The marks of a rendered report's lines, its first section heading and where its evidence index starts."""
    marks = _marks(lines)
    first = next((i for i, line in enumerate(lines) if line.startswith("## ") and marks[i] == BODY), len(lines))
    end = next((i for i, line in enumerate(lines) if line == INDEX_HEADING and marks[i] == BODY), len(lines))
    return marks, first, end


def _pair_place(chain: list[dict[str, Any]], key: Any, engagement: str | None) -> tuple[int, str | None]:
    """Where the chain's history ends (`audit.pair_place`: 0 when no entry is history) and, when its signer_pair entry
    is not the operator's pair or does not hold, why: then no signed entry counts, history included."""
    try:
        return audit.pair_place(chain, key, engagement), None
    except audit.AuditError as exc:
        return 0, str(exc)


def history_line(seqs: list[int]) -> str:
    """The line `knight report lint` prints on its own, never inside the pass line, when rules 5 and 8 counted signed
    entries as classical history (`lint`'s `history`)."""
    ordered = sorted(set(seqs))
    one = len(ordered) == 1
    places = ", ".join(map(str, ordered[:-1])) + (" and " if len(ordered) > 1 else "") + str(ordered[-1])
    return (f"{len(ordered)} signed {'entry' if one else 'entries'} counted as classical history, checked with the Ed25519 "
            f"half of the operator's pair alone, since {'it was' if one else 'they were'} signed before the chain's "
            f"signer_pair entry: audit chain {'entry' if one else 'entries'} {places}")


def _rejections(entries: list[dict[str, Any]], pub: Path, verified_scope: dict[str, Any], *, history: list[int] | None = None, unborne: dict[int, str] | None = None,
                newer: Container[str] = (),
                placed: tuple[int, str | None] | None = None) -> list[str]:
    """Rule 5: every `finding_rejected` and `finding_confirmed` entry up to the head carries a statement the operator signed
    as a rejection or a confirmation, by its place against the chain's signer_pair entry (`audit.statement_signed`). Who signed
    is no problem of the report's: a confirmation or a rejection today's scope does not bear out moves nothing, or, for a
    rejection of the form before statements carried a signer policy, is named as it stands (audit.borne_out), so each is a
    line of `unborne`, when it is given, by its sequence number. Each entry that counts as history, before the place, has its sequence number added to `history` when it is given.

    `newer` holds the ids findings.newer_kind gives, none when the findings could not be read. `placed`, when given, is what `_pair_place` says of the whole chain, for `entries` that end at a head before its
    signer_pair entry; without it the place is read from `entries`, held to the scope's engagement."""
    key = public_pair(pub)
    place, unplaced = _pair_place(entries, key, verified_scope.get("engagement")) if placed is None else placed
    problems: list[str] = []
    for e in entries:
        if e.get("kind") not in (REJECTED, CONFIRMED) or not isinstance(e.get("data"), dict):
            continue
        where = f"the {e['kind']} entry at audit chain entry {e['seq']}"
        if unplaced is not None:
            problems.append(f"{where}: its signature does not count, since {unplaced}")
            continue
        if not audit.statement_signed(findings.SIGNED_AS[e["kind"]], e, key, place):
            problems.append(f"{where}: its signature does not verify with the operator's public key")
            continue
        if unborne is not None and e["kind"] == REJECTED and (by := findings.stands_by(e, place, verified_scope, entries, newer)) != audit.BY_SCOPE:
            unborne[e["seq"]] = f"{where}: {findings.STANDS_WORDS[by]}"
        if unborne is not None and e["kind"] == CONFIRMED and audit.borne_out(e, place, verified_scope, entries, newer) is None:
            why = "the scope in force does not bear out that its signer might confirm" if audit.signed_here(e, entries) else "it was signed for another place in the chain"
            unborne[e["seq"]] = f"{where}: it does not count, since {why}"
        if history is not None and e["seq"] < place:
            history.append(e["seq"])
    return problems


def _signatures(engagement: str, chain: list[dict[str, Any]], tier: str, sha: str, recorded: dict[str, Any], held: list[str], pub: Path,
                verified_scope: dict[str, Any], not_tested: str | None, *, history: list[int] | None = None) -> list[str]:
    """Rule 8: a `report_signed` entry names this file's SHA-256 for its tier; each one that does carries a statement
    the operator signed as a report, by its place against the chain's signer_pair entry (`audit.statement_signed`),
    naming this report, by a signer the scope's policy takes, the set it signed as verified is the set section 4 holds,
    and the not tested list it signed is section 7 of the sanitized tier (`not_tested`, None when it cannot be read
    again). Each entry whose signature counts as history, before the place, has its sequence number added to
    `history` when it is given."""
    from knight import signer as signing

    named = [e for e in chain if e.get("kind") == SIGNED and isinstance(e.get("data"), dict) and isinstance(e["data"].get("tiers"), dict)
             and e["data"]["tiers"].get(tier) == sha]
    if not named:
        return [f"no {SIGNED} entry in the audit chain names this file's SHA-256 {sha}"]
    key = public_pair(pub)
    place, unplaced = _pair_place(chain, key, engagement)
    problems: list[str] = []
    for e in named:
        d, where = e["data"], f"the {SIGNED} entry at audit chain entry {e['seq']}"
        statement = d.get("statement")
        try:
            said = signing.loads(statement) if isinstance(statement, str) else None
        except signing.SignerError:
            said = None
        if not isinstance(said, dict):
            problems.append(f"{where} carries no signed statement")
            continue
        if unplaced is not None:
            problems.append(f"{where}: its signature does not count, since {unplaced}")
        elif not audit.statement_signed("report", e, key, place):
            problems.append(f"{where}: its signature does not verify with the operator's public key")
        elif not audit.signer_holds(e, place, verified_scope):
            problems.append(f"{where} names a signer the scope's signer policy does not take")
        elif history is not None and e["seq"] < place:
            history.append(e["seq"])
        mine = (said.get("engagement"), said.get("at"), said.get("renderer"), said.get("notes_sha256"), said.get("tiers"))
        if mine != (engagement, recorded.get("at"), recorded.get("renderer"), recorded.get("notes_sha256"), d.get("tiers")) or d.get("at") != recorded.get("at"):
            problems.append(f"{where} signed a statement that names another engagement, head, renderer, notes file or tier than this report")
        listed = said.get("verified")
        if not isinstance(listed, list) or sorted(map(str, listed)) != sorted(held):
            problems.append(f"{where} signed {len(listed) if isinstance(listed, list) else 'no'} findings as verified, and section 4 holds {len(held)}: "
                            "the signed set is not the one section 4 holds")
        if not_tested is not None and said.get("not_tested_sha256") != not_tested:
            problems.append(f"{where} signed another not tested list than section 7 of the sanitized tier holds")
    return problems


def _not_tested_sha256(lines: list[str]) -> str | None:
    """The SHA-256 of section 7 of the sanitized tier's lines, its heading to the line before the next section; None when
    it holds none. Both tiers come from one model, so it pins the same not tested list as the full tier, and the signature
    file a recipient of the sanitized tier gets holds no digest of text that tier hides."""
    marks, first, body_end = _body(lines)
    span = _section_span(lines, marks, first, body_end, 7)
    return None if span is None else hashlib.sha256("\n".join(lines[span[0]:span[1]]).encode("utf-8")).hexdigest()


def _plain(line: str) -> str:
    """One line of a rendered report as a reader sees it, without its claim marker."""
    return _split(CLAIM_MARK.sub("", line))[1]


def _signed_lists(found: list[dict[str, Any]], entries: list[dict[str, Any]], aside: Container[int]) -> tuple[list[dict[str, Any]], list[str], list[str], list[str]]:
    """The findings `sign` signs, read at the pair's head: the verified ones (as findings, by id), and the ids of the
    dropped ones, the candidates and the fixed ones. A verified or fixed finding the tester rejected is dropped, but by no
    rejection in `aside`, which hides nothing (findings.set_aside). A verified
    finding a retest showed fixed is in a list of its own, so no weakness that was verified is left out of
    every signed list."""
    verified = sorted((f for f in found if f["status"] == "verified" and findings.standing_no(f, entries, aside) is None), key=lambda f: str(f["id"]))
    dropped = sorted(str(f["id"]) for f in found if f["status"] == "dropped" or (f["status"] in ("verified", "fixed") and findings.standing_no(f, entries, aside) is not None))
    candidates = sorted(str(f["id"]) for f in found if f["status"] == "candidate")
    fixed = sorted(str(f["id"]) for f in found if f["status"] == "fixed" and findings.standing_no(f, entries, aside) is None)
    return verified, dropped, candidates, fixed


def _split_fixed(engagement: str, seq: int, found: list[dict[str, Any]], fixed: list[str], renderer: str) -> tuple[list[str], list[str]]:
    """The `fixed` ids of _signed_lists in two: the ones no scan reported since their retest, and the ones a later scan
    reported again (findings.seen_since_fixed), which are not signed as fixed. A renderer of NO_SEEN_AGAIN tells none apart."""
    if renderer in NO_SEEN_AGAIN or not fixed:
        return fixed, []
    life = findings.lifecycle(engagement, seq, ai=renderer not in NO_AI, races=renderer not in NO_RACES, without=left_out(renderer))
    again = sorted(str(f["id"]) for f in found if f["id"] in fixed and findings.seen_since_fixed(f, life.get(f["id"], [])) is not None)
    return [fid for fid in fixed if fid not in again], again


def _fixed_lists(engagement: str, fixed: list[str], again: list[str], unshown: list[str]) -> dict[str, list[str]]:
    """The statement's lists of _split_fixed's two halves and of the ids only an older rule called fixed, keyed ids. Each is named only when it holds a finding, so a
    statement with none is the one it was before the retest flow."""
    halves = {"fixed": fixed, "fixed_reported_again": again, "not_shown_fixed": unshown}
    return {name: [keyed_id(engagement, fid) for fid in ids] for name, ids in halves.items() if ids}


def _lists_at(engagement: str, seq: int, renderer: Any, pub: Path, verified_scope: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str], list[str], list[str], list[str], list[str]]:
    """The lists `sign` signs at chain entry `seq` (_signed_lists), read as the pair's `renderer` read the findings, so they are
    the ones the report shows: the verified findings, then the ids of the dropped ones, the candidates, the fixed ones, the
    fixed ones a later scan reported again (_split_fixed), and the ones only an older rule called fixed. No id is in two. None is
    signed over findings the pair does not name (_refuse_unprinted)."""
    try:
        _refuse_unprinted(engagement, renderer, seq)
        older: list[str] = []
        found = findings.collect_complete(engagement, seq, reopen=renderer not in DROPS_FINAL, ai=renderer not in NO_AI, races=renderer not in NO_RACES,
                                          public_key=pub, verified_scope=verified_scope, resettle=renderer not in DROP_STANDS, older=None if renderer in NO_COUNTS else older,
                                          without=left_out(renderer))
        # A blind probe no callback confirmed is no finding: section 6 counts it and lists none, so no signed list names one.
        found = found if renderer in NO_COUNTS else [f for f in found if not _unconfirmed_probe(f)]
        _head, entries = records.counted(engagement, seq)
        aside = findings.set_aside(audit.entries(engagement), pub, verified_scope, findings.newer_kind(found))
    except (findings.FindingError, records.RecordError) as exc:
        raise ReportError(f"the findings at audit chain entry {seq} cannot be read: {exc}") from exc
    verified, dropped, candidates, fixed = _signed_lists(found, entries, aside)
    # Section 6 says of a finding in `older` that it is not shown fixed, and nothing more, so it is in that list alone.
    shown, again = _split_fixed(engagement, seq, found, [i for i in fixed if i not in older], str(renderer))
    return verified, dropped, candidates, shown, again, [i for i in fixed if i in older]


def _show_ids(show: Callable[[str], None], dropped: list[str], candidates: list[str], fixed: list[str], again: list[str], unshown: list[str]) -> None:
    """The printout's lines for the ids `sign` signs beside the verified findings: the dropped ones, the candidates, and
    the fixed ones, the ones reported again since and those only an older rule called fixed when the statement names such
    a list, which it does only when there is one, so the tester sees every id it signs."""
    show(f"dropped, {len(dropped)}: {', '.join(dropped) or 'none'}")
    show(f"still candidates, {len(candidates)}: {', '.join(candidates) or 'none'}")
    if fixed:
        show(f"fixed, {len(fixed)}: {', '.join(fixed)}")
    if again:
        show(f"shown fixed, then reported again, {len(again)}: {', '.join(again)}")
    if unshown:
        show(f"called fixed on replies that do not settle it today, so not shown fixed, {len(unshown)}: {', '.join(unshown)}")


def sign(engagement: str, full: Path, sanitized: Path, *, notes: Path, scope: Path, key: Path, pub: Path,
         passkey_signer: Callable[[bytes, list[dict[str, Any]], str], Any] | None = None,
         show: Callable[[str], None] | None = None, ask: Callable[[str], bool] | None = None) -> tuple[dict[str, Any], list[Path]]:
    """The tester of record signs one report, both tiers, in one step: append `report_signed` and write a signature
    file beside each tier; the entry and the two files' paths.

    Both files must lint (rules 1 to 7, `ask` for a line only a person can settle: `_signable`), be the full
    and the sanitized tier of one render, pinned at one head with one notes file and scope. The
    statement, canonical JSON, names the engagement, the head, the renderer,
    both tiers' SHA-256, the keyed ids of the findings verified at the head
    (the set section 4 holds), dropped and still candidates, the SHA-256 of the sanitized tier's
    section 7 (the not tested list, `_not_tested_sha256`), the notes file's SHA-256, the tester's
    name and organization from it, the operator and the time. `show` gets
    what is signed, line by line, before anything is signed. The statement
    is signed as `audit.acknowledge` signs: the operator's signer pair, as a
    report document whose format 2 document the entry and both signature files hold, and when
    the scope lists passkey approvers a passkey over the same statement, held
    to the scope's `approval_signers` by `passkey.check_document`; the
    settings in force and the passkey's counter are recorded, then the entry
    with its signer (never the assertion, only its digest), behind the chain's
    signer_pair entry when the chain holds none yet. Under the chain's
    write lock the head the report is pinned at must still be in the chain.
    Nothing is validated automatically: the set is what the chain holds at
    the head, and the person who signs vouches for it."""
    verified_scope = verify_scope(Path(scope), Path(pub))
    if verified_scope.get("engagement") != engagement:
        raise ReportError(f"the scope is for engagement {verified_scope.get('engagement')!r}, not {engagement!r}")
    operator = verified_scope.get("operator")
    if not isinstance(operator, str) or not operator:
        raise ReportError("the scope names no operator to sign the report")
    raws: dict[str, bytes] = {}
    rendered: dict[str, dict[str, Any]] = {}
    allowed, notices = list[int](), list[str]()
    for tier, path in (("full", Path(full)), ("sanitized", Path(sanitized))):
        try:
            _owner_only(path.parent, f"the folder of the {tier} report")
        except OSError as exc:
            raise ReportError(f"report {path} cannot be read: {exc}") from exc
        raws[tier] = _signable(engagement, tier, path, Path(pub), Path(scope), Path(notes), ask, allowed, notices)
        try:
            chain_now = records.chain(engagement)
        except records.RecordError as exc:
            raise ReportError(f"report {path} cannot be read: {exc}") from exc
        sha = hashlib.sha256(raws[tier]).hexdigest()
        entry = next(e for e in chain_now if e.get("kind") == RENDERED and isinstance(e.get("data"), dict) and e["data"].get("sha256") == sha)
        if entry["data"].get("tier") != tier:
            raise ReportError(f"{path} is a {entry['data'].get('tier')} report; give it as --{entry['data'].get('tier')}")
        rendered[tier] = entry["data"]
    one, other = rendered["full"], rendered["sanitized"]
    if one.get("at") != other.get("at"):
        raise ReportError(f"the two tiers are pinned at different audit chain entries, {one['at']['seq']} and {other['at']['seq']}; render both tiers at one head and sign them together")
    if any(one.get(k) != other.get(k) for k in ("renderer", "notes_sha256", "scope_sha256")):
        raise ReportError("the two tiers were rendered with different renderers, notes files or scopes; render both tiers at one head and sign them together")
    at = dict(one["at"])
    seq = at["seq"]
    loaded = load_notes(Path(notes))
    verified, dropped, candidates, fixed, again, unshown = _lists_at(engagement, seq, one.get("renderer"), Path(pub), verified_scope)
    lines = raws["full"].decode("utf-8").split("\n")
    marks, first, body_end = _body(lines)
    if sorted(_section_ids(lines, marks, first, body_end, 4)) != [str(f["id"]) for f in verified]:
        raise ReportError(f"section 4 of {full} does not hold the findings verified at audit chain entry {seq}")
    span = _section_span(lines, marks, first, body_end, 7)
    if span is None:
        raise ReportError(f"{full} holds no section 7, the list of what was not tested")
    not_tested = _not_tested_sha256(raws["sanitized"].decode("utf-8").split("\n"))
    if not_tested is None:
        raise ReportError(f"{sanitized} holds no section 7, the list of what was not tested")
    tester = loaded.data["tester"]
    tiers = {tier: hashlib.sha256(raw).hexdigest() for tier, raw in raws.items()}
    said = {
        "engagement": engagement,
        "at": at,
        "renderer": one["renderer"],
        "tiers": tiers,
        "verified": [keyed_id(engagement, str(f["id"])) for f in verified],
        "dropped": [keyed_id(engagement, fid) for fid in dropped],
        "candidates": [keyed_id(engagement, fid) for fid in candidates],
        **_fixed_lists(engagement, fixed, again, unshown),
        **({ALLOWED: allowed} if allowed else {}),
        "not_tested_sha256": not_tested,
        "notes_sha256": loaded.sha256,
        "tester": {"name": tester["name"], "organization": tester["organization"]},
        "operator": operator,
        "time": audit._now(),
    }
    statement = json.dumps(said, sort_keys=True, separators=(",", ":")).encode()
    if show is not None:
        show(f"signing the report for engagement {engagement}, pinned at audit chain entry {seq}, hash {at['hash']}")
        show(f"verified, {len(verified)}:")
        for f in verified:
            show(f"  {f['id']}: {f['title']}")
        _show_ids(show, dropped, candidates, fixed, again, unshown)
        if one["renderer"] not in NO_COUNTS:
            facts = [_plain(line) for i, line in enumerate(lines) if marks[i] not in (FENCE, PROSE)]
            for words, told in BEFORE_YOU_SIGN:
                if any(words.strip() in fact for fact in facts):
                    show(f"before you sign: {told}")
        show("not tested and why:")
        for i in range(span[0] + 1, span[1]):
            if lines[i] and marks[i] != FENCE:
                show("  " + (lines[i] if marks[i] == PROSE else _plain(lines[i]).removeprefix("- ")))
        show(f"full tier {full}: SHA-256 {tiers['full']}")
        for told in (f"sanitized tier {sanitized}: SHA-256 {tiers['sanitized']}", *_addresses_left(one["renderer"], raws["sanitized"].decode("utf-8").split("\n"))):
            show(told)
        show(f"not tested list SHA-256 {said['not_tested_sha256']}, notes file SHA-256 {loaded.sha256}")
        show(f"tester of record: {tester['name']}, {tester['organization']}")
        _show_words(show, raws["sanitized"], allowed, notices)
    try:
        # The pair's format 2 document, both halves checked against the public pair before a passkey is asked.
        document, _ = audit.sign_statement("report", statement, Path(key), Path(pub), chain=chain_now)
    except audit.AuditError as exc:
        raise ReportError(str(exc)) from exc
    listed = passkey.approvers(verified_scope)
    doc: dict[str, Any] = {"signature": document}
    try:
        if listed and passkey_signer is not None:
            doc["passkey"] = passkey_signer(statement, listed, f"sign the report for engagement {engagement} pinned at audit chain entry {seq}: "
                                            f"{len(verified)} verified, {len(dropped)} dropped, {len(candidates)} candidates, {f'{len(allowed)} lines allowed that could hold an address, ' if allowed else ''}as {operator}")
        signer = passkey.check_document(doc, statement, verified_scope, what="to sign a report")
        passkey.record_policy(engagement, passkey.settings(), force=signer.get("kind") == passkey.WEBAUTHN)
    except passkey.PasskeyError as exc:
        raise ReportError(str(exc)) from exc
    warning = passkey.note_counter(signer)
    if warning:
        signer["counter_warning"] = warning

    def pinned(now: list[dict[str, Any]]) -> str | None:
        if not any(e.get("seq") == seq and e.get("hash") == at["hash"] for e in now):
            return f"the audit chain of {engagement!r} no longer holds entry {seq}, which the report is pinned at"
        return None

    data = {"at": at, "tiers": tiers, "statement": statement.decode(), "signature": document, "signer": signer}
    try:
        entry = audit.append_signed(engagement, SIGNED, data, operator, Path(key), Path(pub), pinned)
    except audit.AuditError as exc:
        raise ReportError(str(exc)) from exc
    kept = {"statement": data["statement"], "signature": data["signature"], "signer": signer}
    written: list[Path] = []
    for path in (Path(full), Path(sanitized)):
        sig = path.with_name(path.name + ".sig.json")
        try:
            paths.replace_private(sig, (json.dumps(kept, indent=2, sort_keys=True) + "\n").encode())
        except OSError as exc:
            raise ReportError(f"the report is signed in audit chain entry {entry['seq']}, and {sig} cannot be written: {exc}") from exc
        written.append(sig)
    return entry, written
