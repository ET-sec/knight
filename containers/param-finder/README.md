# param-finder

Knight's own parameter finder. It guesses the names of query parameters that a page honours and no link shows, such as `?debug=`, so that a person can point the active scan at them.

**What runs it.** The catalog lists it as `current` with one profile, `guess` ([profiles/web/param-finder.guess.yaml](../../profiles/web/param-finder.guess.yaml)): exploit class with the never-auto effect `data_change`, so each call needs its own signed approval, on knight-net, against a target the signed scope marks staging. Its parser, `param_finder_v1`, reads the document into the run record field `web_checks`, one record for the page and one for each name, and refuses a line that does not agree with itself. The run loop then holds each name to `names.txt`. No `knight run` of it has run end to end. Its image passed its live test in the CI `lab-3` job on 2026-12-31, started by hand behind the egress guard.

## Why Knight wrote one

The Zed Attack Proxy (ZAP) has an add-on for this, `paramdigger`. Its newest release, 0.3.0, starts a guess only from ZAP's desktop window, and Knight drives ZAP without one. It stays on the list of add-ons Knight keeps out (`containers/zap/harden.py`, `KEEP_OUT`).

## What it holds

| File | What it is | License |
|------|------------|---------|
| `find.py` | The finder, Knight's own, standard library only | Apache-2.0 |
| `names.txt` | 6,453 names, SecLists 2026.2 `Discovery/Web-Content/burp-parameter-names.txt`, unchanged (git blob `8c58297fcc630488a1dee352640030cc649c34a5`), which SecLists took from PortSwigger's param-miner | the Massachusetts Institute of Technology (MIT) License (`names.LICENSE`); param-miner is Apache-2.0 |

`find.py` checks the list's SHA-256 before its first request and sends nothing when it differs. It uses a name only when a seed of ZAP's active scan can carry it, 1 to 40 letters, digits and `.` `_` `~` `-`. All 6,453 can, so none is left out.

## How it decides

It asks for the page with a random value for each name, and compares what is left of the reply once those values, and the names standing before them, are taken out.

1. **Does the page answer?** It asks for the page as it is. If the answer is not a 2xx, or random names change its status, one of them or 33 at once, it stops before the first guess: a page that turns guesses away would read as clean.
2. **Is the page steady?** Three requests with random names. If the replies differ, it stops: a page with a clock, a counter or a token for each reply cannot be tested this way. Nor can one that repeats a name without its value, since that looks the same.
3. **Does a shared cache answer whatever the query says?** Then a guess could be stored and served to real users, so it stops before the first guess. It reads the reply's headers for this, so a cache that says nothing is not seen. That is why the profile will be for staging targets alone.
4. **Guess 32 names at a time,** each group held against a reply to 32 random names. A group that differs is halved until single names are left.
5. **Ask each single name twice more,** with random names between.

**Every guess carries one more random name.** Many caches leave a few known names, such as `utm_source`, out of what tells two pages apart. Without it, a guess of those alone would be filed under the plain page. A hit on any request with a new random name stops the run too.

It prints one JSON document, only when the whole list was tried: for each name what changed, in closed words (`status`, `redirect`, `type`, `length`, `body`, `reflected`), the two statuses and the two lengths, then the counts, the plain page's status, its length in bytes as it is and with a random name (`length`, `control_length`), and what random names alone changed, one or 33 of them (`random_name_changes`). It copies nothing from the page.

It sends 650 requests at the most, controls included, worked out in `budget` before the first one. At 5 a second that is a little over 130 seconds. A page that honours one name took 229 on a loopback stand-in.

## Which page to name

- **Never a page whose GET does something,** such as one that empties a cart. The finder asks the page itself 212 to 650 times. `knight approve` shows the page before you sign.
- **No token, password or session in its query.** The page is an input of the call, so its query is on the screen, in the call file, the run record and the change log.
- **Leave out a name you want tried.** If the page already carries a name of the list, such as `?debug=0`, the guess comes second, and a server that takes the first one hides the name. The answer then reads as clean and is not.

## When it prints nothing

| Exit | Why |
|------|-----|
| 2 | The word list is another one, or the list cannot finish in the time allowed at the scope's rate. Nothing was sent |
| 3 | Not tested: the page does not answer with a 2xx, or gives another status to a name it does not know or to 33 names at once, changes by itself, is larger than 512 KiB, or a shared cache ignores the query |
| 4 | A request went unanswered, the target answered 429 or 503, the time ran out, the page began to change, or more than 16 names or 16 unresolved groups turned up, which is what a filter in front of the page looks like |

## How it is checked

`tests/live/test_param_finder_live.py` runs the image by hand behind the egress guard against three pages of the bundled lab, which `lab/answers/params.yaml` lists: one that honours `debug` and says so nowhere, one that ignores every name, and one that changes by itself. The finder must name `debug` alone on the first, nothing on the second, and say the third was not tested. **That run passed in the CI `lab-3` job on 2026-12-31.** The same check holds in every unit shard with no lab, on this script's own code and the answers the lab page's own code gives: 229 requests on the first page, 212 on the second.

## What it does not find

- **A site on https.** It speaks `http` alone, since the image holds no trust store.
- **A name that changes only a header,** such as one that sets a cookie or adds a debug header. It compares the status, the redirect, the content type and the body.
- **A name that is not on the list,** and a name in a body, a header or a cookie. It asks with GET, in the query alone.
- **Two names that work only together,** when they are in different groups of 32. In the same group they show as one unresolved group and are not named.
- **A name whose effect needs the right value,** such as `?debug=1` where any other value does nothing. Every value it sends is random.
- **Another page in the place of the one meant.** A filter's block page, a challenge, a maintenance page or a sign-in form that answers 200 and never changes is tested as the page it is, and a clean answer is then about that page. The document gives the plain page's `length` and, as `control_length`, its length with a random name; `knight run` prints both. Hold both to the page you know: a filter that starts at the second request leaves the first one right.
- **A page behind a sign-in.** It sends no cookie, so a page that answers with a redirect or a refusal is not tested.
- **A page that refuses unknown names, or many names, in words alone,** with a 200. Each group holds names it does not know, so the same refusal hides a real one. When `random_name_changes` holds `length` or `body`, look at the page: it may only repeat its address, or it may be such a page.

## A new list

Take the file from a tagged SecLists release, check its git blob against that tag, and change `NAMES_SHA256` in `find.py`, `PARAM_NAMES` and `PARAM_REQUESTS` in `src/knight/parse.py`, this page and `tests/test_param_finder.py` together.
