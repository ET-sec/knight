# graphql-cop

The image of the web lane's `graphql-cop` tool. It asks one GraphQL endpoint of one address and one port the gate approved eight questions of graphql-cop's, and prints one JavaScript Object Notation (JSON) line. Knight has no reader for it: the output is sealed as it came, no finding is made of it, and `knight output` shows it to the operator.

## What it holds

| File | Version | Upstream | License |
|------|---------|----------|---------|
| graphql-cop's own source, unchanged | 1.16, commit `2b7e086efae672f28b419c7fcdfe6b48d846c9dc`, 2025-11-07 | https://github.com/dolevf/graphql-cop | Massachusetts Institute of Technology (MIT) License |
| `ask.py`, Knight's wrapper and the image's entry point | Knight's own | this repository | Apache-2.0 |

The source names itself 1.15 in `version.py`; the tag on that commit is 1.16.

## How it is held

graphql-cop signs no release, so `config/supply/trust.yaml` gives it a row of kind `none`, and it is on `supply.NO_IDENTITY_EXEMPT`: `tool.lock` pins the source tarball by address, SHA-256 and size, and `Dockerfile` fetches it by one `ADD --checksum` line. GitHub packs that tarball when it is asked for, so a change in how it packs would change the hash and stop the build. No Python package is installed.

## The wrapper

graphql-cop sends through the `requests` package, follows a redirect to any host, keeps no pace, and reads a request that failed as "not found". `ask.py` stands in for that package: each request goes to the approved address alone, one at a time at the scope's rate, held to 20 seconds and 4 MiB, and no redirect is followed. Of the headers a check sets, its `Accept` alone is taken over, since `detect_graphiql` asks for a page. Each check's line gives the status of its answer. A check that found nothing reads `not_looked_at` when no whole answer came, or when a redirect, 429, 502, 503 or 504 did, since that is not the service's own word.

| Asked | What it sends |
|-------|---------------|
| `field_suggestions`, `introspection`, `trace_mode`, `unhandled_error_detection` | one POST each, a query |
| `detect_graphiql`, `get_method_support`, `get_based_mutation` | one GET each; the last carries `mutation cop {__typename}`, which names no field that changes anything |
| `post_based_csrf` | one POST of a form |

Upstream's `trace_mode` looks for tracing inside an error alone, and its query makes none, so `ask.py` looks beside the data of the same answer too, where a service sends it.

**A service that wants a sign-in first.** graphql-cop knows a service that answers with an error by the error's `locations` alone. `ask.py` takes an answer for a GraphQL service's too when it holds errors in the form of the GraphQL specification, each with a message, and no data. The output then says that the service refused the plain question, and `first_refused` is true. A check that finds nothing there reads `not_looked_at`, since it was refused the same way. An answer of 404, 405 or 410, or one with a key the specification does not know, is no GraphQL service's.

With graphql-cop's own question before and after, a call sends at most 10 requests. Its checks that load a server (alias, batch, directive and field overloading, and the circular introspection) are never called. The image holds no trust store, so it speaks http alone.
