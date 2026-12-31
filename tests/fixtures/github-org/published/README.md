# GitHub's own example replies

One file for each request Knight's reader sends (`github-org/`), word for word as GitHub's pages gave it on 2026-12-25 for API version 2022-11-28, but for two addresses (below). Nobody here has read a real organization yet, so these are the nearest thing to a recorded answer: GitHub's whole reply, with every key a reader must leave behind.

| File | GitHub's page |
|---|---|
| `get-an-organization.json` | https://docs.github.com/en/rest/orgs/orgs#get-an-organization |
| `get-default-workflow-permissions.json` | https://docs.github.com/en/rest/actions/permissions#get-default-workflow-permissions-for-an-organization |
| `list-organization-repositories.json` | https://docs.github.com/en/rest/repos/repos#list-organization-repositories |
| `get-rules-for-a-branch.json` | https://docs.github.com/en/rest/repos/rules#get-rules-for-a-branch |
| `get-branch-protection.json` | https://docs.github.com/en/rest/branches/branch-protection#get-branch-protection |

- **Two addresses were replaced, and the rest is GitHub's text to the letter.** In `get-an-organization.json`, `email` and `billing_email` hold an address at `example.com`, a name reserved for examples, which can be nobody's. What a test plants stands in `lab/answers/cloud.yaml`, key by key, and `tests/githubanswers.py` lays it on top.
- **The two files beside this folder are recorded:** `branch-not-protected.json` and `protection-not-found.json` are what GitHub answered on 2026-12-25.
- **They name a real company on purpose.** Knight's own examples never do (`AGENTS.md`), but these are GitHub's: its characters, its city, its web addresses. Do not clean them, or they are no longer what GitHub's pages say.
- **License:** GitHub's documentation, Creative Commons Attribution 4.0 International. GitHub, Inc. wrote these five files, and Knight changed the two addresses named above and nothing else.
