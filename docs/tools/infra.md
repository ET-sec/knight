# infra lane

**Knight runs one job in this lane: nuclei's `detect`, which recognizes seven services.** It says that a web service is one of seven products that should not stand open. It looks for no hole, and signs in nowhere. It is tested with a stand-in for nuclei; no service of the practice lab has answered it yet. The rest of the lane does not run, and this page says what to mind when you use those tools yourself.

The lane is meant for known weaknesses in network services: old versions with a published hole, default passwords, admin pages left open.

| Tool | What it is for | Risk class | Does it run? |
|------|----------------|------------|--------------|
| [nuclei](https://github.com/projectdiscovery/nuclei) | Tests a service against a library of known problems, thousands of them; Knight runs seven of its checks | `detect` is scan; `default-logins` and `kev-verify` are exploit | `detect` runs, and recognizes seven services. The other two are planned: no profile, and none of their templates in the image, so `knight run` refuses them |
| [Metasploit Framework](https://github.com/rapid7/metasploit-framework) | Checks whether a known exploit would work | `check` is exploit | No: Knight has no profile for it |

Both are in the catalog, so the policy gate knows their risk class. A profile is the file that fixes a tool's image and its exact command. Without one there is nothing to run. [The roadmap](../roadmap.md) has the rest in milestone M6.

## nuclei `detect`

**What it asks.** Up to 14 GET requests to one address and one port: Grafana's two login pages, and one or two pages of each of Flowise, Langflow, n8n, Ollama, the MCP Inspector and a Model Context Protocol (MCP) endpoint. Each request comes from a template that a person has read and that stands in [containers/nuclei/templates/](../../containers/nuclei/README.md). nuclei's own library of templates is not in the image, and nuclei fetches nothing: no update, no new template, no call to a public server. Every request carries the name `knight-nuclei (authorized security test)`, so whoever watches the service can tell the test from an attack.

**How Knight runs it.** `knight tools install` builds nuclei 3.11.1 from its makers' Go source, each module held by its hash. The profile is [profiles/infra/nuclei.detect.yaml](../../profiles/infra/nuclei.detect.yaml): class `scan`, one port, the scope's rate, and no approval of its own inside a signed scope.

```sh
echo '{"engagement": "lab-001", "run_id": "n1", "lane": "infra", "tool": "nuclei", "profile": "detect", "target": "juice-shop.lab.test", "inputs": {"scheme": "http", "port": 3000}}' > nuclei.json
```

**What it records.** The run record's `nuclei_matches`, by the parser `nuclei_jsonl_v1`: for each match the template's id, its severity and its CVE and CWE ids as the template says them, and two hashes. No address, no page and no text of the target is kept there. `nuclei_requests` counts the requests sent and those with no answer, with `one_page` when every address but the front page got the same reply. One record with no template holds, under `answers`, how many replies of each status code each template drew.

**When it says less than it seems.**
- Some requests got no answer: the call is done and not whole, and says how many.
- None got an answer, or fewer were sent than the set holds: the call fails as inconclusive. It never reads as "nothing found".
- Every answer was a refusal (401, 403, 407 or 429) or a server's error: the call fails as turned away, with the numbers it got. A filter, a rate limit or a sign-in page in front does that, and so does a service that is down.
- Every check got an answer and nuclei names the status of none: the call fails as inconclusive. nuclei does that when it takes the replies for a firewall's.
- The answers to some templates are not known, or every address but the front page got one and the same reply: the call is done and not whole, and says which.
- A filter that gives its own page with a 200 and the front page alike still looks like a service that has none of the seven.
- Over https nuclei checks no certificate. A match then says what answered at the approved address and port, and does not prove whose server it is.

**What is not there yet.** A match makes no finding, `knight verify` does not check it, and the report does not name it: read it in the run record. The advisor never proposes the job.

## What Knight does today

The [scout lane](scout.md) finds open ports and asks each service for its name and version. A version in a banner is what the service says about itself. Linux distributions mend holes without changing that number, so an old version is a reason to look and no proof.

Your report has a section for what was not tested. A run with Knight alone did not test for known holes in network services, nuclei's `detect` included, since it names a product and proves no hole. Write that there, or test them yourself.

## If you run these tools yourself

- **An exploit check can crash a service.** Have the owner's written yes for the exact host, and somebody to call.
- **Default password checks lock accounts.** Ask the client how many failed logins lock one, and stay below that number.
- **nuclei sends 150 requests a second unless you say otherwise.** Set a rate the target can bear.
- **Some nuclei templates call a public server to confirm a finding.** The `-ni` flag turns that off, so the client's data stays out of it.
- **Knight does not see what you do outside it.** Keep your own record of the commands and times.

To add a tool to the lane, follow [the steps in maintenance.md](../maintenance.md#attaching-a-tool).
