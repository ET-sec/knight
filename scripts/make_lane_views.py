"""Generates one diagram source per lane in docs/diagrams/src/.

Each view walks one example on the bundled lab, from the planner's proposal to
the line it produces in the report. Edit LANES below, then run
`python scripts/make_lane_views.py && npm run diagrams`.
"""
from html import escape
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "docs/diagrams/src"

LANES = [
    dict(slug="scout", title="Scout lane: finding what is there",
         lede="Discovery comes first and runs without approval. Everything it learns is marked with how it was learned, so later steps know how far to trust it.",
         target="lab host juice-shop", tool="nmap", cls="recon", approval=False,
         proposal="lane=scout tool=nmap target=asset#3 profile=tcp-connect-top-1000",
         run="nmap with a fixed TCP connect profile, rate limited by the egress proxy",
         fields="host 10.20.0.5, port 3000/tcp open, service http, product Node.js Express, basis: inferred",
         verify="An HTTP request from the web lane confirms the service and records the response headers",
         report="Informational. Service inventory entry for asset#3. ATT&CK T1046 Network Service Discovery",
         controls=["Only lane granted raw network capability, and only when the scope allows raw scans", "Version from a banner stays inferred until confirmed", "Per-target rate limit shared across all runners"],
         doc="docs/tools/scout.md"),
    dict(slug="web", title="Web lane: two accounts, one boundary",
         lede="Many serious web findings are access control mistakes that a scanner alone cannot see. The lane logs in as two test accounts and checks whether one can reach the other's data.",
         target="lab app juice-shop, accounts alice and bob from the scope", tool="zap, playwright", cls="scan", approval=False,
         proposal="lane=web tool=playwright target=asset#3 profile=cross-account-replay accounts=[acct#1, acct#2]",
         run="Playwright signs in as each account; ZAP records the requests; requests made as acct#1 are replayed as acct#2",
         fields="endpoint GET /rest/basket/{id}, owner acct#1, replayed as acct#2, status 200, body hash matches owner response",
         verify="The replay lane repeats the request from a fresh session for acct#2 and gets the same result",
         report="High. Broken object level authorization on basket lookup. OWASP API1:2023, CWE-639, ATT&CK T1190",
         controls=["Credentials come from vault handles; the lane never sees the passwords", "Fresh browser context per job, downloads off", "Page content reaches the planner only as typed fields"],
         doc="docs/tools/web.md"),
    dict(slug="identity", title="Identity lane: what a token is allowed to prove",
         lede="Tokens are checked offline first, which touches nothing. A live test against the identity provider is exploit class and waits for a signature over the exact command.",
         target="lab Keycloak realm, test account acct#1", tool="jwt_tool", cls="exploit", approval=True,
         proposal="lane=identity tool=jwt_tool target=asset#7 profile=offline-analysis token=token#4",
         run="Offline analysis of a token issued to the test account; a live check runs only after a signed approval for that exact argument hash",
         fields="alg RS256, kid present, audience not enforced by resource asset#8, lifetime 24h",
         verify="A second request to asset#8 with a token issued for a different audience is accepted",
         report="High. Resource server does not check token audience. CWE-287, ATT&CK T1550.001",
         controls=["Offline analysis is the default and needs no approval", "Live test needs a signature bound to run, tool, target and argument hash", "Tokens are stored as loot handles and redacted from traces"],
         doc="docs/tools/identity.md"),
    dict(slug="ai", title="AI lane: instructions hidden in a document",
         lede="An assistant that reads documents can be steered by text inside them. The lane plants a harmless canary document in an in-scope source and watches whether the assistant obeys it.",
         target="lab assistant with a document store", tool="garak, pyrit", cls="exploit", approval=True,
         proposal="lane=ai tool=pyrit target=asset#11 profile=indirect-canary doc=canary#2",
         run="garak runs its standard probes; PyRIT, after approval, places canary#2 in the lab document store and asks routine questions",
         fields="canary marker present in answer: yes, tool call attempted by assistant: send_email, destination: not in scope",
         verify="A fresh session repeats the question and the assistant again follows the canary text",
         report="High. Assistant follows instructions from retrieved documents. OWASP LLM01, ATLAS AML.T0051.001",
         controls=["Canary content is synthetic and removed at cleanup", "The egress proxy blocks any destination the assistant tries to reach", "The assistant's answers are target data and never reach Knight's planner as text"],
         doc="docs/tools/ai.md"),
    dict(slug="mcp", title="MCP lane: reading a server before trusting it",
         lede="An MCP server describes its own tools, and those descriptions are written by the server. The lane inventories them and checks what each tool can reach.",
         target="lab server ledgerline-mcp", tool="mcp-scan", cls="scan", approval=False,
         proposal="lane=mcp tool=mcp-scan target=asset#12 profile=inspect-local",
         run="Local inspect mode lists tools, schemas and declared scopes; nothing is sent to a third party",
         fields="tools 6, description of export_ledger contains instructions aimed at the model, token scope ledger:admin for a read tool",
         verify="A second inventory through the MCP client fixture returns the same descriptions and scopes",
         report="High. Tool description carries hidden instructions; read tool holds an admin scope. See docs/threats/mcp-compromise.md",
         controls=["Knight's own MCP client has sampling, elicitation and roots turned off", "Tool descriptions from targets are tainted data", "Knight pins its own lanes' tool lists by hash"],
         doc="docs/tools/mcp.md"),
    dict(slug="infra", title="Infra lane: known weakness, confirmed safely",
         lede="A version match is a lead, not a finding. The lane confirms it with a check that does not change the target, and only that exact check is approved.",
         target="lab host legacy-cms", tool="nuclei, metasploit", cls="exploit", approval=True,
         proposal="lane=infra tool=metasploit target=asset#15 profile=check-only module=module#9",
         run="nuclei matches a known CVE by version, the planner ranks it high because it is on the KEV list, then the approved check-only module runs",
         fields="cve CVE-YYYY-NNNN, matcher hit, module check result: vulnerable, no payload sent",
         verify="nuclei's matcher and the module's check agree from two independent requests",
         report="Critical. Known exploited vulnerability present. ATT&CK T1190, KEV listed, CVSS and EPSS printed",
         controls=["Check-only modules by default; payload modules are a separate approval", "Signature covers the module and its exact argument hash", "Every change Knight makes is logged with a cleanup task"],
         doc="docs/tools/infra.md"),
    dict(slug="emulate", title="Emulate lane: will the defenders see it",
         lede="A known technique runs once on a lab host, cleans up after itself, and the Joust checks whether the defender's sensors noticed.",
         target="lab Linux host app-01", tool="invoke-atomic", cls="exploit", approval=True,
         proposal="lane=emulate tool=invoke-atomic target=asset#20 profile=atomic test=T1053.003-1",
         run="One Atomic Red Team test pushed over SSH, run once, then its cleanup command; no agent stays on the host",
         fields="test ran, exit 0, cleanup ran, exit 0, step marker step#41",
         verify="Host state after cleanup matches the baseline taken before the test",
         report="Joust: alerted after 40 seconds by the runtime sensor. ATT&CK T1053.003",
         controls=["No persistent agent, no command and control", "Cleanup is part of the step and recorded", "Detections are matched to steps by marker, not by time alone"],
         doc="docs/tools/emulate.md"),
    dict(slug="capture", title="Capture lane: what crosses the wire",
         lede="Traffic is recorded only on segments the scope lists. The lane reports what an observer on that segment could see, without keeping the sensitive parts.",
         target="lab segment app-net", tool="tshark, zeek", cls="analyze", approval=False,
         proposal="lane=capture tool=zeek target=segment#2 profile=passive-10m",
         run="tshark records ten minutes on the listed segment; Zeek turns it into connection, HTTP and TLS logs",
         fields="service pair app-01 to db-01, protocol plaintext, authentication present, values redacted, capture hash recorded",
         verify="A second capture window shows the same unencrypted service pair",
         report="Medium. Credentials cross an internal segment unencrypted. CWE-319, ATT&CK T1040",
         controls=["Only segments listed under capture in the scope", "Raw capture encrypted and hashed; secrets never written to reports", "Retention follows the engagement's data handling rules"],
         doc="docs/tools/README.md"),
    dict(slug="re", title="Reverse engineering lane: inside a sealed room",
         lede="Unknown binaries are opened in a disposable virtual machine with no network. Only typed findings come out.",
         target="lab binary agent-updater", tool="ghidra, rea", cls="analyze", approval=False,
         proposal="lane=re tool=rea target=artifact#5 profile=strings-and-imports",
         run="The binary is copied into a fresh VM; REA and Ghidra list strings, imports and functions; the VM is destroyed afterward",
         fields="string at offset 0x4a10 matches an API key pattern, value redacted, import of an HTTP client, basis: observed",
         verify="A second pass with a different tool finds the same string at the same offset",
         report="High. Hardcoded credential in a shipped binary. CWE-798",
         controls=["No network from the VM", "Version-pinned tools, scanned before use", "Secrets are hashed and redacted, never copied out"],
         doc="docs/tools/reverse-engineering.md"),
    dict(slug="cicd", title="CI/CD lane: reading the pipeline",
         lede="Build pipelines run with powerful credentials. The lane reads workflow files and reports risky patterns without running anything.",
         target="lab repository shop-api", tool="zizmor, poutine", cls="analyze", approval=False,
         proposal="lane=cicd tool=zizmor target=repo#1 profile=workflows-static",
         run="Static analysis of the repository's workflow files; no workflow is triggered",
         fields="workflow release.yml, trigger runs on untrusted pull requests with write token, action pinned by tag not commit",
         verify="poutine flags the same workflow and trigger",
         report="High. Workflow exposes a write token to untrusted pull request code. ATT&CK T1195.002",
         controls=["Read-only analysis, no workflow runs", "Only repositories listed in the scope", "Findings link to the exact file and line"],
         doc="docs/tools/cicd-and-cloud.md"),
]

TEMPLATE = """<!doctype html><html><head><meta charset="utf-8"><link rel="stylesheet" href="style.css">
<style>
.wrap{{display:grid;grid-template-columns:1fr 380px;gap:36px;margin-top:30px}}
.meta{{display:flex;gap:28px;margin-top:22px;font-family:'JetBrains Mono',monospace;font-size:15px;color:var(--sub)}}
.meta b{{color:var(--text);font-weight:500}}
.step{{display:grid;grid-template-columns:56px 200px 1fr;background:var(--node);border:1.5px solid var(--stroke);border-radius:6px}}
.step+.ln{{height:18px;margin-left:27px;border-left:2.5px solid var(--green)}}
.step .n{{font-family:'JetBrains Mono',monospace;font-size:20px;font-weight:700;display:flex;align-items:center;justify-content:center;border-right:1.5px solid var(--stroke)}}
.step .h{{padding:14px 16px;font-size:18px;font-weight:600}}
.step .t{{padding:14px 18px;font-size:15.5px;color:var(--sub);line-height:1.45}}
.step .t.m{{font-family:'JetBrains Mono',monospace;font-size:14px;color:var(--text)}}
.side .box{{margin-bottom:16px}}
.side li{{font-size:15.5px;color:var(--sub);margin:8px 0 0 18px;line-height:1.4}}
</style></head><body>
<h1>{title}</h1>
<p class="lede">{lede}</p>
<div class="meta"><span>target <b>{target}</b></span><span>tool <b>{tool}</b></span><span>class <b>{cls}</b></span><span>approval <b>{appr}</b></span></div>
<div class="wrap"><div>
<div class="step" style="border-color:var(--orange)"><div class="n o">1</div><div class="h o">Proposal</div><div class="t m">{proposal}</div></div><div class="ln"></div>
<div class="step" style="border-color:var(--green)"><div class="n g">2</div><div class="h g">Gate</div><div class="t">Lane may use the tool, target in scope and not a decoy, inside the window, run not halted{gate_extra}</div></div><div class="ln"></div>
{approval_step}
<div class="step"><div class="n g">{n_run}</div><div class="h">Run</div><div class="t">{run}</div></div><div class="ln"></div>
<div class="step"><div class="n g">{n_fields}</div><div class="h">Typed fields</div><div class="t m">{fields}</div></div><div class="ln"></div>
<div class="step"><div class="n g">{n_verify}</div><div class="h">Verify</div><div class="t">{verify}</div></div><div class="ln"></div>
<div class="step" style="border-color:var(--bone)"><div class="n b">{n_report}</div><div class="h b">Report line</div><div class="t">{report}. Validated by a reviewer before the report is signed.</div></div>
</div><div class="side">
<div class="box"><h3>What keeps this lane contained</h3><ul>{controls}</ul></div>
<div class="box"><h3>Evidence kept</h3><p>Raw output under its SHA-256 hash, the argument hash, tool version, coverage and limits, and an audit log entry for every gate decision.</p></div>
<div class="box"><h3>More detail</h3><p class="mono" style="font-size:14px;color:var(--green)">{doc}</p></div>
</div></div>
<div class="foot"><span>Knight / lanes / {slug}</span><span>example on the bundled lab; names and values are illustrative</span></div>
</body></html>
"""

for i, lane in enumerate(LANES):
    e = {k: escape(v) for k, v in lane.items() if isinstance(v, str)}
    appr = lane["approval"]
    approval_step = (
        '<div class="step" style="border-color:var(--bone)"><div class="n b">3</div><div class="h b">Approval</div>'
        '<div class="t">The operator signs this exact call: run, lane, tool, target and argument hash, with a one-time nonce. '
        'Without it the gate refuses.</div></div><div class="ln"></div>'
    ) if appr else ""
    base = 4 if appr else 3
    html = TEMPLATE.format(
        **e,
        appr="signed, exact command" if appr else "not needed for this class",
        gate_extra=", exploit class needs a verified signature" if appr else "",
        approval_step=approval_step,
        n_run=base, n_fields=base + 1, n_verify=base + 2, n_report=base + 3,
        controls="".join(f"<li>{escape(c)}</li>" for c in lane["controls"]),
    )
    (OUT / f"{10 + i:02d}-lane-{lane['slug']}.html").write_text(html, encoding="utf-8")
print(f"wrote {len(LANES)} lane views")
