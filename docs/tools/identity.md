# identity lane

**Knight runs no tool in this lane today.** `knight run` refuses every call to it. This page names the tools chosen for the lane and what to mind when you use them yourself.

The lane is meant for sign-in and access: forged tokens, single sign-on flows, and the ways from an ordinary account to an administrator's in a Windows domain.

| Tool | What it is for | Risk class | Why it does not run |
|------|----------------|------------|---------------------|
| [jwt_tool](https://github.com/ticarpi/jwt_tool) | Reads, changes and attacks JSON Web Tokens, the signed strings many sites use for a session | `offline` is analyze; `live` is exploit | Knight has no profile for it |
| [BloodHound Community Edition](https://github.com/SpecterOps/BloodHound) | Draws who can reach what in a Windows domain | analyze | It is `proposed` in the catalog, so the policy gate refuses it |

[The roadmap](../roadmap.md) has the lane in milestone M6.

## What Knight does today

- A tool in the web lane, `signin`, can sign in as a test account, and other profiles of it replay one role's requests as another. It is written and tested, and still `proposed`, so the gate refuses it. **Knight does not test access between accounts yet.** [web.md](web.md) has the details.
- The [mcp lane](mcp.md) checks whether an agent server takes a token that was made for another server.

## If you run these tools yourself

- **A forged token that works is a real session.** Use it once, keep the proof, and tell the client which account it was.
- **Repeated logins lock accounts.** Use the test accounts you were given, and ask how many failures lock one.
- **Reading a whole directory is loud.** It can set off alarms and load a domain controller. Agree on a time.
- **A path in BloodHound is a guess until each step is shown.** The data may be old.

To add a tool to the lane, follow [the steps in maintenance.md](../maintenance.md#attaching-a-tool).
