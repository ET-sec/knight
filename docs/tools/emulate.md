# emulate lane

**Knight runs no tool in this lane today.** Every tool in it is `proposed` in the catalog, and the policy gate refuses a proposed tool. This page names them and what to mind when you use them yourself.

The lane is meant to run single, known attacker techniques on a host set aside for it, so that the defenders can see which ones their alarms catch.

| Tool | What it is for |
|------|----------------|
| [Atomic Red Team with Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam) | Small tests, one for each technique, with their own clean-up |
| [Caldera](https://github.com/apache/caldera), its results only | Reads what a Caldera exercise of the client's did |
| [Stratus Red Team](https://github.com/DataDog/stratus-red-team) | Attack techniques in a cloud account |
| [CloudGoat](https://github.com/RhinoSecurityLabs/cloudgoat) | Builds a weak cloud account to practice on |
| [IAM Vulnerable](https://github.com/BishopFox/iam-vulnerable) | Builds permissions that are weak on purpose, in the identity and access management (IAM) of a cloud account |

An image recipe and an output parser for Invoke-AtomicRedTeam are in the repository ([containers/invoke-atomic/](../../containers/invoke-atomic/README.md)); there is no profile, so nothing starts it. [The roadmap](../roadmap.md) has the lane in milestone M6.

## What Knight does today

The [Joust](../joust.md) compares the calls Knight made with one alert file of Falco's, and says for each call whether it raised an alarm, was only logged, or was not seen.

## If you run these tools yourself

- **Use a host or a cloud account set aside for this.** The three cloud tools create and delete real resources, and can cost money. Never point them at an account with production in it.
- **Read a test before you run it.** Some switch off security tools, delete logs or destroy data. Leave those out.
- **Run the clean-up, then check that it worked.** Write down what is left.
- **Some tests take real passwords from the host.** Keep them out of the report, and destroy them with the rest of the evidence.

To add a tool to the lane, follow [the steps in maintenance.md](../maintenance.md#attaching-a-tool).
