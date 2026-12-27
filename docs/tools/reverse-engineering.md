# re lane (reverse engineering)

**Knight runs no tool in this lane today.** Both tools in it are `proposed` in the catalog, and the policy gate refuses a proposed tool.

The lane is meant for reading programs, apps and firmware without running them: passwords and keys left inside, hidden addresses, unsafe code.

| Tool | What it is for |
|------|----------------|
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | Turns a compiled program back into readable code |
| [REA](https://github.com/morluto/rea) | Lets an AI agent drive such tools |

## What is built

- **The virtual machine the lane will use.** `knight-re` is a small virtual machine on a Mac. While it runs, the Mac keeps it from the network. [runtime.md](../runtime.md) tells how it is built and checked.
- **A small table of weakness kinds.** [config/kb/](../../config/kb/README.md) holds five of them, each with the function names that point to it. No tool reads it yet.

[Decision 0020](../decisions/0020-knight-re-confined-vm.md) says why a file from a stranger is opened only in that machine. [The roadmap](../roadmap.md) has the lane in milestone M7.

## If you take programs apart yourself

- **The file can attack the tool that opens it.** Ghidra has had such holes. Use a machine you can throw away, with no network.
- **An address found in a program is not in your scope.** Ask the owner, and add it to the signed scope, before you touch it.
- **Licenses and laws can forbid it.** The authorization must name the program.

To add a tool to the lane, follow [the steps in maintenance.md](../maintenance.md#attaching-a-tool).
