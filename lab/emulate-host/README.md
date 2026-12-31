# The emulate profile: a test host for the emulate lane

The emulate profile holds one test host on the one lab network, `knight-lab`,
for the emulate lane. `knight lab up
--emulate` starts it with the lab and prints what a scope says to use it: its
address, the host key and the test account. `knight account key add
--lab-emulate` then stores the key it lets in, sealed, with no key typed.
`knight lab down --emulate` stops it alone, and `knight lab down` stops it
with the rest. The lab's Falco has no such flag: only the live tests start it.

## What it is

`emulate-host` answers at `emulate.lab.test` on port 22. It is an SSH server,
OpenSSH 9.6 from Ubuntu 24.04, with PowerShell 7.7.1 as its `powershell`
subsystem, so an Atomic Red Team test reaches it the one way the invoke-atomic
image speaks: a PowerShell remoting session over SSH
([docs/tools/emulate.md](../../docs/tools/emulate.md)). It runs the test's
command and its cleanup as the user `atomic` (user and group id 10022), and
nothing else runs on it.

The server runs as that user, not as root, which is why it can let in that
one user alone. It holds the lab's hardening: every capability dropped,
no-new-privileges, and port 22 opened through the lab's per-container sysctl
for low ports rather than a capability. It has no read-only root, as the oast
listener has none: a test acts on its host, and a later Atomic test may write
a file there that its cleanup removes. The container is new at each start and
goes away at `knight lab down`, so nothing a test leaves outlives the lab.

`sshd_config` lets in public key sign-in alone: no password, no keyboard
prompt, no root, no forwarding of any kind, no tunnel, no environment from
the client. The authorized key line starts with `restrict`, so a session gets
no terminal and no forwarding whatever the client asks.

## Keys

No key is in the image or in the repository. At each start of the host,
`src/knight/lab.py` makes two fresh Ed25519 keys: the host's, and the client
key the host lets in. The one-shot service `emulate-keys` runs `keys.sh` from
this image with the host's private key and the authorized key line on its
standard input and writes both into the `emulate-keys` volume
(`knight-lab-emulate`), which the host mounts read only. The volume sits on the
daemon host's disk until `knight lab down --emulate` or `knight lab down`
removes it, or until a start that failed or was interrupted removes it at once. lab.py keeps the client's private key and the
host's public key, owner only, in `lab-emulate` under the Knight home, for the
emulate lane to sign in with and to check the host against; `knight lab down
--emulate` removes both files and `knight lab down` the folder too. A copy
`knight account key add --lab-emulate` sealed in an engagement stays there
until `knight account key remove` or the engagement's close, and opens nothing
once the host is gone.

The host's private key is readable by `atomic`, the user the server and every
test run as. So a test can copy it and answer as this host until the lab goes
down. That is the price of a server that never holds root; the key is new at
each start.

## What it can reach

The host sits on the lab's one network with every other lab service. Knight's
own container reaches this host's port 22 alone, but a test's command runs
here, and nothing stops it from reaching those services. Neither of the two
allowlisted tests opens a connection
([known-gaps.md](../../docs/engineering/known-gaps.md#known-gaps)).

## Who sees it

The lab's Falco, under the joust profile, watches the host through the kernel
the lab shares: its second rule fires once for each TCP connection accepted
on port 22 from another address, at Notice, and prints both addresses, which
the Joust matches to a step
([lab/falco/knight_lab_rules.yaml](../falco/knight_lab_rules.yaml),
[docs/joust.md](../../docs/joust.md)). The rule cannot name this host's
server: the lab's Falco reads no container field, and where it runs outside
the root process namespace it reads no process or user field either. So the
Docker host's own SSH server fires it too; those alerts name the Docker
host's own addresses, which no lab step has, so they match no step.

## The answer key

[lab/answers/emulate.yaml](../answers/emulate.yaml) names where the host
answers, the user, and for each test on invoke-atomic's allowlist the verdict
the Joust should give its step.

## Supply

Every file is fetched by an `ADD --checksum` line: the PowerShell tarball and
the SSH client's packages are the same artifacts, by the same SHA-256, as
`containers/invoke-atomic/tool.lock`, and the server's four packages come from the same
Ubuntu snapshot of 2026-12-01. Both bases are pinned by digest. linux/amd64
only, as invoke-atomic.
