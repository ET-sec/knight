# Quickstart: from install to the first lab scan

This page takes you from a clone of Knight to your first scan of the practice lab, and shows you what it found. Run the steps in order. [What runs today](what-runs-today.md#install-and-daily-use) explains each step at more length.

## Before you start

You need:

- A clone of this repository and Python 3.11<!--fact:python_min--> or later, with a virtual environment of its own active. On a fresh Ubuntu or Debian, run `sudo apt update && sudo apt install python3-venv` before you make it. Knight is not on the Python Package Index (PyPI) yet, so it installs from the clone.
- Docker running on this machine, since the lab and the tools run in containers. A rootless Docker daemon, one that runs as your own user, is the setup Knight is meant for, since a container escape on it lands as that user ([decision 0007](decisions/0007-rootless-containers.md)). `knight doctor`'s `rootless runtime` row, in step 4, says which kind you have. This page's scan only looks at the lab, which Knight calls recon, and runs on either kind; work that attacks a target, which Knight calls exploit class, needs the rootless one.
- GnuPG's `gpgv` at `/usr/bin`, `/opt/homebrew/bin` or `/usr/local/bin`, which `knight tools install` uses to check nmap's signed source, and which `knight doctor` fails without. Most Linux distributions ship it; on macOS, `brew install gnupg` adds it.
- sudo on your own machine, once, for the anchor step, which tells this machine which signing key is yours.
- A terminal: the anchor step and the tools install each print something for you to read and answer.

Run every command from the root of the clone.

The only target on this page is the bundled lab: Juice Shop at `juice-shop.lab.test`, on an internal Docker network with no route to the internet. Pointing Knight at anything else takes a scope, the file that lists what you may test, written for systems you own or have written permission to test and signed with your own key ([scope file](scope.md), [responsible use](../README.md#responsible-use)).

Five steps have a second block after the one you run: the form a continuous integration (CI) job, such as a GitHub Actions run, runs in its place. [The last section](#the-forms-a-ci-job-runs) says why each one differs. `python scripts/quickstart.py docs/quickstart.md` lists every command of this page's runnable blocks in order, and with `--ci` it prints the script a CI job runs.

## 1. Install Knight

```sh quickstart
pip install -e .
```

The editable install puts the `knight` command on your path, running the code in this clone. A CI job runs this in its place:

```sh quickstart-ci
export PYTHONPATH="$PWD/src"
```

## 2. Install the program that runs the gate's rules

```sh quickstart
knight opa install
```

The gate is the part of Knight that checks every tool call against your signed scope before the tool starts, and its rules run on Open Policy Agent (OPA). This command downloads OPA 1.23.0<!--fact:opa_version--> from its GitHub release and keeps it in `$KNIGHT_HOME/bin` once its Secure Hash Algorithm 256 (SHA-256) hash matches the one Knight pins for your platform. The Knight home is the folder `KNIGHT_HOME` names, or `~/.knight` when it names none, and this command makes it, owner-only, when it does not exist yet. Knight never runs an `opa` from your path.

## 3. Make your key and sign the lab scope

```sh quickstart
mkdir -p -m 700 ~/knight-lab
cp examples/scope/lab.yaml ~/knight-lab/lab.yaml
knight scope keygen --private ~/knight-lab/operator.key --public ~/knight-lab/operator.pub
knight scope sign ~/knight-lab/lab.yaml --key ~/knight-lab/operator.key
knight evidence migrate lab-001 --scope ~/knight-lab/lab.yaml --pub ~/knight-lab/operator.pub
```

The last command asks for a passphrase of at least 12 characters, which locks the evidence. `knight assets`, `knight graph` and `knight plan` ask for it again.

A CI job has no terminal to type the passphrase at, so it runs this in its place, and the passphrase comes from a throwaway file the job makes for the run:

```sh quickstart-ci
mkdir -p -m 700 ~/knight-lab
cp examples/scope/lab.yaml ~/knight-lab/lab.yaml
knight scope keygen --private ~/knight-lab/operator.key --public ~/knight-lab/operator.pub
knight scope sign ~/knight-lab/lab.yaml --key ~/knight-lab/operator.key
knight evidence migrate lab-001 --scope ~/knight-lab/lab.yaml --pub ~/knight-lab/operator.pub --passphrase-fd 3 3<"$KNIGHT_PASSPHRASE_FILE"
```

`~/knight-lab` is a folder only you can open. From here on it holds your key pair and your signed scope, and it stays when the machine restarts.

The scope is [examples/scope/lab.yaml](../examples/scope/lab.yaml) as it stands: engagement `lab-001`, authorization mode `self_owned` (you own the target), and one target, `juice-shop.lab.test`. Its time window has an end date; when it lapses, extend it in your copy and sign the copy again. The file also lists `example.com`, a documentation domain, as a subject for open source intelligence (OSINT) lookups, which are asked about and never tested; this page makes no such lookup.

`knight scope keygen` makes your operator key, the signer pair (an Ed25519 key and a module lattice digital signature algorithm (ML-DSA) key, ML-DSA-65, in one file), and prints the pair's fingerprint, which starts `pair-sha256:`. Note it, since the anchor step shows it again. `knight scope sign` signs your copy of the scope with the private key, and Knight refuses the copy from then on if any value in it changes. Keep the private key to yourself; no command on this page prints it. Each engagement, one test under one name such as `lab-001`, has its evidence sealed under a key of its own, and `knight evidence migrate` makes that key and locks it with your passphrase.

## 4. Check the machine

```sh quickstart
knight doctor --role lanes --key ~/knight-lab/operator.key
```

Each line reads ok, warn, fail or not checked, and doctor exits nonzero on any fail. `--role lanes` runs the rows a scan in the lanes needs (a lane is one area of testing, such as `scout` for ports and services or `web` for web sites), such as Docker, the lab and the resolvers, beside the rows every role runs, and prints the rows for the knight-re virtual machine as not checked. At this point expect warnings, among them the ones the next steps clear: no anchor, the tools not installed and the lab not running. Fix any fail before you go on.

To see a finished lab report before you install the anchor, `knight demo --out knight-demo` replays a recorded engagement of this lab with no Docker and no key of your own, and runs no tool. It refuses to run on a machine with the anchor installed, so run it now or in a clean account ([recorded demo](../README.md#demo)).

## 5. Install the anchor, with sudo

Before the first scan, tell this machine which key is yours. That takes sudo, once. `knight run` starts no call, not even a dry run, until the anchor, a file at `/etc/knight/anchor.toml` that only root can change, names your operator key and your Knight home. `knight anchor init` prints what the anchor will hold and the one sudo command that installs it, and runs nothing itself:

```sh quickstart
knight anchor init --pub ~/knight-lab/operator.pub --scope ~/knight-lab/lab.yaml
```

Read the table it prints before anything else: the operator key's fingerprint must be the one `knight scope keygen` printed, the state folder must be your Knight home, and admin mode must be off. Then paste the command it printed into your own terminal; sudo asks for your password once. On Linux the command has the shape below, cut short here. Paste the one your terminal shows, never this one:

```sh
/usr/bin/sudo /bin/sh -c 'set -e; umask 022; /usr/bin/install -d -m 0755 -o root -g root /etc/knight; ...' <<'KNIGHT_ANCHOR_V1'
...
KNIGHT_ANCHOR_V1
/usr/bin/sudo -k
```

A CI job runs this in place of the `knight anchor init` block, piping the printed command into bash:

```sh quickstart-ci
knight anchor init --print-only --pub ~/knight-lab/operator.pub --scope ~/knight-lab/lab.yaml | bash
```

Then check what got installed:

```sh quickstart
knight anchor check
```

With admin mode off, the default, every approval and plan batch needs a signature from a passkey (a security key, Windows Hello or Touch ID) that the anchor lists. The scan below is a recon call, which needs no approval. The anchor stays installed when you finish this page: every later Knight command on this machine must use the Knight home it pins, and `knight demo` refuses to run here.

## 6. Install the third-party tools

```sh quickstart
knight tools install
```

It shows a consent screen with each tool's version, official source, license, what its upstream signs and its build folder, and the hash of the tool locks. For a tool it does not install yet, the screen says only why. Type yes and it fetches each artifact from its official source, verifies it against the trust root Knight pins in `config/supply/trust.yaml`, and builds each image on your Docker daemon; nmap is built here from its own source. The first install took 15 to 21 minutes on GitHub's machines on 2026-12-31. We estimate about an hour on a slow one, which nobody has timed yet: kubescape and nuclei are built from source and take the longest. A line says as each tool begins and as it ends, with its place in the count, such as `3 of 11`, and the results stand at the end. A call to a tool that is not installed refuses as `tool_not_installed`.

A CI job runs this in its place:

```sh quickstart-ci
knight tools install --accept-lock "$(knight tools lock-hash)"
```

## 7. Start the lab

```sh quickstart
knight lab up
knight lab status
```

`knight lab up` returns once Juice Shop reports healthy, and `knight lab status` then prints `juice-shop: healthy`. Juice Shop is deliberately vulnerable, so it publishes no ports and its network has no route out. Containers on the `knight-lab` network reach it at `http://juice-shop.lab.test:3000`; your browser and the internet do not.

## 8. Run the scan call dry

The call file [examples/calls/lab-scan.json](../examples/calls/lab-scan.json) asks nmap, in the scout lane, to scan the lab's top 100 ports through its profile, the fixed way Knight runs that tool. [SAFETY.md](SAFETY.md) says what each profile does to a target and what each `--dry-run` shows first.

```sh quickstart
knight run --scope ~/knight-lab/lab.yaml --pub ~/knight-lab/operator.pub --call examples/calls/lab-scan.json --dry-run
```

The dry run builds the one call and prints its command, its argument hash, `args_sha256`, and its execution hash, `exec_sha256`. It writes no record and no guard file, starts no container and does not ask the gate. It verifies the scope as a run does, so it may record the engagement's passkey settings in its audit chain, the engagement's log, in which each entry holds the hash of the one before. A batch has dry runs of its own, `knight run --calls <file> --dry-run`, `knight plan ... --dry-run` and `knight ci --calls <file> --dry-run`, which [SAFETY.md](SAFETY.md#the-boundary) describes.

## 9. Run the scan

To stop a test, run `knight halt lab-001 --reason "stopping the test"`. It stops the tools that are running and refuses new ones. If it prints INCOMPLETE, something may still run: run the halt again. Only `knight resume`, with your key, lets calls start again. The reason goes into the report, so name no other client and nobody in it.

```sh quickstart
knight run --scope ~/knight-lab/lab.yaml --pub ~/knight-lab/operator.pub --call examples/calls/lab-scan.json
```

The call goes through the gate, the egress guard (a firewall that lets the tool reach only the address the gate allowed) and a hardened container. It prints `done`, the evidence hash, the number of port records and the path of the run record under the Knight home.

## 10. Read the results

```sh quickstart
knight assets lab-001 r1
knight graph lab-001
knight audit verify lab-001
```

`knight assets` and `knight graph` ask for the passphrase. A CI job runs this in their place, the passphrase from the same file:

```sh quickstart-ci
knight assets lab-001 r1 --passphrase-fd 3 3<"$KNIGHT_PASSPHRASE_FILE"
knight graph lab-001 --passphrase-fd 3 3<"$KNIGHT_PASSPHRASE_FILE"
knight audit verify lab-001
```

`knight assets` prints the inventory the scan built, read only from records the engagement's audit chain names. Its line for the lab looks like this, with the lab's address on its network in the brackets:

```text
juice-shop.lab.test (<lab address>)     3000/tcp   open      http  [service derived]
```

`knight graph` shows the host and service nodes the engagement knows and the edges between them, built from the same records, with the graph's own SHA-256. `knight audit verify` checks every hash in the engagement's audit chain and prints `chain intact:` with the number of entries.

## 11. Take the lab down

```sh quickstart
knight lab down
```

It removes the lab's containers, so the next start is clean. The anchor, the installed tools, the engagement's records and `~/knight-lab` stay. Keep your private key there, or somewhere as safe: the anchor names that key, and if it is lost, `knight scope keygen` makes a new key the anchor does not name, and Knight refuses to sign with it until you run `knight anchor init` with the new public key and paste its sudo command again. An engagement you signed with the lost key cannot be resumed or closed with a new one, so keep a copy of the key somewhere safe.

## How to stop

`knight halt lab-001 --reason "stopping the test"` stops the tools that are running and refuses new ones. It needs no key. To allow the test again, run `knight resume lab-001 --scope ~/knight-lab/lab.yaml --key ~/knight-lab/operator.key --pub ~/knight-lab/operator.pub`, which needs your key.

- If it says `INCOMPLETE`, a tool may still be running. Do what the message says and halt again.
- If it still says so, `docker ps --filter label=knight.engagement=lab-001` lists what is running. End it with `docker kill` and every id it lists, or with `sandbox/vm/knight-net.sh stop` when the attack lab runs in `knight-net`.
- If that fails too, stop Docker, which ends every container on the machine unless Docker's `live-restore` setting is on, or turn the machine off.
- `knight pause` lets running tools finish.
- Work started with `--detach` goes on when you close the terminal.
- After Knight crashes, a tool can still be running. Run `knight halt`, look at `docker ps`, then run `knight reconcile lab-001`.

## Keys, sudo and taking Knight off again

### Keys

- The `sudo` step writes `/etc/knight/anchor.toml`. Until you run it again, Knight accepts only the key and the Knight folder it names, and `knight demo` refuses to run.
- After that step you need a [passkey](passkeys.md) to approve an attack. Set up two before the test day, because with every passkey lost you can, as a rule, no longer approve an attack in that engagement, resume it or close it.
- Give Knight a user account of its own, because any program running as you, a coding assistant too, can sign with your key.
- Keep a copy of your signing key in a safe place. Without it you cannot sign, lift a halt or close an engagement.
- Keep your evidence passphrase in a safe place too. Nothing opens the evidence without it.
- If Knight warns that your typing will show, stop and use another terminal.
- `custody = "file"` keeps the key beside the evidence, so use it only for the lab.
- A copy of an engagement's folder opens the test accounts' passwords and the API keys in it without a passphrase. After the test, remove them with `knight account key remove`, `knight osint key remove` and `knight mcp key remove`.
- A coding assistant that runs Knight sends its provider whatever Knight prints about the client, and a hosted planning model sees details of the client's systems. Check your agreement with the client first.

### Your machine

- Encrypt the disk and the swap space, because reports are plain text and tools can leave client data there.
- Knight reads what a target sends back inside a sandbox. A fault in the kernel could still let it out, so use a machine that holds nothing else.
- Use rootless Docker. Knight refuses attacks on ordinary Docker, Docker Desktop included, unless you add `--allow-rootful`. With that, a tool that breaks out of its container can take over the machine.
- Leave Docker Desktop's network setting as it is, or put the new range under `excluded`. Otherwise a tool could reach your own machine.
- Never start a tool's image by hand. ZAP's and invoke-atomic's hold known flaws, and `knight tools scan` lists the ones that have a fix.
- Keep disk space free. A full disk can cut evidence short, and you then have to scan again under a new engagement name.
- If a `knight ci` job is killed, delete its Knight folder, which still holds the key to its evidence.

### Taking Knight off

First copy the whole `~/.knight` folder with its permissions to an encrypted disk, for example with `cp -a ~/.knight /path/to/disk/`. It holds the reports, the evidence with its keys, the audit logs and the client's passwords. Time Machine leaves the evidence out, so its backup is no such copy. Copy your signing key from `~/knight-lab` too. Deleting `~/.knight` destroys the evidence of every engagement. Then run `knight lab down`, remove the images that `docker image ls "knight-*"` lists, and delete `~/.knight`, `~/knight-lab`, `/etc/knight` (with sudo) and the clone.

## Where to go next

- `knight plan lab-001 --scope ~/knight-lab/lab.yaml --pub ~/knight-lab/operator.pub` ranks what to do next from the graph ([what runs today](what-runs-today.md#install-and-daily-use)).
- The web lane's crawl and its Zed Attack Proxy (ZAP) baseline scan, which give findings: a finding is a weakness Knight thinks it saw, and it stays a candidate until Knight has confirmed or dropped it ([web.md](tools/web.md)).
- The report of an engagement comes in a full copy and a shareable copy, in which the target names Knight knows are replaced. Some can still stand in it, so keep it inside the engagement: [report.md](report.md).

## The forms a CI job runs

`python scripts/quickstart.py docs/quickstart.md --ci` prints the commands of this page as one script for a CI job, with each CI form in place of the block before it. Every other command runs as written. Five differ, each for a reason a CI job cannot avoid:

1. The install. A CI job installs Knight's dependencies by hash from `requirements-dev.txt`, which leaves Knight itself out, and `pip install -e .` would fetch its build backend with no hash. So a job that runs this script puts its own `knight` command on its path, a launcher that runs `python -m knight.cli`, and the CI form puts this clone's `src` folder on `PYTHONPATH` for it, in place of the install.
2. The evidence key. A job has no terminal to type a passphrase at. `knight evidence migrate` takes it with `--passphrase-fd 3` from the first line of a file the job makes owner-only for the run and names in `KNIGHT_PASSPHRASE_FILE`, so the key stays under passphrase custody, as on your machine.
3. The anchor. A job has no terminal and no one to read the table and paste the command, so it pipes what `knight anchor init --print-only` prints into bash, on a hosted runner where sudo asks no password. Admin mode stays off, as on your machine.
4. The tools install. A job has no terminal to type yes at. `--accept-lock` with the hash `knight tools lock-hash` prints consents in CI mode only, which also needs the anchor with admin mode off and a root-owned runner marker holding that same hash ([ci.md](ci.md#consent-to-install-the-tools-in-ci-mode)).
5. Reading the results. `knight assets` and `knight graph` read the sealed records, so they take the passphrase from the same file by `--passphrase-fd 3`.

This repository's `lab` job runs the script on every run, on the hosted runner's own Docker daemon, which runs as root. On a pull request from a fork the script fails at the tools install, since CI mode refuses a fork's change, so `--accept-lock` refuses there.
