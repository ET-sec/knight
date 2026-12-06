# Quickstart: from install to the first lab scan

Status: built. Every command in this page's runnable blocks, the ones `scripts/quickstart.py` reads, is one Knight has today. The page takes you from a clone of this repository to one finished scan of the bundled lab and a read of what it found, in the order the steps must run. The [install section of the README](../README.md#install) explains each step at more length.

Acronyms: Python Package Index (PyPI), module lattice digital signature algorithm (ML-DSA), Open Policy Agent (OPA), Secure Hash Algorithm 256 (SHA-256), Tom's Obvious Minimal Language (TOML), open source intelligence (OSINT), JavaScript Object Notation (JSON), continuous integration (CI), Zed Attack Proxy (ZAP).

## Before you start

You need:

- A clone of this repository and Python 3.11<!--fact:python_min--> or later, with a virtual environment of its own active. Knight is not on the Python Package Index (PyPI) yet, so it installs from the clone.
- Docker running on this machine, since the lab and the tools run in containers. A rootless Docker daemon, one that runs as your own user, is the setup Knight is meant for, since a container escape on it lands as that user ([decision 0007](decisions/0007-rootless-containers.md)). `knight doctor`'s `rootless runtime` row, in step 5, says which kind you have. This page's recon scan runs on either; exploit class work needs the rootless one.
- GnuPG's `gpgv` at `/usr/bin`, `/opt/homebrew/bin` or `/usr/local/bin`, which `knight tools install` uses to check nmap's signed source, and which `knight doctor` fails without. Most Linux distributions ship it; on macOS, `brew install gnupg` adds it.
- sudo on your own machine, once, for the anchor step.
- A terminal: the anchor step and the tools install each print something for you to read and answer.

Run every command from the root of the clone.

The only target on this page is the bundled lab: Juice Shop at `juice-shop.lab.test`, on an internal Docker network with no route to the internet. Pointing Knight at anything else takes a scope you write for systems you own or have written permission to test, signed with your own key ([scope file](scope.md), [responsible use](../README.md#responsible-use)).

Three steps have a second block after the one you run: the form a CI job runs in its place. [The last section](#the-forms-a-ci-job-runs) says why each one differs. `python scripts/quickstart.py docs/quickstart.md` lists every command of this page's runnable blocks in order, and with `--ci` it prints the script a CI job runs.

## 1. Install Knight

```sh quickstart
pip install -e .
```

The editable install puts the `knight` command on your path, running the code in this clone. A CI job runs this in its place:

```sh quickstart-ci
export PYTHONPATH="$PWD/src"
```

## 2. Install the OPA release the gate runs

```sh quickstart
knight opa install
```

It downloads OPA 1.22.0<!--fact:opa_version--> from its GitHub release and keeps it in `$KNIGHT_HOME/bin` once its SHA-256 matches the one Knight pins for your platform. The Knight home is the folder `KNIGHT_HOME` names, or `~/.knight` when it names none, and this command makes it, owner-only, when it does not exist yet. Knight never runs an `opa` from your path.

## 3. Keep the lab's evidence key in a file

Each engagement's evidence is sealed under a key of its own. By default that key is wrapped under a passphrase you type on the terminal. On a lab you own you can keep it in a file instead, so the first run makes the key and nothing asks. This line adds the setting to `knight.toml`, the settings file in the Knight home:

```sh quickstart
printf '[evidence]\ncustody = "file"\n' >> "${KNIGHT_HOME:-$HOME/.knight}/knight.toml"
```

If your `knight.toml` already has an `[evidence]` table, put `custody = "file"` in that table by hand instead, since a second table of the same name makes the file unreadable. File custody keeps the key that unwraps the evidence key on the same disk as the evidence, so `knight doctor` warns about it and a `letter` mode scope refuses it. Keep the default, the passphrase, for real engagements.

## 4. Copy the lab scope and sign it

```sh quickstart
cp examples/scope/lab.yaml /tmp/lab.yaml
knight scope keygen --private /tmp/operator.key --public /tmp/operator.pub
knight scope sign /tmp/lab.yaml --key /tmp/operator.key
```

The scope is [examples/scope/lab.yaml](../examples/scope/lab.yaml) as it stands: engagement `lab-001`, authorization mode `self_owned`, and one target, `juice-shop.lab.test`. Its time window has an end date; when it lapses, extend it in your copy and sign the copy again. The file also lists `example.com`, a documentation domain, as a subject for open source intelligence (OSINT) lookups, which are asked about and never tested; this page makes no such lookup.

`knight scope keygen` makes your operator key, the signer pair (an Ed25519 key and an ML-DSA-65 key in one file), and prints the pair's fingerprint, which starts `pair-sha256:`. Note it, since the anchor step shows it again. `knight scope sign` signs your copy of the scope with the private key, and Knight refuses the copy from then on if any value in it changes. Keep the private key to yourself; no command on this page prints it.

## 5. Check the machine

```sh quickstart
knight doctor --role lanes --key /tmp/operator.key
```

Each line reads ok, warn, fail or not checked, and doctor exits nonzero on any fail. `--role lanes` runs the rows a scan needs, such as Docker, the lab and the resolvers, beside the rows every role runs, and prints the rows for the knight-re virtual machine as not checked. At this point expect warnings, among them the ones the next steps clear: no anchor, the tools not installed and the lab not running; file custody warns too. Fix any fail before you go on.

To see a finished lab report before you install the anchor, `knight demo --out knight-demo` replays a recorded engagement of this lab with no Docker and no key of your own, and runs no tool. It refuses to run on a machine with the anchor installed, so run it now or in a clean account ([recorded demo](../README.md#see-a-recorded-demo)).

## 6. Install the anchor, with sudo

`knight run` starts no call, a dry run included, until a root-owned anchor at `/etc/knight/anchor.toml` pins your operator key and your Knight home. `knight anchor init` prints what the anchor will pin and the one sudo command that installs it, and runs nothing itself:

```sh quickstart
knight anchor init --pub /tmp/operator.pub --scope /tmp/lab.yaml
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
knight anchor init --print-only --pub /tmp/operator.pub --scope /tmp/lab.yaml | bash
```

Then check what got installed:

```sh quickstart
knight anchor check
```

With admin mode off, the default, every approval and plan batch needs a signature from a passkey the anchor lists. The scan below is a recon call, which needs no approval. The anchor stays installed when you finish this page: every later Knight command on this machine must use the Knight home it pins, and `knight demo` refuses to run here.

## 7. Install the third-party tools

```sh quickstart
knight tools install
```

It shows a consent screen with each tool's version, official source, license, what its upstream signs and its build folder, and the hash of the tool locks. Type yes and it fetches each artifact from its official source, verifies it against the trust root Knight pins in `config/supply/trust.yaml`, and builds each image on your Docker daemon; nmap is built here from its own source. The first install takes a while. A call to a tool that is not installed refuses as `tool_not_installed`.

A CI job runs this in its place:

```sh quickstart-ci
knight tools install --accept-lock "$(knight tools lock-hash)"
```

## 8. Start the lab

```sh quickstart
knight lab up
knight lab status
```

`knight lab up` returns once Juice Shop reports healthy, and `knight lab status` then prints `juice-shop: healthy`. Juice Shop is deliberately vulnerable, so it publishes no ports and its network has no route out. Containers on the `knight-lab` network reach it at `http://juice-shop.lab.test:3000`; your browser and the internet do not.

## 9. Write the scan call and run it dry

The call asks the scout lane's nmap profile to scan the lab's top 100 ports. [SAFETY.md](SAFETY.md) says what each profile does to a target and what each `--dry-run` shows first.

```sh quickstart
echo '{"engagement":"lab-001","run_id":"r1","lane":"scout","tool":"nmap","target":"juice-shop.lab.test","inputs":{"port_profile":"top100"}}' > /tmp/scan.json
knight run --scope /tmp/lab.yaml --pub /tmp/operator.pub --call /tmp/scan.json --dry-run
```

The dry run builds the one call and prints its command, its argument hash, `args_sha256`, and its execution hash, `exec_sha256`. It writes no record and no guard file, starts no container and does not ask the gate. It verifies the scope as a run does, so it may record the engagement's passkey settings in its audit chain. A batch has dry runs of its own, `knight run --calls <file> --dry-run`, `knight plan ... --dry-run` and `knight ci --calls <file> --dry-run`, which [SAFETY.md](SAFETY.md#the-boundary) describes; this page runs one call, so it uses none of them.

## 10. Run the scan

```sh quickstart
knight run --scope /tmp/lab.yaml --pub /tmp/operator.pub --call /tmp/scan.json
```

The call goes through the gate, the egress guard and a hardened container. It prints `done`, the evidence hash, the number of port records and the path of the run record under the Knight home.

## 11. Read the results

```sh quickstart
knight assets lab-001 r1
knight graph lab-001
knight audit verify lab-001
```

`knight assets` prints the inventory the scan built, read only from records the engagement's audit chain names. Its line for the lab looks like this, with the lab's address on its network in the brackets:

```text
juice-shop.lab.test (<lab address>)     3000/tcp   open      http  [service derived]
```

`knight graph` shows the host and service nodes the engagement knows and the edges between them, built from the same records, with the graph's own SHA-256. `knight audit verify` checks every hash in the engagement's audit chain and prints `chain intact:` with the number of entries.

## 12. Take the lab down

```sh quickstart
knight lab down
```

It removes the lab's containers, so the next start is clean. The anchor, the installed tools and the engagement's records stay. Your key pair and your signed scope are in `/tmp`, which many systems clear at the next boot, while the anchor at `/etc/knight/anchor.toml` still pins that key. Once they are gone, `knight scope keygen` makes a new key the anchor does not pin, and Knight refuses to sign with it until you run `knight anchor init` with the new public key and paste its sudo command again. To keep them, copy the key pair and the signed scope to a folder of your own and use those paths.

## Where to go next

- `knight plan lab-001 --scope /tmp/lab.yaml --pub /tmp/operator.pub` ranks what to do next from the graph ([README.md](../README.md#install)).
- The web lane's crawl and its Zed Attack Proxy (ZAP) baseline scan, which give candidate findings: [web.md](tools/web.md).
- The findings report, its tiers and its signature: [report.md](report.md).

## The forms a CI job runs

`python scripts/quickstart.py docs/quickstart.md --ci` prints the commands of this page as one script for a CI job, with each CI form in place of the block before it. Every other command runs as written. Three differ, each for a reason a CI job cannot avoid:

1. **The install.** A CI job installs Knight's dependencies by hash from `requirements-dev.txt`, which leaves Knight itself out, and `pip install -e .` would fetch its build backend with no hash. So a job that runs this script puts its own `knight` command on its path, a launcher that runs `python -m knight.cli`, and the CI form puts this clone's `src` folder on `PYTHONPATH` for it, in place of the install.
2. **The anchor.** A job has no terminal and no one to read the table and paste the command, so it pipes what `knight anchor init --print-only` prints into bash, on a hosted runner where sudo asks no password. Admin mode stays off, as on your machine.
3. **The tools install.** A job has no terminal to type yes at. `--accept-lock` with the hash `knight tools lock-hash` prints consents in CI mode only, which also needs the anchor with admin mode off and a root-owned runner marker holding that same hash ([ci.md](ci.md#consent-to-install-the-tools-in-ci-mode)).

This repository's `lab` job runs the script on every run, on the hosted runner's own Docker daemon, which runs as root. On a pull request from a fork the script fails at the tools install, since CI mode refuses a fork's change, so `--accept-lock` refuses there.
