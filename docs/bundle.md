# The engagement bundle

An engagement bundle is one folder that lets a client check a report with no Knight installed. It holds the whole audit chain, the signed scope, the full tier of the signed report, the tester's notes, the operator's public key, a manifest that lists the SHA-256 of every file but itself, its signature and the witness, the operator's signature over that manifest, a copy of the stand-alone checker and a page for the person who receives it. The client can add a witness: their own signature over the manifest. The format and its reasons are [decision 0047](decisions/0047-engagement-bundle.md); the code is `src/knight/bundle.py` and `checker/knight_check.py`.

This page has a part for the operator who makes a bundle and a part for the person who checks one.

## What is in a bundle

| Path | What it is |
|---|---|
| `manifest.json` | The engagement, the chain's entry count and head, the fingerprint of the operator's signer pair, the report's path, and the SHA-256 of every file below but its signature and the witness |
| `manifest.sig.json` | The operator's signer pair's signature document, both halves, over one statement that names the manifest by its SHA-256, the engagement and the head |
| `chain/<engagement>.jsonl` | The whole audit chain, as one read of it verified |
| `scope/scope.yaml`, `scope/scope.yaml.sig` | The signed scope as the operator keeps it, and its signature |
| `scope/scope.canonical.json` | The bytes the scope's signature covers, made from that YAML and held equal to the scope that verified |
| `scope/scope.yaml.passkey.json` | The scope's passkey signature, only when the scope's passkey half verified it |
| `scope/scope.yaml.cosig` | The client's co-signature of the scope, when there is one, held to the layout of an OpenSSH signature |
| `report/<name>.md`, `report/<name>.md.sig.json` | The full tier of the report, and its signature file |
| `notes.yaml` | The tester's notes the report was rendered with |
| `public/operator.pub.pem` | The operator's signer pair, as two Privacy-Enhanced Mail (PEM) blocks: the Ed25519 public key, then the module lattice digital signature algorithm (ML-DSA) public key, ML-DSA-65 |
| `knight_check.py` | A copy of the stand-alone checker, there for the record |
| `README.txt` | The page for the person who receives the bundle |
| `witness/manifest.json.sig`, `witness/client.pub` | The client's witness, once `knight bundle witness` added it |

## For the operator

### Export

```
knight bundle export ENGAGEMENT --full REPORT --notes NOTES --scope SCOPE --key KEY --pub PUB --out FOLDER
```

`REPORT` is the full tier that `knight report sign` signed, and `NOTES` the notes file it was rendered with. The command reads the chain once, verifies that read and keeps its bytes, and refuses:

- a closed engagement, by its `engagement_closed` entry or by its closed marker, in its own words and before any check of the key, the scope or the report: the lint needs the evidence key, which close destroys, so a bundle is made before close only;
- a chain that does not verify, or holds no entry;
- a scope that does not verify, or names another engagement; the scope is verified read only, so a scope whose passkey settings are not yet recorded is refused with the command that records them;
- a report that does not lint as signed, the sanitized tier, or a report the chain read for the bundle does not name, rendered with these notes and this scope, with a signature file that equals a `report_signed` entry in all three of its keys;
- an output folder inside the Knight home, a link, a file, a folder that is not empty, or a folder of another user or one other users can write; this is looked at before the key or a passkey signs anything.

A halted engagement is exported: a halt stops calls, and the record of them still leaves. The bundle shows the halt by its chain entry, and the checker counts it with the resumes after it. A halt writes its file first and its chain entry last, so when the chain did not take the entry, the file stands with no halt the bundle could show: the export refuses then, and says to run `knight halt` again to record it, then export again.

The export refuses a notes file or a scope file that holds a comment, and names the line: no report prints a comment, and the bundle hands both files over whole. It refuses either file when it writes one key twice, since Knight reads the last alone and the first would leave unread, or when it holds a merge key (`<<`), whose words a key of the same name hides the same way. It refuses a scope file with a key no signature covers: one beside `scope`, or one under `authorization` that only Knight itself writes. It refuses a notes file with a note on a finding section 4 does not list, such as one dropped later. What is taken out of the scope file leaves its signature holding; the report signs the notes file's hash, so after a change to the notes render and sign the report again. `knight report render` refuses a key written twice and a merge key in either file, and a key beside `scope`, so those three are met here only behind a report an older Knight rendered, and it warns of the rest while the files can still change.

Before it signs or writes anything, the export looks in the chain, the scope file, the report and the notes, and at the report's file name, for the id of every other engagement of the Knight home, and for each id an older chain lists. When it finds one it says on standard error how many it found and in which chain entries and files. In the same place and the same way it names what only an older Knight wrote into a chain: how many internal address ranges the scope's own targets do not meet, how many user names of who halted the engagement, and the chain entries that hold them. It warns and does not refuse, so read those places before the bundle leaves you. It refuses only when it cannot list the home's other engagements, as with a damaged pin file ([known-gaps.md](engineering/known-gaps.md#known-gaps)).

The export signs the manifest as `knight report sign` signs a report, under the scope's signer policy, and writes no audit chain entry. It writes the folder owner-only, every file new, the manifest and its signature last, and then says on standard error that the folder holds every target, address and refusal reason of the engagement. Last, it runs Knight's own checker, the file `checker/knight_check.py` of the installed Knight, on the folder, never the copy in it, and refuses when that run does not pass; the folder then stays, holding every target, so remove it before you export again. When the checker cannot be run at all, the refusal says so and gives the command to run by hand. It prints the operator key's fingerprint: compare it with the one in the engagement letter, which the [authorization letter template](../templates/authorization-letter.md) has a line for.

A write that fails part way leaves what it wrote. The refusal says how many files were written and, once the chain is among them, that the folder already holds every target, address and refusal reason: remove the folder and export again.

### Witness

The client signs the bundle's `manifest.json` with an OpenSSH key of their own, under the namespace `knight-bundle`:

```
ssh-keygen -Y sign -f CLIENT_KEY -n knight-bundle manifest.json
```

`knight bundle witness` is run on the operator's own export folder and never on a folder received back; the client returns two files: the signature, `manifest.json.sig`, and their public key file.

```
knight bundle witness FOLDER --sig manifest.json.sig --client-key client.pub
```

The command refuses a folder whose manifest's head is not an entry of this machine's chain of its engagement, and a signature that does not have the whole layout of an OpenSSH signature under `knight-bundle`, before `ssh-keygen` reads it. It then verifies the signature with `ssh-keygen` under `knight-bundle`, never under the scope co-signature's namespace. It takes only an `ssh-ed25519` key, the one key type the checker verifies itself, and refuses the operator's own key, the Ed25519 half of the signer pair. It runs Knight's own checker on the folder before it writes anything, and refuses then with "no witness was written". It writes the two files under `witness/` and runs the checker again with `--require-witness`; a failure then names `witness/` as the thing to remove. It prints the client key's fingerprint, to compare with the key the client holds. A folder holds one witness. Once the command passes, the operator sends that folder back to the client, whose own copy holds no witness: `--require-witness` is for the copy that came back.

### The demo's bundle

`knight demo` ends by exporting a bundle of its recorded lab engagement into `bundle/` in its output folder, signed with the run's throwaway operator key. Its `README.txt` says first that it is a demo: the key was made for that run and removed with it, so its fingerprint protects nothing. The demo runs no tool, so it does not run the checker; it prints the command that does ([report.md](report.md#the-demo-report)).

## For the person who checks a bundle

`README.txt` in the bundle says this in fewer words.

Copy the folder to a disk of your own before you check it: a check made straight from a shared or network folder can be misled by whoever can still change that folder while the check runs. The checker to run is the one you fetched yourself from the Knight project, not the copy in the folder; the copy is there for the record. With your copy saved as `knight_check.py` beside the bundle, run `python3 -I knight_check.py BUNDLE` from the folder that holds both. Use `-I`, and run the file itself, never with `-m`. It runs on any Python from 3.8 on, and needs nothing else. A check of a very large record may need about 2 GiB of memory. The signatures of a chain at the checker's cap, some 166,000 entries, take about 21 minutes: the checker verifies both halves of each entry the signer pair signed, and on a laptop the ML-DSA-65 half measured 8.9 milliseconds for the first verify under a key and a median of 4.1 after it, and the Ed25519 half a median of 3.5. An entry from before the pair is the Ed25519 half's alone.

The checker ends with "every check this tool can make held", exit 0, or "N checks did not hold", exit 1; exit 2 means it could not read the folder or its manifest. A pass means the files are the ones the operator's signer pair signed, with both halves verified, the chain is whole and ends where the signed manifest says, every signed entry is the pair's but the history before a `signer_pair` entry that says history true, and the report was signed by that pair and is pinned to that chain. That history, the entries and a report signed before `knight scope keygen --upgrade` made the key file a pair, carries the Ed25519 half's signature alone: the checker holds it to that half and counts it on a line of its own, never in the line that says the pair's entries held. A chain with no `signer_pair` entry, or whose first one says history false, holds no history, and a `signer_pair` entry that does not hold, as Knight reads one, fails the check and counts no signature in the chain. Compare the fingerprint it prints with the one in the engagement letter. With your own witness in the folder, run it with `--require-witness`.

## What the checker cannot check

The checker prints this list on every run; [known-gaps.md](engineering/known-gaps.md#known-gaps) holds it as one row.

- **the copy of this tool in the bundle**: only the manifest the operator made covers it, so fetch the checker from the Knight project.
- **whether the operator's key is the operator's**: only the fingerprint in the engagement letter says so.
- **whether the witness key is the client's**: only its fingerprint, compared with the client's own key, says so.
- **anything before the witness**: a witness bounds a rewrite of the chain only from the moment the client signed, and with no witness nothing bounds it.
- **passkeys and approvals**: no passkey assertion is in the bundle, so who approved a call or a signature cannot be checked from it.
- **the scope's co-signature**: the checker holds that file to its SHA-256 and verifies no signature in it.
- **evidence**: the bundle holds no opened evidence, so no SHA-256 the report names for a record or an evidence file can be checked.
- **the report's findings text**: only the report's header and its evidence index are held to the chain.
- **a submission refused before its scope verified, which leaves no record**
- **whether a replay's verdict is right**: judging it again needs the sealed records.
- **the tester's notes and the scope's YAML text beyond their hashes**: a person reads those.

## Limits

- The scope's YAML is kept as the operator's file, held to the signed scope through its `scope` block: the scope file's comments are not signed, and neither is any top-level key but `scope` or a field the signature leaves out (`scope.HARNESS_FIELDS`, such as `domain_proofs`), so each can say what the signed bytes do not. Read `scope/scope.canonical.json` for what was signed.
- The co-signature file is held to the whole layout of an OpenSSH signature under `knight-scope` (its magic, version, namespace, an empty reserved field, the hash name and nothing after the signature), and nothing verifies it: its public key and signature fields are free bytes as far as the export knows.
- Only `ssh-ed25519` witnesses: `knight bundle witness` takes no other key type, since the checker verifies no other itself.
- The chain is read as text, so a chain file written with carriage return and line feed line ends would be kept with line feeds alone: the bytes kept are the bytes that verified, not the file's. Knight writes line feeds only.
- A passkey signer's use is noted in `passkey-counters.json` in the Knight home, as for a report, to warn of a cloned passkey; that is the one file an export writes outside the folder, and no chain entry.
- The folder is checked and then written by path, not through a handle on the folder: a parent folder another user can write and that is not sticky lets the folder be swapped between the checks and the writes. The files are still the operator's, owner-only. Export into a folder of your own.
- No sanitized bundle, no export after close, no timestamp from outside the machine, and no chain entry for an export: [decision 0047](decisions/0047-engagement-bundle.md) says why.
