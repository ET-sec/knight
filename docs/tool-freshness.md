# Tool freshness

Every image and tool binary Knight runs is pinned by digest or by checksum, so what runs is exactly what a person reviewed. A pin also stops moving on its own, so without a reminder a pinned tool keeps the bugs it had on the day it was pinned. This page explains how Knight finds out that a pin is stale, how an update reaches `main`, and why nothing updates itself.

Acronyms used in this file: continuous integration (CI), Open Policy Agent (OPA), Common Vulnerabilities and Exposures (CVE), GitHub Security Advisory (GHSA), Secure Hash Algorithm 256 (SHA-256), Zed Attack Proxy (ZAP), Python Package Index (PyPI), YAML Ain't Markup Language (YAML), JavaScript Object Notation (JSON), International Organization for Standardization (ISO).

## What watches the pins

| What | Watched by | How often |
|------|------------|-----------|
| GitHub Actions in `.github/workflows/` | Dependabot | Weekly, 7<!--fact:dependabot_cooldown_days--> day cooldown |
| Python packages in `scripts/requirements.txt`, `crawler/requirements.txt` and `requirements-dev.txt` | Dependabot | Weekly, 7<!--fact:dependabot_cooldown_days--> day cooldown |
| Node packages in `package.json` | Dependabot | Weekly, 7<!--fact:dependabot_cooldown_days--> day cooldown |
| Base images in the Dockerfiles of `crawler/`, `guard/`, `lab/counter/`, `lab/lure/`, `osint/` and `zap/` | Dependabot (`docker`) | Weekly, 7<!--fact:dependabot_cooldown_days--> day cooldown |
| Juice Shop in `lab/compose.yaml` | Dependabot (`docker-compose`) | Weekly, 7<!--fact:dependabot_cooldown_days--> day cooldown |
| Every pin above, plus the upstream images in `profiles/*/*.yaml`, the release binaries the workflows download (OPA, gitleaks, Grype, gVisor's runsc; through the workflows' OPA version, also the OPA release `knight opa install` installs, which `src/knight/opa.py` pins by SHA-256), the Alpine packages the Dockerfiles install by exact revision, and the image each build folder builds | The tool freshness workflow | Daily |

Dependabot cannot read a tool profile or an `apk add` line, so the image pins in `profiles/` and the Alpine package pins are watched only by the tool freshness workflow. It reads every pin again, including the ones Dependabot covers, so one issue shows the whole picture.

## The tool freshness workflow

`.github/workflows/tool-freshness.yml` runs every day and on demand (Actions, tool-freshness, Run workflow). It has two jobs:

1. `check` holds a read-only token, and only its lookup step sees it. That step runs `python scripts/tool_freshness.py lookups`, which:
   - finds every pin with `scripts/pins.py`: each `image:` in a tool profile; each image a Dockerfile or Containerfile names in a `FROM` line (with `ARG` defaults filled in), a `COPY --from=` or a `RUN --mount=...,from=`; each service image in a compose file of any name (skipping images the file builds itself); each job container, service container and `docker://` step in a workflow; each URL a workflow downloads with curl or wget, one pin per URL with its version read from the URL itself; and the OPA version the setup action installs, which `scripts/check_repo.py` holds equal to `src/knight/opa.py` `VERSION`, so moving OPA means a new `VERSION` and its `SHA256` table from the release's `.sha256` files in the same change. A new profile or a new build folder is found with no edit to any list;
   - asks the image registry, or the project's GitHub releases, for the newest stable release of the same shape as the pin. `3.12-slim-trixie` is compared with `3.14-slim-trixie`, never with a release candidate or another variant. A pin that cannot be compared, such as a tag with no version number or a release that is not among the project's newest stable releases, is an error, never a current row;
   - reads, for each Alpine package an `apk add` in a Dockerfile pins by exact revision (`build-base=0.5-r4` in `nmap/Dockerfile`, `iptables=1.8.13-r0` in `guard/Dockerfile`), the package index of the Alpine branch the stage's base image tag names (`alpine:3.24.3` and `golang:1.27.3-alpine3.24` both name v3.24), from the `main` and `community` repositories at `dl-cdn.alpinelinux.org` for x86_64, the architecture the scans use. Alpine keeps only the newest build of each package in a branch, so when a fix lands the pinned revision leaves the index and the next build of that folder fails. The issue lists such a pin as behind, with the version the index now serves and the revision it dropped, one row per package and revision with every line that installs it. An index that cannot be read is an error, never a current row, and an `apk add` of a package with no exact revision, or on a base image whose tag names no Alpine release, is listed as not pinned. How to raise the pin is in [tools/scout.md](tools/scout.md#built-images-and-their-pins);
   - reports days behind, counted from the earliest date among the newer releases that is on or after the pin's own date (the image's build date, or the release's publish date). Dates decide, not version order. A patch on a maintained older branch, such as alpine 3.22.6, is not charged for a newer minor that came out before it. When the pin's own date cannot be read, days behind says unknown. When upstream rebuilds a tag in place, only the newest build's date is visible, so for images the number is a lower bound.

   The next step has no token in its environment. It runs `python scripts/tool_freshness.py scan`, which builds each folder that holds a Dockerfile within a 60 minute budget (a row it cannot start in time is an error, and the report is still written), the way CI builds it, and scans the image it builds with [Grype](https://github.com/anchore/grype) (Apache-2.0), installed by version and SHA-256 like gitleaks. It also scans each pinned image that runs as it is, such as a profile image, and keeps the Critical and High findings that have a fix. A base image is not scanned on its own, because the image built from it is what runs: a package the build upgrades would otherwise be reported forever. A build that fails is an error for that folder, never a quiet fall back to scanning its base. A folder that holds a `tool.lock` and whose trust row in `config/supply/trust.yaml` pins an identity (nmap and naabu) is built from a temporary copy that `src/knight/supply.py` `stage` makes, with each artifact the lock names fetched from its official source and kept only once it verifies against that trust root, so the check job installs Knight's own dependencies from `requirements-dev.txt`, pinned by hash. ZAP and the crawler, whose trust rows pin no identity until spike P3 confirms what their upstreams sign, are the only tools on the exemption list `NO_IDENTITY_EXEMPT` in `src/knight/supply.py`, the one constant `knight tools install` reads too: each is built from its checkout folder, with nothing staged or fetched by Knight, once `supply.pin_problems` finds its lock agrees with the image digest (ZAP) or wheel hashes (Scrapling) the folder pins. A refused fetch, a lock that disagrees with its folder's pins, or a tool off that list whose trust row pins no identity is an error for that folder and its row says so, and nothing is built from it. The step writes nothing in the Knight home. Juice Shop is not scanned, because its vulnerabilities are the point of a lab target; its freshness still is.
2. `issue` is the only job that can write, and only to issues. It reads the first job's report, checks every field it puts in the issue, and keeps one issue titled "Tool freshness" current, with a table of tool, pinned version, latest version, days behind, the count of fixable Critical and High CVEs, and a link to each advisory. It updates that issue when the findings change and leaves it alone when they do not, and reopens the last closed one rather than opening a second. It closes the issue only when every pin is current, no image has a fixable Critical or High, nothing is unpinned, and every check succeeded. Anything that could not be checked (a lookup, a build or a scan that failed, an image that was not scanned, a report with no pins in it) is listed as an error and fails the run. When nothing else is wrong, the job comments on the issue that the check failed, reopening the issue or opening one if needed, so a closed issue never reads as "all current" during an outage. When the check job fails, times out or is cancelled, this job still runs and comments the same way, with a link to the run.

Run the same check locally, with network access and no write to anything:

```
python scripts/pins.py
python scripts/tool_freshness.py check --out /tmp/freshness                # versions only; every scan is reported as missing
python scripts/tool_freshness.py check --grype grype --out /tmp/freshness  # with builds and scans
```

`python scripts/check_repo.py` also uses `scripts/pins.py`. It fails when an image is named without both a tag and a `sha256` digest, when a workflow downloads anything but a fixed GitHub release, or saves a download without a `sha256sum -c` or `shasum -a 256 -c` of that file, against a SHA-256, in the same step, and when a folder that holds a Dockerfile is missing from the `docker` entry of `.github/dependabot.yml`, so nothing unpinned or unwatched reaches the freshness check in the first place.

There is no chat notification. The repository has no notification secret today, and the issue already notifies its watchers when it opens or changes.

## Scanning images on this machine

The workflow's report lives in GitHub, where a run on your machine cannot read it. `knight tools scan` scans the images Knight builds here and keeps what it finds where every call reads it:

```
knight tools scan        # Knight's own images and each tool image knight tools install recorded
knight tools scan zap    # one build folder
```

It downloads Grype 0.121.0, the version the workflow pins, into `$KNIGHT_HOME/tools/` and checks the SHA-256 of the release archive against the pin in `src/knight/imagescan.py` every time it takes the binary out; an archive off the pin is refused and not kept. It never runs a Grype from your `PATH`. It builds or finds each image of Knight's own, takes a third-party tool's image only under the tag the manifest recorded and builds none (a third-party folder that is not installed prints `<folder>: not scanned: <reason>` and the scan goes on), saves each image from Knight's own Docker daemon, scans it with `--only-fixed` through the same code the workflow runs (`scripts/tool_freshness.py`), and writes `$KNIGHT_HOME/freshness/<hex>.json`, where `<hex>` is the 64 hexadecimal characters of the image id. The record holds the full `image_id`, the scan time, the Grype version, the date of its vulnerability database, every fixable finding, and `source_sha256`, the build folder's hash from the image's `knight.src` label. The command loads that script from the repository, so run it from a clone.

Before every call, Knight looks up the id of the image it is about to run, and of the guard image, and reads the record for that id. When the record lists a fixable Critical or High finding, the call is refused with the count and the advisory ids. `knight tools build` and `knight tools scan` still build and scan a flagged image, since a rebuild is how it gets replaced. Rebuild the image on a fixed base and scan again, or write a waiver. A record that cannot be read refuses the call as well. On Docker's containerd image store a rebuild of an unchanged folder can give the image a new id, so a record is also matched by its `source_sha256`: an image with no record under its own id is refused when a record under an earlier id, carrying the folder hash its `knight.src` label carries now, lists a fixable Critical or High finding, and the refusal names that record. An earlier record that cannot be read refuses an image with no record of its own as well, since it may be that folder's refusal cut short; the refusal names the file and the two ways out, `knight tools scan` this id or remove the file, and `knight doctor` lists it. So one unreadable file can stop only the tools with no scan record of their own, never one that has its own readable record. A record of the image's own id decides whenever one exists, so a clean scan of the new id lifts the refusal and an earlier clean record never excuses a refusing one. A folder whose files changed has another hash, and no record of the old hash applies to it either way. A record written before scans carried `source_sha256` is matched only by the id it is filed under, as before, so `knight tools scan` once more to give each image a record that follows it. An image with no record under any id for its folder hash runs as it did before scans were kept, and `knight doctor` warns about it under "image scans", along with each image a record refuses. A record ages: Grype only knows the advisories in its database on the day of the scan, so a clean record that is more than 14<!--fact:scan_max_days--> days old, or names no scan time, is stale. A call on a stale clean record still runs, as one with no record does, and writes an `image_scan_stale` entry to the engagement's audit chain with the image, its id, the scan time and the limit; `knight doctor` warns about it until `knight tools scan` scans the image again. A stale record that lists a fixable Critical or High finding refuses the call like any other. Like a waiver entry, a stale entry does not make an approved plan stale.

A waiver is a JSON file at `$KNIGHT_HOME/waivers/<hex>.json`, with the same `<hex>` as the record:

```json
{
  "image_id": "sha256:<the 64 hexadecimal characters of the image id>",
  "expires": "2026-11-30",
  "reason": "CVE-2026-0000 is in a library the scanner never loads; upstream fix expected this month"
}
```

- `image_id` must be the full id of the image the record names. A rebuilt image has a new id, so a waiver never carries over to it. A waiver names an image id, so an image whose id moved is not waived: it stays refused on the earlier record until its new id is scanned or waived again.
- `expires` is an ISO 8601 date or date and time. One with no time zone is read in Coordinated Universal Time (UTC). On and after that moment the waiver no longer applies. A bare date means 00:00 UTC at the start of that day, so the example above last applies on 2026-11-29; write `2026-11-30T23:59:59+00:00` to keep it through the 30th.
- `reason` must say why running the image is acceptable until then.

A waiver missing any of these, naming another id or already expired is ignored, and the refusal says which. Each call that runs under a waiver writes an `image_waiver` entry to the engagement's audit chain with the image, its id, the finding count, the scan time, the expiry, the reason and the SHA-256 of the waiver file. That entry does not make an approved plan stale.

## OPA is behind

OPA is the gate's judge, so no Dependabot entry and no tool lock moves it: Knight pins one release in `src/knight/opa.py` (`VERSION` and its `SHA256` table), and `scripts/check_repo.py` holds the setup-opa version in `.github/workflows/ci.yml` equal to it. When the lookup finds a newer stable OPA release, the issue opens with the heading "OPA is behind: Knight pins OPA X and its latest release is Y", above the table and everything else, naming both versions. A person then opens the bump pull request by hand: the new `VERSION` and its `SHA256` table from the release's `.sha256` files, and the setup-opa version in `ci.yml`, in one change that goes through the lab tests in CI and a human review like any other.

## How an update reaches main

1. **A pull request or the issue.** Dependabot opens a pull request after the 7<!--fact:dependabot_cooldown_days--> day cooldown, or the freshness issue lists a pin that is behind or carries a fixable vulnerability. Each entry of `.github/dependabot.yml` groups all its updates into one pull request, so it opens at most one a week: one for the base images of every build folder together, and one for each other entry, such as the GitHub Actions or the Python packages of one folder. For a profile image, a person opens the pull request: change the tag and the digest together, and the `version` field where the profile has one.
2. **The lab CI.** The pull request runs CI: the policy tests and the `lab` and `lab-2` jobs, which run the real tools against the bundled lab, including the M1 and M2 exit tests. A new image that changes how a tool behaves or what it prints shows up there, before anything reaches `main`. Until the debut the unit test shards skip on a pull request to save GitHub Actions minutes, so for a Dependabot pull request a person runs the unit tests on their machine before the merge, and never starts `ci.yml` by hand on the pull request's branch, since that run posts the required checks on the head commit from the branch's own files ([maintenance.md](maintenance.md#what-runs-automatically)); otherwise the next daily run on `main` is the first to run them.
3. **Human review.** A person reads the upstream release notes and the diff, checks that the new digest belongs to the tag it claims, and for a profile image confirms that `forbidden_flags` still covers every flag the new version adds.
4. **Merge.** Only then. The next freshness run sees the new pin and updates or closes the issue.

## Why nothing merges itself

On March 19, 2026, stolen credentials were used to publish a malicious Trivy release and to force-push 76 of the 77 version tags of its GitHub Action to credential-stealing code, which then ran inside the CI of every project that used them by tag. Trivy images referenced by digest were not affected ([CVE-2026-33634](https://github.com/advisories/GHSA-69fq-xp46-6x23), checked on 2026-10-16). On March 24, two LiteLLM releases on PyPI carried malicious code, which LiteLLM traced to the Trivy dependency in its own CI pipeline ([decision 0005](decisions/0005-no-model-router.md)). An update that merged itself would have shipped either one.

So Knight keeps three rules:

- **Pins, not tags.** A tag can be moved; a digest or a checksum cannot. This is why Grype here is a pinned binary and Trivy is not used at all.
- **A cooldown.** Every Dependabot update waits 7<!--fact:dependabot_cooldown_days--> days after release. Most poisoned releases are found and pulled within hours or days, so the wait alone avoids them.
- **A person merges.** No workflow in this repository can approve or merge a pull request, and none has the permission to. The tool freshness workflow only writes to one issue.

## ZAP: why a base image bump fails the build on purpose

`zap/harden.py` keeps an allow list of eleven<!--fact:zap_addons--> ZAP add-on files, each pinned by SHA-256, and removes every other add-on at build time; `harden.py check` then fails the build if a pinned add-on is missing or its bytes differ from the pin. A new ZAP base image ships new add-on versions under new file names, or new bytes under the old names, so a Dependabot bump of the `FROM` line in `zap/Dockerfile` fails its build with "pinned add-on ... is missing" or "does not match its pinned SHA-256". That failure is the control working: the add-ons are code that ZAP's spider runs against every page, and none of them changes without a person reading what changed.

To re-pin, on the bump's branch:

1. List the add-ons the new image ships, on both platforms, from the image the new `FROM` line names:

   ```
   for p in linux/amd64 linux/arm64; do
     docker run --rm --platform "$p" --entrypoint /bin/sh <new image@sha256:...> -c 'cd /zap/plugin && sha256sum *.zap'
   done
   ```

2. For each of the eleven<!--fact:zap_addons--> add-on ids already in `ADDONS` (the part of the file name before the first `-`), take the file the new image ships and confirm its SHA-256 is the same on both platforms. Read each add-on's changelog in the ZAP add-ons repository for anything that imports API definitions or adds an active scan rule. Add no add-on that is not already listed.
3. Replace the file names and hashes in `ADDONS` in `zap/harden.py`, the digest that `test_the_image_is_pinned_multi_platform_and_stripped_at_build_time` in `tests/test_zap.py` expects on the `FROM` line, and the ZAP version wherever `zap/README.md` and the profile name it. Dependabot cannot apply its cooldown to a ghcr.io digest, because the registry gives no publication date, so check by hand that the new image was built at least 7<!--fact:dependabot_cooldown_days--> days ago. When the `pscanrules` file name changes, check every row of `catalog/verification.yaml` against the new release: compare each rule's source, its help page section and its messages between the two `pscanrules-v<N>` tags of the ZAP add-ons repository, then update the file's dated paragraph, or the row whose rule changed.
4. Build the image. `harden.py check` passes only when every pin matches and no add-on declares an active scan rule. Then run the ZAP unit tests and the live lab test, and let the pull request's `lab` job run them again.

## Adding a build folder

A new folder with a Dockerfile, say `newtool/`, needs one line, `/newtool`, under the `docker` entry's `directories` in `.github/dependabot.yml`. `python scripts/check_repo.py` fails until that line is there. The freshness workflow finds, builds and scans the folder with no edit. A new tool profile needs nothing.
