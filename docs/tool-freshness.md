# Tool freshness

Every image and tool binary Knight runs is pinned by digest or by checksum, so what runs is exactly what a person reviewed. A pin also stops moving on its own, so without a reminder a pinned tool keeps the bugs it had on the day it was pinned. This page explains how Knight finds out that a pin is stale, how an update reaches `main`, and why nothing updates itself.

Acronyms used in this file: continuous integration (CI), Open Policy Agent (OPA), Common Vulnerabilities and Exposures (CVE), GitHub Security Advisory (GHSA), Secure Hash Algorithm 256 (SHA-256), Zed Attack Proxy (ZAP), Python Package Index (PyPI), YAML Ain't Markup Language (YAML).

## What watches the pins

| What | Watched by | How often |
|------|------------|-----------|
| GitHub Actions in `.github/workflows/` | Dependabot | Weekly, 7 day cooldown |
| Python packages in `scripts/requirements.txt` and `crawler/requirements.txt` | Dependabot | Weekly, 7 day cooldown |
| Node packages in `package.json` | Dependabot | Weekly, 7 day cooldown |
| Base images in the Dockerfiles of `crawler/`, `guard/` and `lab/lure/` | Dependabot (`docker`) | Weekly, 7 day cooldown |
| Juice Shop in `lab/compose.yaml` | Dependabot (`docker-compose`) | Weekly, 7 day cooldown |
| Every pin above, plus the upstream images in `profiles/*/*.yaml` and the release binaries the workflows download (OPA, gitleaks, Grype) | The tool freshness workflow | Daily |

Dependabot cannot read a tool profile, so the image pins in `profiles/` are watched only by the tool freshness workflow. It reads every pin again, including the ones Dependabot covers, so one issue shows the whole picture.

## The tool freshness workflow

`.github/workflows/tool-freshness.yml` runs every day and on demand (Actions, tool-freshness, Run workflow). It has two jobs:

1. `check` holds a read-only token. It runs `python scripts/tool_freshness.py check`, which:
   - finds every pin with `scripts/pins.py`: each `image:` in a tool profile, each `FROM` line in any Dockerfile, each service image in a compose file (skipping images the file builds itself), and each release binary a workflow downloads by `VERSION` and checks by `SHA256`. A new profile or a new build folder is found with no edit to any list;
   - asks the image registry, or the project's GitHub releases, for the newest stable release of the same shape as the pin. `3.12-slim-trixie` is compared with `3.14-slim-trixie`, never with a release candidate or another variant;
   - reports days behind, counted from the publish date of the oldest release newer than the pin. When upstream rebuilds a tag in place, only the newest build's date is visible, so for images the number is a lower bound;
   - scans each pinned image with [Grype](https://github.com/anchore/grype) (Apache-2.0), installed by version and SHA-256 like gitleaks, and keeps the Critical and High findings that have a fix. Juice Shop is not scanned, because its vulnerabilities are the point of a lab target; its freshness still is.
2. `issue` is the only job that can write, and only to issues. It reads the first job's report and keeps one issue titled "Tool freshness" current, with a table of tool, pinned version, latest version, days behind, the count of fixable Critical and High CVEs, and a link to each advisory. It updates that issue when the findings change and leaves it alone when they do not, reopens the last closed one rather than opening a second, and closes it when every pin is current and no image has a fixable Critical or High finding. A lookup that fails never closes the issue: the run fails instead, so an outage cannot read as "all current".

Run the same check locally, with network access and no write to anything:

```
python scripts/pins.py
python scripts/tool_freshness.py check --out /tmp/freshness            # versions only
python scripts/tool_freshness.py check --grype grype --out /tmp/freshness  # with scans
```

`python scripts/check_repo.py` also uses `scripts/pins.py`: it fails when a profile, a Dockerfile or a compose file names an image without a `sha256` digest, or a workflow downloads a binary with no SHA-256 to check, so nothing unpinned reaches the freshness check in the first place.

There is no chat notification. The repository has no notification secret today, and the issue already notifies its watchers when it opens or changes.

## How an update reaches main

1. **A pull request or the issue.** Dependabot opens a pull request after the 7 day cooldown, or the freshness issue lists a pin that is behind or carries a fixable vulnerability. For a profile image, a person opens the pull request: change the tag and the digest together, and the `version` field where the profile has one.
2. **The lab CI.** The pull request runs the full CI: the policy tests, the unit tests, and the `lab` job, which runs the real tools against the bundled lab, including the M1 and M2 exit tests. A new image that changes how a tool behaves or what it prints shows up there, before anything reaches `main`.
3. **Human review.** A person reads the upstream release notes and the diff, checks that the new digest belongs to the tag it claims, and for a profile image confirms that `forbidden_flags` still covers every flag the new version adds.
4. **Merge.** Only then. The next freshness run sees the new pin and updates or closes the issue.

## Why nothing merges itself

On March 19, 2026, stolen credentials were used to publish a malicious Trivy release and to force-push 76 of the 77 version tags of its GitHub Action to credential-stealing code, which then ran inside the CI of every project that used them by tag. Trivy images referenced by digest were not affected ([CVE-2026-33634](https://github.com/advisories/GHSA-69fq-xp46-6x23), checked on 2026-10-16). On March 24, two LiteLLM releases on PyPI carried malicious code, which LiteLLM traced to the Trivy dependency in its own CI pipeline ([decision 0005](decisions/0005-no-model-router.md)). An update that merged itself would have shipped either one.

So Knight keeps three rules:

- **Pins, not tags.** A tag can be moved; a digest or a checksum cannot. This is why Grype here is a pinned binary and Trivy is not used at all.
- **A cooldown.** Every Dependabot update waits 7 days after release. Most poisoned releases are found and pulled within hours or days, so the wait alone avoids them.
- **A person merges.** No workflow in this repository can approve or merge a pull request, and none has the permission to. The tool freshness workflow only writes to one issue.

## ZAP: why a base image bump fails the build on purpose

This section applies once the ZAP baseline (the `zap/` build folder) is merged.

`zap/harden.py` keeps an allow list of eleven ZAP add-on files, each pinned by SHA-256, and removes every other add-on at build time; `harden.py check` then fails the build if a pinned add-on is missing or its bytes differ from the pin. A new ZAP base image ships new add-on versions under new file names, or new bytes under the old names, so a Dependabot bump of the `FROM` line in `zap/Dockerfile` fails its build with "pinned add-on ... is missing" or "does not match its pinned SHA-256". That failure is the control working: the add-ons are code that ZAP's spider runs against every page, and none of them changes without a person reading what changed.

To re-pin, on the bump's branch:

1. List the add-ons the new image ships, on both platforms, from the image the new `FROM` line names:

   ```
   for p in linux/amd64 linux/arm64; do
     docker run --rm --platform "$p" --entrypoint /bin/sh <new image@sha256:...> -c 'cd /zap/plugin && sha256sum *.zap'
   done
   ```

2. For each of the eleven add-on ids already in `ADDONS` (the part of the file name before the first `-`), take the file the new image ships and confirm its SHA-256 is the same on both platforms. Read each add-on's changelog in the ZAP add-ons repository for anything that imports API definitions or adds an active scan rule. Add no add-on that is not already listed.
3. Replace the file names and hashes in `ADDONS` in `zap/harden.py`, and the ZAP version wherever `zap/README.md` and the profile name it.
4. Build the image. `harden.py check` passes only when every pin matches and no add-on declares an active scan rule. Then run the ZAP unit tests and the live lab test, and let the pull request's `lab` job run them again.

## Adding a build folder

A new folder with a Dockerfile, such as `zap/` or `osint/`, needs one line under the `docker` entry's `directories` in `.github/dependabot.yml`. The freshness workflow and the repository check find it with no edit. A new tool profile needs nothing.
