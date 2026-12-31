# The infra lab: three deliberately vulnerable targets

The infra lane's lab targets. They start
only with the `infra` profile, `knight lab up --infra`; `knight lab down` and `knight lab status` name the profile.
The services are defined in [lab/compose.yaml](../compose.yaml); this folder holds no build. What each set and check
should find on each target is [lab/answers/infra.yaml](../answers/infra.yaml). Each weakness below is named by its
Common Vulnerabilities and Exposures (CVE) id where it has one.

| Service | Lab name and port | Image, by its index digest | Weakness | Role |
|---|---|---|---|---|
| grafana-kev | grafana-kev.lab.test:3301 | `grafana/grafana:8.2.6@sha256:1b1e4d15793790d628008086fca2e420eba8bdffdf0cafc9e35abe9e1579752c` | CVE-2021-43798, a plugin path traversal (Grafana 8.0.0-beta1 to 8.3.0) | nuclei's kev-verify finds it, and detect reads its version; default-logins finds nothing, since its admin password is off the default |
| grafana-login | grafana-login.lab.test:3302 | `grafana/grafana:8.2.7@sha256:7b09d835de16a9cc2bb392ddfd10561e477f6580c3c39564394e691a675b6a56` | Grafana's default admin login | default-logins finds it; kev-verify finds nothing, since 8.2.7 is the 8.2 line's fix |
| couchdb | couchdb.lab.test:4369 (and 9100, 5984) | `couchdb:3.2.1@sha256:37a7a9aab050c8c376b012d9c52da58e2c94d221b0eb5567edb88d8ceca096ee` | CVE-2022-24706, the former default Erlang cookie | Metasploit's `apache_couchdb_erlang_rce` check, the check alone |

Both CVE ids are in the Known Exploited Vulnerabilities (KEV) catalog of the United States Cybersecurity and
Infrastructure Security Agency. Each image is the publisher's own, pinned by the digest of its multi-platform index:
change tag and digest together.

## The lab's fixed test credentials

These are the only settings of a lab service whose name or value holds a secret word, and each is a lab word, never a
real secret or a value from Knight's secret store. `scripts/check_repo.py` (check_sensors) refuses
any other, and refuses these too unless this table names each in its service's row beside its value. A secret word is
one of its `KEY_WORDS`, or `PASS`, `PWD` or `COOKIE`, found inside a longer word too (`LAB_SECRET_WORDS`), so
CouchDB's node flags, which carry its cookie, are a row here. CVE-2021-43798 lets whoever reaches grafana-kev read its
environment, so every value here is known to anyone on the lab network, by design.

| Service | Name | Value |
|---|---|---|
| grafana-kev | `GF_SECURITY_ADMIN_PASSWORD` | `lab-kev-only-not-the-default` |
| couchdb | `COUCHDB_PASSWORD` | `lab-couch-only` |
| couchdb | `ERL_FLAGS` | `-name couchdb@couchdb.lab.test -setcookie monster` |

grafana-kev's admin user is Grafana's default, `admin`; couchdb's is `lab-admin` (`COUCHDB_USER`). grafana-login keeps
Grafana's default login, `admin` with `admin`, and couchdb's Erlang cookie is `monster`, CouchDB 3.2.1's former
default: both are public, and both are the weaknesses the lab is for.

## Isolation

Each service sits on the lab's internal network alone, `knight-lab`, which has no route out. None
publishes or exposes a port, none joins a second network, and none is in the IPv6 override. Each root is read only,
with tmpfs where the service writes; every capability is dropped, and no process may gain privileges. Each
healthcheck connects from the service's own address, which the lab's Falco rules skip. The Joust sees each step
through one rule per service in [lab/falco/knight_lab_rules.yaml](../falco/knight_lab_rules.yaml), on the service's
port alone.

## Why each setting

- **Two Grafanas.** Each nuclei set has a target and a control: the KEV Grafana keeps no default login, and the login
  Grafana is the 8.2 line's fix for CVE-2021-43798. Each listens on a port of its own (`GF_SERVER_HTTP_PORT`), since
  the lab's Juice Shop rule watches 3000, Grafana's default. Analytics and update checks are off; the network has no
  route out anyway.
- **CouchDB as its own user (5984).** Started as root, its entrypoint changes file owners and drops to that user
  through gosu, which needs capabilities the lab drops.
- **CouchDB set by its environment alone.** Given `NODENAME` and `COUCHDB_ERLANG_COOKIE`, the entrypoint wrote the
  node's name into `vm.args` and the cookie into its cookie file (measured on a writable root), two files on the root
  the lab makes read only, outside its tmpfs mounts. So `ERL_FLAGS`, which the Erlang runtime's launcher reads, names
  the node `couchdb@couchdb.lab.test` and sets the cookie `monster`, the value CouchDB 3.2.1 and earlier installed by
  default; so started, on the read-only root, it wrote no cookie file (measured). The image will not start without an
  admin, so it has a lab one, which the entrypoint writes into `local.d`: so `local.d` is a tmpfs too, since a
  read-only start with a tmpfs on its data folder alone exited 1 there (measured: the entrypoint could not touch
  `local.d/docker.ini`).
- **The Metasploit check, never its exploit.** The check asks the Erlang Port Mapper Daemon (EPMD) on
  4369 for the node's port, then completes the Erlang distribution handshake on 9100 with the cookie, and sends no
  command. Metasploit's allowlist names the module and its check alone.
- **CouchDB's HTTP port is watched too.** The check needs only 4369 and 9100, but 5984 is open on the lab network, so
  CouchDB's rule watches it as well, and a scan or a crawl that reaches it is seen.

## What was measured

On a Linux development machine, 2026-12-16, each service under these settings on a private internal network, with the accepted nuclei
image's three sets run against each Grafana directly in the image, outside `knight run`, with a call's flags, user,
seccomp profile and read-only root:

- grafana-kev: detect printed grafana-detect with the version 8.2.6; kev-verify printed CVE-2021-43798; default-logins
  printed nothing.
- grafana-login: detect printed grafana-detect with 8.2.7; default-logins printed grafana-default-login; kev-verify
  printed nothing in its 1300 requests.
- On each Grafana, detect also printed knight-agent-flowise and knight-agent-ollama: the version requests
  of the templates that image held had no matcher, so they took Grafana's JSON 401 answer at /api/v1/version and
  /api/version as a match. The templates in the repository give each version request its product's own word and a
  non-empty version to match, and leave out the agent table's supports and token rows. The rebuilt
  image, which holds them, has not run against these services.
- couchdb: from another container, EPMD answered `00 00 11 11` then `name couchdb at port 9100`, the bytes the check
  reads first, and 9100 and 5984 opened; no cookie file was written. The handshake itself is first run by the
  Metasploit image.
