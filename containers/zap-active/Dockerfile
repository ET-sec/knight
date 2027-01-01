# Knight's ZAP active image: ZAP's own image cut down to the spider, the
# passive scanner and the released active scan rules, ascanrules plus its
# dependency oast, with a small wrapper (active.py) that runs one named scan policy and prints ZAP's
# JSON report on stdout. Upstream: https://github.com/zaproxy/zaproxy
# (Apache-2.0). The base is the line containers/zap/Dockerfile builds from, which
# containers/zap/tool.lock locks; scripts/check_repo.py fails when the two differ, so
# both images move to a new base together. Knight builds this locally and
# tags it by the hash of this folder with containers/zap/harden.py and wrapper/ staged
# in it.
#
# harden.py is containers/zap/harden.py, staged into the copy Knight builds from (this
# folder holds none of its own), and runs at build time in its active mode,
# in exec form so no shell is needed. `strip active` keeps the baseline's
# add-on files, ascanrules release 84 and oast 0.26.0 (in
# ACTIVE_DEPENDENCIES, held inert by active.py), each pinned by SHA-256,
# and removes everything else the baseline strip removes. `check active`
# then fails the build if anything outside the allow lists is left, an
# add-on file does not match its pin, an add-on other than ascanrules
# declares an active scan rule, an add-on on the keep-out list is present,
# an oast file other than the pinned one is present, or a kept add-on
# declares a dependency the image does not meet.
#
# Last, as the user scans run as and with no network, `active.py
# --self-check` starts ZAP as a scan does and fails the build unless ZAP
# lists every rule id of every policy in active.py's POLICIES among the
# active rules it loaded; a count above zero is not enough. The check removes
# its folder, ZAP's home among them, before it ends, so the image keeps no
# file of it.
#
# Neither check is taken on its exit code alone. Each step is a fixed script
# run by `python3 -B -c`, still in exec form, that runs its check as a child
# and shows what the child wrote. The harden step fails the build unless
# `harden.py check active` exits 0 and prints its one positive line, naming
# the 13 add-ons the active image keeps, each with its version, and that
# every dependency they declare is met. The load check step reads POLICIES
# from active.py, builds the line `--self-check` prints when ZAP has loaded
# every rule of every policy, and fails the build unless there is a policy
# and each one names a rule, the child exits 0, prints that line, leaves no
# process running whose command line names a zap-check-* folder, as ZAP's
# names its work folder, and leaves no zap-check-* folder in /tmp. An
# entrypoint that does nothing, a policy that names no rule, a load check
# that names fewer rules, returns while ZAP still runs or leaves its folder,
# and a harden.py that does nothing or keeps one add-on fewer cannot pass.
# The steps add no file to the image.
#
# Since ZAP's API scan, the image takes two things from two
# named stages. The in-image wrapper (wrapper/), which Knight starts as the
# first process of a zap.api call (src/knight/container.py WRAPPER), is
# built as containers/nmap/Dockerfile builds it, with the same Go builder, and copied to
# /usr/local/bin/knight-wrapper before the strip, a path harden.py's active
# mode allows for that program alone (ACTIVE_WRAPPER), so the
# check above passes with it in place. The YAML reader of active.py takes the
# 16 of the 17 Python files of the PyYAML release the pinned base ships,
# 6.0.4, all but cyaml.py, which needs the compiled libyaml,
# from a stage of that same base, after the harden check, which strips the
# base's own copy with its compiled libyaml. They go to /opt/knight/pyyaml,
# where active.py's PYYAML looks, with no --chmod: a COPY --chmod gives the
# folders it makes that mode too, and a folder of mode 0444 is one user 65534
# cannot enter. A build step run as 65534, the scan's user,
# fails unless the folder holds yaml/ alone and yaml/ those 16 files alone,
# each matching the SHA-256 pinned below, and they import as 6.0.4 from there
# with libyaml off. No new fetch, no compiled
# code; tests/test_zap.py holds the pins to the files of the PyYAML release
# requirements-dev.txt pins. scripts/check_repo.py
# check_extra_builds holds each stage to the base containers/zap/tool.lock locks or to
# nmap's Go builder, and the last FROM, with no stage name, to that base.
FROM ghcr.io/zaproxy/zaproxy:2.17.1@sha256:fe2488fefce791fb4cb8588a19b0a3b055f50c66fb6fb729e0f91e3a2c9d88d8 AS pyyaml

FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS wrapper
WORKDIR /src
COPY wrapper/ ./
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=off
RUN ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", "/out/knight-wrapper", "."]

FROM ghcr.io/zaproxy/zaproxy:2.17.1@sha256:fe2488fefce791fb4cb8588a19b0a3b055f50c66fb6fb729e0f91e3a2c9d88d8
USER root
# ascanrulesBeta is not in the base image, so the active image fetches the one version Knight lets in (release 67,
# the version ZAP 2.17 blesses) from the maker's own release and checks it against its pinned SHA-256 before anything
# uses it; `strip active` then keeps it (it is on harden.py's active allow list) and removes curl with the other tools.
RUN /usr/bin/curl -sSfL -o /zap/plugin/ascanrulesBeta-beta-67.zap https://github.com/zaproxy/zap-extensions/releases/download/ascanrulesBeta-v67/ascanrulesBeta-beta-67.zap \
 && echo "81e84d592b1f7ad803470bcc8d8b659d4f7e21370546a482b606207e57a7db69  /zap/plugin/ascanrulesBeta-beta-67.zap" | /usr/bin/sha256sum -c -
COPY --chmod=0555 active.py harden.py /opt/knight/
COPY --from=wrapper --chmod=0555 /out/knight-wrapper /usr/local/bin/knight-wrapper
RUN ["/usr/bin/python3", "-B", "/opt/knight/harden.py", "strip", "active"]
RUN ["/usr/bin/python3", "-B", "-c", "import re, subprocess, sys; ran = subprocess.run([sys.executable, '-B', '/opt/knight/harden.py', 'check', 'active'], capture_output=True, text=True, check=False); sys.stderr.write(ran.stdout + ran.stderr); said = [line for line in ran.stderr.splitlines() if re.fullmatch('harden: the active image keeps 14 add-ons: [A-Za-z]+ [0-9.]+(, [A-Za-z]+ [0-9.]+){13}; every add-on dependency they declare is met', line)]; sys.exit(0 if ran.returncode == 0 and len(said) == 1 else 'harden.py check active did not pass: the build needs exit 0 and the one line naming the 14 add-ons the active image keeps, and found exit ' + str(ran.returncode) + ' and ' + str(len(said)) + ' such lines')"]
COPY --from=pyyaml /usr/local/lib/python3.11/dist-packages/yaml/__init__.py /usr/local/lib/python3.11/dist-packages/yaml/composer.py /usr/local/lib/python3.11/dist-packages/yaml/constructor.py /usr/local/lib/python3.11/dist-packages/yaml/dumper.py /usr/local/lib/python3.11/dist-packages/yaml/emitter.py /usr/local/lib/python3.11/dist-packages/yaml/error.py /usr/local/lib/python3.11/dist-packages/yaml/events.py /usr/local/lib/python3.11/dist-packages/yaml/loader.py /usr/local/lib/python3.11/dist-packages/yaml/nodes.py /usr/local/lib/python3.11/dist-packages/yaml/parser.py /usr/local/lib/python3.11/dist-packages/yaml/reader.py /usr/local/lib/python3.11/dist-packages/yaml/representer.py /usr/local/lib/python3.11/dist-packages/yaml/resolver.py /usr/local/lib/python3.11/dist-packages/yaml/scanner.py /usr/local/lib/python3.11/dist-packages/yaml/serializer.py /usr/local/lib/python3.11/dist-packages/yaml/tokens.py /opt/knight/pyyaml/yaml/
USER 65534:65534
RUN --network=none ["/usr/bin/python3", "-B", "-I", "-c", "import hashlib, os, sys; d = '/opt/knight/pyyaml/yaml'; names = '__init__ composer constructor dumper emitter error events loader nodes parser reader representer resolver scanner serializer tokens'.split(); sums = 'c3033ab8f4197fd044ed55d20afc3f45773c18afbf66d85e1997386a5c911a86 fcaa37d16afa783594794a5ab94193dcb720f503c19ce3d59539c8311189f453 aaad544d91634d2c1b8b7d89642184829994ff429a5ea539b0911fa03d95d4c5 3cb72d66563064ba7b5e679477046ebf89d8399d940670c8532f3e94a7cb17ea 8e086d694ede170837d5b1b407b45979aff6f40762f422a65eafd08e04290a44 021f73fada072546c4f63f8cf18a7181244ce4280b09cc15cc980b2d1176171a e74fd392c810884e2ea7e94aa3f57e9c1cbeb402319083d0c58e6a0e1282787c 5156becc8aa6905482218abf3e04869b835226db4763645fff3438fdbd5f1cdd 80f28d8fca4a09d87677882bde021820d9cf39a3b11a12405226211919cf13ce 8a55a9e6fbe0a07146cef3990c8b45a068c3e83e369e1959ad9ca30306b4a09a d1d9b38ab3a20c6e17a38d519ee412ecaf6b918df18c78956ac7c330d4ea08dc 22e58ff9c016f6c1ca1274b4802a926bcf78935060e1c813c5a0f021c6d143e6 f4bf9561f9b89961f1503d558385fbae30d12bfed565de9bf76c33abb63620a6 60433788b652690c17710460da5d91e0c753d3318fd85f5e1e42862a71f25906 0a1b85826854d35863e31808f0668abfabdf33606e8f06bd8bb7761401e3edc0 953408cd2570f0c83dc2fe39f7e4e388e41eeb05738aa69196a5f6ffcf6ba79e'.split(); pins = dict(zip([n + '.py' for n in names], sums)); found = sorted(os.listdir(d)); top = sorted(os.listdir('/opt/knight/pyyaml')); bad = sorted(f for f in pins if f in found and hashlib.sha256(open(os.path.join(d, f), 'rb').read()).hexdigest() != pins[f]); sys.path.insert(0, '/opt/knight/pyyaml'); import yaml; ok = len(names) == len(sums) == len(pins) == 16 and top == ['yaml'] and found == sorted(pins) and not bad and yaml.__version__ == '6.0.4' and not yaml.__with_libyaml__ and yaml.__file__ == d + '/__init__.py'; sys.exit(0 if ok else 'the PyYAML files at ' + d + ' are not the 16 pinned files of release 6.0.4 alone in /opt/knight/pyyaml, read by user 65534: found ' + repr(top) + ' and ' + repr(found) + ', changed ' + repr(bad) + ', version ' + yaml.__version__ + ', libyaml ' + str(yaml.__with_libyaml__) + ', read from ' + yaml.__file__)"]
RUN --network=none ["/usr/bin/python3", "-B", "-c", "import glob, importlib.util, os, subprocess, sys\npath ='/opt/knight/active.py'; spec = importlib.util.spec_from_file_location('knight_active_policies', path); active = importlib.util.module_from_spec(spec); spec.loader.exec_module(active); named = bool(active.POLICIES) and all(active.POLICIES.values()); want ='zap active: ZAP has loaded every rule of every policy: ' + ', '.join(sorted({rule for rules in active.POLICIES.values() for rule in rules})); ran = subprocess.run([sys.executable, '-B', path, '--self-check'], capture_output=True, text=True, check=False); sys.stderr.write(ran.stdout + ran.stderr); alive = []\nfor pid in [p for p in os.listdir('/proc') if p.isdigit() and int(p) != os.getpid()]:\n    try:\n        with open('/proc/' + pid + '/cmdline', 'rb') as fh:\n            alive += [pid] if b'/tmp/zap-check-' in fh.read() else []\n    except OSError:\n        pass\nleft = glob.glob('/tmp/zap-check-*'); sys.exit(0 if named and ran.returncode == 0 and want in ran.stderr.splitlines() and not alive and not left else 'active.py --self-check: the load check did not pass: the build needs every policy to name a rule, exit 0, the line ' + repr(want) + ', no process of a zap-check folder still running and no zap-check folder left in /tmp, and found ' + ('' if named else 'a policy names no rule, ') + 'exit ' + str(ran.returncode) + ', the processes ' + repr(alive) + ' and the folders ' + repr(left))"]
ENTRYPOINT ["/opt/knight/active.py"]
