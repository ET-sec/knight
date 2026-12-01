# Knight's ZAP active image: ZAP's own image cut down to the spider, the
# passive scanner and the released active scan rules, ascanrules plus its
# dependency oast, with a small wrapper (active.py) that runs one named scan policy and prints ZAP's
# JSON report on stdout. Upstream: https://github.com/zaproxy/zaproxy
# (Apache-2.0). The base is the line zap/Dockerfile builds from, which
# zap/tool.lock locks; scripts/check_repo.py fails when the two differ, so
# both images move to a new base together. Knight builds this locally and
# tags it by the hash of this folder with zap/harden.py staged in it.
#
# harden.py is zap/harden.py, staged into the copy Knight builds from (this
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
FROM ghcr.io/zaproxy/zaproxy:2.17.0@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af
USER root
# ascanrulesBeta is not in the base image, so the active image fetches the one version Knight lets in (release 67,
# the version ZAP 2.17 blesses) from the maker's own release and checks it against its pinned SHA-256 before anything
# uses it; `strip active` then keeps it (it is on harden.py's active allow list) and removes curl with the other tools.
RUN /usr/bin/curl -sSfL -o /zap/plugin/ascanrulesBeta-beta-67.zap https://github.com/zaproxy/zap-extensions/releases/download/ascanrulesBeta-v67/ascanrulesBeta-beta-67.zap \
 && echo "81e84d592b1f7ad803470bcc8d8b659d4f7e21370546a482b606207e57a7db69  /zap/plugin/ascanrulesBeta-beta-67.zap" | /usr/bin/sha256sum -c -
COPY --chmod=0555 active.py harden.py /opt/knight/
RUN ["/usr/bin/python3", "-B", "/opt/knight/harden.py", "strip", "active"]
RUN ["/usr/bin/python3", "-B", "-c", "import re, subprocess, sys; ran = subprocess.run([sys.executable, '-B', '/opt/knight/harden.py', 'check', 'active'], capture_output=True, text=True, check=False); sys.stderr.write(ran.stdout + ran.stderr); said = [line for line in ran.stderr.splitlines() if re.fullmatch('harden: the active image keeps 14 add-ons: [A-Za-z]+ [0-9.]+(, [A-Za-z]+ [0-9.]+){13}; every add-on dependency they declare is met', line)]; sys.exit(0 if ran.returncode == 0 and len(said) == 1 else 'harden.py check active did not pass: the build needs exit 0 and the one line naming the 14 add-ons the active image keeps, and found exit ' + str(ran.returncode) + ' and ' + str(len(said)) + ' such lines')"]
USER 65534:65534
RUN --network=none ["/usr/bin/python3", "-B", "-c", "import glob, importlib.util, os, subprocess, sys\npath ='/opt/knight/active.py'; spec = importlib.util.spec_from_file_location('knight_active_policies', path); active = importlib.util.module_from_spec(spec); spec.loader.exec_module(active); named = bool(active.POLICIES) and all(active.POLICIES.values()); want ='zap active: ZAP has loaded every rule of every policy: ' + ', '.join(sorted({rule for rules in active.POLICIES.values() for rule in rules})); ran = subprocess.run([sys.executable, '-B', path, '--self-check'], capture_output=True, text=True, check=False); sys.stderr.write(ran.stdout + ran.stderr); alive = []\nfor pid in [p for p in os.listdir('/proc') if p.isdigit() and int(p) != os.getpid()]:\n    try:\n        with open('/proc/' + pid + '/cmdline', 'rb') as fh:\n            alive += [pid] if b'/tmp/zap-check-' in fh.read() else []\n    except OSError:\n        pass\nleft = glob.glob('/tmp/zap-check-*'); sys.exit(0 if named and ran.returncode == 0 and want in ran.stderr.splitlines() and not alive and not left else 'active.py --self-check: the load check did not pass: the build needs every policy to name a rule, exit 0, the line ' + repr(want) + ', no process of a zap-check folder still running and no zap-check folder left in /tmp, and found ' + ('' if named else 'a policy names no rule, ') + 'exit ' + str(ran.returncode) + ', the processes ' + repr(alive) + ' and the folders ' + repr(left))"]
ENTRYPOINT ["/opt/knight/active.py"]
