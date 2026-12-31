#!/usr/local/bin/python
"""Knight's kubescape wrapper, the entrypoint of the kubescape image.

It judges one recorded cluster file with kubescape's own controls, and it asks no cluster anything: Knight runs the
container with no network (`network: none`), and the script has no address, no account file and no flag for one. The
file is what `kubectl get <kinds> -A -o json` prints, a List of the cluster's objects, which the operator records and
puts in Knight's inputs folder under its SHA-256. It takes two flags, each exactly once, in any order:

    --framework   one of FRAMEWORKS, the framework kubescape judges the objects by
    --cluster     the SHA-256 of the recorded cluster file, which stands on standard input

The file is held to its hash here too, and then to a form of the script's own before kubescape sees a byte of it: one
JSON List of 1 to MAX_OBJECTS objects, each with a name and of a kind and version KINDS lists. A Secret is refused,
and so is every other kind, a ConfigMap among them, since config maps often hold passwords too. It must hold the
Namespace kube-system with its uid, which says whose cluster it is. A refusal is one fixed line on standard error that
quotes nothing of the file, and exit status 2.

Each object is then written to a numbered file of its own under the temporary directory, and the script runs one fixed
command, with no shell, nothing on standard input and an environment of PATH and HOME alone:

    /opt/knight/bin/kubescape scan framework <framework> <the folder of objects> --use-artifacts-from <a folder of rules>
        --keep-local --omit-raw-resources --format json --output <a file of its own>

--use-artifacts-from reads the one framework and the three settings files the script lays out from those the image holds, so
nothing is fetched at run time (rules says what moves in the copy); --keep-local
keeps the result from kubescape's hosted service, which no container without a network can reach anyway; and
--omit-raw-resources keeps the objects themselves out of the result. The flags stand in kubescape's own source at
v4.0.23, cmd/scan/scan.go, and the names of the three settings files in core/cautils/scaninfo.go.

Its standard output is two lines. The first is the script's own, so that a reader can hold the result against what was
read; the second is kubescape's result, one JSON object, encoded again on one line and otherwise as kubescape wrote it:

    {"knight-kubescape":{"framework":"nsa","controls":["C-0002", ...],"objects":{"Deployment":1,"Namespace":1,"ReplicaSet":1},"read":3,"passed_over":0,
     "system_uid":"0f1e2d3c-...","owned":{"apps/v1/web/ReplicaSet/shop-7d":"apps/v1/web/Deployment/shop"}}}
    {...}

`controls` names every control of the framework, by the file itself: kubescape leaves one out of its result without a word when
it is made for a live cluster alone, and a reader then says that nobody judged it. `passed_over` counts the objects the
framework asks nothing about, by kubescape's own word, and `system_uid` is the uid of the file's kube-system namespace.
`widened` stands there, and is true, only when the framework is one written for a single cloud: its scope was widened to a
file, since kubescape judges nothing by it otherwise. `owned` names each object of the file that one of Kubernetes' own controllers made from another object of the file, both by the id
kubescape's result gives an object (group/version/namespace/kind/name), so a reader counts a Deployment, its ReplicaSets and
their Pods as one. kubescape's result names no owner. Whoever may write an object of the cluster writes its owner too, so an
owner is the recorded cluster's own word: it changes how findings are counted together and hides none.

A control kubescape skipped stands in that result as it wrote it: a file holds no node, no API server's settings and
none of the kinds left out, so controls about those are not judged, and a reader never counts one as passed. A kubescape
that exits other than 0, runs past WALL_SECONDS, says that it could not read a setting or an object, or leaves no result, one over MAX_RESULT bytes, one that is not one
JSON object or one with no control in it ends the run with one fixed line and status 1, and nothing kubescape printed is passed on.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, NoReturn

BINARY = "/opt/knight/bin/kubescape"
ARTIFACTS = "/opt/knight/artifacts"
PATH = "/usr/local/bin:/usr/bin:/bin"
# The settings kubescape reads beside a framework, each by the one name it looks for.
INPUTS = "controls-inputs.json"
SETTINGS = ("attack-tracks.json", INPUTS, "exceptions.json")
# What kubescape says when a framework asks about none of the file's kinds, and how much of its words is looked at.
NOTHING_ASKED = b"no resources found to scan"
MAX_WORDS = 256 * 1024
FRAMEWORKS = ("agentruntimehardening", "allcontrols", "armobest", "cis-aks-t1.2.0", "cis-aks-t1.8.0", "cis-eks-t1.7.0", "cis-eks-t1.8.0", "cis-gke-v1.9.0", "cis-v1.10.0", "cis-v1.12.0", "clusterscan", "devopsbest", "ism", "mitre", "nsa", "security", "soc2", "workloadscan")
FLAGS = ("framework", "cluster")
SHA256 = re.compile(r"[0-9a-f]{64}")
# The namespace every cluster has once, whose uid stands in for an id Kubernetes does not have.
SYSTEM = "kube-system"
UID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
# kubescape's own word for an object that holds a Pod's settings and that no rule of the framework asks about (core/pkg/resourcehandler/
# filesloader.go). Every other reason it gives for an object it left out is a gap.
NOT_ASKED = re.compile(r"workload [A-Za-z0-9./-]{1,253}/[A-Za-z]{1,63} embeds a PodSpec that is not evaluated by the selected policies")
# The kinds a cluster file may hold, each in the one version kubectl prints it in. Secret and ConfigMap are left out for
# what they hold. A kind of another group with one of these names, such as another project's Service, is refused.
KINDS = {
    "APIService": "apiregistration.k8s.io/v1",
    "CSIStorageCapacity": "storage.k8s.io/v1",
    "CiliumClusterwideNetworkPolicy": "cilium.io/v2",
    "CiliumNetworkPolicy": "cilium.io/v2",
    "ClusterRole": "rbac.authorization.k8s.io/v1",
    "ClusterRoleBinding": "rbac.authorization.k8s.io/v1",
    "CronJob": "batch/v1",
    "DaemonSet": "apps/v1",
    "Deployment": "apps/v1",
    "EndpointSlice": "discovery.k8s.io/v1",
    "Endpoints": "v1",
    "Gateway": "networking.istio.io/v1",
    "HTTPRoute": "gateway.networking.k8s.io/v1",
    "HorizontalPodAutoscaler": "autoscaling/v2",
    "Ingress": "networking.k8s.io/v1",
    "Job": "batch/v1",
    "Lease": "coordination.k8s.io/v1",
    "MutatingWebhookConfiguration": "admissionregistration.k8s.io/v1",
    "Namespace": "v1",
    "NetworkPolicy": "networking.k8s.io/v1",
    "Node": "v1",
    "PersistentVolume": "v1",
    "PersistentVolumeClaim": "v1",
    "Pod": "v1",
    "PodDisruptionBudget": "policy/v1",
    "PodSecurityPolicy": "policy/v1beta1",
    "PodTemplate": "v1",
    "ReplicaSet": "apps/v1",
    "ReplicationController": "v1",
    "Role": "rbac.authorization.k8s.io/v1",
    "RoleBinding": "rbac.authorization.k8s.io/v1",
    "Sandbox": "agents.x-k8s.io/v1beta1",
    "SandboxTemplate": "extensions.agents.x-k8s.io/v1beta1",
    "Service": "v1",
    "ServiceAccount": "v1",
    "StatefulSet": "apps/v1",
    "StorageClass": "storage.k8s.io/v1",
    "TCPRoute": "gateway.networking.k8s.io/v1alpha2",
    "UDPRoute": "gateway.networking.k8s.io/v1alpha2",
    "ValidatingWebhookConfiguration": "admissionregistration.k8s.io/v1",
    "VirtualService": "networking.istio.io/v1",
    "WorkerPool": "ate.dev/v1alpha1",
}
# What Kubernetes' own controllers make from what, both in one namespace. No kind stands on both ends of a loop.
OWNERS = {"Pod": ("DaemonSet", "Job", "ReplicaSet", "ReplicationController", "StatefulSet"), "ReplicaSet": ("Deployment",), "Job": ("CronJob",)}
# The profile's own cap on the file (inputs.cluster.max_bytes), and the most objects one file may hold.
MAX_FILE = 16 * 1024 * 1024
MAX_OBJECTS = 2500
# The most bytes of kubescape's result.
MAX_RESULT = 15 * 1024 * 1024
# The most bytes of the two lines together, with their line feeds: the output cap the profile gives
# (output.kubescape.json.max_bytes). The script's own line grows with the file's names, which `owned` holds.
MAX_OUTPUT = 16 * 1024 * 1024
# The whole of kubescape's run; the profile's own timeout_seconds ends the container after it.
WALL_SECONDS = 540
REFUSED = "kubescape-run: refused: "
FAILED = "kubescape-run: failed: "
SUMMARY = "knight-kubescape"
WIDENED = "widened"


def refuse(why: str) -> NoReturn:
    print(REFUSED + why, file=sys.stderr)
    raise SystemExit(2)


def fail(why: str) -> NoReturn:
    print(FAILED + why, file=sys.stderr)
    raise SystemExit(1)


def arguments(argv: list[str]) -> tuple[str, str]:
    """The framework and the file's hash. Any argument but the two flags, each once and each with its value, ends the run."""
    given: dict[str, str] = {}
    if len(argv) != 2 * len(FLAGS):
        refuse("the arguments are not --framework and --cluster, each once")
    for flag, value in zip(argv[::2], argv[1::2], strict=True):
        if not flag.startswith("--") or flag[2:] not in FLAGS or flag[2:] in given:
            refuse("the arguments are not --framework and --cluster, each once")
        given[flag[2:]] = value
    if given["framework"] not in FRAMEWORKS:
        refuse("--framework is none of the frameworks the image holds")
    if not SHA256.fullmatch(given["cluster"]):
        refuse("--cluster is not a SHA-256")
    return given["framework"], given["cluster"]


def _constant(_: str) -> NoReturn:
    raise ValueError("NaN and Infinity are no JSON")


def _one_object(raw: bytes) -> Any:
    """The JSON value `raw` holds, or None: no text, no JSON, or nested past what Python reads."""
    try:
        return json.loads(raw.decode("utf-8"), parse_constant=_constant)
    except (ValueError, RecursionError):
        return None


def objects(raw: bytes, pin: str) -> list[dict[str, Any]]:
    """The cluster file's objects, once the file is the one the call names and each object is of a kind KINDS lists."""
    if len(raw) > MAX_FILE:
        refuse("the cluster file is over the size limit")
    if hashlib.sha256(raw).hexdigest() != pin:
        refuse("the cluster file is not the one the call names")
    listed = _one_object(raw)
    if not isinstance(listed, dict) or listed.get("kind") != "List" or listed.get("apiVersion") != "v1" \
            or not isinstance(listed.get("items"), list):
        refuse("the cluster file is not one JSON List, as kubectl get -o json prints it")
    items = listed["items"]
    if not 0 < len(items) <= MAX_OBJECTS:
        refuse("the cluster file holds no object, or more than the limit")
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("kind"), str):
            refuse("the cluster file holds an item that is no object of a cluster")
        if item["kind"] == "Secret":
            refuse("the cluster file holds a Secret; record it again without secrets")
        if item["kind"] not in KINDS or KINDS[item["kind"]] != item.get("apiVersion"):
            refuse("the cluster file holds an object of a kind or version this scan does not take")
        named = item.get("metadata")
        if not isinstance(named, dict) or not isinstance(named.get("name"), str) or not named["name"]:
            refuse("the cluster file holds an object with no name")
    return items


def system_uid(items: list[dict[str, Any]]) -> str:
    """The uid of the one kube-system namespace the file holds."""
    named = [item["metadata"].get("uid") for item in items if item["kind"] == "Namespace" and item["metadata"]["name"] == SYSTEM]
    if len(named) != 1 or not isinstance(named[0], str) or not UID.fullmatch(named[0]):
        refuse("the cluster file does not hold the namespace kube-system once with its uid, so it does not say whose cluster it is")
    return named[0]


def _ref(item: dict[str, Any]) -> str | None:
    """The object's id as kubescape's result writes it, or None for one no id can say: a name with a slash in it."""
    named = item["metadata"]
    space = named.get("namespace", "")
    if not isinstance(space, str) or "/" in named["name"] + space:
        return None
    version = item["apiVersion"] if "/" in item["apiVersion"] else "/" + item["apiVersion"]
    return f"{version}/{space}/{item['kind']}/{named['name']}"


def owned(items: list[dict[str, Any]]) -> dict[str, str]:
    """Each object one of Kubernetes' own controllers made from another object of the file, and that one, by their ids. An owner is the one
    reference marked `controller`, of a kind OWNERS gives the object's, in its namespace, and the very object of that uid."""
    here = {ref: item["metadata"].get("uid") for item in items if (ref := _ref(item)) is not None}
    made: dict[str, str] = {}
    for item in items:
        ref, references = _ref(item), item["metadata"].get("ownerReferences")
        if ref is None or not item["metadata"].get("namespace") or not isinstance(references, list):
            continue
        for one in references:
            if not isinstance(one, dict) or one.get("controller") is not True or not isinstance(one.get("name"), str) \
                    or not isinstance(one.get("kind"), str) or one["kind"] not in OWNERS.get(item["kind"], ()) or one.get("apiVersion") != KINDS[one["kind"]]:
                continue
            owner = _ref({**one, "metadata": {"name": one["name"], "namespace": item["metadata"]["namespace"]}})
            if owner in here and isinstance(one.get("uid"), str) and here[owner] == one["uid"]:
                made[ref] = owner
                break
    return made


def rules(framework: str, top: Path) -> tuple[str, bool, list[str]]:
    """The folder of rules kubescape is handed, whether the framework's scope was widened in it, and the ids of its controls. The files the
    image holds stay as their makers wrote them, and two things move in the copy. kubescape takes the lists its controls look things
    up in (controls-inputs.json) by name alone, and the release holds them two levels down: handed that file it reads none, goes on
    and ends well, and each of those controls passes. So the copy holds the lists alone. And the frameworks written for one cloud say that
    they are for that cloud's clusters alone, so kubescape leaves them out for a file, judges nothing and ends well. Such a framework
    has "file" added to that one field."""
    held = Path(ARTIFACTS)
    own = json.loads(Path(held, f"{framework}.json").read_bytes())
    folder = Path(top, "artifacts")
    folder.mkdir()
    for name in SETTINGS:
        shutil.copyfile(Path(held, name), Path(folder, name))
    lists = json.loads(Path(held, INPUTS).read_bytes())["settings"]["postureControlInputs"]
    Path(folder, INPUTS).write_text(json.dumps(lists), encoding="utf-8")
    scope = own.get("scanningScope")
    matches = scope.get("matches") if isinstance(scope, dict) else None
    widened = isinstance(matches, list) and "file" not in matches
    if widened:
        scope["matches"] = [*matches, "file"]
    Path(folder, f"{framework}.json").write_text(json.dumps(own), encoding="utf-8")
    return str(folder), widened, sorted({control["controlID"] for control in own["controls"]})


def command(framework: str, folder: Path, result: Path, artifacts: str) -> list[str]:
    return [BINARY, "scan", "framework", framework, str(folder), "--use-artifacts-from", artifacts, "--keep-local",
            "--omit-raw-resources", "--format", "json", "--output", str(result)]


def passed_over(found: dict[str, Any]) -> int:
    """How many objects the framework asks nothing about, by what kubescape says of its own scan. It ends with status 0 when it could not
    read a setting or an object and says so in this one place, so either ends the run here. It writes the field only when there is a gap to
    name (core/pkg/resultshandling/printer/v2/utils.go at v4.0.23), so none at all is a scan that missed nothing."""
    said = found.get("scanCoverage", {})
    if not isinstance(said, dict):
        fail("kubescape does not say plainly what it missed")
    if said.get("policyDegradations"):
        fail("kubescape could not read one of its settings, so a control may have judged nothing")
    left = said.get("skippedManifests") or []
    if not isinstance(left, list) or not all(isinstance(one, dict) and isinstance(one.get("path"), str) and isinstance(one.get("reason"), str)
                                             and NOT_ASKED.fullmatch(one["reason"]) for one in left):
        fail("kubescape could not read an object of the file")
    return len({one["path"] for one in left})


def judged(framework: str, items: list[dict[str, Any]]) -> tuple[dict[str, Any], bool, list[str]]:
    """kubescape's result on the objects, one JSON object with a control in it, whether the framework's scope was widened, and the
    framework's controls."""
    with tempfile.TemporaryDirectory(prefix="knight-kubescape-") as top:
        home, folder, result, words = Path(top, "home"), Path(top, "objects"), Path(top, "result.json"), Path(top, "words")
        try:
            artifacts, widened, controls = rules(framework, Path(top))
            home.mkdir()
            folder.mkdir()
            for number, item in enumerate(items):
                # Numbered by the script: no name out of the file stands in a path.
                Path(folder, f"{number:05d}.json").write_text(json.dumps(item), encoding="utf-8")
        except OSError:
            fail("the temporary folder took no more")
        try:
            with words.open("wb") as said:
                ran = subprocess.run(command(framework, folder, result, artifacts), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=said, cwd=home, env={"PATH": PATH, "HOME": str(home)},
                                     timeout=WALL_SECONDS, check=False)
        except subprocess.TimeoutExpired:
            fail("kubescape ran past its time")
        except OSError:
            fail("kubescape did not start")
        if ran.returncode != 0:
            with words.open("rb") as said:
                if NOTHING_ASKED in said.read(MAX_WORDS):
                    fail("the cluster file holds no object this framework asks about, so nothing was judged")
            fail(f"kubescape ended with status {ran.returncode}")
        try:
            with result.open("rb") as handle:
                raw = handle.read(MAX_RESULT + 1)
        except OSError:
            fail("kubescape left no result")
    if len(raw) > MAX_RESULT:
        fail("kubescape's result is over the size limit")
    found = _one_object(raw)
    if not isinstance(found, dict) or not found:
        fail("kubescape's result is not one JSON object")
    summary = found.get("summaryDetails")
    seen = summary.get("controls") if isinstance(summary, dict) else None
    if not isinstance(seen, dict) or not seen:
        # A framework kubescape left out ends well with no control, and would read as a clean cluster.
        fail("kubescape judged no control")
    return found, widened, controls


def main(argv: list[str]) -> int:
    framework, pin = arguments(argv)
    items = objects(sys.stdin.buffer.read(MAX_FILE + 1), pin)
    uid = system_uid(items)
    found, widened, controls = judged(framework, items)
    over = passed_over(found)
    result = json.dumps(found, separators=(",", ":"))
    if len(result) > MAX_RESULT:
        fail("kubescape's result is over the size limit")
    kinds = [item["kind"] for item in items]
    counts = {kind: kinds.count(kind) for kind in sorted(set(kinds))}
    first = json.dumps({SUMMARY: {"framework": framework, "controls": controls, "objects": counts, "read": len(items), "passed_over": over, "system_uid": uid,
                                  "owned": owned(items), **({WIDENED: True} if widened else {})}}, separators=(",", ":"))
    if len(first) + len(result) + 2 > MAX_OUTPUT:
        fail("the output is over the size limit")
    print(first)
    print(result)
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    # A file kubescape writes in the temporary directory is this user's alone.
    os.umask(0o077)
    raise SystemExit(main(sys.argv[1:]))
