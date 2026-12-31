"""What Knight's kubescape script prints of one scan, as a test builds it: made up, never recorded.

Two lines (kubescape/scan.py): the script's own summary, then kubescape's result. The form of the
second is read from kubescape's source at v4.0.21 (core/pkg/resultshandling/printer/v2, jsonprinter.go and utils.go) and from the
two modules it pins, opa-utils v0.0.318 (reporthandling/results/v1, objectsenvelopes) and k8s-interface v0.0.221 (GetID).
No kubescape has run for Knight yet. It is written out here and not read from src/knight/parse.py, so a parser that drifts
turns a test red.
"""

from __future__ import annotations

import json
import zlib
from typing import Any

# A value of the cluster's: kubescape v4.0.21 prints, for a control an object failed, the path it looked at and the value it found there.
SECRET = "hunter2-MARK-of-the-pods-own-settings"
DEPLOYMENT, REPLICASET, POD = "apps/v1/shop/Deployment/web", "apps/v1/shop/ReplicaSet/web-7d4b9", "/v1/shop/Pod/web-7d4b9-x2x8k"
OWNED = {REPLICASET: DEPLOYMENT, POD: REPLICASET}
ROLE = "rbac.authorization.k8s.io/v1//ClusterRole/system:controller:web"
# A subject of the cluster's roles, as opa-utils joins it: its roles' ids and its own, sorted, with a slash between them.
UID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"  # of the made-up cluster's kube-system namespace
SUBJECT = "path=9c1/api=rbac.authorization.k8s.io/v1//ClusterRoleBinding/ops/rbac.authorization.k8s.io//Group/ops-team"


def control(cid: str = "C-0057", status: str = "failed", severity: str = "High", sub: str | None = None, **change: Any) -> dict[str, Any]:
    """One entry of summaryDetails.controls."""
    held: dict[str, Any] = {"statusInfo": {"status": status, **({} if sub is None else {"subStatus": sub})}, "controlID": cid, "name": "Privileged container", "status": status,
                            "resourceIDs": {}, "ResourceCounters": None,
                            "subStatusCounters": {"ignoredResources": 0, "acknowledgedResources": 0}, "score": 100, "complianceScore": 0, "scoreFactor": 8,
                            "category": {"name": "Workload", "id": "Cat-5"}, "severity": severity}
    return {**held, **change}


def judged(cid: str = "C-0057", status: str = "failed", sub: str | None = None, **change: Any) -> dict[str, Any]:
    """One control on one object, the value it was failed for beside it."""
    return {"controlID": cid, "name": "Privileged container", "status": {"status": status, **({} if sub is None else {"subStatus": sub})},
            "rules": [{"name": "rule-privileged-container", "status": status, "subStatus": "", "paths": [{"failedPath": "spec.containers[0]", "fixPath": {"path": "", "value": ""}}]}],
            "severity": "High", **({"evidence": [{"path": "spec.containers[0].env[0].value", "value": SECRET}]} if status == "failed" else {}), **change}


def result(ref: str, *controls: dict[str, Any], **change: Any) -> dict[str, Any]:
    """One object's part of the result: `ref` as k8s-interface writes an id, group/version/namespace/kind/name, behind the hash of its file."""
    whole = ref if ref.startswith("path=") else f"path={zlib.crc32(ref.encode())}/api={ref}"
    return {"resourceID": whole, "controls": list(controls or (judged(),)), **change}


def summary(framework: Any = "nsa", owned: Any = None, controls: Any = None, passed_over: Any = 0, system_uid: Any = UID, **objects: Any) -> dict[str, Any]:
    """The script's own line. With no `controls`, `output` names those of the result it stands before."""
    held = objects or {"Deployment": 1, "Pod": 1, "ReplicaSet": 1}
    return {"knight-kubescape": {"framework": framework, "controls": controls, "objects": held, "read": sum(n for n in held.values() if type(n) is int),
                                 "passed_over": passed_over, "system_uid": system_uid, "owned": OWNED if owned is None else owned}}


def report(controls: list[dict[str, Any]] | None = None, results: list[dict[str, Any]] | None = None, **change: Any) -> dict[str, Any]:
    """kubescape's result, with the keys v4.0.21 always writes."""
    rows = [control()] if controls is None else controls
    held = [result(DEPLOYMENT), result(REPLICASET), result(POD)] if results is None else results
    # kubescape's own three counts of a control are its objects', each by its status alone (opa-utils' ControlSummary.Append).
    for row in rows:
        if row["ResourceCounters"] is None:
            said = [one["status"]["status"] for each in held if isinstance(each, dict) for one in each.get("controls", [])
                    if one["controlID"] == row["controlID"] and isinstance(one["status"], dict)]
            row["ResourceCounters"] = {**{f"{word}Resources": said.count(word) for word in ("passed", "failed", "skipped")}, "excludedResources": 0}
    zero = {"criticalSeverity": 0, "highSeverity": 0, "mediumSeverity": 0, "lowSeverity": 0}
    return {"generationTime": "2026-12-25T20:00:00Z", "clusterAPIServerInfo": None, "clusterCloudProvider": "", "customerGUID": "", "clusterName": "", "reportGUID": "",
            "summaryDetails": {"controls": {row["controlID"]: row for row in rows}, "status": "failed", "frameworks": [{"name": "NSA", "status": "failed", "version": "", "score": 0}],
                               "resourcesSeverityCounters": zero, "controlsSeverityCounters": zero, "ResourceCounters": {}, "vulnerabilities": {}, "score": 50, "complianceScore": 50},
            "attributes": None, "metadata": {"scanMetadata": {"kubescapeVersion": "v4.0.21", "formatVersion": "v2"}}, **({"results": held} if held else {}), **change}


def output(first: Any = None, second: Any = None, **change: Any) -> bytes:
    """What the image prints. `first` and `second` may be the text of a line."""
    own, whole = summary() if first is None else first, report(**change) if second is None else second
    said = own.get("knight-kubescape") if isinstance(own, dict) else None
    if isinstance(said, dict) and said.get("controls", "") is None:
        held = whole.get("summaryDetails", {}).get("controls") if isinstance(whole, dict) else None
        own = {"knight-kubescape": {**said, "controls": sorted(held or ("C-0057",))}}
    lines = (own, whole)
    return "".join((line if isinstance(line, str) else json.dumps(line, separators=(",", ":"))) + "\n" for line in lines).encode()
