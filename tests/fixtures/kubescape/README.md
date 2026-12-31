# kubescape's own output

Printed by Knight's kubescape image (v4.0.23) on 2026-12-30, sealed as its profile runs it: no network, user 65534, a read-only root.
`cluster.json` is the file it read, a cluster made up for the run: nine objects with faults planted in them, no real name and no real address.
Two of the faults are a container that adds SYS_ADMIN and a variable called `PASSWORD`, which kubescape finds only once it has read its
settings. A Deployment, its ReplicaSet and its Pod stand in it as Kubernetes' own controllers would have made them.

| File | What it is |
|---|---|
| `nsa.jsonl` | the framework `nsa` on `cluster.json`: 26 controls, of which kubescape left 6 out |
| `agentruntime.jsonl` | `agentruntimehardening` on `cluster-agent.json`, the same objects and one Sandbox: 9 controls |
| `cis-aks-t1.2.0.jsonl`, `cis-eks-t1.8.0.jsonl`, `cis-gke-v1.9.0.jsonl` | three of the five frameworks the script widens, on `cluster.json`, with `widened` in the script's own line. The file is no cloud's cluster, so they show that the controls judge and not that they are right about a real one |

Each holds kubescape's own report id, a random one, and its time. Three made-up passwords stand in `cluster.json`, and in no output of any of the 18
frameworks.
