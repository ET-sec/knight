# kubescape, built by Knight

The cluster-audit lane's scanner: `kubescape` in `catalog/tools.yaml`, with the profile `profiles/cluster-audit/kubescape.yaml`. It
judges one recorded file of a Kubernetes cluster and asks no cluster anything. This folder builds its image.

## How it is built

From source, as `containers/naabu/` and `containers/nuclei/` are, under a trust row of kind `gosumdb`: `go.mod` names kubescape's module
at v4.0.23, `go.sum` pins every module by hash, and the one networked step, `go mod download`, checks each against it. Every later step
runs with no network. The project's ready image is not taken: the public half of the key it was signed with is published nowhere.

## What runs in it

`scan.py` is the entrypoint. It takes a framework's name and the file's SHA-256, reads the file on standard input, holds it to the hash
and to a form of its own, and starts kubescape once with a fixed command, no shell and no network.

- **Kinds:** 42 kinds of object, each in one version. A Secret and a ConfigMap are refused, since they hold passwords.
- **Whose cluster it is:** the file must hold the namespace `kube-system` with its uid, which the script prints. Knight holds it to the uid the signed
  scope states for the file, so a file of one cluster never runs under another's name.
- **The lists its controls look things up in:** kubescape takes `controls-inputs.json` as a flat list of names, and the release holds them two
  levels down. Handed the release's file it reads none of them, says so in one place, ends well, and each control that needs a list passes. The
  script hands it a copy in the form it takes.
- **What kubescape missed:** it ends well when it could not read a setting or an object, and says so under `scanCoverage` alone. Either ends the run
  in fixed words. An object the framework asks nothing about is no gap: the script counts those as `passed_over`.
- **Controls it leaves out:** kubescape drops a control made for a live cluster without a word. The script prints the ids of all the
  framework's controls, so Knight records each one that did not come back as not judged.
- **Lists the release ships empty:** six controls have no list to look things up in: C-0001, C-0078, C-0303, C-0304, C-0313 and C-0317. Knight records none of them
  as passed (`parse.KUBE_PASS_SAYS_NOTHING`, `parse.KUBE_SAYS_NOTHING`).
- **Size:** at most 2,500 objects and 16 MiB. On 2026-12-29 a file of 1,000 objects took 12 seconds and gave 4.6 MB, and one of 5,000 ran
  to the time limit with a result over the cap. So more is refused before kubescape starts.
- **Five frameworks are widened:** `cis-aks-t1.2.0`, `cis-aks-t1.8.0`, `cis-eks-t1.7.0`, `cis-eks-t1.8.0`, `cis-gke-v1.9.0`. Their makers name one cloud as the only place each is for.
  kubescape then judges a file by none of their controls and ends well, which would read as a clean cluster. The script hands it a copy
  that takes in files, and says `widened` in its own line. The files below stay as their makers wrote them.
- **A framework that asks about none of the file's kinds** ends in fixed words, and so does a result with no control in it.
- **What the output holds of the file:** the names of objects and, beside a failed path, the value that failed, such as an image's name or
  a number. It may hold a password a control finds. Knight's parser keeps no value and no path; the whole output is sealed as evidence.

## The framework files

`rules/` holds 21 files of kubescape/regolibrary v2.0.39, as its release gives them. The release's list of hashes is signed by its own release
workflow; that signature and every hash were checked by hand when the files were taken. They are no Go module, so the trust row does not cover them.
`tests/test_kubescape_folder.py` holds each to its hash here.

| File | SHA-256 |
|---|---|
| `agentruntimehardening.json` | `b6198eaefccfbfb0467c3dcb78369cce680ca8d098e2ce237b4a17cb40b11336` |
| `allcontrols.json` | `248025699ce65972235f64976589198bd5d0f4b0ea02664d8f652d5f1ac6e746` |
| `armobest.json` | `16a75c5431fe853aa1fbcd9d4ee7ece427a5ed0ef9950d4946f82bebd9cd2c35` |
| `attack-tracks.json` | `639489614760f294c1432bfa03c12909e401abc3595135098a80a474919b419c` |
| `cis-aks-t1.2.0.json` | `afd037c4b3932a38166e61a5e807da0804779d72920b1153fd3b7724dff69d28` |
| `cis-aks-t1.8.0.json` | `9cfce0f77fdb7b3439d76672243bbb9a136cbb47d3ac3e31ab75661706610cf9` |
| `cis-eks-t1.7.0.json` | `8a8f330f8eec21a71c041d64546a30bef166749e15174aca1ad99b6a8e29f8ac` |
| `cis-eks-t1.8.0.json` | `6ab0355bd09988ae624a1ca0c2ba9478aae55adbd4196d9a05667e45b7e6098d` |
| `cis-gke-v1.9.0.json` | `233851e56d344c89c39e094c5283520520e4445c0ef541abbc9c80f1bfa2609c` |
| `cis-v1.10.0.json` | `8fc446bba6c1a362837ecff16377e9d974f75d1aeff8dd758c81a60e37cba162` |
| `cis-v1.12.0.json` | `9da4be5effae314b3a288d514c92b2677d009c4cc6b6eb56c84da052d7c76cd5` |
| `clusterscan.json` | `a336d5918cc2811acf8549fb0f7c77bb003c82892a55389114ac7e9254fd8c81` |
| `controls-inputs.json` | `6e05e01793eecc8dad788ae3b0d83138ae9eddb6f5932c113ae1bd8ffc97b8c7` |
| `devopsbest.json` | `0ccbe4333ae48e5dc5c49090ca37f3d002055c8242cfc11f626b0734b4ad0c6f` |
| `exceptions.json` | `37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570` |
| `ism.json` | `98c15588e2bf7c8802da46019a5ff1e577227e09641d0f36017e78b5819dc4e3` |
| `mitre.json` | `6f2c268bb17e9945399ce3f215164f1149e9efa4b60485423cffda1d3b7bc0a6` |
| `nsa.json` | `d5f079fb766304b264a5749499f1a3a466ab88bca7730dd72b48c3bd9a931432` |
| `security.json` | `325f53b739ae719fbf8f51e169ca501790bd20104f88d779ed1d5bafca46ed8f` |
| `soc2.json` | `6a548fd040cf79092c7ddb84fcada4d55ac90c5fe7671167eaf44f24ce31cf33` |
| `workloadscan.json` | `972b20839b2159d2db1311d9ac95b995d8fdeadcd8c2a02b176e88a127c84e66` |
