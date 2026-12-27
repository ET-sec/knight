# cicd and cloud-audit lanes

**Knight runs no tool in these two lanes today.** Every tool in them is `proposed` in the catalog, and the policy gate refuses a proposed tool.

The `cicd` lane is meant for build pipelines: workflow files that let a stranger run code or read a secret. The `cloud-audit` lane is meant for cloud accounts and Kubernetes clusters: settings that leave data open or give too much power. Both are meant to read and never to change.

| Tool | Lane | What it is for |
|------|------|----------------|
| [zizmor](https://github.com/zizmorcore/zizmor) | cicd | Reads GitHub Actions workflows for known mistakes |
| [poutine](https://github.com/boostsecurityio/poutine) | cicd | The same, for more build systems |
| [Gato-X](https://github.com/AdnaneKhan/gato-x), its listing mode only | cicd | Finds workflows and build machines a stranger could reach |
| [Prowler](https://github.com/prowler-cloud/prowler) | cloud-audit | Checks the settings of a cloud account |
| [kubescape](https://github.com/kubescape/kubescape) | cloud-audit | Checks the settings of a Kubernetes cluster |

[The roadmap](../roadmap.md) has these lanes. Knight's own workflows are checked with zizmor on every pull request; that is a check of this repository and no part of a test you run.

## What Knight does today

`knight osint run` can ask public sources what an organization shows to the world, without touching its systems ([osint.md](osint.md)). It looks into no pipeline and no cloud account.

## If you run these tools yourself

- **Use a role that can only read,** and one that ends with the engagement.
- **Follow the cloud provider's rules for testing.** Each has its own, and some want to be told first.
- **Test only the accounts and repositories the scope lists.** GitHub forbids testing those of others.
- **Logs and old commits hold real secrets.** Report where a secret is, and never the secret.
- **A workflow file is text a stranger can write.** If an AI reads it, treat what it says as hostile.

To add a tool to a lane, follow [the steps in maintenance.md](../maintenance.md#attaching-a-tool).
