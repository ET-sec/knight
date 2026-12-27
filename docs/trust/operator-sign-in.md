# Who the operator is: sign-in for team and enterprise mode

**Nothing on this page is built.** Knight has no sign-in: whoever holds the operator's key signs, on one machine ([key-file.md](key-file.md)). `mode = "team"` and `mode = "enterprise"` refuse to start.

Signing in answers who is asking. Approving answers who agreed to this exact step. Knight keeps the two apart, so a sign-in would never approve anything by itself.

[Decision 0011](../decisions/0011-editions-one-package-three-modes.md) and [decision 0012](../decisions/0012-team-queue-and-runner-transport.md) hold what was chosen for the team and enterprise editions: sign-in through the organization's own identity provider, with roles, and short-lived certificates between machines.
