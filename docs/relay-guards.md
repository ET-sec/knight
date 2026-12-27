# Recording relay: the guard folders a rootless knight-net runs a browser map under

A browser map runs behind the recording relay, and the call's egress guard (`sandbox/guard/`) lets only the relay's user out to
the target (guard.sh `--owner`). On a rootless Docker daemon, such as a Mac's knight-net, that owner match is read from
inside the daemon's own user namespace, so Knight runs a browser map there only under a guard folder whose owner rule
has a record here. `src/knight/run.py` `RELAY_LISTED_GUARDS` lists each folder by `images.tag`'s sixteen hex, with the
date of its record, and `relay_held` holds a rootless knight-net under any other folder.
The list opens a Mac's knight-net alone: off a Mac a rootless daemon is held under any folder, since no one measured
it there, and on a Mac a signed-in workflow map stays held until a run has shown it.
A disguised crawl (`stealth.crawl`) runs behind the relay too, under the same owner rule, and stays held on a Mac the same
way until a run has shown it there (`run.RELAY_CRAWL_UNSHOWN`).
A hash joins the list only with a record of its own below. No test asks for this checkout's guard folder to be listed:
a `sandbox/guard/` that changes holds a rootless knight-net until a run of the owner rule under it is recorded here.

**Today, on a Mac, every browser map is still refused.** This tree's guard folder, 4a7fb433bc7efdd4, has no row: it is
neither measured nor read as unchanged. Its row joins once N1 (`tests/live/test_net_isolation_live.py`) has run on a
Mac's knight-net under it with the real relay image.

| Guard folder | Date | Record |
|---|---|---|
| 4e7442a11c78149c | 2026-12-22 | **Measured.** W6 of the relay wiring plan: on knight-net's rootless daemon (rootlesskit, gvisor-tap-vsock, kernel 6.8.0-142, cgroup v2), in the real guard's namespace with run's flags and `sandbox/seccomp/browser.json`, the tool's user was dropped on a plain dial and from inside a user namespace mapped to the relay's number, the origin saw no connection, the relay's user connected, and with no owner rule both of the tool's dials connected. Stand-ins: the probe ran in the replay image, and no relay image ran. sandbox/guard/ at 5c2549515 |
| 6e16f22d9fd2a96d | 2026-12-22 | **Read as unchanged, not measured.** An older sandbox/guard/ than this tree's, since 3987c0307. The diff from 5c2549515 leaves the `--owner` parse, its port check, and the owner-matched accept and `ESTABLISHED` rules as they were; it adds the callback leg, the count rules' bit, the counts reader and package versions. Its own live run never came: sandbox/guard/ moved on to ea390f2ac14d31b2 and then to this tree's, and neither has a row |

The measured shape is one guest: W6's knight-net on 2026-12-22. The hash covers the guard folder alone, not the daemon,
the guest's kernel or the relay's image.
