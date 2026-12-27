#!/bin/sh
# knight-net probe no-host-folder, run as root in the guest by sandbox/vm/knight-net.sh probe:
# the guest holds none of the Mac's folders, by path or by a shared-folder mount.
# Exit 0 is pass; the wrapper discards this output and prints only pass or fail.
set -u
[ -r /proc/mounts ] || exit 1
for d in /Users /Volumes; do
  [ ! -e "$d" ] || exit 1
done
if grep -Eq '^[^ ]+ [^ ]+ (virtiofs|9p|fuse\.sshfs) ' /proc/mounts; then exit 1; fi
exit 0
