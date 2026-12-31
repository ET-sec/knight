#!/bin/sh
# Builds the six lab/re binaries in the pinned toolchain image and prints "sha256 name" for each, sorted.
# The image build may reach the network; the make step runs with none. Both run as arm64
# (--platform linux/arm64), the one kind of machine the six hashes were shown on.
#
#   sh lab/re/build.sh <empty or new folder>            print the six lines
#   sh lab/re/build.sh <empty or new folder> --check    also compare them with lab/re/manifest.json, exit 1 on a difference
set -eu

usage() {
    echo "usage: sh lab/re/build.sh <folder> [--check]" >&2
    exit 2
}

[ $# -ge 1 ] || usage
work=$1
check=0
if [ $# -ge 2 ]; then
    [ "$2" = "--check" ] || usage
    check=1
fi

here=$(cd "$(dirname "$0")" && pwd)
image=knight-lab/re-toolchain:dev

docker build --platform linux/arm64 -t "$image" "$here/toolchain" >&2

mkdir -p "$work"
work=$(cd "$work" && pwd)
if [ -n "$(ls -A "$work")" ]; then
    echo "lab/re/build.sh: $work is not empty" >&2
    exit 2
fi
cp -R "$here/src" "$work/src"
cp "$here/Makefile" "$work/Makefile"
mkdir "$work/out"
chmod -R a+rwX "$work"

docker run --platform linux/arm64 --rm --network none --read-only --tmpfs /tmp -v "$work":/src -e SOURCE_DATE_EPOCH=1764547200 knight-lab/re-toolchain:dev make OUT=/src/out >&2

sums=$(cd "$work/out" && for name in heapbox-aarch64-linux-gnu heapbox-aarch64-linux-gnu-stripped \
    heapbox-fixed-aarch64-linux-gnu heapbox-x86_64-linux-gnu heapbox-fixed-x86_64-linux-gnu \
    heapbox-x86_64-w64-mingw32.exe; do
    sum=$(shasum -a 256 "$name" 2>/dev/null || sha256sum "$name")
    echo "${sum%% *} $name"
done | LC_ALL=C sort)
printf '%s\n' "$sums"

if [ "$check" = 1 ]; then
    want=$(sed -n 's/.*"name": *"\([^"]*\)".*"sha256": *"\([0-9a-f]*\)".*/\2 \1/p' "$here/manifest.json" | LC_ALL=C sort)
    if [ "$sums" != "$want" ]; then
        echo "lab/re/build.sh: the built hashes differ from lab/re/manifest.json" >&2
        exit 1
    fi
fi
