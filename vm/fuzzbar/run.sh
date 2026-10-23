#!/bin/sh
# Inside the fuzzbar container: build the target, fuzz for $SECS seconds, print execs_per_sec.
set -eu
cd /tmp
cp /bar/target.c .
afl-clang-fast -O2 -o target target.c >/dev/null 2>&1
mkdir -p in && printf '\000\004KAabcd' > in/seed
AFL_SKIP_CPUFREQ=1 AFL_NO_UI=1 AFL_NO_AFFINITY=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
  timeout $((SECS + 30)) afl-fuzz -i in -o out -V "$SECS" -- ./target >/dev/null 2>&1 || true
grep -E '^(execs_per_sec|execs_done)' out/default/fuzzer_stats
