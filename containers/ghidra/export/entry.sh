#!/bin/bash
# Knight's export entry for the ghidra image: reads one binary on standard input, has Ghidra analyse it, and prints the
# canonical export (parse.ghidra_json_v1) on standard output, whole or not at all. It takes one word, `functions` or
# `contents`, so no call can name a path, a script or an option. `contents` adds what the program holds behind the export: strings,
# types, calls, references and code (KnightContents.java). Everything it writes is under one new folder in /tmp.
#
# Ghidra 12.2 writes its log to standard output and exits 0 when an import, a script or the analysis fails, so neither
# is trusted: its output goes to standard error, cut to LOG_BYTES, and the export counts only when KnightExport.java
# moved it into place as its last act. Each refusal is one fixed line and an exit code of its own, a number
# containers/re-identify/identify.py uses for the same thing or for nothing. parse.GHIDRA_ENDINGS holds Knight's words for each.
# None of them says that the file is clean: it was not looked at.
set -uo pipefail
umask 077
HEADLESS=/opt/ghidra/support/analyzeHeadless
SCRIPTS=/opt/knight/export
MAX_INPUT=67108864
MAX_EXPORT=16777216
MAX_CONTENTS=41943040
MAX_AREA=1048576
MAX_COMMANDS=4096
LOG_BYTES=1048576
ANALYSIS_SECONDS=900
CALL_SECONDS=1140
CLOSING_SECONDS=90

refuse() { printf 'knight-ghidra: %s\n' "$2" >&2; exit "$1"; }

case "$#:${1-}" in 1:functions | 1:contents) action=$1;; *) refuse 3 "usage: entry.sh functions|contents, with the binary on standard input";; esac
work=$(mktemp -d /tmp/knight-ghidra.XXXXXXXX) || refuse 2 "no folder for the call could be made under /tmp"
head -c "$((MAX_INPUT + 1))" > "$work/artifact" || refuse 2 "the binary could not be written under /tmp"
size=$(stat -c %s "$work/artifact") || refuse 2 "the binary could not be written under /tmp"
[ "$size" -gt 0 ] || refuse 4 "no binary arrived on standard input"
[ "$size" -le "$MAX_INPUT" ] || refuse 16 "the binary is larger than $MAX_INPUT bytes"

# Ghidra 12.2 reads over twenty kinds of file, and several hold many programs, of which it takes one or lays all in one
# place and says nothing: a universal Mac file, a kernel collection, Apple's shared library cache, a crash dump, which it
# even names a Windows program. Others are text that may declare any function. So a file goes on only when it starts as an
# ELF, a Windows or a little-endian Mac program does, and KnightExport.java holds the kind Ghidra saw to the same three.
# The rule is one for the three tools that read a binary. tests/program_cases.py says it and holds this entry to its table.
OTHER="the file is of a kind this export does not describe"
BROKEN="the file's headers do not agree with each other, so which programs it holds cannot be told"
INSIDE="the file holds other programs inside it, as a kernel collection or a core dump does, and an export describes one; take the program out and hand it over alone"
bytes() { od -An -v -tx1 "-j$1" "-N$2" "$work/artifact" 2>/dev/null | tr -d ' \n'; }
words() { od -An -v --endian=little -tu4 "-j$1" "-N$2" "$work/artifact" 2>/dev/null; }

# Follows the load commands of the Mac program that lies from $1 to $2, as Ghidra will, and refuses one that carries others.
# Ghidra 12.2 decides that by a command and by the names of the segments, never by the kind in the header (MachoLoader.load,
# MachoPrelinkUtils). It takes the word size from the processor (MachHeader), steps over a segment by its count of sections
# and not by its length (parseSegments), and reads a zero byte in a name as an underscore. So a program two readers could
# follow in two ways goes no further. The questions stand in the rule's own order, and the commands are read once, into one list.
walk() {
  local at=$1 end=$2 start=28 wide=0 own=1 other=25 fixed=56 each=68 head list count area type length i=0 k
  [ "$((at + 24))" -le "$end" ] || refuse 9 "$BROKEN"
  # shellcheck disable=SC2207  # Whole numbers, as od prints them.
  head=($(words "$at" 24)); [ "${#head[@]}" -eq 6 ] || refuse 9 "$BROKEN"
  [ "${head[0]}" -ne 4277009103 ] || { start=32 wide=1 own=25 other=1 fixed=72 each=80; }  # 0xfeedfacf, the 64 bit form.
  case "${head[3]}" in 4 | 12) refuse 7 "$INSIDE";; esac  # A core dump, a kernel collection.
  [ "$((head[1] >> 24 & 1))" -eq "$wide" ] || refuse 9 "$BROKEN"
  count=${head[4]} area=${head[5]}
  [ "$((at + start + area))" -le "$end" ] && [ "$area" -le "$MAX_AREA" ] && [ "$((area % 4))" -eq 0 ] && [ "$count" -le "$MAX_COMMANDS" ] || refuse 9 "$BROKEN"
  # shellcheck disable=SC2207
  list=($(words "$((at + start))" "$area")); [ "${#list[@]}" -eq "$((area / 4))" ] || refuse 9 "$BROKEN"
  for ((k = 0; k < count; k++)); do
    [ "$((i + 2))" -le "${#list[@]}" ] || refuse 9 "$BROKEN"
    type=${list[i]} length=${list[i + 1]}
    [ "$length" -ge 8 ] && [ "$((length % 4))" -eq 0 ] && [ "$((i + length / 4))" -le "${#list[@]}" ] || refuse 9 "$BROKEN"
    case "$type" in
      2147483701) refuse 7 "$INSIDE";;  # 0x80000035, LC_FILESET_ENTRY.
      "$other") refuse 9 "$BROKEN";;  # A segment of the other word size.
      "$own")
        [ "$length" -ge "$fixed" ] || refuse 9 "$BROKEN"
        # Its name starts with __PRELINK: two underscores, or zero bytes, then PR, ELIN and K, each word's lowest byte first.
        if ((list[i + 2] >> 16 == 0x5250 && list[i + 3] == 0x4e494c45 && (list[i + 4] & 255) == 0x4b)); then
          case "$((list[i + 2] & 0xffff))" in 0 | 95 | 24320 | 24415) refuse 7 "$INSIDE";; esac
        fi
        [ "$length" -eq "$((fixed + list[i + fixed / 4 - 2] * each))" ] || refuse 9 "$BROKEN";;
    esac
    i=$((i + length / 4))
  done
}

case "$(bytes 0 4)" in
  cafebabe | cafebabf)
    # The table of a universal file: a count, then for each program its processor, two words, its place and its size, in
    # four bytes each or in eight. A Java class starts so too and has its version, 45 or more, where the count would be.
    count=$(bytes 4 4); [ "${#count}" -eq 8 ] || refuse 9 "$OTHER"
    count=$((16#$count))
    [ "$count" -lt 45 ] && [ "$count" -gt 0 ] || refuse 9 "$OTHER"
    [ "$count" -eq 1 ] || refuse 6 "the file holds more than one program, and an export describes one; split it first, one file for each processor type (lipo FILE -thin TYPE -output NEW, or llvm-lipo), and hand each one over"
    if [ "$(bytes 0 4)" = cafebabe ]; then place=$(bytes 16 4) long=$(bytes 20 4) table=28; else place=$(bytes 16 8) long=$(bytes 24 8) table=40; fi
    [ "$size" -ge "$table" ] || refuse 9 "$BROKEN"
    # A number of eight bytes past the largest this shell holds comes out below zero, and so does not pass.
    place=$((16#$place)) long=$((16#$long))
    [ "$place" -ge "$table" ] && [ "$place" -lt "$size" ] && [ "$long" -gt 0 ] && [ "$long" -le "$((size - place))" ] || refuse 9 "$BROKEN"
    case "$(bytes "$place" 4)" in cffaedfe | cefaedfe) walk "$place" "$((place + long))";; *) refuse 9 "$BROKEN";; esac;;
  bebafeca | bfbafeca) refuse 11 "the file's table of programs is in the reversed byte order, which no Mac reads";;
  7f454c46) case "$(bytes 16 2)" in 0400 | 0004) refuse 7 "$INSIDE";; esac;;  # A core dump, in either byte order.
  4d5a*)
    # A Windows program has its own letters where byte 60 says. What only starts so is an old DOS program or none.
    place=$(words 60 4)
    [ "$size" -ge 64 ] && [ "$((place + 4))" -le "$size" ] && [ "$(bytes "$((place))" 4)" = 50450000 ] || refuse 9 "$OTHER";;
  cffaedfe | cefaedfe) walk 0 "$size";;
  *) refuse 9 "$OTHER";;
esac

sum=$(sha256sum < "$work/artifact") || refuse 2 "the binary could not be read"
mkdir "$work/project" "$work/cache" "$work/home" "$work/temp" || refuse 2 "no folder for the call could be made under /tmp"
# Ghidra keeps a cache in /var/tmp unless this names another place, and a call can write under /tmp alone. Its settings go
# under the home folder, its short-lived files under Java's, and Java keeps a folder of its own in /tmp unless told not to.
export XDG_CACHE_HOME="$work/cache" HOME="$work/home"
export JAVA_TOOL_OPTIONS="-Duser.home=$work/home -Djava.io.tmpdir=$work/temp -XX:-UsePerfData"
# -analysisTimeoutPerFile holds the analysis alone, so a file whose tables make the import or the export slow is stopped
# here, before the call's own time is up, and the call says why.
left=$((CALL_SECONDS - SECONDS)); [ "$left" -gt 0 ] || refuse 5 "the call ran past its $CALL_SECONDS second deadline"
# The second part stops by its own clock early enough to be written out whole, and says what it left.
more=(); [ "$action" = functions ] || more=(-postScript KnightContents.java "$work" "$(($(date +%s) + left - CLOSING_SECONDS))")
timeout -s KILL "$left" "$HEADLESS" "$work/project" call -import "$work/artifact" -scriptPath "$SCRIPTS" -preScript KnightAnalyzers.java "$work" "$action" \
  -postScript KnightAsk.java "$work" -postScript KnightExport.java "$work" "${sum%% *}" "$action" "${more[@]}" -analysisTimeoutPerFile "$ANALYSIS_SECONDS" -deleteProject -max-cpu 1 -log "$work/ghidra.log" \
  < /dev/null 2>&1 | { head -c "$LOG_BYTES" >&2; cat > /dev/null; }
status=${PIPESTATUS[0]}

[ ! -e "$work/deadline" ] || refuse 5 "the analysis ran past its $ANALYSIS_SECONDS second deadline"
[ ! -e "$work/several" ] || refuse 6 "Ghidra took more than one program out of the file, and an export describes one"
[ ! -e "$work/kind" ] || refuse 9 "$OTHER"
[ "$status" -eq 0 ] || [ "$SECONDS" -lt "$CALL_SECONDS" ] || refuse 5 "the call ran past its $CALL_SECONDS second deadline"
[ "$status" -eq 0 ] || refuse 2 "Ghidra ended with a failure, so there is no export"
[ -s "$work/export.jsonl" ] || refuse 2 "Ghidra did not import or analyse the file, so there is no export"
size=$(stat -c %s "$work/export.jsonl") || refuse 2 "the export could not be read"
[ "$size" -le "$MAX_EXPORT" ] || refuse 10 "the export passed its $MAX_EXPORT byte cap"
# A header and a trailer with nothing between them: a sound form that says nothing, and reads as a file with no place in it.
[ "$(wc -l < "$work/export.jsonl")" -gt 2 ] || refuse 17 "Ghidra found no function in the file, so there is no export"
if [ "$action" = contents ]; then
  [ -s "$work/contents.jsonl" ] || refuse 18 "the program's strings and code could not be written out, so there is no export"
  size=$(stat -c %s "$work/contents.jsonl") || refuse 2 "the contents could not be read"
  [ "$size" -le "$MAX_CONTENTS" ] || refuse 10 "the contents passed their $MAX_CONTENTS byte cap"
fi
cat "$work/export.jsonl" || refuse 2 "the export could not be written out whole"
[ "$action" = functions ] || cat "$work/contents.jsonl" || refuse 2 "the contents could not be written out whole"
