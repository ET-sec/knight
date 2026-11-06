# The in-image wrapper

This folder holds the in-image wrapper: a small program, written in Go with the standard library only, that runs as the first process inside the container of a tool whose profile declares `output`, and send the tool's output to Knight as frames. It is a different thing from the virtual machine (VM) wrapper, `vm/knight-re.sh`, which starts the knight-re virtual machine ([docs/runtime.md](../docs/runtime.md)), and from the catalog key `wrapper:`, which names the build folder of a third party tool.

The parts:

- `frames/` is the frame codec. It reads and writes the format that `src/knight/frames.py` defines, against the same golden vectors under [tests/fixtures/frames/](../tests/fixtures/frames/): every refusal carries the same reason code as the Python reader, every length is checked against its cap before anything of that length is allocated, a body is read 64 kibibytes (KiB) at a time at most, and a byte after the final frame is refused. The Python module's docstring is the format's description; this package follows it and adds nothing to it. It writes format version 2, magic `KNF2`, and still reads a version 1 stream. `ReadAllowing` takes the members the profile marks may be empty, and accepts an empty member frame only for one of those and only when it says nothing was read from the tool's stdout and the tool exited 0; `Read` marks none. `WriteDeclared` declares a member it may not send, which the reader refuses with `count`, and sends a member with no bytes as an empty member frame with what was measured.
- `control/` reads the control stream the harness sends on the wrapper's stdin: one header with the tool's path, its arguments, its deadline, the name, size and SHA-256 pin of each input member the call sends, and its one output member with that member's cap; then, when the header names inputs, one frame stream that carries each input as a member under a cap of its size; then a heartbeat byte every second. `ReadInputs` reads exactly the bytes that frame stream takes, so it never reads a heartbeat, and refuses an input whose body is not its size or does not hash to its pin. `src/knight/wire.py` writes the header, `src/knight/container.py` (`control_feed`) sends it and the heartbeats on a wrapped call's stdin, and both sides read the vectors under [tests/fixtures/wrapper/](../tests/fixtures/wrapper/). The package docstring gives the layout and the order of checks.
- `supervise/` runs the tool in a process group of its own, with stdout and stderr on pipes of its own and stdin on /dev/null, or on a pipe of its own that carries the verified input bodies, in the header's order, when the header names inputs. Each kill, at the deadline, when no heartbeat has come for 10 seconds or the control stream ends, and when stdout passes the member's cap, goes to the group and to the tool's first process by pid, again every 50 milliseconds until that process exits, and, as process 1 only, to every process it can signal. It passes SIGTERM on to the group. After the tool's first process exits it waits up to the grace for stdout to end, then kills the group again and, as process 1, every process it can signal, and reaps them, before the final frame is written. On linux `Prepare` calls `prctl(PR_SET_DUMPABLE, 0)` first; on any other system it refuses.
- `main.go` puts them together. It exits 125 with no frame when it cannot prepare itself or the header is refused or does not arrive within the loss window, and 125 with a final frame when it cannot make the tool's pipes; 123 with no frame, the tool never started, when an input's frames are malformed or its body is not the size or the hash its header pins, which the harness fails as the tool's and never counts; 126 or 127 when the tool cannot run or is not there; 137 when the deadline had passed before the tool could start or the tool was killed for any cause, including a forwarded SIGTERM and stdout still held after the grace; and otherwise with the tool's exit status, or 128 plus the signal that ended it. The final frame carries the same status. The member is sent only when the tool ended on its own and its whole output was read within its cap; when that output is empty, the member goes as an empty member frame with the bytes read from stdout, the tool's exit status and the bytes read from stderr, and the reader decides. The member of a killed tool is never sent. SIGINT, SIGHUP, SIGQUIT, SIGUSR1 and SIGUSR2 are caught and dropped, so a tool that signals its parent cannot end the wrapper before its final frame.

The nmap and naabu images carry the wrapper at `/usr/local/bin/knight-wrapper`, built from this folder, which their folder hash covers (`src/knight/images.py`, `WRAPPED`); their entrypoint stays the tool, and Knight starts the wrapper only for a call whose profile declares `output`. Orphans the tool leaves while it runs are reaped only after it exits.

## Rules for this folder

- Standard library only: `go.mod` lists no requirement, and no file imports `C`, so the binary builds with cgo off.
- Go source lives only here and in `naabu/`, which holds a module file for the naabu build. `scripts/check_repo.py` `check_go_sources` fails a Go file or a module file anywhere else, a requirement or a toolchain line in `go.mod`, and an import of `C` in any form Go's parser reads; continuous integration's (CI's) required `repo-checks` job vets, race tests, fuzzes both readers, checks with `go list` that no file uses cgo, scans and cross builds this module.
- A vector added under `tests/fixtures/frames/` gets a row in `goldenRows` in `frames/frames_test.go`; `tests/test_wrapper_vectors.py` fails until it has one.
- A vector added under `tests/fixtures/wrapper/` gets an entry in that folder's `manifest.json`; `control/control_test.go` and `tests/test_wire.py` both fail until it has one. A constant in `control/control.go` and its twin in `src/knight/wire.py` change together; `tests/test_wire.py` compares them.

## Checks

From this folder, with the Go release `go.mod` names and `GOTOOLCHAIN=local`, so Go never fetches another toolchain:

```sh
go vet ./...
go test -race ./...
go test -run '^$' -fuzz FuzzRead -fuzztime 30s ./frames
go test -run '^$' -fuzz FuzzRead -fuzztime 15s ./control
```

The supervise tests run real processes through `/bin/sh` and `perl`; the `prctl` test runs only on linux.
