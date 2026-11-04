# The in-image wrapper

This folder holds the in-image wrapper: a small program, written in Go with the standard library only, that will run as the first process inside the container of a tool whose profile declares `output`, and send the tool's output to Knight as frames. It is a different thing from the VM wrapper, `vm/knight-re.sh`, which starts the knight-re virtual machine ([docs/runtime.md](../docs/runtime.md)), and from the catalog key `wrapper:`, which names the build folder of a third party tool.

What is here today is the frame codec, in `frames/`. It reads and writes the format that `src/knight/frames.py` defines, against the same golden vectors under [tests/fixtures/frames/](../tests/fixtures/frames/): every refusal carries the same reason code as the Python reader, every length is checked against its cap before anything of that length is allocated, a body is read 64 kibibytes (KiB) at a time at most, and a byte after the final frame is refused. The Python module's docstring is the format's description; this package follows it and adds nothing to it. No image carries the wrapper yet.

## Rules for this folder

- Standard library only: `go.mod` lists no requirement, and no file imports `C`, so the binary builds with cgo off.
- Go source lives only here and in `naabu/`, which holds a module file for the naabu build. `scripts/check_repo.py` `check_go_sources` fails a Go file or a module file anywhere else, a requirement or a toolchain line in `go.mod`, and an import of `C`; CI's required `repo-checks` job vets, race tests, fuzzes, scans and cross builds this module.
- A vector added under `tests/fixtures/frames/` gets a row in `goldenRows` in `frames/frames_test.go`; `tests/test_wrapper_vectors.py` fails until it has one.

## Checks

From this folder, with the Go release `go.mod` names and `GOTOOLCHAIN=local`, so Go never fetches another toolchain:

```sh
go vet ./...
go test -race ./...
go test -run '^$' -fuzz FuzzRead -fuzztime 30s ./frames
```
