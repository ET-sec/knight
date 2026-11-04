package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"knight/wrapper/control"
	"knight/wrapper/frames"
)

// header packs a control header the way src/knight/wire.py does.
func header(path string, args []string, deadline time.Time, name string, cap uint64) []byte {
	out := []byte(control.Magic)
	out = binary.BigEndian.AppendUint64(out, uint64(deadline.UnixMilli()))
	out = binary.BigEndian.AppendUint16(out, uint16(len(path)))
	out = append(out, path...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(args)))
	for _, a := range args {
		out = binary.BigEndian.AppendUint32(out, uint32(len(a)))
		out = append(out, a...)
	}
	out = append(out, 1, byte(len(name)))
	out = append(out, name...)
	return binary.BigEndian.AppendUint64(out, cap)
}

// prepared replaces prepare for one test, since the real one runs only on linux.
func prepared(t *testing.T, err error) {
	t.Helper()
	before := prepare
	prepare = func() error { return err }
	t.Cleanup(func() { prepare = before })
}

// beats is a control stream: the header, then a heartbeat every 20 milliseconds until the test ends.
func beats(t *testing.T, head []byte) io.Reader {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer w.Close()
		if _, err := w.Write(head); err != nil {
			return
		}
		for {
			select {
			case <-done:
				return
			case <-time.After(20 * time.Millisecond):
				if _, err := w.Write([]byte{control.Heartbeat}); err != nil {
					return
				}
			}
		}
	}()
	t.Cleanup(func() { close(done); r.Close() })
	return r
}

func TestABadHeaderExits125AndWritesNoFrame(t *testing.T) {
	prepared(t, nil)
	var out, errs bytes.Buffer
	code := run(bytes.NewReader([]byte("KNF1 is the wrong magic")), &out, &errs, nil, 5*time.Second)
	if code != 125 || out.Len() != 0 {
		t.Fatalf("exit %d with %d bytes of output, want 125 and none", code, out.Len())
	}
	if !strings.Contains(errs.String(), "header") {
		t.Fatalf("stderr %q does not name the refusal", errs.String())
	}
}

func TestAHeaderThatNeverArrivesExits125(t *testing.T) {
	prepared(t, nil)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close(); r.Close() })
	var out, errs bytes.Buffer
	start := time.Now()
	code := run(r, &out, &errs, nil, 300*time.Millisecond)
	if code != 125 || out.Len() != 0 {
		t.Fatalf("exit %d with %d bytes of output, want 125 and none", code, out.Len())
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the wait for a header took %v", took)
	}
}

type reads struct{ n int }

func (r *reads) Read([]byte) (int, error) { r.n++; return 0, io.EOF }

func TestAFailedPrepareExits125BeforeTheHeaderIsRead(t *testing.T) {
	prepared(t, errors.New("no prctl here"))
	in := &reads{}
	var out, errs bytes.Buffer
	if code := run(in, &out, &errs, nil, time.Second); code != 125 || out.Len() != 0 || in.n != 0 {
		t.Fatalf("exit %d, %d bytes out, %d reads, want 125, none and none", code, out.Len(), in.n)
	}
}

func TestAToolsOutputIsWrittenAsFramesThePythonReaderAccepts(t *testing.T) {
	prepared(t, nil)
	head := header("/bin/sh", []string{"-c", "echo hi; exit 3"}, time.Now().Add(time.Minute), "out", 1024)
	var out, errs bytes.Buffer
	code := run(beats(t, head), &out, &errs, nil, 5*time.Second)
	if code != 3 {
		t.Fatalf("exit %d, want the tool's 3", code)
	}
	var got []frames.Member
	end, err := frames.Read(&out, map[string]uint64{"out": 1024}, func(m frames.Member) error {
		got = append(got, m)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if end.Status != 3 || len(got) != 1 || string(got[0].Data) != "hi\n" {
		t.Fatalf("status %d members %v, want 3 and one member hi", end.Status, got)
	}
}

func TestADroppedMemberIsDeclaredAndNeverSent(t *testing.T) {
	prepared(t, nil)
	head := header("/bin/sh", []string{"-c", "exit 4"}, time.Now().Add(time.Minute), "out", 1024)
	var out, errs bytes.Buffer
	if code := run(beats(t, head), &out, &errs, nil, 5*time.Second); code != 4 {
		t.Fatalf("exit %d, want 4", code)
	}
	stream := out.Bytes()
	if !bytes.HasSuffix(stream, []byte{frames.TypeFinal, 0, 0, 0, 4, 0, 0}) {
		t.Fatalf("the stream does not end with a final frame of status 4 and count 0: % x", stream)
	}
	_, err := frames.Read(bytes.NewReader(stream), map[string]uint64{"out": 1024}, func(frames.Member) error { return nil })
	var fe *frames.Error
	if !errors.As(err, &fe) || fe.Reason != "count" {
		t.Fatalf("want the Python reader's count refusal for a member never sent, got %v", err)
	}
}

// helperEnv makes the test binary act as the wrapper itself, for the tests that need a whole process.
const helperEnv = "KNIGHT_WRAPPER_TEST_HELPER"

// TestHelperWrapper is the wrapper when helperEnv is set, and is skipped otherwise.
func TestHelperWrapper(t *testing.T) {
	if os.Getenv(helperEnv) != "1" {
		t.Skip("runs only as the wrapper of another test")
	}
	if runtime.GOOS != "linux" {
		prepare = func() error { return nil }
	}
	os.Exit(serve())
}

func TestASignalFromTheToolLeavesTheWrapperToWriteItsFrames(t *testing.T) {
	for _, sig := range []string{"INT", "HUP", "QUIT", "USR1", "USR2"} {
		t.Run(sig, func(t *testing.T) {
			head := header("/bin/sh", []string{"-c", "kill -" + sig + " $PPID; sleep 0.3; echo out"}, time.Now().Add(time.Minute), "out", 1024)
			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperWrapper$")
			cmd.Env = append(os.Environ(), helperEnv+"=1")
			cmd.Stdin = beats(t, head)
			var out, errs bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &errs
			runErr := cmd.Run()
			var got []frames.Member
			end, err := frames.Read(&out, map[string]uint64{"out": 1024}, func(m frames.Member) error {
				got = append(got, m)
				return nil
			})
			if err != nil || runErr != nil || end.Status != 0 || len(got) != 1 || string(got[0].Data) != "out\n" {
				t.Fatalf("SIG%s: wrapper %v, frames %v, status %d, members %v, stderr %q", sig, runErr, err, end.Status, got, errs.String())
			}
		})
	}
}

func TestTheWindowAndTheSignalListsAreTheDocumentedOnes(t *testing.T) {
	if window != 10*time.Second {
		t.Errorf("loss window %v, want 10s", window)
	}
	if !reflect.DeepEqual(forwarded, []os.Signal{syscall.SIGTERM}) {
		t.Errorf("forwarded %v, want SIGTERM only", forwarded)
	}
	want := []os.Signal{syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2}
	if !reflect.DeepEqual(absorbed, want) {
		t.Errorf("absorbed %v, want %v", absorbed, want)
	}
}

// allowed lists every package the wrapper's own code may import. A network package is never one of them.
var allowed = map[string]bool{
	"bytes": true, "crypto/sha256": true, "encoding/binary": true, "encoding/hex": true, "errors": true,
	"fmt": true, "io": true, "io/fs": true, "os": true, "os/exec": true, "os/signal": true, "sort": true,
	"strings": true, "sync": true, "syscall": true, "time": true,
	"knight/wrapper/control": true, "knight/wrapper/frames": true, "knight/wrapper/supervise": true,
}

func TestTheWrapperImportsNoNetworkPackage(t *testing.T) {
	files := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		files++
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range f.Imports {
			name, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if name == "net" || strings.HasPrefix(name, "net/") || !allowed[name] {
				t.Errorf("%s imports %q, which is not on the wrapper's list", path, name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 4 {
		t.Fatalf("read %d Go files, want the wrapper's main and its packages", files)
	}
}
