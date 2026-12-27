package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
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
	"slices"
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

// withInput packs a control header with one input the way src/knight/wire.py does: name, its size and the pin, the
// SHA-256 the harness checked, then the input frames that carry body, which need not hash to the pin.
func withInput(path string, args []string, deadline time.Time, name string, cap uint64, input string, pinned, body []byte) []byte {
	out := []byte(control.MagicInputs)
	out = binary.BigEndian.AppendUint64(out, uint64(deadline.UnixMilli()))
	out = binary.BigEndian.AppendUint16(out, uint16(len(path)))
	out = append(out, path...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(args)))
	for _, a := range args {
		out = binary.BigEndian.AppendUint32(out, uint32(len(a)))
		out = append(out, a...)
	}
	pin := sha256.Sum256(pinned)
	out = append(out, 1, byte(len(input)))
	out = append(out, input...)
	out = binary.BigEndian.AppendUint64(out, uint64(len(pinned)))
	out = append(out, pin[:]...)
	out = append(out, 1, byte(len(name)))
	out = append(out, name...)
	out = binary.BigEndian.AppendUint64(out, cap)
	var stream bytes.Buffer
	if err := frames.Write(&stream, []frames.Body{{Name: input, Data: body}}, 0, map[string]uint64{input: uint64(len(pinned))}); err != nil {
		panic(err)
	}
	return append(out, stream.Bytes()...)
}

// prepared replaces prepare for one test, since the real one runs only on linux, and makes the wrapper take itself
// for process 1, which a test outside a container never is.
func prepared(t *testing.T, err error) {
	t.Helper()
	before := prepare
	prepare = func() error { return err }
	t.Cleanup(func() { prepare = before })
	asPid(t, 1)
}

// asPid makes the wrapper read n as its own process id for one test.
func asPid(t *testing.T, n int) {
	t.Helper()
	before := pid
	pid = func() int { return n }
	t.Cleanup(func() { pid = before })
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

// The wrapper is process 1 of its container or it does nothing: it exits 125 with one line on stderr before it
// prepares itself or reads the header, and writes nothing to stdout, so the harness classes the call as Docker's.
func TestARunThatIsNotProcessOneExits125AndWritesNothing(t *testing.T) {
	prepared(t, nil)
	asPid(t, 2)
	called := false
	prepare = func() error { called = true; return nil }
	in := &reads{}
	var out, errs bytes.Buffer
	if code := run(in, &out, &errs, nil, time.Second); code != statusRefused || out.Len() != 0 || in.n != 0 || called {
		t.Fatalf("exit %d, %d bytes out, %d reads, prepare called %v, want 125, none, none and false", code, out.Len(), in.n, called)
	}
	if lines := strings.Split(strings.TrimSuffix(errs.String(), "\n"), "\n"); len(lines) != 1 || !strings.Contains(lines[0], "process 1") {
		t.Fatalf("stderr %q, want one line that names process 1", errs.String())
	}
}

// The whole wrapper, run as a process with its real process id, which is never 1 under go test, sends a sound header
// for a tool that would print and exit 0, and still exits 125 with nothing on stdout.
func TestTheWrapperRunAsAnyProcessButOneExits125WithNoFrame(t *testing.T) {
	head := header("/bin/sh", []string{"-c", "echo hi"}, time.Now().Add(time.Minute), "out", 1024)
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperWrapper$")
	cmd.Env = append(os.Environ(), helperEnv+"=1", realPidEnv+"=1")
	cmd.Stdin = beats(t, head)
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	err := cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != statusRefused || out.Len() != 0 {
		t.Fatalf("wrapper %v, %d bytes out (% x), stderr %q, want exit 125 and none", err, out.Len(), out.Bytes(), errs.String())
	}
	if !strings.Contains(errs.String(), "process 1") {
		t.Fatalf("stderr %q does not name process 1", errs.String())
	}
}

func TestAFailedPrepareExits125BeforeTheHeaderIsRead(t *testing.T) {
	prepared(t, errors.New("no prctl here"))
	in := &reads{}
	var out, errs bytes.Buffer
	if code := run(in, &out, &errs, nil, time.Second); code != 125 || out.Len() != 0 || in.n != 0 {
		t.Fatalf("exit %d, %d bytes out, %d reads, want 125, none and none", code, out.Len(), in.n)
	}
}

func TestAToolsOutputIsWrittenAsFramesTheReaderAccepts(t *testing.T) {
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

// A killed tool's member is declared and never sent, and the stream ends in a kill frame that names why the wrapper
// killed it, so the harness tells a kill at the member's cap from one at the deadline or after a lost heartbeat.
func TestAKilledToolsMemberIsDeclaredAndItsKillFrameNamesWhy(t *testing.T) {
	cases := []struct {
		kill    string
		script  string
		within  time.Duration
		control func(t *testing.T, head []byte) io.Reader
	}{
		{"deadline", "sleep 5", 300 * time.Millisecond, beats},
		{"oversize", "printf 12345; sleep 5", time.Minute, beats},
		{"heartbeat", "sleep 5", time.Minute, func(t *testing.T, head []byte) io.Reader { return bytes.NewReader(head) }},
	}
	for i, c := range cases {
		t.Run(c.kill, func(t *testing.T) {
			prepared(t, nil)
			head := header("/bin/sh", []string{"-c", c.script}, time.Now().Add(c.within), "out", 4)
			var out, errs bytes.Buffer
			if code := run(c.control(t, head), &out, &errs, nil, 5*time.Second); code != 137 {
				t.Fatalf("exit %d, want 137", code)
			}
			stream := out.Bytes()
			code := byte(slices.Index(frames.Kills, c.kill) + 1)
			if !bytes.HasPrefix(stream, []byte(frames.MagicV4)) || !bytes.HasSuffix(stream, []byte{frames.TypeKill, 0, 0, 0, 137, 0, 0, code}) {
				t.Fatalf("case %d: the stream is not version 4 ending in a kill frame of status 137, count 0 and %s: % x", i, c.kill, stream)
			}
			end, err := frames.Read(bytes.NewReader(stream), map[string]uint64{"out": 4}, func(frames.Member) error {
				t.Fatal("a killed run sent a member")
				return nil
			})
			if err != nil || end != (frames.End{Status: 137, Count: 0, Kill: c.kill}) {
				t.Fatalf("want the end of a run killed at %s, got %+v and %v", c.kill, end, err)
			}
		})
	}
}

func TestARunTheWrapperDidNotKillEndsInAFinalFrameUnderVersion4(t *testing.T) {
	prepared(t, nil)
	head := header("/bin/sh", []string{"-c", "echo hi; exit 3"}, time.Now().Add(time.Minute), "out", 1024)
	var out bytes.Buffer
	if code := run(beats(t, head), &out, io.Discard, nil, 5*time.Second); code != 3 {
		t.Fatalf("exit %d, want the tool's 3", code)
	}
	if !bytes.HasPrefix(out.Bytes(), []byte(frames.MagicV4)) || !bytes.HasSuffix(out.Bytes(), []byte{frames.TypeFinal, 0, 0, 0, 3, 0, 1}) {
		t.Fatalf("want version 4 ending in a final frame of status 3 and count 1: % x", out.Bytes())
	}
	end, err := frames.Read(&out, map[string]uint64{"out": 1024}, func(frames.Member) error { return nil })
	if err != nil || end.Kill != "" {
		t.Fatalf("a run the wrapper did not kill names no kill: %+v %v", end, err)
	}
}

// cuts is a stdout that takes the first n bytes it is given and fails every write after them, as a pipe the reader
// closed (EPIPE) or a full nonblocking pipe (EAGAIN) does partway through a stream.
type cuts struct {
	n   int
	got bytes.Buffer
}

func (c *cuts) Write(p []byte) (int, error) {
	if room := c.n - c.got.Len(); len(p) > room {
		c.got.Write(p[:max(room, 0)])
		return max(room, 0), syscall.EPIPE
	}
	return c.got.Write(p)
}

// A stream the wrapper could not finish writing is its own failure: it exits 125 whatever the tool exited with, a
// kill's 137 included, so the harness classes the call as Docker's and never as a tool that broke its manifest.
func TestAStreamTheWrapperCouldNotFinishWritingExits125(t *testing.T) {
	cases := []struct {
		script string
		within time.Duration
		at     int
	}{
		{"echo hi", time.Minute, 0},
		{"echo hi", time.Minute, len(frames.MagicV4) + 1},
		{"echo hi; exit 3", time.Minute, 30},
		{"true", time.Minute, 30},
		{"sleep 5", 300 * time.Millisecond, 10},
	}
	for _, c := range cases {
		t.Run(c.script+" cut at "+strconv.Itoa(c.at), func(t *testing.T) {
			prepared(t, nil)
			head := header("/bin/sh", []string{"-c", c.script}, time.Now().Add(c.within), "out", 1024)
			out := &cuts{n: c.at}
			var errs bytes.Buffer
			if code := run(beats(t, head), out, &errs, nil, 5*time.Second); code != statusRefused {
				t.Fatalf("exit %d after %d bytes of the stream, want 125", code, out.got.Len())
			}
			if out.got.Len() != c.at {
				t.Fatalf("the writer took %d bytes, want the cut at %d", out.got.Len(), c.at)
			}
			if !strings.Contains(errs.String(), "frames not written") {
				t.Fatalf("stderr %q does not name the cut stream", errs.String())
			}
		})
	}
}

// The same cut on the wrapper's real stdout, a pipe whose reader has gone, as when the shim or the attach side of the
// container's stdout goes away. A write to a closed pipe on descriptor 1 or 2 raises SIGPIPE, and the Go runtime ends
// a program that has not asked for SIGPIPE before the write returns, so the whole process is run: it exits 125 with
// the line that names the cut stream when the reader closed before the run or partway through a stream larger than
// the pipe holds.
func TestAStdoutPipeWhoseReaderClosedExits125(t *testing.T) {
	cases := []struct {
		name   string
		script string
		read   int
	}{
		{"closed before the run", "echo hi", 0},
		{"closed partway", "head -c 1048576 /dev/zero", len(frames.MagicV4)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			head := header("/bin/sh", []string{"-c", c.script}, time.Now().Add(time.Minute), "out", 2<<20)
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			if c.read == 0 {
				r.Close()
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperWrapper$")
			cmd.Env = append(os.Environ(), helperEnv+"=1")
			cmd.Stdin = beats(t, head)
			var errs bytes.Buffer
			cmd.Stdout, cmd.Stderr = w, &errs
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			w.Close()
			if c.read > 0 {
				first := make([]byte, c.read)
				if _, err := io.ReadFull(r, first); err != nil || string(first) != frames.MagicV4 {
					t.Fatalf("the stream starts % x (%v), want the version 4 magic", first, err)
				}
				r.Close()
			}
			err = cmd.Wait()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != statusRefused {
				t.Fatalf("wrapper %v, stderr %q, want exit 125", err, errs.String())
			}
			if !strings.Contains(errs.String(), "frames not written") {
				t.Fatalf("stderr %q does not name the cut stream", errs.String())
			}
		})
	}
}

// A stderr whose reader has gone costs the wrapper only the lines it copies there: the tool's stderr is dropped, and
// the run still writes its whole stream and exits with the tool's status.
func TestAStderrPipeWhoseReaderClosedLeavesTheStreamWhole(t *testing.T) {
	head := header("/bin/sh", []string{"-c", "echo warn >&2; echo out"}, time.Now().Add(time.Minute), "out", 1024)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperWrapper$")
	cmd.Env = append(os.Environ(), helperEnv+"=1")
	cmd.Stdin = beats(t, head)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, w
	runErr := cmd.Run()
	w.Close()
	var got []frames.Member
	end, err := frames.Read(&out, map[string]uint64{"out": 1024}, func(m frames.Member) error {
		got = append(got, m)
		return nil
	})
	if runErr != nil || err != nil || end.Status != 0 || len(got) != 1 || string(got[0].Data) != "out\n" {
		t.Fatalf("wrapper %v, frames %v, status %d, members %v, want exit 0 and the member out", runErr, err, end.Status, got)
	}
}

func TestAWrongInputHashIsRefusedBeforeTheToolStarts(t *testing.T) {
	prepared(t, nil)
	ran := filepath.Join(t.TempDir(), "ran")
	script := "touch " + ran + "; cat"
	// The input frames are sound in themselves: the body hashes to its own frame's SHA-256, never to the header's pin.
	head := withInput("/bin/sh", []string{"-c", script}, time.Now().Add(time.Minute), "out", 1024, "words", []byte("good"), []byte("evil"))
	var out, errs bytes.Buffer
	code := run(beats(t, head), &out, &errs, nil, 5*time.Second)
	if code != statusInputRefused || out.Len() != 0 {
		t.Fatalf("exit %d with %d bytes of output, want %d and none", code, out.Len(), statusInputRefused)
	}
	if !strings.Contains(errs.String(), "input refused: pin:") || !strings.Contains(errs.String(), "words") {
		t.Fatalf("stderr %q does not name the pin refusal", errs.String())
	}
	if _, err := os.Stat(ran); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the tool started: %v", err)
	}
	// The same refusal with a body over the pinned size never reads the body.
	head = withInput("/bin/sh", []string{"-c", script}, time.Now().Add(time.Minute), "out", 1024, "words", []byte("good"), []byte("good and more"))
	out.Reset()
	errs.Reset()
	if code := run(beats(t, head), &out, &errs, nil, 5*time.Second); code != statusInputRefused || out.Len() != 0 || !strings.Contains(errs.String(), "oversize") {
		t.Fatalf("exit %d, %d bytes out, stderr %q, want %d, none and oversize", code, out.Len(), errs.String(), statusInputRefused)
	}
	if _, err := os.Stat(ran); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the tool started: %v", err)
	}
}

func TestAVerifiedInputReachesTheToolOnStdin(t *testing.T) {
	prepared(t, nil)
	head := withInput("/bin/sh", []string{"-c", "cat"}, time.Now().Add(time.Minute), "out", 1024, "words", []byte("admin\nroot\n"), []byte("admin\nroot\n"))
	var out, errs bytes.Buffer
	if code := run(beats(t, head), &out, &errs, nil, 5*time.Second); code != 0 {
		t.Fatalf("exit %d, stderr %q, want 0", code, errs.String())
	}
	var got []frames.Member
	if _, err := frames.Read(&out, map[string]uint64{"out": 1024}, func(m frames.Member) error {
		got = append(got, m)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || string(got[0].Data) != "admin\nroot\n" {
		t.Fatalf("members %v, want the input the tool read on its stdin", got)
	}
	sum := sha256.Sum256([]byte("admin\nroot\n"))
	if got[0].SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("member hash %s", got[0].SHA256)
	}
}

func TestAToolWithNoInputReadsAnEmptyStdin(t *testing.T) {
	prepared(t, nil)
	head := header("/bin/sh", []string{"-c", "cat; echo end"}, time.Now().Add(time.Minute), "out", 1024)
	var out, errs bytes.Buffer
	if code := run(beats(t, head), &out, &errs, nil, 5*time.Second); code != 0 {
		t.Fatalf("exit %d, stderr %q, want 0", code, errs.String())
	}
	var got []frames.Member
	if _, err := frames.Read(&out, map[string]uint64{"out": 1024}, func(m frames.Member) error {
		got = append(got, m)
		return nil
	}); err != nil || len(got) != 1 || string(got[0].Data) != "end\n" {
		t.Fatalf("members %v, err %v, want only end: the heartbeats never reach the tool", got, err)
	}
}

// A tool that ended on its own and wrote nothing to stdout gets an empty frame with what the wrapper measured; the
// reader accepts it only for a member the profile marks, and only when nothing was read and the tool exited 0.
func TestAToolThatWritesNothingSendsAnEmptyFrameWithWhatWasMeasured(t *testing.T) {
	cases := []struct {
		script string
		code   int
		empty  string
		check  string
	}{
		{"true", 0, "clean", ""},
		{"echo warn >&2", 0, "spoke", ""},
		{"exit 4", 4, "", "member 'out' is empty but the tool exited 4"},
	}
	for _, c := range cases {
		t.Run(c.script, func(t *testing.T) {
			prepared(t, nil)
			head := header("/bin/sh", []string{"-c", c.script}, time.Now().Add(time.Minute), "out", 1024)
			var out, errs bytes.Buffer
			if code := run(beats(t, head), &out, &errs, nil, 5*time.Second); code != c.code {
				t.Fatalf("exit %d, want %d", code, c.code)
			}
			var got []frames.Member
			end, err := frames.ReadAllowing(bytes.NewReader(out.Bytes()), map[string]uint64{"out": 1024}, map[string]bool{"out": true},
				func(m frames.Member) error {
					got = append(got, m)
					return nil
				})
			if c.check != "" {
				var fe *frames.Error
				if !errors.As(err, &fe) || fe.Reason != "empty" || !strings.Contains(err.Error(), c.check) {
					t.Fatalf("want empty with %q, got %v", c.check, err)
				}
				return
			}
			if err != nil || end.Status != 0 || len(got) != 1 || got[0].Empty != c.empty || len(got[0].Data) != 0 {
				t.Fatalf("want one %s empty member and status 0, got %v %+v %d", c.empty, err, got, end.Status)
			}
			// The same stream is refused for a member the profile does not mark.
			_, err = frames.Read(bytes.NewReader(out.Bytes()), map[string]uint64{"out": 1024}, func(frames.Member) error { return nil })
			var fe *frames.Error
			if !errors.As(err, &fe) || fe.Reason != "empty" {
				t.Fatalf("an unmarked member's empty frame must be refused as empty, got %v", err)
			}
		})
	}
}

// helperEnv makes the test binary act as the wrapper itself, for the tests that need a whole process.
const helperEnv = "KNIGHT_WRAPPER_TEST_HELPER"

// realPidEnv leaves the helper wrapper its real process id, which is never 1 under go test.
const realPidEnv = "KNIGHT_WRAPPER_TEST_REAL_PID"

// TestHelperWrapper is the wrapper when helperEnv is set, and is skipped otherwise. It takes itself for process 1
// unless realPidEnv is set.
func TestHelperWrapper(t *testing.T) {
	if os.Getenv(helperEnv) != "1" {
		t.Skip("runs only as the wrapper of another test")
	}
	if runtime.GOOS != "linux" {
		prepare = func() error { return nil }
	}
	if os.Getenv(realPidEnv) != "1" {
		pid = func() int { return 1 }
	}
	os.Exit(serve())
}

// toolSignals are the signals a tool may send the wrapper, its parent, that the Go runtime would end the wrapper for
// with no final frame were it not to take them: SIGINT and SIGHUP end a Go program, and the rest crash it with a stack
// dump when another process sends them. fatalOnLinux adds the one only linux defines.
var toolSignals = append([]syscall.Signal{syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2,
	syscall.SIGABRT, syscall.SIGILL, syscall.SIGTRAP, syscall.SIGBUS, syscall.SIGFPE, syscall.SIGSEGV, syscall.SIGSYS}, fatalOnLinux...)

func TestASignalFromTheToolLeavesTheWrapperToWriteItsFrames(t *testing.T) {
	for _, s := range toolSignals {
		sig := strconv.Itoa(int(s))
		t.Run("signal "+sig, func(t *testing.T) {
			if readAsFault[s] {
				t.Skipf("%v from kill reads as a fault on this system; the wrapper runs on linux", s)
			}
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
				t.Fatalf("%v: wrapper %v, frames %v, status %d, members %v, stderr %q", s, runErr, err, end.Status, got, errs.String())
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
	// SIGPIPE comes first: it is taken so a write to a pipe whose reader has gone returns EPIPE, and a SIGPIPE the tool
	// sends with kill never ended a Go program, so it is not one of toolSignals.
	want := []os.Signal{syscall.SIGPIPE}
	for _, s := range toolSignals {
		want = append(want, s)
	}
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
