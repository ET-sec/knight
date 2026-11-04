package supervise

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"knight/wrapper/control"
)

// The tests run real tools through /bin/sh, so each one is a process the supervisor starts, watches and kills.

func shell(script string, cap uint64, deadline time.Time) control.Header {
	return control.Header{
		DeadlineMS: deadline.UnixMilli(),
		Path:       "/bin/sh",
		Args:       []string{"-c", script},
		Members:    []control.Member{{Name: "out", Cap: cap}},
	}
}

func later() time.Time { return time.Now().Add(time.Minute) }

// silent is a control stream that stays open and sends nothing until the test ends.
func silent(t *testing.T) io.Reader {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close(); r.Close() })
	return r
}

// beating is a control stream that sends a heartbeat every interval until the test ends.
func beating(t *testing.T, every time.Duration) io.Reader {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		tick := time.NewTicker(every)
		defer tick.Stop()
		for {
			select {
			case <-done:
				w.Close()
				return
			case <-tick.C:
				if _, err := w.Write([]byte{control.Heartbeat}); err != nil {
					return
				}
			}
		}
	}()
	t.Cleanup(func() { close(done); r.Close() })
	return r
}

func run(t *testing.T, h control.Header, ctl io.Reader, window time.Duration) (Result, string, time.Duration) {
	t.Helper()
	var errs bytes.Buffer
	start := time.Now()
	res := Run(Config{Header: h, Control: ctl, Stderr: &errs, Window: window})
	return res, errs.String(), time.Since(start)
}

func TestDeadlineKillsTheTool(t *testing.T) {
	h := shell("echo started; sleep 30", 1024, time.Now().Add(300*time.Millisecond))
	res, _, took := run(t, h, beating(t, 20*time.Millisecond), 5*time.Second)
	if res.Status != 128+int32(syscall.SIGKILL) || res.Cause != "deadline" {
		t.Fatalf("status %d cause %q, want 137 deadline", res.Status, res.Cause)
	}
	if took > 5*time.Second {
		t.Fatalf("the kill took %v", took)
	}
	if res.Output != nil {
		t.Fatalf("a killed tool's output was kept: %q", res.Output)
	}
}

func TestAPassedDeadlineNeverStartsTheTool(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	h := shell("touch "+marker, 1024, time.Now().Add(-time.Second))
	res, _, _ := run(t, h, beating(t, 20*time.Millisecond), 5*time.Second)
	if res.Status != 137 || res.Cause != "deadline" {
		t.Fatalf("status %d cause %q, want 137 deadline", res.Status, res.Cause)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the tool ran after its deadline")
	}
	// A path that is not there shows the start was never tried: a try would give 127.
	h = control.Header{DeadlineMS: time.Now().Add(-time.Second).UnixMilli(), Path: filepath.Join(t.TempDir(), "absent"), Members: []control.Member{{Name: "out", Cap: 8}}}
	if res, _, _ := run(t, h, beating(t, 20*time.Millisecond), 5*time.Second); res.Status != 137 || res.Cause != "deadline" {
		t.Fatalf("status %d cause %q, want 137 deadline before any start", res.Status, res.Cause)
	}
}

func TestSilentStdinKillsTheTool(t *testing.T) {
	cases := map[string]func(*testing.T) io.Reader{
		"silent":       silent,
		"closed":       func(*testing.T) io.Reader { return bytes.NewReader(nil) },
		"not a beat":   func(*testing.T) io.Reader { return bytes.NewReader([]byte{control.Heartbeat, 0x02}) },
		"beats, stops": func(t *testing.T) io.Reader { return io.MultiReader(bytes.NewReader([]byte{1, 1, 1}), silent(t)) },
	}
	for name, ctl := range cases {
		t.Run(name, func(t *testing.T) {
			res, _, took := run(t, shell("echo started; sleep 30", 1024, later()), ctl(t), 300*time.Millisecond)
			if name == "closed" || name == "not a beat" {
				// An end of stream or a bad byte is a lost heartbeat at once, with no wait for the window.
				if took >= 300*time.Millisecond {
					t.Fatalf("the kill waited %v, as long as the loss window", took)
				}
			}
			if res.Status != 137 || res.Cause != "heartbeat" {
				t.Fatalf("status %d cause %q, want 137 heartbeat", res.Status, res.Cause)
			}
			if took > 5*time.Second {
				t.Fatalf("the kill took %v", took)
			}
			if res.Output != nil {
				t.Fatalf("a killed tool's output was kept: %q", res.Output)
			}
		})
	}
}

func TestHeartbeatsKeepTheToolAlivePastTheLossWindow(t *testing.T) {
	res, _, _ := run(t, shell("sleep 1; echo done", 1024, later()), beating(t, 50*time.Millisecond), 300*time.Millisecond)
	if res.Status != 0 || res.Cause != "" || string(res.Output) != "done\n" {
		t.Fatalf("status %d cause %q output %q, want 0 and done", res.Status, res.Cause, res.Output)
	}
}

func TestEverythingIsKilledBeforeTheFinalFrame(t *testing.T) {
	file := filepath.Join(t.TempDir(), "loop")
	called := false
	initBefore, everyBefore := isInit, killEvery
	isInit = func() bool { return true }
	killEvery = func() { called = true }
	t.Cleanup(func() { isInit, killEvery = initBefore, everyBefore })

	script := "(while :; do echo x >> " + file + "; sleep 0.01; done) >/dev/null 2>&1 & sleep 0.2; echo done"
	res, _, _ := run(t, shell(script, 1024, later()), beating(t, 20*time.Millisecond), 5*time.Second)
	if res.Status != 0 || string(res.Output) != "done\n" {
		t.Fatalf("status %d output %q, want 0 and done", res.Status, res.Output)
	}
	if !called {
		t.Fatal("as process 1 the supervisor returned without killing every process")
	}
	first, err := os.Stat(file)
	if err != nil {
		t.Fatalf("the background loop never ran: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	second, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if second.Size() != first.Size() {
		t.Fatalf("the tool's background loop outlived the supervisor: %d bytes, then %d", first.Size(), second.Size())
	}
}

func TestKillEveryIsOnlyEverCalledAsProcessOne(t *testing.T) {
	called := false
	everyBefore := killEvery
	killEvery = func() { called = true }
	t.Cleanup(func() { killEvery = everyBefore })
	run(t, shell("echo done", 1024, later()), beating(t, 20*time.Millisecond), 5*time.Second)
	if called {
		t.Fatal("killEvery ran in a process that is not process 1")
	}
}

func TestTheToolNeverHoldsTheWrappersPipes(t *testing.T) {
	// The control stream is a pipe that keeps beating, so a tool that held it as stdin would read the beats.
	script := `for fd in 3 4 5 6 7 8 9; do if { true >&$fd; } 2>/dev/null; then echo "open $fd"; fi; done; cat; echo done`
	res, _, _ := run(t, shell(script, 1024, later()), beating(t, 20*time.Millisecond), 5*time.Second)
	if res.Status != 0 || string(res.Output) != "done\n" {
		t.Fatalf("status %d output %q, want 0 and only done", res.Status, res.Output)
	}
}

func TestOversizeToolOutputIsRefusedAtTheMemberCap(t *testing.T) {
	res, _, took := run(t, shell("printf 0123456789A; sleep 30", 10, later()), beating(t, 20*time.Millisecond), 5*time.Second)
	if res.Status != 137 || res.Cause != "oversize" || res.Output != nil {
		t.Fatalf("status %d cause %q output %q, want 137 oversize and no output", res.Status, res.Cause, res.Output)
	}
	if took > 5*time.Second {
		t.Fatalf("the kill took %v", took)
	}
	res, _, _ = run(t, shell("printf 0123456789", 10, later()), beating(t, 20*time.Millisecond), 5*time.Second)
	if res.Status != 0 || string(res.Output) != "0123456789" {
		t.Fatalf("output at the cap: status %d output %q", res.Status, res.Output)
	}
}

func TestFinalFrameCarriesTheToolsExitStatus(t *testing.T) {
	cases := map[string]struct {
		script string
		status int32
		output string
	}{
		"clean":     {"echo hi", 0, "hi\n"},
		"exit 3":    {"echo hi; exit 3", 3, "hi\n"},
		"no output": {"exit 0", 0, ""},
		"signal":    {"echo hi; kill -TERM $$", 128 + int32(syscall.SIGTERM), "hi\n"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			res, _, _ := run(t, shell(c.script, 1024, later()), beating(t, 20*time.Millisecond), 5*time.Second)
			if res.Status != c.status || res.Cause != "" || string(res.Output) != c.output {
				t.Fatalf("status %d cause %q output %q, want %d %q", res.Status, res.Cause, res.Output, c.status, c.output)
			}
		})
	}
}

func TestAToolThatCannotStartGivesTheShellsCodes(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("not a program"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		path   string
		status int32
		cause  string
	}{
		"missing":    {filepath.Join(dir, "absent"), 127, "missing"},
		"unrunnable": {plain, 126, "unrunnable"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := control.Header{DeadlineMS: later().UnixMilli(), Path: c.path, Members: []control.Member{{Name: "out", Cap: 8}}}
			res, _, _ := run(t, h, beating(t, 20*time.Millisecond), 5*time.Second)
			if res.Status != c.status || res.Cause != c.cause || res.Output != nil {
				t.Fatalf("status %d cause %q output %q, want %d %q", res.Status, res.Cause, res.Output, c.status, c.cause)
			}
		})
	}
}

func TestTermIsForwardedToTheTool(t *testing.T) {
	term := make(chan os.Signal, 1)
	go func() {
		time.Sleep(300 * time.Millisecond)
		term <- syscall.SIGTERM
	}()
	h := shell("trap 'echo got term; exit 9' TERM; while :; do sleep 0.05; done", 1024, later())
	res := Run(Config{Header: h, Control: beating(t, 20*time.Millisecond), Stderr: io.Discard, Term: term, Window: 5 * time.Second})
	if res.Status != 9 || string(res.Output) != "got term\n" {
		t.Fatalf("status %d output %q, want 9 and the trap's line", res.Status, res.Output)
	}
}

func TestTheToolsStderrIsCopiedUpToItsCap(t *testing.T) {
	script := "printf warn >&2; head -c " + strconv.Itoa(MaxStderr+5000) + " /dev/zero >&2; echo done"
	res, errs, _ := run(t, shell(script, 1024, later()), beating(t, 20*time.Millisecond), 5*time.Second)
	if res.Status != 0 || string(res.Output) != "done\n" {
		t.Fatalf("status %d output %q: a full stderr held the tool", res.Status, res.Output)
	}
	if len(errs) != MaxStderr || !strings.HasPrefix(errs, "warn") {
		t.Fatalf("stderr copy of %d bytes, want %d starting with warn", len(errs), MaxStderr)
	}
}

func TestAnEscapedHolderOfStdoutDropsTheMemberAfterTheGrace(t *testing.T) {
	before := DrainGrace
	DrainGrace = 300 * time.Millisecond
	t.Cleanup(func() { DrainGrace = before })
	// perl leaves the tool's process group, so the group kill misses it and it keeps stdout open.
	script := "perl -MPOSIX -e 'POSIX::setsid(); sleep 5' & sleep 0.3; echo hi"
	res, _, took := run(t, shell(script, 1024, later()), beating(t, 20*time.Millisecond), 5*time.Second)
	if res.Status != 0 || res.Cause != "drain" || res.Output != nil {
		t.Fatalf("status %d cause %q output %q, want 0 drain and no output", res.Status, res.Cause, res.Output)
	}
	if took > 3*time.Second {
		t.Fatalf("the drain took %v", took)
	}
}
