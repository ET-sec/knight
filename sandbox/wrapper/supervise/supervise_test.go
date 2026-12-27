package supervise

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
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

// TestMain keeps every test off kill(-1) and kill(0): on a host either would reach the user's own processes.
func TestMain(m *testing.M) {
	real := sysKill
	sysKill = func(pid int, sig syscall.Signal) error {
		if pid == -1 || pid == 0 {
			panic("a test reached kill(" + strconv.Itoa(pid) + ")")
		}
		return real(pid, sig)
	}
	os.Exit(m.Run())
}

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
func beating(t *testing.T, every time.Duration) *os.File {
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
	// The deadline is 300 milliseconds away; a timer ten times too slow would take 3 seconds.
	if took > 2*time.Second {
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
			const window = time.Second
			res, _, took := run(t, shell("echo started; sleep 30", 1024, later()), ctl(t), window)
			if name == "closed" || name == "not a beat" {
				// An end of stream or a bad byte is a lost heartbeat at once, with no wait for the window.
				if took >= window {
					t.Fatalf("the kill waited %v, as long as the loss window", took)
				}
			}
			if res.Status != 137 || res.Cause != "heartbeat" {
				t.Fatalf("status %d cause %q, want 137 heartbeat", res.Status, res.Cause)
			}
			// A loss timer ten times too slow would take 10 seconds.
			if took > window+1500*time.Millisecond {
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
	initBefore, allBefore, everyBefore := isInit, killAll, killEvery
	isInit = func() bool { return true }
	killAll = func() {}
	killEvery = func() { called = true }
	t.Cleanup(func() { isInit, killAll, killEvery = initBefore, allBefore, everyBefore })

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
	// The control stream is a pipe that keeps beating, and it is the process's stdin, as in the wrapper. A tool that
	// held it would read the beats in `cat` until its deadline, three seconds away.
	ctl := beating(t, 20*time.Millisecond)
	stdin := os.Stdin
	os.Stdin = ctl
	t.Cleanup(func() { os.Stdin = stdin })
	script := `for fd in 3 4 5 6 7 8 9; do if { true >&$fd; } 2>/dev/null; then echo "open $fd"; fi; done; cat; echo done`
	res, _, _ := run(t, shell(script, 1024, time.Now().Add(3*time.Second)), ctl, 5*time.Second)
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
	marker := filepath.Join(t.TempDir(), "term")
	h := shell("trap 'echo got term; touch "+marker+"; exit 0' TERM; while :; do sleep 0.05; done", 1024, later())
	res := Run(Config{Header: h, Control: beating(t, 20*time.Millisecond), Stderr: io.Discard, Term: term, Window: 5 * time.Second})
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("the tool never saw the SIGTERM")
	}
	// The tool exited 0 after a forwarded SIGTERM; its output is partial, so the run reads as killed.
	if res.Status != 137 || res.Cause != "term" || res.Output != nil {
		t.Fatalf("status %d cause %q output %q, want 137 term and no output", res.Status, res.Cause, res.Output)
	}
}

// escape is a tool that leaves its process group: a child makes a group of its own, then the leader joins it, so
// the group the supervisor made is empty and a kill of that group reaches no process. Both hold stdout.
const escape = `perl -e 'my $c = fork(); if ($c == 0) { setpgrp(0, 0); sleep 8; exit 0 } select(undef, undef, undef, 0.1); setpgrp(0, $c); sleep 8'`

func shortGrace(t *testing.T) {
	t.Helper()
	before := DrainGrace
	DrainGrace = 300 * time.Millisecond
	t.Cleanup(func() { DrainGrace = before })
}

func TestTheKillsReachAToolThatLeavesItsGroup(t *testing.T) {
	shortGrace(t)
	cases := map[string]struct {
		deadline time.Duration
		ctl      func(*testing.T) io.Reader
		cause    string
	}{
		"deadline":  {500 * time.Millisecond, func(t *testing.T) io.Reader { return beating(t, 20*time.Millisecond) }, "deadline"},
		"heartbeat": {time.Minute, silent, "heartbeat"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			res, _, took := run(t, shell(escape, 1024, time.Now().Add(c.deadline)), c.ctl(t), 500*time.Millisecond)
			if res.Status != 137 || res.Cause != c.cause || res.Output != nil {
				t.Fatalf("status %d cause %q output %q, want 137 %s and no output", res.Status, res.Cause, res.Output, c.cause)
			}
			if took > 5*time.Second {
				t.Fatalf("the tool outlived its kill: the run took %v", took)
			}
		})
	}
}

func TestAsProcessOneEveryProcessIsKilledAtTheKillWhileTheToolRuns(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	alive := make(chan bool, 4)
	initBefore, allBefore, everyBefore := isInit, killAll, killEvery
	isInit = func() bool { return true }
	killAll = func() {
		raw, err := os.ReadFile(pidFile)
		pid, perr := strconv.Atoi(strings.TrimSpace(string(raw)))
		alive <- err == nil && perr == nil && syscall.Kill(pid, 0) == nil
	}
	killEvery = func() {}
	t.Cleanup(func() { isInit, killAll, killEvery = initBefore, allBefore, everyBefore })
	h := shell("echo $$ > "+pidFile+"; exec sleep 8", 1024, time.Now().Add(500*time.Millisecond))
	res, _, _ := run(t, h, beating(t, 20*time.Millisecond), 5*time.Second)
	if res.Status != 137 || res.Cause != "deadline" {
		t.Fatalf("status %d cause %q, want 137 deadline", res.Status, res.Cause)
	}
	select {
	case ok := <-alive:
		if !ok {
			t.Fatal("killAll ran only after the tool was gone")
		}
	default:
		t.Fatal("as process 1 the deadline kill never killed every process")
	}
}

func TestOffProcessOneTheKillsReachTheGroupAndTheLeaderAndNeverEveryProcess(t *testing.T) {
	shortGrace(t)
	type call struct{ pid, sig int }
	var mu sync.Mutex
	var calls []call
	killBefore := sysKill
	sysKill = func(pid int, sig syscall.Signal) error {
		mu.Lock()
		calls = append(calls, call{pid, int(sig)})
		mu.Unlock()
		if pid == -1 {
			return syscall.EPERM
		}
		return killBefore(pid, sig)
	}
	t.Cleanup(func() { sysKill = killBefore })
	pidFile := filepath.Join(t.TempDir(), "pid")
	h := shell("echo $$ > "+pidFile+"; exec "+escape, 1024, time.Now().Add(500*time.Millisecond))
	res, _, took := run(t, h, beating(t, 20*time.Millisecond), 5*time.Second)
	if res.Status != 137 || res.Cause != "deadline" || took > 5*time.Second {
		t.Fatalf("status %d cause %q after %v, want 137 deadline within 5 seconds", res.Status, res.Cause, took)
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	leader, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	group, byPid := false, false
	for _, c := range calls {
		switch {
		case c.pid == -1 || c.pid == 0:
			t.Fatalf("a supervisor that is not process 1 signalled pid %d: %v", c.pid, calls)
		case c.pid == -leader && c.sig == int(syscall.SIGKILL):
			group = true
		case c.pid == leader && c.sig == int(syscall.SIGKILL):
			byPid = true
		}
	}
	if !group || !byPid {
		t.Fatalf("want SIGKILL to the group %d and to the leader %d, got %v", -leader, leader, calls)
	}
}

func TestAKillThatDoesNotLandIsSentAgain(t *testing.T) {
	// The first round of SIGKILLs is dropped, as if the tool were out of reach for a moment, so only a resend
	// ends it before its sleep does.
	var mu sync.Mutex
	dropped := 0
	killBefore := sysKill
	sysKill = func(pid int, sig syscall.Signal) error {
		mu.Lock()
		drop := sig == syscall.SIGKILL && dropped < 2
		if drop {
			dropped++
		}
		mu.Unlock()
		if drop {
			return nil
		}
		return killBefore(pid, sig)
	}
	t.Cleanup(func() { sysKill = killBefore })
	h := shell("sleep 5", 1024, time.Now().Add(300*time.Millisecond))
	res, _, took := run(t, h, beating(t, 20*time.Millisecond), 10*time.Second)
	if res.Status != 137 || res.Cause != "deadline" || took > 2*time.Second {
		t.Fatalf("status %d cause %q after %v, want 137 deadline within 2 seconds", res.Status, res.Cause, took)
	}
}

func TestOutputWrittenAfterTheLeaderExitsIsWaitedFor(t *testing.T) {
	res, _, _ := run(t, shell("(sleep 0.3; echo late) & echo early", 1024, later()), beating(t, 20*time.Millisecond), 5*time.Second)
	if res.Status != 0 || res.Cause != "" || string(res.Output) != "early\nlate\n" {
		t.Fatalf("status %d cause %q output %q, want 0 and both lines", res.Status, res.Cause, res.Output)
	}
}

func TestAWithheldMemberNeverExitsZero(t *testing.T) {
	// The tool writes past its cap and exits at once, so its exit can race the cap's kill.
	for i := range 30 {
		res, _, _ := run(t, shell("printf 0123456789A", 10, later()), beating(t, 20*time.Millisecond), 5*time.Second)
		if res.Status != 137 || res.Cause != "oversize" || res.Output != nil {
			t.Fatalf("run %d: status %d cause %q output %q, want 137 oversize and no output", i, res.Status, res.Cause, res.Output)
		}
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
	// Every byte the tool wrote to stderr is counted, the dropped ones too.
	if res.StderrBytes != MaxStderr+5004 {
		t.Fatalf("stderr measured at %d bytes, want %d", res.StderrBytes, MaxStderr+5004)
	}
}

func TestAnEscapedHolderOfStdoutDropsTheMemberAfterTheGrace(t *testing.T) {
	shortGrace(t)
	// perl leaves the tool's process group, so the group kill misses it and it keeps stdout open.
	script := "perl -MPOSIX -e 'POSIX::setsid(); sleep 5' & sleep 0.3; echo hi"
	res, _, took := run(t, shell(script, 1024, later()), beating(t, 20*time.Millisecond), 5*time.Second)
	if res.Status != 137 || res.Cause != "drain" || res.Output != nil {
		t.Fatalf("status %d cause %q output %q, want 137 drain and no output", res.Status, res.Cause, res.Output)
	}
	if took > 3*time.Second {
		t.Fatalf("the drain took %v", took)
	}
}

// The wrapper sends an empty member with what it measured, so the run counts every byte it read from each pipe.
func TestTheRunMeasuresWhatTheToolWroteToStdoutAndStderr(t *testing.T) {
	cases := []struct {
		script         string
		output         string
		stdout, stderr uint64
		status         int32
	}{
		{"printf abc; printf 12345 >&2", "abc", 3, 5, 0},
		{"true", "", 0, 0, 0},
		{"printf warn >&2", "", 0, 4, 0},
		{"exit 4", "", 0, 0, 4},
	}
	for _, c := range cases {
		t.Run(c.script, func(t *testing.T) {
			res, _, _ := run(t, shell(c.script, 1024, later()), beating(t, 20*time.Millisecond), 5*time.Second)
			if res.Status != c.status || res.Cause != "" || string(res.Output) != c.output {
				t.Fatalf("status %d cause %q output %q, want %d and %q", res.Status, res.Cause, res.Output, c.status, c.output)
			}
			if res.StdoutBytes != c.stdout || res.StderrBytes != c.stderr {
				t.Fatalf("measured %d stdout and %d stderr bytes, want %d and %d", res.StdoutBytes, res.StderrBytes, c.stdout, c.stderr)
			}
		})
	}
}
