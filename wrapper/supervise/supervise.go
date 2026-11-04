// Package supervise runs the tool the control header names and holds it to its deadline and its heartbeat.
//
// The tool starts in a process group of its own, with stdin on /dev/null and stdout and stderr on pipes the
// supervisor made for it, so it never holds the wrapper's stdin or stdout; Go opens every other descriptor
// close-on-exec, so the tool inherits no other. The whole group is killed at the deadline, when the heartbeat
// stops for the loss window or the control stream ends, and when stdout passes its member's cap. SIGTERM is
// passed on to the group. Once the tool has exited, the group is killed again, and as process 1 the supervisor
// also kills every other process it can signal and reaps them all, before it returns and the caller writes the
// final frame. Run reads no file.
package supervise

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"syscall"
	"time"

	"knight/wrapper/control"
)

// MaxStderr is the most of the tool's stderr copied on; the rest is read and dropped, so a noisy tool never
// blocks on a full pipe. It is the harness's own stderr cap (container.MAX_STDERR).
const MaxStderr = 1 << 20

// DrainGrace is how long the supervisor waits, after the tool's group is killed, for its pipes to close. A
// process that left the group and holds stdout open past it costs the call its member.
var DrainGrace = 2 * time.Second

// The process 1 duties, as variables so a test can stand in for them; a test never runs the real killEvery.
var (
	isInit    = func() bool { return os.Getpid() == 1 }
	killEvery = killAndReapAll
)

// Exit statuses the supervisor gives when the tool did not run to its own end. They follow the shell's codes.
const (
	statusKilled     = 128 + int32(syscall.SIGKILL)
	statusUnrunnable = 126
	statusMissing    = 127
	statusPipe       = 125
)

// Config is one tool run: the header that names it, the control stream after its header, where the tool's
// stderr goes, the signals to pass on and the heartbeat loss window.
type Config struct {
	Header  control.Header
	Control io.Reader
	Stderr  io.Writer
	Term    <-chan os.Signal
	Window  time.Duration
}

// Result is how the run ended. Status is the tool's exit status, or 128 plus the signal that ended it, or one
// of the shell's codes when it never started. Output is the member body to send, or nil when none is sent.
// Cause is empty when the tool ended on its own and every byte of its output was read within its cap;
// otherwise it is deadline, heartbeat, oversize, missing, unrunnable, pipe or drain.
type Result struct {
	Status int32
	Output []byte
	Cause  string
}

type stdout struct {
	data     []byte
	oversize bool
	drained  bool
}

// Run starts the tool, supervises it to its end and kills what it left behind. The header has exactly one
// member, as control.Read guarantees.
func Run(cfg Config) Result {
	h := cfg.Header
	deadline := time.UnixMilli(h.DeadlineMS)
	if !time.Now().Before(deadline) {
		return Result{Status: statusKilled, Cause: "deadline"}
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		return Result{Status: statusPipe, Cause: "pipe"}
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		outR.Close()
		outW.Close()
		return Result{Status: statusPipe, Cause: "pipe"}
	}
	cmd := &exec.Cmd{
		Path:        h.Path,
		Args:        append([]string{h.Path}, h.Args...),
		Stdout:      outW,
		Stderr:      errW,
		SysProcAttr: &syscall.SysProcAttr{Setpgid: true},
	}
	beats := make(chan struct{}, 1)
	lost := make(chan struct{})
	go func() {
		_ = control.Watch(cfg.Control, func() {
			select {
			case beats <- struct{}{}:
			default:
			}
		})
		close(lost)
	}()
	err = cmd.Start()
	outW.Close()
	errW.Close()
	if err != nil {
		outR.Close()
		errR.Close()
		if errors.Is(err, fs.ErrNotExist) {
			return Result{Status: statusMissing, Cause: "missing"}
		}
		return Result{Status: statusUnrunnable, Cause: "unrunnable"}
	}
	group := -cmd.Process.Pid
	over := make(chan struct{})
	outDone := make(chan stdout, 1)
	errDone := make(chan struct{})
	go readStdout(outR, h.Members[0].Cap, over, outDone)
	go copyStderr(errR, cfg.Stderr, errDone)
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()

	cause := ""
	kill := func(why string) {
		if cause == "" {
			cause = why
		}
		_ = syscall.Kill(group, syscall.SIGKILL)
	}
	loss := time.NewTimer(cfg.Window)
	defer loss.Stop()
	limit := time.NewTimer(time.Until(deadline))
	defer limit.Stop()
	for running := true; running; {
		select {
		case <-exited:
			running = false
		case <-limit.C:
			kill("deadline")
		case <-loss.C:
			kill("heartbeat")
		case <-lost:
			lost = nil
			kill("heartbeat")
		case <-beats:
			loss.Reset(cfg.Window)
		case <-over:
			over = nil
			kill("oversize")
		case <-cfg.Term:
			_ = syscall.Kill(group, syscall.SIGTERM)
		}
	}
	_ = syscall.Kill(group, syscall.SIGKILL)
	if isInit() {
		killEvery()
	}
	status := exitStatus(cmd.ProcessState)

	out, cut := drain(outR, errR, outDone, errDone)
	switch {
	case cause != "":
	case out.oversize:
		cause = "oversize"
	case cut || !out.drained:
		cause = "drain"
	}
	if cause != "" || len(out.data) == 0 {
		return Result{Status: status, Cause: cause}
	}
	return Result{Status: status, Output: out.data}
}

// drain waits up to DrainGrace for both pipes to reach their end. Past it, it closes the read ends, which ends
// both readers, and reports the cut.
func drain(outR, errR *os.File, outDone <-chan stdout, errDone <-chan struct{}) (stdout, bool) {
	grace := time.NewTimer(DrainGrace)
	defer grace.Stop()
	var out stdout
	gotOut, gotErr, cut := false, false, false
	for !gotOut || !gotErr {
		select {
		case out = <-outDone:
			gotOut = true
		case <-errDone:
			gotErr = true
			errDone = nil
		case <-grace.C:
			cut = true
			outR.Close()
			errR.Close()
		}
	}
	outR.Close()
	errR.Close()
	return out, cut
}

// readStdout holds the tool's stdout up to limit bytes. At the first byte past it, it drops what it held,
// closes over and reads the rest to the end, so the pipe stays open until the tool is killed.
func readStdout(r io.Reader, limit uint64, over chan<- struct{}, done chan<- stdout) {
	var out stdout
	buf := make([]byte, 64*1024)
	var total uint64
	for {
		n, err := r.Read(buf)
		if n > 0 && !out.oversize {
			total += uint64(n)
			if total > limit {
				out.oversize = true
				out.data = nil
				close(over)
			} else {
				out.data = append(out.data, buf[:n]...)
			}
		}
		if err != nil {
			out.drained = errors.Is(err, io.EOF)
			done <- out
			return
		}
	}
}

// copyStderr copies the first MaxStderr bytes of r to w and reads the rest to the end.
func copyStderr(r io.Reader, w io.Writer, done chan<- struct{}) {
	_, _ = io.Copy(w, io.LimitReader(r, MaxStderr))
	_, _ = io.Copy(io.Discard, r)
	close(done)
}

func exitStatus(s *os.ProcessState) int32 {
	if ws, ok := s.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int32(ws.Signal())
	}
	return int32(s.ExitCode())
}

// killAndReapAll sends SIGKILL to every process the supervisor can signal and reaps every child until none is
// left. Only process 1 does this: in the container's process namespace, kill(-1) reaches every process but
// the caller, and the orphans the tool left were handed to process 1 to reap.
func killAndReapAll() {
	if os.Getpid() != 1 {
		return
	}
	_ = syscall.Kill(-1, syscall.SIGKILL)
	for {
		var ws syscall.WaitStatus
		_, err := syscall.Wait4(-1, &ws, 0, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return
		}
	}
}
