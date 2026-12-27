// Package supervise runs the tool the control header names and holds it to its deadline and its heartbeat.
//
// The tool starts in a process group of its own, with stdout and stderr on pipes the supervisor made for it, and
// stdin on /dev/null, or on a pipe of its own that carries the verified input bodies when the header has inputs,
// so it never holds the wrapper's stdin or stdout; Go opens every other descriptor close-on-exec, so the tool
// inherits no other. The input pipe's write end is closed once every body is written, and again once the tool's
// first process has exited, so a tool that reads none of its input never holds the supervisor. The tool is killed at the deadline, when the heartbeat stops
// for the loss window or the control stream ends, and when stdout passes its member's cap. A kill sends
// SIGKILL to the group and to the tool's first process by its process id (pid), and sends both again every
// Resend until that process has exited, so a tool that leaves its group still loses its first process. As
// process 1 a kill also sends SIGKILL to every process it can signal, at once, so nothing that left the group
// survives either. SIGTERM is passed on to the group. Once the tool has exited, the supervisor waits up to
// DrainGrace for stdout to reach its end, then kills the group again, and as process 1 kills and reaps every
// other process, before it returns and the caller writes the final frame. kill(-1) is sent only when
// os.Getpid() is 1, never on a flag or a setting. Run reads no file.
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

// Resend is how often a kill is sent again to the tool's group and its first process until that process exits.
const Resend = 50 * time.Millisecond

// DrainGrace is how long the supervisor waits, after the tool's first process exits, for stdout to reach its
// end, and then for stderr. A process that holds stdout open past it costs the call its member.
var DrainGrace = 2 * time.Second

// The process 1 duties and the kill call, as variables so a test can stand in for them; a test never runs
// the real killAll or killEvery as process 1. Each real one checks os.Getpid() itself before it sends kill(-1).
var (
	isInit    = func() bool { return os.Getpid() == 1 }
	killAll   = signalEvery
	killEvery = killAndReapAll
	sysKill   = syscall.Kill
)

// Exit statuses the supervisor gives when the tool did not run to its own end. 126 and 127 follow the shell's
// codes, 137 is 128 plus SIGKILL, and 125 is the wrapper's own failure, the code Docker gives its own.
const (
	statusKilled     = 128 + int32(syscall.SIGKILL)
	statusUnrunnable = 126
	statusMissing    = 127
	statusPipe       = 125
)

// Config is one tool run: the header that names it, the control stream after its header and its input frames,
// where the tool's stderr goes, the signals to pass on and the heartbeat loss window. Input is what the tool reads
// on its stdin, the input bodies control.ReadInputs verified, in the header's order; nil leaves stdin on /dev/null.
type Config struct {
	Header  control.Header
	Control io.Reader
	Stderr  io.Writer
	Term    <-chan os.Signal
	Window  time.Duration
	Input   []byte
}

// Result is how the run ended. Cause is empty when the tool ended on its own, unsignalled by the supervisor,
// and every byte of its output was read within its cap; then Status is the tool's exit status, or 128 plus
// the signal that ended it, and Output is its stdout, or nil when it wrote nothing. Otherwise Cause is
// deadline, heartbeat, oversize, term or drain, Status is 137 and Output is nil; or Cause is missing,
// unrunnable or pipe and Status is 127, 126 or 125, when the tool never started. StdoutBytes and StderrBytes are
// the bytes read from the tool's stdout and stderr, those past a cap included, so the wrapper sends an empty member
// with what it measured.
type Result struct {
	Status      int32
	Output      []byte
	Cause       string
	StdoutBytes uint64
	StderrBytes uint64
}

type stdout struct {
	data     []byte
	read     uint64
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
	var inR, inW *os.File
	if cfg.Input != nil {
		if inR, inW, err = os.Pipe(); err != nil {
			outR.Close()
			outW.Close()
			errR.Close()
			errW.Close()
			return Result{Status: statusPipe, Cause: "pipe"}
		}
	}
	cmd := &exec.Cmd{
		Path:        h.Path,
		Args:        append([]string{h.Path}, h.Args...),
		Stdout:      outW,
		Stderr:      errW,
		SysProcAttr: &syscall.SysProcAttr{Setpgid: true},
	}
	if inR != nil {
		cmd.Stdin = inR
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
	if inR != nil {
		inR.Close()
	}
	if err != nil {
		outR.Close()
		errR.Close()
		if inW != nil {
			inW.Close()
		}
		if errors.Is(err, fs.ErrNotExist) {
			return Result{Status: statusMissing, Cause: "missing"}
		}
		return Result{Status: statusUnrunnable, Cause: "unrunnable"}
	}
	leader := cmd.Process.Pid
	if inW != nil {
		go func() {
			_, _ = inW.Write(cfg.Input)
			inW.Close()
		}()
	}
	over := make(chan struct{})
	outDone := make(chan stdout, 1)
	errDone := make(chan uint64, 1)
	go readStdout(outR, h.Members[0].Cap, over, outDone)
	go copyStderr(errR, cfg.Stderr, errDone)
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()

	cause := ""
	hit := func() {
		if isInit() {
			killAll()
		}
		_ = sysKill(-leader, syscall.SIGKILL)
		_ = sysKill(leader, syscall.SIGKILL)
	}
	// again is nil, so it never fires, until the first kill starts the resend ticker.
	var again <-chan time.Time
	resend := time.NewTicker(Resend)
	resend.Stop()
	defer resend.Stop()
	kill := func(why string) {
		if cause == "" {
			cause = why
		}
		hit()
		if again == nil {
			resend.Reset(Resend)
			again = resend.C
		}
	}
	loss := time.NewTimer(cfg.Window)
	defer loss.Stop()
	limit := time.NewTimer(time.Until(deadline))
	defer limit.Stop()
	for running := true; running; {
		select {
		case <-exited:
			running = false
		case <-again:
			hit()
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
			if cause == "" {
				cause = "term"
			}
			_ = sysKill(-leader, syscall.SIGTERM)
		}
	}
	status := exitStatus(cmd.ProcessState)
	if inW != nil {
		// A tool that left its input unread holds the writer on a full pipe; closing it here ends that write.
		inW.Close()
	}

	// Output a process still writes after the first one exited belongs to the member, so stdout gets its grace
	// before the cleanup kill; a holder past the grace costs the member.
	until := time.Now().Add(DrainGrace)
	var out stdout
	gotOut := false
	grace := time.NewTimer(DrainGrace)
	select {
	case out = <-outDone:
		gotOut = true
	case <-grace.C:
		if cause == "" {
			cause = "drain"
		}
	}
	grace.Stop()
	_ = sysKill(-leader, syscall.SIGKILL)
	if isInit() {
		killEvery()
	}
	if !gotOut {
		outR.Close()
		out = <-outDone
	}
	var errBytes uint64
	select {
	case errBytes = <-errDone:
	case <-time.After(time.Until(until)):
		errR.Close()
		errBytes = <-errDone
	}
	outR.Close()
	errR.Close()

	switch {
	case cause != "":
	case out.oversize:
		cause = "oversize"
	case !out.drained:
		cause = "drain"
	}
	res := Result{Status: status, StdoutBytes: out.read, StderrBytes: errBytes}
	switch {
	case cause != "":
		res.Status, res.Cause = statusKilled, cause
	case len(out.data) > 0:
		res.Output = out.data
	}
	return res
}

// readStdout holds the tool's stdout up to limit bytes. At the first byte past it, it drops what it held,
// closes over and reads the rest to the end, so the pipe stays open until the tool is killed.
func readStdout(r io.Reader, limit uint64, over chan<- struct{}, done chan<- stdout) {
	var out stdout
	buf := make([]byte, 64*1024)
	var total uint64
	for {
		n, err := r.Read(buf)
		out.read += uint64(n)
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

// copyStderr copies the first MaxStderr bytes of r to w, reads the rest to the end, and sends the count of every
// byte it read from r.
func copyStderr(r io.Reader, w io.Writer, done chan<- uint64) {
	c := &counted{r: r}
	_, _ = io.Copy(w, io.LimitReader(c, MaxStderr))
	_, _ = io.Copy(io.Discard, c)
	done <- c.n
}

// counted is a reader that counts the bytes it hands back.
type counted struct {
	r io.Reader
	n uint64
}

func (c *counted) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += uint64(n)
	return n, err
}

func exitStatus(s *os.ProcessState) int32 {
	if ws, ok := s.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int32(ws.Signal())
	}
	return int32(s.ExitCode())
}

// signalEvery sends SIGKILL to every process the supervisor can signal, and only when it is process 1: in the
// container's process namespace kill(-1) then reaches every process but the caller, the tool's escapes included.
func signalEvery() {
	if os.Getpid() != 1 {
		return
	}
	_ = sysKill(-1, syscall.SIGKILL)
}

// killAndReapAll sends SIGKILL to every process the supervisor can signal and reaps every child until none is
// left. Only process 1 does this: in the container's process namespace, kill(-1) reaches every process but
// the caller, and the orphans the tool left were handed to process 1 to reap.
func killAndReapAll() {
	if os.Getpid() != 1 {
		return
	}
	_ = sysKill(-1, syscall.SIGKILL)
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
