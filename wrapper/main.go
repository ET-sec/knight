// Command wrapper is the in-image wrapper. It runs as the first process in the container of a tool whose profile
// declares output: the nmap and naabu images carry it at /usr/local/bin/knight-wrapper, and the harness starts it
// as the entrypoint of a wrapped call and sends the control stream on its stdin (container.control_feed). It makes
// itself undumpable, reads the control header from stdin within the loss window, and with it the input frames of a
// header with inputs, each held to its size and its SHA-256 pin before anything starts; it runs the tool the header
// names under supervision (package supervise), with the verified inputs on the tool's stdin, and writes the tool's stdout to its own stdout as frames (package
// frames): a header that declares the member, the member when the tool's output was read whole and within its
// cap, an empty member frame with the bytes read from stdout and stderr and the exit status when the tool ended on
// its own and wrote nothing to stdout, and a final frame whose status is the wrapper's own exit code. It writes format
// version 4, whose kill frame ends the stream in place of the final frame when the wrapper killed the tool and names
// why (frames.Kills), so the harness tells a kill at the member's cap or the deadline from one the wrapper never sent.
//
// Exit codes: 125 with no frame when the wrapper is not process 1, which it checks before anything else, when it
// cannot prepare itself, or when the control header is refused or never arrives, 125 with a final frame when it cannot make the tool's pipes, and 125
// after whatever part of the stream it wrote when a write to stdout fails; 123 with no frame when an input is
// refused, its frames malformed or its body not the size or the hash the header pins, so the tool never starts; 126 and 127 when the tool cannot run
// or is not there; 137, with the member withheld, when the deadline had passed before the tool could start or the
// tool was killed for any cause (the deadline, a lost heartbeat or control stream, output over its cap, a
// forwarded SIGTERM, or stdout still held after the grace), with a kill frame that names the cause; otherwise the
// tool's exit status, or 128 plus the signal that ended it. It opens no network socket and reads no file.
package main

import (
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"knight/wrapper/control"
	"knight/wrapper/frames"
	"knight/wrapper/supervise"
)

// statusRefused is the exit code for a run that never reached the tool, and the code Docker gives its own
// failures, so the harness classes it with them.
const statusRefused = 125

// statusInputRefused is the exit code for a run whose input the wrapper refused before the tool started
// (wire.INPUT_REFUSED). The harness fails such a call as the tool's and never counts it.
const statusInputRefused = 123

// prepare is supervise.Prepare, a variable so a test off linux can stand in for it.
var prepare = supervise.Prepare

// pid is os.Getpid, a variable so a test outside a container can run the wrapper as process 1. The harness starts
// a wrapped call's container with --init=false, so the wrapper is its process 1; anywhere else the process 1 duties
// of package supervise, which reap and kill what the tool left behind, would not run, and the wrapper refuses.
var pid = os.Getpid

// window is the loss window: how long the wrapper waits for the control header, and for each heartbeat after it.
var window = control.LossWindowMS * time.Millisecond

// forwarded are the signals passed on to the tool's process group, which make the run's cause "term".
var forwarded = []os.Signal{syscall.SIGTERM}

// absorbed are the signals the wrapper takes and drops. Left to the Go runtime, SIGINT and SIGHUP from the tool
// would end the wrapper, and SIGQUIT, SIGABRT, SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV, SIGSYS and, on linux,
// SIGSTKFLT (stackFault) would crash it with exit 2 and a stack dump; either way with no final frame, even as process
// 1. SIGUSR1 and SIGUSR2 are dropped with them. With SIGTERM in forwarded, these are every signal the runtime ends a
// program for when another process sends it with kill or tgkill.
// SIGPIPE is taken for another reason. A write to stdout or stderr, descriptors 1 and 2, that fails with EPIPE because
// the pipe's reader has gone makes the runtime end a program that has not asked for SIGPIPE before the write returns;
// as process 1 the wrapper would exit 2 with a cut stream, which the harness reads as the tool's own exit. Asked for,
// the write returns EPIPE, so a cut stdout reaches the 125 after frames.WriteRun and a lost stderr only drops lines.
// They are caught on a channel that is drained, since an ignored signal would stay ignored in the tool after exec.
// Only a signal another process sent reaches the channel: a fault in the wrapper's own code still crashes it. So does
// SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV, SIGSYS or SIGSTKFLT when the tool queues it with sigqueue, since the
// runtime reads its code, SI_QUEUE, as a fault (LIMITATIONS.md, Known gaps).
var absorbed = append([]os.Signal{syscall.SIGPIPE, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGUSR1,
	syscall.SIGUSR2, syscall.SIGABRT, syscall.SIGILL, syscall.SIGTRAP, syscall.SIGBUS, syscall.SIGFPE, syscall.SIGSEGV,
	syscall.SIGSYS}, stackFault...)

func main() {
	os.Exit(serve())
}

// serve is main without the exit: it sets up the signals, then runs the wrapper on its own streams.
func serve() int {
	term := make(chan os.Signal, 1)
	signal.Notify(term, forwarded...)
	dropped := make(chan os.Signal, 8)
	signal.Notify(dropped, absorbed...)
	go func() {
		for range dropped {
		}
	}()
	return run(os.Stdin, os.Stdout, os.Stderr, term, window)
}

type headerRead struct {
	h      control.Header
	input  []byte
	err    error
	inputs bool
}

// run is the wrapper, with its streams and its loss window passed in so a test can drive it.
func run(in io.Reader, out, errs io.Writer, term <-chan os.Signal, window time.Duration) int {
	if n := pid(); n != 1 {
		fmt.Fprintf(errs, "knight-wrapper: refused: running as process %d, and the wrapper runs only as process 1 of its container\n", n)
		return statusRefused
	}
	if err := prepare(); err != nil {
		fmt.Fprintf(errs, "knight-wrapper: %v\n", err)
		return statusRefused
	}
	got := make(chan headerRead, 1)
	go func() {
		h, err := control.Read(in)
		if err != nil || len(h.Inputs) == 0 {
			got <- headerRead{h: h, err: err}
			return
		}
		bodies, err := control.ReadInputs(in, h.Inputs)
		input := make([]byte, 0)
		for _, body := range bodies {
			input = append(input, body...)
		}
		got <- headerRead{h: h, input: input, err: err, inputs: true}
	}()
	wait := time.NewTimer(window)
	defer wait.Stop()
	var h control.Header
	var input []byte
	select {
	case g := <-got:
		if g.err != nil && g.inputs {
			fmt.Fprintf(errs, "knight-wrapper: input refused: %v\n", g.err)
			return statusInputRefused
		}
		if g.err != nil {
			fmt.Fprintf(errs, "knight-wrapper: control header refused: %v\n", g.err)
			return statusRefused
		}
		h, input = g.h, g.input
	case <-wait.C:
		fmt.Fprintf(errs, "knight-wrapper: no control header within %v\n", window)
		return statusRefused
	}
	res := supervise.Run(supervise.Config{Header: h, Control: in, Stderr: errs, Term: term, Window: window, Input: input})
	if res.Cause != "" {
		fmt.Fprintf(errs, "knight-wrapper: the tool's output is not sent: %s\n", res.Cause)
	}
	member := h.Members[0]
	var bodies []frames.Body
	switch {
	case res.Output != nil:
		bodies = []frames.Body{{Name: member.Name, Data: res.Output}}
	case res.Cause == "":
		// The tool ended on its own and wrote nothing: the member goes as an empty frame with what was measured, and
		// the reader, which holds the profile's may-be-empty marks, decides.
		measured := frames.Measured{Stdout: res.StdoutBytes, Exit: res.Status, Stderr: res.StderrBytes}
		bodies = []frames.Body{{Name: member.Name, Empty: &measured}}
	}
	declared := []frames.Declared{{Name: member.Name, Cap: member.Cap}}
	// A cause the wrapper killed for is named in a kill frame; a pipe it could not make (125) ends in a final frame.
	kill := ""
	for _, k := range frames.Kills {
		if k == res.Cause {
			kill = k
		}
	}
	if err := frames.WriteRun(out, declared, bodies, res.Status, kill); err != nil {
		// A stream cut partway, by a failed or short write to stdout, EPIPE included since SIGPIPE is in absorbed, is the
		// wrapper's failure: the run exits 125, so the harness classes it as Docker's and never as a tool whose output
		// broke its manifest.
		fmt.Fprintf(errs, "knight-wrapper: frames not written: %v\n", err)
		return statusRefused
	}
	return int(res.Status)
}
