// Command wrapper is the in-image wrapper: the first process in the container of a tool whose profile declares
// output. It makes itself undumpable, reads the control header from stdin within the loss window, runs the
// tool the header names under supervision (package supervise), and writes the tool's stdout to its own stdout
// as frames (package frames): a header that declares the member, the member when the tool's output was read
// whole and within its cap, and a final frame whose status is the wrapper's own exit code.
//
// Exit codes: 125 when the wrapper cannot prepare itself or the control header is refused or never arrives,
// with no frame written; 126 and 127 when the tool cannot run or is not there; otherwise the tool's exit
// status, or 128 plus the signal that ended it. It opens no network socket and reads no file.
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

// prepare is supervise.Prepare, a variable so a test off linux can stand in for it.
var prepare = supervise.Prepare

func main() {
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM)
	os.Exit(run(os.Stdin, os.Stdout, os.Stderr, term, control.LossWindowMS*time.Millisecond))
}

type headerRead struct {
	h   control.Header
	err error
}

// run is the wrapper, with its streams and its loss window passed in so a test can drive it.
func run(in io.Reader, out, errs io.Writer, term <-chan os.Signal, window time.Duration) int {
	if err := prepare(); err != nil {
		fmt.Fprintf(errs, "knight-wrapper: %v\n", err)
		return statusRefused
	}
	got := make(chan headerRead, 1)
	go func() {
		h, err := control.Read(in)
		got <- headerRead{h, err}
	}()
	wait := time.NewTimer(window)
	defer wait.Stop()
	var h control.Header
	select {
	case g := <-got:
		if g.err != nil {
			fmt.Fprintf(errs, "knight-wrapper: control header refused: %v\n", g.err)
			return statusRefused
		}
		h = g.h
	case <-wait.C:
		fmt.Fprintf(errs, "knight-wrapper: no control header within %v\n", window)
		return statusRefused
	}
	res := supervise.Run(supervise.Config{Header: h, Control: in, Stderr: errs, Term: term, Window: window})
	if res.Cause != "" {
		fmt.Fprintf(errs, "knight-wrapper: the tool's output is not sent: %s\n", res.Cause)
	}
	member := h.Members[0]
	var bodies []frames.Body
	if res.Output != nil {
		bodies = []frames.Body{{Name: member.Name, Data: res.Output}}
	}
	declared := []frames.Declared{{Name: member.Name, Cap: member.Cap}}
	if err := frames.WriteDeclared(out, declared, bodies, res.Status); err != nil {
		fmt.Fprintf(errs, "knight-wrapper: frames not written: %v\n", err)
	}
	return int(res.Status)
}
