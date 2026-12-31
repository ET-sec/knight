package runner

// Three mends of Knight's to naabu, copied into its package pkg/runner by the Dockerfile beside this file, whose three edits
// of naabu's own source call them.

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/projectdiscovery/naabu/v2/pkg/fingerprint"
)

// stoppedLine is printed on standard output when a sweep reached -max-runtime. naabu says so in a warning alone, which -silent
// hides, so a sweep that was cut would read as a whole one. Knight's reader knows this one line (parse.NAABU_STOPPED).
const stoppedLine = `{"knight-stopped":"max-runtime"}` + "\n"

// pacedDial opens a connection of the service version engine at the sweep's own rate. naabu's engine opens one for every
// question it asks a port, several at once, and takes no turn for any of them, so a scan would send more than the rate
// Knight gives it. The wait for a turn is not the target's: the engine's time to connect starts anew once the turn has come,
// or a busy sweep would leave ports with no version and no word of why. A question whose answer another one gave while it
// waited longer than that time still opens its connection, in its turn, and closes it: the wait hides the cancel from here.
func (r *Runner) pacedDial(ctx context.Context, network, address string) (net.Conn, error) {
	if err := r.limiter.TakeContext(context.Background()); err != nil {
		return nil, err // the limiter was stopped, and Take would say nothing of it
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return nil, ctx.Err()
	}
	wait := fingerprint.DefaultConnectTimeout
	if t := r.options.ServiceVersionTimeout; t > 0 && t < wait {
		wait = t
	}
	dialCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), wait)
	defer cancel()
	var d net.Dialer
	return d.DialContext(dialCtx, network, address)
}

// eachProbe gives a UDP port the next of the packets nmap's file holds for it, each time the sweep comes to the port. naabu
// gives the commonest one every time, so port 500 would be asked for a remote procedure call three times and never for the
// key exchange that lives there.
type eachProbe struct {
	db    *fingerprint.ProbeDB
	mu    sync.Mutex
	asked map[int]int
}

func (e *eachProbe) UDPProbe(port int) []byte {
	probes := e.db.UDPProbesForPort(port)
	if len(probes) == 0 {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	n := e.asked[port]
	e.asked[port] = n + 1
	return probes[n%len(probes)].Data
}
