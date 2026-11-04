// Package control reads the control stream the harness is to send on the wrapper's stdin: one header, then
// heartbeats.
//
// The vectors under tests/fixtures/wrapper/ are the format's one source; src/knight/wire.py writes it. Every
// integer is unsigned, fixed width and big endian. Layout, field by field, in the order the reader checks it:
//
//   - 4 bytes  magic "KNC1" ("header" when it differs).
//   - 8 bytes  the deadline: Unix time in milliseconds after which the tool is killed, 1 to MaxDeadlineMS ("deadline").
//   - 2 bytes  the tool's path length, 1 to MaxPath, then the path: absolute, with no NUL byte ("path").
//   - 2 bytes  the argument count, at most MaxArgs; then each argument as a 4 byte length of at most MaxArg and its
//     bytes, with no NUL byte ("args"). The arguments follow the path; the path is the tool's argv[0].
//   - 1 byte   the member count, which is Members: the one member, fed by the tool's stdout ("members").
//   - then each member: a 1 byte name length and the name, by the frame format's name rule ("name"), and an
//     8 byte cap from 1 to MaxCap ("cap").
//
// A stream that ends inside the header is "truncated". After the header every byte is a heartbeat, Heartbeat;
// any other byte is "heartbeat". The harness is to send one every HeartbeatIntervalMS (it sends no control stream
// yet), and the wrapper kills the tool when none has come for LossWindowMS or the stream ends. Each length is checked against its cap before anything
// of that length is read or allocated, and the reader never reads past the header's last byte.
//
// This package is standard library only and reads no file.
package control

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"knight/wrapper/frames"
)

// The format's constants. src/knight/wire.py names the same ones, and tests/test_wire.py compares them.
const (
	Magic               = "KNC1"
	Heartbeat           = 1
	HeartbeatIntervalMS = 1000
	LossWindowMS        = 10000
	MaxDeadlineMS       = 9223372036854775807
	MaxPath             = 4096
	MaxArgs             = 1024
	MaxArg              = 65536
	Members             = 1
	MaxCap              = 67108864 // 64 mebibytes, the harness's output cap for a call (container.MAX_OUTPUT)
)

// Reasons are the reason codes a refusal carries, in the order of the fields they check.
var Reasons = []string{
	"header",
	"truncated",
	"deadline",
	"path",
	"args",
	"members",
	"name",
	"cap",
	"heartbeat",
}

// Error is a control stream that broke the format. Reason is one code from Reasons.
type Error struct {
	Reason  string
	Message string
}

func (e *Error) Error() string { return e.Reason + ": " + e.Message }

func fail(reason, format string, args ...any) error {
	return &Error{Reason: reason, Message: fmt.Sprintf(format, args...)}
}

// Member is one declared output member: its name and the most bytes the wrapper holds for it.
type Member struct {
	Name string `json:"name"`
	Cap  uint64 `json:"cap"`
}

// Header is what the harness tells the wrapper before the tool starts.
type Header struct {
	DeadlineMS int64    `json:"deadline_ms"`
	Path       string   `json:"path"`
	Args       []string `json:"args"`
	Members    []Member `json:"members"`
}

// exact fills buf from r. An end of stream before buf is full is "truncated"; any other read error is returned
// as it is, since the stream itself failed before the format could be checked.
func exact(r io.Reader, buf []byte) error {
	n, err := io.ReadFull(r, buf)
	if err == nil {
		return nil
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fail("truncated", "wanted %d bytes, got %d", len(buf), n)
	}
	return err
}

func readU8(r io.Reader) (uint8, error) {
	var b [1]byte
	err := exact(r, b[:])
	return b[0], err
}

func readU16(r io.Reader) (uint16, error) {
	var b [2]byte
	err := exact(r, b[:])
	return binary.BigEndian.Uint16(b[:]), err
}

func readU32(r io.Reader) (uint32, error) {
	var b [4]byte
	err := exact(r, b[:])
	return binary.BigEndian.Uint32(b[:]), err
}

func readU64(r io.Reader) (uint64, error) {
	var b [8]byte
	err := exact(r, b[:])
	return binary.BigEndian.Uint64(b[:]), err
}

// Read reads one control header from r and stops at its last byte, so the heartbeats stay in r. A format error
// is an *Error; an error from r is returned as it is.
func Read(r io.Reader) (Header, error) {
	var h Header
	var magic [4]byte
	if err := exact(r, magic[:]); err != nil {
		return h, err
	}
	if string(magic[:]) != Magic {
		return h, fail("header", "bad magic %q", magic[:])
	}
	deadline, err := readU64(r)
	if err != nil {
		return h, err
	}
	if deadline < 1 || deadline > MaxDeadlineMS {
		return h, fail("deadline", "deadline %d is outside 1..%d", deadline, uint64(MaxDeadlineMS))
	}
	h.DeadlineMS = int64(deadline)
	if h.Path, err = readPath(r); err != nil {
		return h, err
	}
	if h.Args, err = readArgs(r); err != nil {
		return h, err
	}
	count, err := readU8(r)
	if err != nil {
		return h, err
	}
	if count != Members {
		return h, fail("members", "member count %d, the wrapper feeds exactly %d", count, Members)
	}
	for range count {
		m, err := readMember(r)
		if err != nil {
			return h, err
		}
		h.Members = append(h.Members, m)
	}
	return h, nil
}

func readPath(r io.Reader) (string, error) {
	length, err := readU16(r)
	if err != nil {
		return "", err
	}
	if length < 1 || length > MaxPath {
		return "", fail("path", "path length %d is outside 1..%d", length, MaxPath)
	}
	raw := make([]byte, length)
	if err := exact(r, raw); err != nil {
		return "", err
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return "", fail("path", "the path holds a NUL byte")
	}
	if raw[0] != '/' {
		return "", fail("path", "the path %q is not absolute", raw)
	}
	return string(raw), nil
}

func readArgs(r io.Reader) ([]string, error) {
	count, err := readU16(r)
	if err != nil {
		return nil, err
	}
	if count > MaxArgs {
		return nil, fail("args", "argument count %d is over %d", count, MaxArgs)
	}
	args := make([]string, 0, count)
	for i := range int(count) {
		length, err := readU32(r)
		if err != nil {
			return nil, err
		}
		if length > MaxArg {
			return nil, fail("args", "argument %d is %d bytes, over %d", i, length, MaxArg)
		}
		raw := make([]byte, length)
		if err := exact(r, raw); err != nil {
			return nil, err
		}
		if bytes.IndexByte(raw, 0) >= 0 {
			return nil, fail("args", "argument %d holds a NUL byte", i)
		}
		args = append(args, string(raw))
	}
	return args, nil
}

func readMember(r io.Reader) (Member, error) {
	length, err := readU8(r)
	if err != nil {
		return Member{}, err
	}
	if length < 1 || length > frames.MaxName {
		return Member{}, fail("name", "name length %d is outside 1..%d", length, frames.MaxName)
	}
	raw := make([]byte, length)
	if err := exact(r, raw); err != nil {
		return Member{}, err
	}
	name, err := frames.CheckName(raw)
	if err != nil {
		var fe *frames.Error
		if errors.As(err, &fe) {
			return Member{}, fail("name", "%s", fe.Message)
		}
		return Member{}, err
	}
	limit, err := readU64(r)
	if err != nil {
		return Member{}, err
	}
	if limit < 1 || limit > MaxCap {
		return Member{}, fail("cap", "cap %d is outside 1..%d", limit, MaxCap)
	}
	return Member{Name: name, Cap: limit}, nil
}

// Watch reads heartbeats from r, the control stream after its header, and calls beat once for each. It returns
// nil when the stream ends, an *Error with reason "heartbeat" at the first byte that is not a heartbeat, and an
// error from r as it is. The caller treats every return as the heartbeat lost.
func Watch(r io.Reader, beat func()) error {
	var buf [64]byte
	for {
		n, err := r.Read(buf[:])
		for _, b := range buf[:n] {
			if b != Heartbeat {
				return fail("heartbeat", "byte 0x%02x is not a heartbeat", b)
			}
			beat()
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
