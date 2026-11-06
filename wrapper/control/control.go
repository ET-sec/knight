// Package control reads the control stream the harness sends on the wrapper's stdin: one header, the input frames
// of a header with inputs, then heartbeats.
//
// The vectors under tests/fixtures/wrapper/ are the format's one source; src/knight/wire.py writes it. Every
// integer is unsigned, fixed width and big endian. Layout, field by field, in the order the reader checks it:
//
//   - 4 bytes  magic "KNC1", or MagicInputs "KNC2" for a header with an input section ("header" when it is neither).
//   - 8 bytes  the deadline: Unix time in milliseconds after which the tool is killed, 1 to MaxDeadlineMS ("deadline").
//   - 2 bytes  the tool's path length, 1 to MaxPath, then the path: absolute, with no NUL byte ("path").
//   - 2 bytes  the argument count, at most MaxArgs; then each argument as a 4 byte length of at most MaxArg and its
//     bytes, with no NUL byte ("args"). The arguments follow the path; the path is the tool's argv[0].
//   - only under MagicInputs, the input section: a 1 byte input count, 1 to MaxInputs; then each input as a 1 byte
//     name length and the name, by the frame format's name rule and never twice, an 8 byte size from 1 to MaxInput,
//     with the sizes together at most MaxInput, and the 32 byte SHA-256 the harness pins for it ("inputs").
//   - 1 byte   the member count, which is Members: the one member, fed by the tool's stdout ("members").
//   - then each member: a 1 byte name length and the name, by the frame format's name rule ("name"), and an
//     8 byte cap from 1 to MaxCap ("cap").
//
// A stream that ends inside the header is "truncated". A header with inputs is followed by one frame stream
// (package frames) that carries each input as a member under a cap of its size; ReadInputs reads exactly the
// bytes such a stream takes, refuses it as the frame reader does ("input"), and refuses an input whose body is
// not its size or does not hash to its pin ("pin"). After that every byte is a heartbeat, Heartbeat; any other
// byte is "heartbeat". The harness sends one every HeartbeatIntervalMS, and the wrapper kills the tool when none
// has come for LossWindowMS or the stream ends. Each length is checked against its cap before anything of that
// length is read or allocated, and the reader never reads past the header's last byte, nor ReadInputs past the
// input frames' last byte.
//
// This package is standard library only and reads no file.
package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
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
	MagicInputs         = "KNC2"
	MaxInputs           = 64       // the most members a frame stream declares (frames.MaxMembers)
	MaxInput            = 67108864 // 64 mebibytes, the most input one call sends, all its inputs together
)

// Reasons are the reason codes a refusal carries, in the order of the fields they check.
var Reasons = []string{
	"header",
	"truncated",
	"deadline",
	"path",
	"args",
	"inputs",
	"members",
	"name",
	"cap",
	"input",
	"pin",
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

// Input is one input member the harness sends after the header: its name, its exact size and the SHA-256 the
// harness checked it against, as lower case hex.
type Input struct {
	Name   string `json:"name"`
	Size   uint64 `json:"size"`
	SHA256 string `json:"sha256"`
}

// Header is what the harness tells the wrapper before the tool starts. Inputs is nil for a "KNC1" header.
type Header struct {
	DeadlineMS int64    `json:"deadline_ms"`
	Path       string   `json:"path"`
	Args       []string `json:"args"`
	Inputs     []Input  `json:"inputs,omitempty"`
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
	if string(magic[:]) != Magic && string(magic[:]) != MagicInputs {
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
	if string(magic[:]) == MagicInputs {
		if h.Inputs, err = readInputs(r); err != nil {
			return h, err
		}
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

func readInputs(r io.Reader) ([]Input, error) {
	count, err := readU8(r)
	if err != nil {
		return nil, err
	}
	if count < 1 || count > MaxInputs {
		return nil, fail("inputs", "input count %d is outside 1..%d", count, MaxInputs)
	}
	inputs := make([]Input, 0, count)
	var total uint64
	for range count {
		length, err := readU8(r)
		if err != nil {
			return nil, err
		}
		if length < 1 || length > frames.MaxName {
			return nil, fail("inputs", "input name length %d is outside 1..%d", length, frames.MaxName)
		}
		raw := make([]byte, length)
		if err := exact(r, raw); err != nil {
			return nil, err
		}
		name, err := frames.CheckName(raw)
		if err != nil {
			var fe *frames.Error
			if errors.As(err, &fe) {
				return nil, fail("inputs", "%s", fe.Message)
			}
			return nil, err
		}
		for _, in := range inputs {
			if in.Name == name {
				return nil, fail("inputs", "input %s is named twice", name)
			}
		}
		size, err := readU64(r)
		if err != nil {
			return nil, err
		}
		if size < 1 || size > MaxInput {
			return nil, fail("inputs", "input %s is %d bytes, outside 1..%d", name, size, MaxInput)
		}
		total += size
		if total > MaxInput {
			return nil, fail("inputs", "the inputs come to %d bytes, over %d", total, MaxInput)
		}
		var pin [sha256.Size]byte
		if err := exact(r, pin[:]); err != nil {
			return nil, err
		}
		inputs = append(inputs, Input{Name: name, Size: size, SHA256: hex.EncodeToString(pin[:])})
	}
	return inputs, nil
}

// inputStream is the length of the frame stream that carries every input at its size: the header frame, one
// member frame each and the final frame, as package frames writes them.
func inputStream(inputs []Input) int64 {
	total := int64(len(frames.Magic) + 2 + 1 + 4 + 2)
	for _, in := range inputs {
		name := int64(len(in.Name))
		total += (1 + name + 8) + (1 + 1 + name + 8 + int64(in.Size) + sha256.Size)
	}
	return total
}

// ReadInputs reads the input frames that follow a header with inputs and hands back each input's body, in the
// header's order, once every one is its size and hashes to its pin. It reads at most the bytes a stream of those
// inputs at their sizes takes, so it never reads a heartbeat. A refusal of the frame reader is "input", with the
// reader's own reason and message, and so is a final frame whose status is not 0; a body that is not its size or
// does not hash to its pin is "pin". An error from r is returned as it is.
func ReadInputs(r io.Reader, inputs []Input) ([][]byte, error) {
	manifest := make(map[string]uint64, len(inputs))
	for _, in := range inputs {
		manifest[in.Name] = in.Size
	}
	got := make(map[string][]byte, len(inputs))
	end, err := frames.Read(io.LimitReader(r, inputStream(inputs)), manifest, func(m frames.Member) error {
		got[m.Name] = m.Data
		return nil
	})
	if err != nil {
		var fe *frames.Error
		if errors.As(err, &fe) {
			return nil, fail("input", "%s", fe.Error())
		}
		return nil, err
	}
	if end.Status != 0 {
		return nil, fail("input", "the input frames end with status %d, not 0", end.Status)
	}
	bodies := make([][]byte, 0, len(inputs))
	for _, in := range inputs {
		body := got[in.Name]
		if uint64(len(body)) != in.Size {
			return nil, fail("pin", "input %s is %d bytes, the header pins %d", in.Name, len(body), in.Size)
		}
		sum := sha256.Sum256(body)
		if hex.EncodeToString(sum[:]) != in.SHA256 {
			return nil, fail("pin", "input %s does not hash to the SHA-256 the header pins", in.Name)
		}
		bodies = append(bodies, body)
	}
	return bodies, nil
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
