// Package frames reads and writes the frame format that src/knight/frames.py defines.
//
// The golden vectors under tests/fixtures/frames/ are the format's one source, and the Python module's
// docstring fixes the layout and the order of checks. This package follows both: every integer is fixed
// width and big endian, the exit status is signed, and when a stream breaks more than one rule the first
// check in the Python reader's order gives the reason. Every length is checked against its cap before
// anything of that length is allocated, a body is read a chunk of at most Chunk bytes at a time, and a byte
// after the final frame is refused. SHA-256 is the Secure Hash Algorithm 256.
//
// Version 2 (Magic) is version 1 (MagicV1) plus the empty member frame, which carries what the wrapper measured of a
// tool that wrote nothing to stdout. Version 4 (MagicV4) is version 2 plus the kill frame, which ends the stream of a
// run the wrapper killed in place of the final frame and names why, one of Kills. There is no version 3: "KNF3" is
// the magic the bad_magic.bin vector holds as one the reader refuses. Write and WriteDeclared send version 2, WriteRun,
// which the wrapper uses, sends version 4, and the reader takes all three versions, as the Python reader does.
// ReadAllowing accepts an empty member frame only for a member the caller marks may-be-empty, and only when no stdout
// byte was read and the tool exited 0.
//
// This package is standard library only and reads no file.
package frames

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// The format's constants, as src/knight/frames.py names them.
const (
	Magic      = "KNF2"
	MagicV1    = "KNF1"
	MagicV4    = "KNF4"
	TypeMember = 0x01
	TypeFinal  = 0x02
	TypeEmpty  = 0x03
	TypeKill   = 0x04
	MaxMembers = 64
	MaxName    = 64
	Chunk      = 64 * 1024
)

// Reasons are the reason codes a refusal carries, the same list as frames.REASONS.
var Reasons = []string{
	"header",
	"name",
	"undeclared",
	"duplicate",
	"extra",
	"oversize",
	"empty",
	"hash",
	"truncated",
	"count",
	"trailing",
}

// Kills are why the wrapper killed a tool, as a kill frame's byte names them, the same list as frames.KILLS: the
// byte is the index here plus one.
var Kills = []string{"oversize", "deadline", "heartbeat", "term", "drain"}

// Error is a frame stream that broke the format. Reason is one code from Reasons.
type Error struct {
	Reason  string
	Message string
}

func (e *Error) Error() string { return e.Reason + ": " + e.Message }

func fail(reason, format string, args ...any) error {
	return &Error{Reason: reason, Message: fmt.Sprintf(format, args...)}
}

// Member is a verified member: its name, its body and the body's SHA-256 as lower case hex. Empty is "" for a
// member frame, and for an accepted empty member frame "clean", or "spoke" when the tool wrote to stderr.
type Member struct {
	Name   string
	Data   []byte
	SHA256 string
	Empty  string
}

// End is the final frame, or the kill frame: the writer's exit status, its own member count and, for a kill frame,
// the kill it names from Kills ("" for a final frame).
type End struct {
	Status int32
	Count  uint16
	Kill   string
}

// Body is one member to write: its name and its bytes, or, with Empty set and no bytes, an empty member frame.
type Body struct {
	Name  string
	Data  []byte
	Empty *Measured
}

// Measured is what the wrapper measured of a tool that sent a member no bytes: the bytes it read from the tool's
// stdout, the tool's exit status and the bytes it read from the tool's stderr.
type Measured struct {
	Stdout uint64
	Exit   int32
	Stderr uint64
}

// exact fills buf from r. An end of stream before buf is full is an Error with reason; any other read
// error is returned as it is, since the stream itself failed before the format could be checked.
func exact(r io.Reader, buf []byte, reason string) error {
	n, err := io.ReadFull(r, buf)
	if err == nil {
		return nil
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fail(reason, "wanted %d bytes, got %d", len(buf), n)
	}
	return err
}

// repr quotes American Standard Code for Information Interchange (ASCII) bytes the way Python's repr does, so
// a message reads as the Python reader's.
func repr(prefix string, b []byte) string {
	quote := byte('\'')
	if bytes.IndexByte(b, '\'') >= 0 && bytes.IndexByte(b, '"') < 0 {
		quote = '"'
	}
	var sb strings.Builder
	sb.WriteString(prefix)
	sb.WriteByte(quote)
	for _, c := range b {
		switch {
		case c == quote || c == '\\':
			sb.WriteByte('\\')
			sb.WriteByte(c)
		case c == '\t':
			sb.WriteString(`\t`)
		case c == '\n':
			sb.WriteString(`\n`)
		case c == '\r':
			sb.WriteString(`\r`)
		case c < 0x20 || c >= 0x7f:
			fmt.Fprintf(&sb, `\x%02x`, c)
		default:
			sb.WriteByte(c)
		}
	}
	sb.WriteByte(quote)
	return sb.String()
}

func quoted(name string) string { return repr("", []byte(name)) }

// nameByte reports whether c may follow the first byte of a name: [a-z0-9_.-].
func nameByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'
}

// checkName holds raw to the name rule: ASCII, a first byte from [a-z0-9], then any of [a-z0-9_.-].
func checkName(raw []byte) (string, error) {
	for _, c := range raw {
		if c >= 0x80 {
			return "", fail("name", "a name must be ASCII")
		}
	}
	ok := len(raw) > 0 && raw[0] != '_' && raw[0] != '.' && raw[0] != '-'
	for _, c := range raw {
		ok = ok && nameByte(c)
	}
	if !ok {
		return "", fail("name", "a name must match [a-z0-9][a-z0-9_.-]*, got %s", quoted(string(raw)))
	}
	return string(raw), nil
}

// readHeader reads and checks the header frame and returns the magic and the declared name to cap mapping.
func readHeader(r io.Reader, manifest map[string]uint64) (string, map[string]uint64, error) {
	var magic [4]byte
	if err := exact(r, magic[:], "header"); err != nil {
		return "", nil, err
	}
	if string(magic[:]) != Magic && string(magic[:]) != MagicV1 && string(magic[:]) != MagicV4 {
		return "", nil, fail("header", "bad magic %s", repr("b", magic[:]))
	}
	var two [2]byte
	if err := exact(r, two[:], "header"); err != nil {
		return "", nil, err
	}
	count := int(binary.BigEndian.Uint16(two[:]))
	if count < 1 || count > MaxMembers {
		return "", nil, fail("header", "member count %d is outside 1..%d", count, MaxMembers)
	}
	if count > len(manifest) {
		return "", nil, fail("header", "header declares %d members, the manifest allows %d", count, len(manifest))
	}
	declared := make(map[string]uint64, count)
	for range count {
		var one [1]byte
		if err := exact(r, one[:], "header"); err != nil {
			return "", nil, err
		}
		length := int(one[0])
		if length < 1 || length > MaxName {
			return "", nil, fail("name", "name length %d is outside 1..%d", length, MaxName)
		}
		raw := make([]byte, length)
		if err := exact(r, raw, "header"); err != nil {
			return "", nil, err
		}
		name, err := checkName(raw)
		if err != nil {
			return "", nil, err
		}
		var eight [8]byte
		if err := exact(r, eight[:], "header"); err != nil {
			return "", nil, err
		}
		limit := binary.BigEndian.Uint64(eight[:])
		if _, twice := declared[name]; twice {
			return "", nil, fail("duplicate", "name %s declared twice in the header", quoted(name))
		}
		allowed, listed := manifest[name]
		if !listed {
			return "", nil, fail("undeclared", "name %s is not in the manifest", quoted(name))
		}
		if limit > allowed {
			return "", nil, fail("oversize", "declared cap %d for %s exceeds the manifest cap %d", limit, quoted(name), allowed)
		}
		declared[name] = limit
	}
	return string(magic[:]), declared, nil
}

// Read reads one frame stream from r against manifest, the name to cap mapping the caller allows. It hands
// each member to each only after that member's hash matches, then returns the final frame. Any error means
// the whole stream failed, so a caller collects every member before it acts on any. A format error is an
// *Error; an error from r or from each is returned as it is. Read marks no member may-be-empty, so it refuses
// every empty member frame.
func Read(r io.Reader, manifest map[string]uint64, each func(Member) error) (End, error) {
	return ReadAllowing(r, manifest, nil, each)
}

// ReadAllowing is Read with mayBeEmpty, the members the caller allows to arrive as an empty member frame.
func ReadAllowing(r io.Reader, manifest map[string]uint64, mayBeEmpty map[string]bool, each func(Member) error) (End, error) {
	magic, declared, err := readHeader(r, manifest)
	if err != nil {
		return End{}, err
	}
	seen := make(map[string]bool, len(declared))
	// The exit each accepted empty member frame measured, in arrival order, checked against the final frame's status.
	var exits []emptyExit
	for {
		var head [1]byte
		if _, err := io.ReadFull(r, head[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return End{}, fail("truncated", "stream ended before the final frame")
			}
			return End{}, err
		}
		kind := head[0]
		if kind == TypeFinal {
			return readFinal(r, declared, seen, exits)
		}
		if kind == TypeKill && magic == MagicV4 {
			return readKill(r, len(seen))
		}
		if kind != TypeMember && !(kind == TypeEmpty && (magic == Magic || magic == MagicV4)) {
			return End{}, fail("header", "unknown frame type byte 0x%02x", kind)
		}
		if len(seen) >= len(declared) {
			return End{}, fail("extra", "a member frame beyond the %d the header declared", len(declared))
		}
		member, err := readMember(r, kind, declared, seen, mayBeEmpty, &exits)
		if err != nil {
			return End{}, err
		}
		seen[member.Name] = true
		if err := each(member); err != nil {
			return End{}, err
		}
	}
}

// readMember reads one member frame, or one empty member frame, after its type byte, checking each field before
// the next is read. An accepted empty member frame's exit is appended to exits.
func readMember(r io.Reader, kind byte, declared map[string]uint64, seen map[string]bool, mayBeEmpty map[string]bool, exits *[]emptyExit) (Member, error) {
	var one [1]byte
	if err := exact(r, one[:], "truncated"); err != nil {
		return Member{}, err
	}
	length := int(one[0])
	if length < 1 || length > MaxName {
		return Member{}, fail("name", "member name length %d is outside 1..%d", length, MaxName)
	}
	raw := make([]byte, length)
	if err := exact(r, raw, "truncated"); err != nil {
		return Member{}, err
	}
	name, err := checkName(raw)
	if err != nil {
		return Member{}, err
	}
	limit, ok := declared[name]
	if !ok {
		return Member{}, fail("undeclared", "member %s was not declared in the header", quoted(name))
	}
	if seen[name] {
		return Member{}, fail("duplicate", "member %s was sent twice", quoted(name))
	}
	if kind == TypeEmpty {
		return readEmpty(r, name, mayBeEmpty, exits)
	}
	var eight [8]byte
	if err := exact(r, eight[:], "truncated"); err != nil {
		return Member{}, err
	}
	size := binary.BigEndian.Uint64(eight[:])
	// The cap is checked before any body byte is read or allocated.
	if size > limit {
		return Member{}, fail("oversize", "body of %s is %d bytes, over its cap %d", quoted(name), size, limit)
	}
	if size == 0 {
		return Member{}, fail("empty", "member %s has a zero length body", quoted(name))
	}
	// The body grows as its bytes arrive, so a writer that declares a large body and stops sending holds
	// one chunk of memory and no more.
	digest := sha256.New()
	buf := make([]byte, min(size, Chunk))
	var body []byte
	for remaining := size; remaining > 0; {
		n := min(remaining, Chunk)
		if err := exact(r, buf[:n], "truncated"); err != nil {
			return Member{}, err
		}
		digest.Write(buf[:n])
		body = append(body, buf[:n]...)
		remaining -= n
	}
	var want [sha256.Size]byte
	if err := exact(r, want[:], "truncated"); err != nil {
		return Member{}, err
	}
	sum := digest.Sum(nil)
	if !bytes.Equal(sum, want[:]) {
		return Member{}, fail("hash", "body of %s does not match its SHA-256", quoted(name))
	}
	return Member{Name: name, Data: body, SHA256: hex.EncodeToString(sum)}, nil
}

// readEmpty reads the rest of an empty member frame after its name: the measured stdout bytes, exit and stderr
// bytes, then the checks in the Python reader's order.
func readEmpty(r io.Reader, name string, mayBeEmpty map[string]bool, exits *[]emptyExit) (Member, error) {
	var raw [8 + 4 + 8]byte
	if err := exact(r, raw[:], "truncated"); err != nil {
		return Member{}, err
	}
	stdout := binary.BigEndian.Uint64(raw[:8])
	exit := int32(binary.BigEndian.Uint32(raw[8:12]))
	stderr := binary.BigEndian.Uint64(raw[12:])
	if !mayBeEmpty[name] {
		return Member{}, fail("empty", "member %s may not be empty", quoted(name))
	}
	if stdout != 0 {
		return Member{}, fail("empty", "member %s is empty but %d bytes were read from the tool's stdout", quoted(name), stdout)
	}
	if exit != 0 {
		return Member{}, fail("empty", "member %s is empty but the tool exited %d", quoted(name), exit)
	}
	*exits = append(*exits, emptyExit{name, exit})
	label := "clean"
	if stderr != 0 {
		label = "spoke"
	}
	sum := sha256.Sum256(nil)
	return Member{Name: name, Data: []byte{}, SHA256: hex.EncodeToString(sum[:]), Empty: label}, nil
}

// emptyExit is the exit an accepted empty member frame measured.
type emptyExit struct {
	name string
	exit int32
}

// readFinal reads the final frame after its type byte, then checks the counts, each empty member's exit against the
// final frame's status, and that nothing follows.
func readFinal(r io.Reader, declared map[string]uint64, seen map[string]bool, exits []emptyExit) (End, error) {
	var four [4]byte
	if err := exact(r, four[:], "truncated"); err != nil {
		return End{}, err
	}
	var two [2]byte
	if err := exact(r, two[:], "truncated"); err != nil {
		return End{}, err
	}
	end := End{Status: int32(binary.BigEndian.Uint32(four[:])), Count: binary.BigEndian.Uint16(two[:])}
	if int(end.Count) != len(seen) {
		return End{}, fail("count", "final count %d does not equal the %d members read", end.Count, len(seen))
	}
	var missing []string
	for name := range declared {
		if !seen[name] {
			missing = append(missing, quoted(name))
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return End{}, fail("count", "the header declared [%s], which never arrived", strings.Join(missing, ", "))
	}
	for _, e := range exits {
		if e.exit != end.Status {
			return End{}, fail("empty", "member %s is empty with exit %d but the final frame's status is %d", quoted(e.name), e.exit, end.Status)
		}
	}
	var one [1]byte
	n, err := io.ReadFull(r, one[:])
	if n > 0 {
		return End{}, fail("trailing", "a byte follows the final frame")
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return End{}, err
	}
	return end, nil
}

// Write writes a version 2 stream: the header, one member frame per body in order, or an empty member frame for a
// body with Empty set, and the final frame with status. Each member's cap is its own body length unless caps names
// one. It produces the bytes frames.write produces for the same members, status and caps, and refuses what the
// format cannot carry: more than 65535 members, a name that is not ASCII or one over 255 bytes, a body with both
// bytes and a measure.
func Write(w io.Writer, members []Body, status int32, caps map[string]uint64) error {
	return WriteVersion(w, Magic, members, status, caps)
}

// readKill reads a kill frame after its type byte and checks it in the Python reader's order: its 7 bytes, its kill
// byte, its count against the members read, any member read before it, then that nothing follows. A killed run
// declared members it never sent, so no declared member is missing from it.
func readKill(r io.Reader, read int) (End, error) {
	var raw [4 + 2 + 1]byte
	if err := exact(r, raw[:], "truncated"); err != nil {
		return End{}, err
	}
	code := raw[6]
	if code < 1 || int(code) > len(Kills) {
		return End{}, fail("header", "unknown kill reason byte 0x%02x", code)
	}
	end := End{Status: int32(binary.BigEndian.Uint32(raw[:4])), Count: binary.BigEndian.Uint16(raw[4:6]), Kill: Kills[code-1]}
	if int(end.Count) != read {
		return End{}, fail("count", "kill count %d does not equal the %d members read", end.Count, read)
	}
	if read > 0 {
		return End{}, fail("count", "a killed run sends no member, and %d arrived before the kill frame", read)
	}
	var one [1]byte
	n, err := io.ReadFull(r, one[:])
	if n > 0 {
		return End{}, fail("trailing", "a byte follows the kill frame")
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return End{}, err
	}
	return end, nil
}

// WriteVersion is Write with the version's magic, Magic, MagicV1 or MagicV4. Version 1 has no empty member frame, so
// a body with Empty set is refused in it. It writes no kill frame; WriteRun does.
func WriteVersion(w io.Writer, magic string, members []Body, status int32, caps map[string]uint64) error {
	if magic != Magic && magic != MagicV1 && magic != MagicV4 {
		return fmt.Errorf("frames: magic %q is not version 1, 2 or 4", magic)
	}
	if len(members) > 0xffff {
		return fmt.Errorf("frames: %d members, the count field holds at most 65535", len(members))
	}
	for _, m := range members {
		if len(m.Name) > 0xff {
			return fmt.Errorf("frames: a name of %d bytes, the length field holds at most 255", len(m.Name))
		}
		for i := 0; i < len(m.Name); i++ {
			if m.Name[i] >= 0x80 {
				return errors.New("frames: a name must be ASCII")
			}
		}
		if m.Empty != nil && magic == MagicV1 {
			return errors.New("frames: version 1 has no empty member frame")
		}
		if m.Empty != nil && len(m.Data) > 0 {
			return fmt.Errorf("frames: %s has both bytes and a measure", quoted(m.Name))
		}
	}
	var head bytes.Buffer
	head.WriteString(magic)
	head.Write(binary.BigEndian.AppendUint16(nil, uint16(len(members))))
	for _, m := range members {
		limit, ok := caps[m.Name]
		if !ok {
			limit = uint64(len(m.Data))
		}
		head.WriteByte(byte(len(m.Name)))
		head.WriteString(m.Name)
		head.Write(binary.BigEndian.AppendUint64(nil, limit))
	}
	if _, err := w.Write(head.Bytes()); err != nil {
		return err
	}
	return writeBodies(w, members, status)
}

// CheckName holds raw to the name rule the reader applies: a length from 1 to MaxName, ASCII, a first byte from
// [a-z0-9], then any of [a-z0-9_.-]. A refusal is an *Error with reason "name".
func CheckName(raw []byte) (string, error) {
	if len(raw) < 1 || len(raw) > MaxName {
		return "", fail("name", "name length %d is outside 1..%d", len(raw), MaxName)
	}
	return checkName(raw)
}

// Declared is one header entry: a member's name and the cap the header gives it.
type Declared struct {
	Name string
	Cap  uint64
}

// WriteDeclared writes a version 2 stream: a header that declares every entry of declared in order, one member
// frame per body in order, or an empty member frame for a body with Empty set, and the final frame with status and
// the count of bodies sent. A declared member with no body is never sent, so a reader refuses the stream with
// "count"; the wrapper, which withholds a killed tool's output, writes with WriteRun and names the kill. An empty member frame is written as measured, since
// only the reader holds the profile's may-be-empty marks. It refuses, before it writes a byte, what the reader
// would refuse without its manifest: a declared count outside 1 to MaxMembers, a bad or repeated name, a body that
// was not declared, sent twice, empty with no measure, both bytes and a measure, or over its cap.
func WriteDeclared(w io.Writer, declared []Declared, members []Body, status int32) error {
	return writeDeclared(w, Magic, declared, members, status, "")
}

// WriteRun is WriteDeclared in version 4, the stream the wrapper writes for a run. With kill "" it ends in the final
// frame, as WriteDeclared does. With a kill from Kills, the wrapper killed the tool and withheld its output: every
// entry of declared is in the header, no member is sent, and a kill frame with status, count 0 and the kill ends the
// stream. It refuses a kill it does not know and a kill with any body, before it writes a byte.
func WriteRun(w io.Writer, declared []Declared, members []Body, status int32, kill string) error {
	return writeDeclared(w, MagicV4, declared, members, status, kill)
}

func writeDeclared(w io.Writer, magic string, declared []Declared, members []Body, status int32, kill string) error {
	code := 0
	for i, k := range Kills {
		if k == kill {
			code = i + 1
		}
	}
	if kill != "" && code == 0 {
		return fmt.Errorf("frames: unknown kill %q, not one of %v", kill, Kills)
	}
	if kill != "" && len(members) > 0 {
		return fmt.Errorf("frames: a killed run withholds every member, and %d bodies were given", len(members))
	}
	if len(declared) < 1 || len(declared) > MaxMembers {
		return fmt.Errorf("frames: %d declared members, the reader takes 1 to %d", len(declared), MaxMembers)
	}
	caps := make(map[string]uint64, len(declared))
	var head bytes.Buffer
	head.WriteString(magic)
	head.Write(binary.BigEndian.AppendUint16(nil, uint16(len(declared))))
	for _, d := range declared {
		if _, err := CheckName([]byte(d.Name)); err != nil {
			return err
		}
		if _, twice := caps[d.Name]; twice {
			return fmt.Errorf("frames: %s declared twice", quoted(d.Name))
		}
		caps[d.Name] = d.Cap
		head.WriteByte(byte(len(d.Name)))
		head.WriteString(d.Name)
		head.Write(binary.BigEndian.AppendUint64(nil, d.Cap))
	}
	sent := make(map[string]bool, len(members))
	for _, m := range members {
		limit, ok := caps[m.Name]
		switch {
		case !ok:
			return fmt.Errorf("frames: %s was not declared", quoted(m.Name))
		case sent[m.Name]:
			return fmt.Errorf("frames: %s sent twice", quoted(m.Name))
		case len(m.Data) == 0 && m.Empty == nil:
			return fmt.Errorf("frames: %s has an empty body and no measure", quoted(m.Name))
		case len(m.Data) > 0 && m.Empty != nil:
			return fmt.Errorf("frames: %s has both bytes and a measure", quoted(m.Name))
		case uint64(len(m.Data)) > limit:
			return fmt.Errorf("frames: %s is %d bytes, over its cap %d", quoted(m.Name), len(m.Data), limit)
		}
		sent[m.Name] = true
	}
	if kill != "" {
		head.WriteByte(TypeKill)
		head.Write(binary.BigEndian.AppendUint32(nil, uint32(status)))
		head.Write([]byte{0, 0, byte(code)})
		_, err := w.Write(head.Bytes())
		return err
	}
	if _, err := w.Write(head.Bytes()); err != nil {
		return err
	}
	return writeBodies(w, members, status)
}

// writeBodies writes one member frame per body in order, or an empty member frame for a body with Empty set, then
// the final frame with status and the count of bodies.
func writeBodies(w io.Writer, members []Body, status int32) error {
	for _, m := range members {
		if m.Empty != nil {
			frame := []byte{TypeEmpty, byte(len(m.Name))}
			frame = append(frame, m.Name...)
			frame = binary.BigEndian.AppendUint64(frame, m.Empty.Stdout)
			frame = binary.BigEndian.AppendUint32(frame, uint32(m.Empty.Exit))
			frame = binary.BigEndian.AppendUint64(frame, m.Empty.Stderr)
			if _, err := w.Write(frame); err != nil {
				return err
			}
			continue
		}
		var frame bytes.Buffer
		frame.WriteByte(TypeMember)
		frame.WriteByte(byte(len(m.Name)))
		frame.WriteString(m.Name)
		frame.Write(binary.BigEndian.AppendUint64(nil, uint64(len(m.Data))))
		if _, err := w.Write(frame.Bytes()); err != nil {
			return err
		}
		if _, err := w.Write(m.Data); err != nil {
			return err
		}
		sum := sha256.Sum256(m.Data)
		if _, err := w.Write(sum[:]); err != nil {
			return err
		}
	}
	final := []byte{TypeFinal}
	final = binary.BigEndian.AppendUint32(final, uint32(status))
	final = binary.BigEndian.AppendUint16(final, uint16(len(members)))
	_, err := w.Write(final)
	return err
}
