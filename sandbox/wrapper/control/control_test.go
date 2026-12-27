package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"

	"knight/wrapper/frames"
)

// fixtures is the folder of control vectors that src/knight/wire.py writes and this package reads. The tests
// run from sandbox/wrapper/control, so the path climbs to the repository root.
var fixtures = filepath.Join("..", "..", "..", "tests", "fixtures", "wrapper")

type vector struct {
	Check  string  `json:"check"`
	Reason string  `json:"reason"`
	Header *Header `json:"header"`
	Beats  int     `json:"beats"`
}

func loadVectors(t *testing.T) map[string]vector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(fixtures, "manifest.json"))
	if err != nil {
		t.Fatalf("read manifest.json: %v", err)
	}
	var doc map[string]vector
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse manifest.json: %v", err)
	}
	return doc
}

// readStream reads a header, the input frames a header with inputs is followed by, then every heartbeat after
// them, as the wrapper does, and counts the beats.
func readStream(data []byte) (Header, int, error) {
	r := bytes.NewReader(data)
	h, err := Read(r)
	if err != nil {
		return Header{}, 0, err
	}
	if len(h.Inputs) > 0 {
		if _, err := ReadInputs(r, h.Inputs); err != nil {
			return Header{}, 0, err
		}
	}
	beats := 0
	err = Watch(r, func() { beats++ })
	return h, beats, err
}

func TestEveryControlVectorReadsAsItsManifest(t *testing.T) {
	doc := loadVectors(t)
	listed := make([]string, 0, len(doc))
	for name := range doc {
		listed = append(listed, name)
	}
	sort.Strings(listed)
	onDisk, err := filepath.Glob(filepath.Join(fixtures, "*.bin"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range onDisk {
		onDisk[i] = filepath.Base(onDisk[i])
	}
	sort.Strings(onDisk)
	if !slices.Equal(onDisk, listed) {
		t.Fatalf("the folder and manifest.json disagree:\nfolder   %v\nmanifest %v", onDisk, listed)
	}
	pinned := map[string]bool{}
	for _, v := range doc {
		if v.Reason != "" {
			pinned[v.Reason] = true
		}
	}
	for _, reason := range Reasons {
		if !pinned[reason] {
			t.Errorf("no vector pins reason %q", reason)
		}
	}
	if len(pinned) != len(Reasons) {
		t.Errorf("the vectors pin %d reasons, Reasons lists %d", len(pinned), len(Reasons))
	}
	for _, name := range listed {
		v := doc[name]
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(fixtures, name))
			if err != nil {
				t.Fatal(err)
			}
			h, beats, err := readStream(data)
			if v.Reason != "" {
				var ce *Error
				if !errors.As(err, &ce) {
					t.Fatalf("want reason %q, got %v", v.Reason, err)
				}
				if ce.Reason != v.Reason {
					t.Fatalf("want reason %q, got %q (%v)", v.Reason, ce.Reason, err)
				}
				if !strings.Contains(err.Error(), v.Check) {
					t.Fatalf("want the check %q in %q", v.Check, err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("want a clean read, got %v", err)
			}
			if v.Header == nil {
				t.Fatal("manifest.json gives no header for a vector with no reason")
			}
			if h.DeadlineMS != v.Header.DeadlineMS || h.Path != v.Header.Path {
				t.Errorf("deadline %d path %q, want %d %q", h.DeadlineMS, h.Path, v.Header.DeadlineMS, v.Header.Path)
			}
			if !slices.Equal(h.Args, v.Header.Args) {
				t.Errorf("args %q, want %q", h.Args, v.Header.Args)
			}
			if !slices.Equal(h.Members, v.Header.Members) {
				t.Errorf("members %v, want %v", h.Members, v.Header.Members)
			}
			if !slices.Equal(h.Inputs, v.Header.Inputs) {
				t.Errorf("inputs %v, want %v", h.Inputs, v.Header.Inputs)
			}
			if beats != v.Beats {
				t.Errorf("%d heartbeats, want %d", beats, v.Beats)
			}
		})
	}
}

// counter records how many bytes Read took from the stream, and the largest buffer it asked to fill.
type counter struct {
	r       *bytes.Reader
	read    int
	largest int
}

func (c *counter) Read(p []byte) (int, error) {
	c.largest = max(c.largest, len(p))
	n, err := c.r.Read(p)
	c.read += n
	return n, err
}

func u16(n uint16) []byte { return binary.BigEndian.AppendUint16(nil, n) }
func u32(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
func u64(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// prefix is a valid header up to the argument count: the magic, a deadline and the path "/t".
func prefix() []byte {
	return join([]byte(Magic), u64(1), u16(2), []byte("/t"))
}

func TestALengthIsCheckedBeforeAnythingOfThatLengthIsRead(t *testing.T) {
	cases := map[string]struct {
		stream []byte
		reason string
	}{
		"path":  {join([]byte(Magic), u64(1), u16(0xffff), bytes.Repeat([]byte("a"), 70000)), "path"},
		"count": {join(prefix(), u16(0xffff), bytes.Repeat([]byte{0}, 70000)), "args"},
		"arg":   {join(prefix(), u16(1), u32(0xffffffff), bytes.Repeat([]byte("a"), 70000)), "args"},
		"name":  {join(prefix(), u16(0), []byte{1, 0xff}, bytes.Repeat([]byte("a"), 300)), "name"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cr := &counter{r: bytes.NewReader(c.stream)}
			_, err := Read(cr)
			var ce *Error
			if !errors.As(err, &ce) || ce.Reason != c.reason {
				t.Fatalf("want reason %q, got %v", c.reason, err)
			}
			// The refused length field is the last thing read: nothing it names was asked for.
			if left := len(c.stream) - cr.read; left < 300 {
				t.Errorf("the reader went on past the refused length: %d bytes left", left)
			}
			if cr.largest > 8 {
				t.Errorf("a buffer of %d bytes was asked for before the length was checked", cr.largest)
			}
		})
	}
}

func TestARefusedLengthAllocatesNothingOfThatLength(t *testing.T) {
	// The largest refused length a field can carry, so a buffer made before its check shows in the heap. A path
	// buffer can be at most 64 KiB less one byte, so the bound is well below that.
	const runs, bound = 20, 8 << 10
	cases := map[string][]byte{
		"path":  join([]byte(Magic), u64(1), u16(0xffff)),
		"count": join(prefix(), u16(0xffff)),
		"arg":   join(prefix(), u16(1), u32(1<<20)),
	}
	for name, stream := range cases {
		t.Run(name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			for range runs {
				if _, err := Read(bytes.NewReader(stream)); err == nil {
					t.Fatal("the length was not refused")
				}
			}
			runtime.ReadMemStats(&after)
			if grew := (after.TotalAlloc - before.TotalAlloc) / runs; grew >= bound {
				t.Fatalf("each refused read allocated %d bytes, want under %d", grew, bound)
			}
		})
	}
}

func TestTheHeaderReaderStopsAtTheHeadersLastByte(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(fixtures, "good_beats.bin"))
	if err != nil {
		t.Fatal(err)
	}
	r := bytes.NewReader(data)
	if _, err := Read(r); err != nil {
		t.Fatal(err)
	}
	if r.Len() != 3 {
		t.Fatalf("%d bytes left after the header, want the 3 heartbeats", r.Len())
	}
}

func TestEachCheckRunsInTheDocumentedOrder(t *testing.T) {
	// A stream that breaks two rules is refused for the first one in field order.
	cases := map[string]struct {
		stream []byte
		reason string
	}{
		"deadline before path":    {join([]byte(Magic), u64(0), u16(0)), "deadline"},
		"path length before path": {join([]byte(Magic), u64(1), u16(0), u16(0xffff)), "path"},
		"path before args":        {join([]byte(Magic), u64(1), u16(1), []byte("t"), u16(0xffff)), "path"},
		"count before arg":        {join(prefix(), u16(1025), u32(0xffffffff)), "args"},
		"arg before members":      {join(prefix(), u16(1), u32(1), []byte{0}, []byte{0}), "args"},
		"members before name":     {join(prefix(), u16(0), []byte{2, 0}), "members"},
		"name before cap":         {join(prefix(), u16(0), []byte{1, 1}, []byte("_"), u64(0)), "name"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Read(bytes.NewReader(c.stream))
			var ce *Error
			if !errors.As(err, &ce) || ce.Reason != c.reason {
				t.Fatalf("want reason %q, got %v", c.reason, err)
			}
		})
	}
}

func TestAnEndOfStreamAfterTheHeaderEndsTheWatchWithNoError(t *testing.T) {
	beats := 0
	if err := Watch(bytes.NewReader([]byte{Heartbeat, Heartbeat}), func() { beats++ }); err != nil {
		t.Fatalf("want nil at the end of the stream, got %v", err)
	}
	if beats != 2 {
		t.Fatalf("%d beats, want 2", beats)
	}
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, errors.New("the stream broke") }

func TestAReadErrorIsNotAControlError(t *testing.T) {
	_, err := Read(brokenReader{})
	var ce *Error
	if err == nil || errors.As(err, &ce) {
		t.Fatalf("want the stream's own error, got %v", err)
	}
	if err := Watch(brokenReader{}, func() {}); err == nil || errors.As(err, &ce) {
		t.Fatalf("want the stream's own error from Watch, got %v", err)
	}
}

// encode packs h the way src/knight/wire.py does, so the fuzz target can hold a clean read to its bytes.
func encode(h Header) []byte {
	magic := Magic
	if len(h.Inputs) > 0 {
		magic = MagicInputs
	}
	out := join([]byte(magic), u64(uint64(h.DeadlineMS)), u16(uint16(len(h.Path))), []byte(h.Path), u16(uint16(len(h.Args))))
	for _, a := range h.Args {
		out = join(out, u32(uint32(len(a))), []byte(a))
	}
	if len(h.Inputs) > 0 {
		out = append(out, byte(len(h.Inputs)))
		for _, in := range h.Inputs {
			pin, _ := hex.DecodeString(in.SHA256)
			out = join(out, []byte{byte(len(in.Name))}, []byte(in.Name), u64(in.Size), pin)
		}
	}
	out = append(out, byte(len(h.Members)))
	for _, m := range h.Members {
		out = join(out, []byte{byte(len(m.Name))}, []byte(m.Name), u64(m.Cap))
	}
	return out
}

func FuzzRead(f *testing.F) {
	names, err := filepath.Glob(filepath.Join(fixtures, "*.bin"))
	if err != nil {
		f.Fatal(err)
	}
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		h, err := Read(r)
		if err != nil {
			var ce *Error
			if !errors.As(err, &ce) || !slices.Contains(Reasons, ce.Reason) {
				t.Fatalf("an error with no listed reason: %v", err)
			}
			return
		}
		used := len(data) - r.Len()
		if !bytes.Equal(encode(h), data[:used]) {
			t.Fatalf("a clean read does not encode back to the bytes it read")
		}
		_ = Watch(r, func() {})
	})
}

// withInputs is a valid header with one input named "w" of size bytes pinned to pin, then its member "o".
func withInputs(size uint64, pin [32]byte) []byte {
	return join([]byte(MagicInputs), u64(1), u16(2), []byte("/t"), u16(0), []byte{1, 1}, []byte("w"), u64(size), pin[:], []byte{1, 1}, []byte("o"), u64(1))
}

// inputFrames is a frame stream that declares the input "w" under cap and then sends a member frame of length
// bytes, with only the first few of them present.
func inputFrames(cap, length uint64) []byte {
	return join([]byte(frames.Magic), u16(1), []byte{1}, []byte("w"), u64(cap), []byte{frames.TypeMember, 1}, []byte("w"), u64(length), bytes.Repeat([]byte("a"), 300))
}

func TestAnOversizeInputIsRefusedBeforeItIsAllocated(t *testing.T) {
	// The largest size each length field can name, so a buffer made before its check shows in the heap.
	const runs, bound = 20, 8 << 10
	pin := sha256.Sum256([]byte("word"))
	cases := map[string]struct {
		stream []byte
		reason string
		check  string
	}{
		// The header's own size field: over MaxInput, refused before any input frame is read.
		"header": {withInputs(1<<40, pin), "inputs", "input w is 1099511627776 bytes, outside 1..67108864"},
		// A member frame whose length is over the size the header pinned for it: the frame reader's cap check.
		"frame": {join(withInputs(4, pin), inputFrames(4, 1<<40)), "input", "over its cap 4"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			read := func(r io.Reader) error {
				h, err := Read(r)
				if err != nil {
					return err
				}
				_, err = ReadInputs(r, h.Inputs)
				return err
			}
			cr := &counter{r: bytes.NewReader(c.stream)}
			err := read(cr)
			var ce *Error
			if !errors.As(err, &ce) || ce.Reason != c.reason || !strings.Contains(err.Error(), c.check) {
				t.Fatalf("want reason %q with %q, got %v", c.reason, c.check, err)
			}
			if left := len(c.stream) - cr.read; left < 300 && name == "frame" {
				t.Errorf("the reader went on past the refused length: %d bytes left", left)
			}
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			for range runs {
				if read(bytes.NewReader(c.stream)) == nil {
					t.Fatal("the size was not refused")
				}
			}
			runtime.ReadMemStats(&after)
			if grew := (after.TotalAlloc - before.TotalAlloc) / runs; grew >= bound {
				t.Fatalf("each refused read allocated %d bytes, want under %d", grew, bound)
			}
		})
	}
}

func TestAnInputIsHeldToItsPinAndReadToItsLastByte(t *testing.T) {
	pin := sha256.Sum256([]byte("word"))
	good := join(withInputs(4, pin), []byte(frames.Magic), u16(1), []byte{1}, []byte("w"), u64(4),
		[]byte{frames.TypeMember, 1}, []byte("w"), u64(4), []byte("word"), pin[:], []byte{frames.TypeFinal}, u32(0), u16(1))
	r := bytes.NewReader(append(good, Heartbeat, Heartbeat))
	h, err := Read(r)
	if err != nil {
		t.Fatal(err)
	}
	bodies, err := ReadInputs(r, h.Inputs)
	if err != nil || len(bodies) != 1 || string(bodies[0]) != "word" {
		t.Fatalf("bodies %q, err %v, want the one input", bodies, err)
	}
	// The reader stops at the input frames' last byte, so the heartbeats stay for Watch.
	if r.Len() != 2 {
		t.Fatalf("%d bytes left after the input frames, want the 2 heartbeats", r.Len())
	}
	other := sha256.Sum256([]byte("evil"))
	wrong := join(withInputs(4, pin), []byte(frames.Magic), u16(1), []byte{1}, []byte("w"), u64(4),
		[]byte{frames.TypeMember, 1}, []byte("w"), u64(4), []byte("evil"), other[:], []byte{frames.TypeFinal}, u32(0), u16(1))
	r = bytes.NewReader(wrong)
	if h, err = Read(r); err != nil {
		t.Fatal(err)
	}
	_, err = ReadInputs(r, h.Inputs)
	var ce *Error
	if !errors.As(err, &ce) || ce.Reason != "pin" {
		t.Fatalf("want reason pin, got %v", err)
	}
}
