package frames

import (
	"bytes"
	"crypto/sha256"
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
)

// fixtures is the folder of golden vectors that src/knight/frames.py and this codec both read. The tests run
// from wrapper/frames, so the path climbs to the repository root.
var fixtures = filepath.Join("..", "..", "tests", "fixtures", "frames")

// goldenRows names every vector under tests/fixtures/frames/ once, as tests/test_frames.py VECTORS does.
// tests/test_wrapper_vectors.py holds this table to manifest.json, so a vector added without a row here fails.
var goldenRows = []string{
	"bad_magic.bin",
	"count_over_64.bin",
	"count_over_manifest.bin",
	"count_zero.bin",
	"duplicate_decl.bin",
	"duplicate_member.bin",
	"extra_member.bin",
	"good.bin",
	"name_control.bin",
	"name_empty_header.bin",
	"name_empty_member.bin",
	"name_length_65.bin",
	"name_nul.bin",
	"never_sent.bin",
	"oversize.bin",
	"oversize_body_under_manifest.bin",
	"oversize_header_cap.bin",
	"oversize_u64_max.bin",
	"status_01020304.bin",
	"status_minus_two.bin",
	"trailing.bin",
	"truncated.bin",
	"truncated_header.bin",
	"undeclared_header.bin",
	"undeclared_member.bin",
	"unknown_type.bin",
	"wrong_count.bin",
	"wrong_hash.bin",
	"zero_length.bin",
}

// goodBodies holds the bodies of the vectors that read cleanly, in the order they were written, so the writer can
// be held to their bytes. Each body is checked against the SHA-256 and size manifest.json gives.
var goodBodies = map[string][]Body{
	"good.bin":             {{"alpha", []byte("first body")}, {"beta", []byte("second body, a little longer")}},
	"status_01020304.bin":  {{"alpha", []byte("first body")}},
	"status_minus_two.bin": {{"alpha", []byte("first body")}},
}

type wantMember struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}

type vector struct {
	Check    string            `json:"check"`
	Manifest map[string]uint64 `json:"manifest"`
	Reason   string            `json:"reason"`
	Members  []wantMember      `json:"members"`
	Status   *int32            `json:"status"`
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

func readVector(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(fixtures, name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return data
}

// readAll runs Read over data and collects every member it hands back.
func readAll(r io.Reader, manifest map[string]uint64) ([]Member, End, error) {
	var got []Member
	end, err := Read(r, manifest, func(m Member) error {
		got = append(got, m)
		return nil
	})
	return got, end, err
}

// counter records the length of every buffer Read is handed and the bytes it returned.
type counter struct {
	r     io.Reader
	sizes []int
	read  int
}

func (c *counter) Read(p []byte) (int, error) {
	c.sizes = append(c.sizes, len(p))
	n, err := c.r.Read(p)
	c.read += n
	return n, err
}

func TestEveryGoldenVectorReadsAsItsManifest(t *testing.T) {
	doc := loadVectors(t)
	listed := make([]string, 0, len(doc))
	for name := range doc {
		listed = append(listed, name)
	}
	sort.Strings(listed)
	rows := slices.Clone(goldenRows)
	sort.Strings(rows)
	if !slices.Equal(rows, slices.Compact(slices.Clone(rows))) {
		t.Fatalf("goldenRows names a vector twice: %v", rows)
	}
	if !slices.Equal(rows, listed) {
		t.Fatalf("goldenRows and manifest.json disagree:\nrows     %v\nmanifest %v", rows, listed)
	}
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
	for _, name := range goldenRows {
		v := doc[name]
		t.Run(name, func(t *testing.T) {
			members, end, err := readAll(bytes.NewReader(readVector(t, name)), v.Manifest)
			if v.Reason != "" {
				var fe *Error
				if !errors.As(err, &fe) {
					t.Fatalf("want reason %q, got %v", v.Reason, err)
				}
				if fe.Reason != v.Reason {
					t.Fatalf("want reason %q, got %q (%v)", v.Reason, fe.Reason, err)
				}
				if !strings.Contains(err.Error(), v.Check) {
					t.Fatalf("want the check %q in %q", v.Check, err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("want a clean read, got %v", err)
			}
			if v.Status == nil {
				t.Fatalf("manifest.json gives no status for a vector with no reason")
			}
			if end.Status != *v.Status {
				t.Errorf("status %d, want %d", end.Status, *v.Status)
			}
			if int(end.Count) != len(members) {
				t.Errorf("final count %d, members %d", end.Count, len(members))
			}
			got := make([]wantMember, len(members))
			for i, m := range members {
				got[i] = wantMember{m.Name, m.SHA256, len(m.Data)}
				sum := sha256.Sum256(m.Data)
				if hex.EncodeToString(sum[:]) != m.SHA256 {
					t.Errorf("member %s carries a hash that is not its body's", m.Name)
				}
			}
			if !slices.Equal(got, v.Members) {
				t.Errorf("members %v, want %v", got, v.Members)
			}
		})
	}
}

func TestTheWriterReproducesTheGoodVectors(t *testing.T) {
	doc := loadVectors(t)
	for name, v := range doc {
		if v.Reason != "" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			bodies, ok := goodBodies[name]
			if !ok {
				t.Fatalf("%s reads cleanly but goodBodies holds no bodies for it", name)
			}
			if len(bodies) != len(v.Members) {
				t.Fatalf("goodBodies holds %d bodies, the manifest %d members", len(bodies), len(v.Members))
			}
			for i, b := range bodies {
				sum := sha256.Sum256(b.Data)
				if b.Name != v.Members[i].Name || hex.EncodeToString(sum[:]) != v.Members[i].SHA256 || len(b.Data) != v.Members[i].Size {
					t.Fatalf("body %d of goodBodies is not the member manifest.json describes", i)
				}
			}
			var out bytes.Buffer
			if err := Write(&out, bodies, *v.Status, v.Manifest); err != nil {
				t.Fatalf("write: %v", err)
			}
			want := readVector(t, name)
			if !bytes.Equal(out.Bytes(), want) {
				t.Fatalf("the writer's bytes differ from %s\n got %x\nwant %x", name, out.Bytes(), want)
			}
		})
	}
}

func TestTheWriterDefaultsEachCapToItsBodyLength(t *testing.T) {
	var out bytes.Buffer
	body := []byte("first body")
	if err := Write(&out, []Body{{"alpha", body}}, 0, nil); err != nil {
		t.Fatal(err)
	}
	members, _, err := readAll(bytes.NewReader(out.Bytes()), map[string]uint64{"alpha": uint64(len(body))})
	if err != nil || len(members) != 1 {
		t.Fatalf("a cap of the body's own length reads back: %v", err)
	}
	_, _, err = readAll(bytes.NewReader(out.Bytes()), map[string]uint64{"alpha": uint64(len(body)) - 1})
	var fe *Error
	if !errors.As(err, &fe) || fe.Reason != "oversize" {
		t.Fatalf("the header cap is the body length, so a smaller manifest cap is oversize; got %v", err)
	}
}

func TestTheWriterRefusesWhatTheFormatCannotCarry(t *testing.T) {
	cases := map[string][]Body{
		"a name that is not ASCII": {{"\u00e9", []byte("x")}},
		"a name of 256 bytes":      {{strings.Repeat("a", 256), []byte("x")}},
		"more members than 65535":  make([]Body, 65536),
	}
	for what, members := range cases {
		if err := Write(io.Discard, members, 0, nil); err == nil {
			t.Errorf("%s was written", what)
		}
	}
}

// oneMemberStop is where the length field of the first member frame ends, in a stream whose header declares
// the single name `name`: the magic, the count, one header entry, then the type, name length, name and length.
func oneMemberStop(name string) int {
	return len(Magic) + 2 + (1 + len(name) + 8) + (1 + 1 + len(name) + 8)
}

func TestAnOversizeBodyIsRefusedBeforeItIsAllocated(t *testing.T) {
	doc := loadVectors(t)
	for _, name := range []string{"oversize.bin", "oversize_body_under_manifest.bin", "oversize_u64_max.bin"} {
		t.Run(name, func(t *testing.T) {
			v := doc[name]
			data := readVector(t, name)
			c := &counter{r: bytes.NewReader(data)}
			_, _, err := readAll(c, v.Manifest)
			var fe *Error
			if !errors.As(err, &fe) || fe.Reason != "oversize" {
				t.Fatalf("want oversize, got %v", err)
			}
			if len(v.Manifest) != 1 {
				t.Fatalf("this test reads one member vectors; %s declares %d", name, len(v.Manifest))
			}
			var member string
			for member = range v.Manifest {
			}
			stop := oneMemberStop(member)
			if c.read != stop {
				t.Fatalf("read %d bytes, want %d: the reader went past the body length field", c.read, stop)
			}
			for _, n := range c.sizes {
				if n > 8 {
					t.Fatalf("the reader asked for %d bytes before the body; it asked only for fields: %v", n, c.sizes)
				}
			}
		})
	}
}

// A writer that declares a large body within its cap and stops sending must cost the reader what it sent, never
// the declared length.
func TestADeclaredBodyIsReadAsItArrivesAndNeverAllocatedAhead(t *testing.T) {
	const declared = 1 << 30
	var head bytes.Buffer
	head.WriteString(Magic)
	head.Write([]byte{0, 1, 5})
	head.WriteString("alpha")
	head.Write([]byte{0, 0, 0, 0, 0x40, 0, 0, 0}) // a cap of 1 GiB
	head.Write([]byte{TypeMember, 5})
	head.WriteString("alpha")
	head.Write([]byte{0, 0, 0, 0, 0x40, 0, 0, 0}) // a body of 1 GiB, within the cap
	head.WriteString("only these bytes arrive")
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, _, err := readAll(bytes.NewReader(head.Bytes()), map[string]uint64{"alpha": declared})
	runtime.ReadMemStats(&after)
	var fe *Error
	if !errors.As(err, &fe) || fe.Reason != "truncated" {
		t.Fatalf("want truncated, got %v", err)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 4*Chunk {
		t.Fatalf("the reader allocated %d bytes for a body that sent 23; it must grow the body as bytes arrive", grew)
	}
}

func TestNoReadAsksForMoreThanOneChunk(t *testing.T) {
	big := bytes.Repeat([]byte("knight"), (3*Chunk)/6+11)
	var out bytes.Buffer
	if err := Write(&out, []Body{{"big.bin", big}, {"small", []byte("x")}}, 3, nil); err != nil {
		t.Fatal(err)
	}
	c := &counter{r: bytes.NewReader(out.Bytes())}
	members, end, err := readAll(c, map[string]uint64{"big.bin": uint64(len(big)), "small": 1})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(members) != 2 || !bytes.Equal(members[0].Data, big) || end.Status != 3 {
		t.Fatalf("the round trip lost a member or the status")
	}
	chunks := 0
	for _, n := range c.sizes {
		if n > Chunk {
			t.Fatalf("a read asked for %d bytes, over one chunk of %d", n, Chunk)
		}
		if n == Chunk {
			chunks++
		}
	}
	if chunks < 3 {
		t.Fatalf("a body of %d bytes was read in %d full chunks; it must be read a chunk at a time", len(big), chunks)
	}
	for _, name := range goldenRows {
		c := &counter{r: bytes.NewReader(readVector(t, name))}
		_, _, _ = readAll(c, loadVectors(t)[name].Manifest)
		for _, n := range c.sizes {
			if n > Chunk {
				t.Fatalf("%s: a read asked for %d bytes", name, n)
			}
		}
	}
}

// header, member and final build streams by hand, as tests/test_frames.py _header, _member and _final do.
type entry struct {
	name string
	cap  uint64
}

func header(entries ...entry) []byte {
	out := []byte(Magic)
	out = append(out, 0, byte(len(entries)))
	for _, e := range entries {
		out = append(out, byte(len(e.name)))
		out = append(out, e.name...)
		out = append(out, capOf(e.cap)...)
	}
	return out
}

func capOf(n uint64) []byte {
	b := make([]byte, 8)
	for i := 7; i >= 0; i-- {
		b[i] = byte(n)
		n >>= 8
	}
	return b
}

func member(name string, length uint64, body []byte) []byte {
	out := []byte{TypeMember, byte(len(name))}
	out = append(out, name...)
	out = append(out, capOf(length)...)
	out = append(out, body...)
	sum := sha256.Sum256(body)
	return append(out, sum[:]...)
}

func final(count byte) []byte { return []byte{TypeFinal, 0, 0, 0, 0, 0, count} }

func reasonOf(t *testing.T, stream []byte, manifest map[string]uint64) string {
	t.Helper()
	_, _, err := readAll(bytes.NewReader(stream), manifest)
	var fe *Error
	if err == nil {
		return ""
	}
	if !errors.As(err, &fe) {
		t.Fatalf("a read error that is not a frame error: %v", err)
	}
	return fe.Reason
}

func TestTheNameRuleMatchesThePythonReader(t *testing.T) {
	good := []string{"a", "0", "a_.-9", "nmap.xml", strings.Repeat("z", MaxName)}
	bad := []string{"_a", ".a", "-a", "A", "a b", "a/b", "a\n", "\u00e9"}
	for _, name := range good {
		stream := slices.Concat(header(entry{name, 8}), member(name, 1, []byte("x")), final(1))
		if got := reasonOf(t, stream, map[string]uint64{name: 8}); got != "" {
			t.Errorf("%q is a good name, refused as %q", name, got)
		}
	}
	for _, name := range bad {
		stream := slices.Concat(header(entry{name, 8}), final(0))
		if got := reasonOf(t, stream, map[string]uint64{name: 8}); got != "name" {
			t.Errorf("%q must be refused as name, got %q", name, got)
		}
	}
}

// Each case breaks two rules; the reason is the one the Python reader checks first (src/knight/frames.py,
// the order in its docstring).
func TestEachCheckRunsInThePythonReadersOrder(t *testing.T) {
	two := map[string]uint64{"alpha": 16, "beta": 16}
	cases := []struct {
		what   string
		stream []byte
		want   string
	}{
		{"a header name declared twice with a cap over the manifest's",
			header(entry{"alpha", 16}, entry{"alpha", 99}), "duplicate"},
		{"a header name that is bad and absent from the manifest",
			header(entry{"Omega", 16}), "name"},
		{"a member sent twice whose second length is over its cap",
			slices.Concat(header(entry{"alpha", 16}, entry{"beta", 16}),
				member("alpha", 1, []byte("x")), member("alpha", 99, nil)), "duplicate"},
		{"a member frame past the declared count with a bad name",
			slices.Concat(header(entry{"alpha", 16}), member("alpha", 1, []byte("x")), member("Bad", 1, []byte("x"))), "extra"},
		{"a member past the declared count with an undeclared name",
			slices.Concat(header(entry{"alpha", 16}), member("alpha", 1, []byte("x")), member("beta", 1, []byte("x"))), "extra"},
		{"a member with a bad name that the header did not declare",
			slices.Concat(header(entry{"alpha", 16}), member("Beta", 1, []byte("x"))), "name"},
		{"a member over its cap whose hash is wrong",
			slices.Concat(header(entry{"alpha", 4}), []byte{TypeMember, 5}, []byte("alpha"), capOf(5), []byte("xxxxx"), make([]byte, 32)), "oversize"},
		{"a zero length member whose hash is wrong",
			slices.Concat(header(entry{"alpha", 4}), []byte{TypeMember, 5}, []byte("alpha"), capOf(0), make([]byte, 32)), "empty"},
		{"a final count that is wrong with a declared member missing",
			slices.Concat(header(entry{"alpha", 16}, entry{"beta", 16}), member("alpha", 1, []byte("x")), final(2)), "count"},
		{"a missing member with a byte after the final frame",
			slices.Concat(header(entry{"alpha", 16}, entry{"beta", 16}), member("alpha", 1, []byte("x")), final(1), []byte{0}), "count"},
		{"an unknown frame type at the end of a header",
			slices.Concat(header(entry{"alpha", 16}), []byte{0x03}), "header"},
		{"a header cut inside its count", []byte(Magic + "\x00"), "header"},
		{"a stream that ends after the header", header(entry{"alpha", 16}), "truncated"},
	}
	for _, c := range cases {
		if got := reasonOf(t, c.stream, two); got != c.want {
			t.Errorf("%s: got %q, want %q", c.what, got, c.want)
		}
	}
}

func TestAnErrorFromTheCallerStopsTheRead(t *testing.T) {
	stop := errors.New("the caller refused")
	_, err := Read(bytes.NewReader(readVector(t, "good.bin")), map[string]uint64{"alpha": 1024, "beta": 1024},
		func(Member) error { return stop })
	if !errors.Is(err, stop) {
		t.Fatalf("want the caller's error, got %v", err)
	}
}

// brokenReader fails with an error that is not an end of stream, as a pipe or a disk can.
type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, errors.New("the stream broke") }

func TestAReadErrorIsNotAFrameError(t *testing.T) {
	_, _, err := readAll(brokenReader{}, map[string]uint64{"alpha": 1024})
	var fe *Error
	if err == nil || errors.As(err, &fe) {
		t.Fatalf("an input or output error must pass through as itself, got %v", err)
	}
}

// FuzzRead holds the reader to three rules on any input: it never panics, every refusal carries a reason from
// Reasons, and a stream it accepts writes back and reads again to the same members and status.
func FuzzRead(f *testing.F) {
	for _, name := range goldenRows {
		data, err := os.ReadFile(filepath.Join(fixtures, name))
		if err != nil {
			f.Fatalf("read %s: %v", name, err)
		}
		f.Add(data)
	}
	manifest := map[string]uint64{"alpha": 1024, "beta": 1024}
	f.Fuzz(func(t *testing.T, data []byte) {
		members, end, err := readAll(bytes.NewReader(data), manifest)
		if err != nil {
			var fe *Error
			if !errors.As(err, &fe) || !slices.Contains(Reasons, fe.Reason) {
				t.Fatalf("a refusal with no known reason: %v", err)
			}
			return
		}
		if int(end.Count) != len(members) {
			t.Fatalf("an accepted stream with count %d and %d members", end.Count, len(members))
		}
		bodies := make([]Body, len(members))
		for i, m := range members {
			if uint64(len(m.Data)) > manifest[m.Name] || len(m.Data) == 0 {
				t.Fatalf("an accepted member of %d bytes", len(m.Data))
			}
			bodies[i] = Body{m.Name, m.Data}
		}
		var out bytes.Buffer
		if err := Write(&out, bodies, end.Status, nil); err != nil {
			t.Fatalf("write back: %v", err)
		}
		again, end2, err := readAll(bytes.NewReader(out.Bytes()), manifest)
		if err != nil || end2 != end || len(again) != len(members) {
			t.Fatalf("the written stream does not read back: %v", err)
		}
		for i := range again {
			if again[i].Name != members[i].Name || !bytes.Equal(again[i].Data, members[i].Data) {
				t.Fatalf("member %d changed on the round trip", i)
			}
		}
	})
}

func TestWriteDeclaredReproducesAMemberThatIsNeverSent(t *testing.T) {
	var out bytes.Buffer
	declared := []Declared{{"alpha", 1024}, {"beta", 1024}}
	if err := WriteDeclared(&out, declared, []Body{{"alpha", []byte("first body")}}, 0); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), readVector(t, "never_sent.bin")) {
		t.Fatalf("WriteDeclared does not reproduce never_sent.bin:\n% x", out.Bytes())
	}
}

func TestWriteDeclaredRefusesABodyItDidNotDeclareOrOverItsCap(t *testing.T) {
	cases := map[string][]Body{
		"undeclared": {{"gamma", []byte("x")}},
		"oversize":   {{"alpha", []byte("too long")}},
		"twice":      {{"alpha", []byte("a")}, {"alpha", []byte("b")}},
		"empty":      {{"alpha", nil}},
	}
	for name, members := range cases {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			if err := WriteDeclared(&out, []Declared{{"alpha", 4}}, members, 0); err == nil {
				t.Fatalf("WriteDeclared wrote a stream the reader refuses: % x", out.Bytes())
			}
			if out.Len() != 0 {
				t.Fatalf("WriteDeclared wrote %d bytes before it refused", out.Len())
			}
		})
	}
}

func TestCheckNameIsTheReadersNameRule(t *testing.T) {
	for raw, ok := range map[string]bool{"nmap.xml": true, "o": true, "Nmap": false, "_x": false, "a b": false, "": false} {
		_, err := CheckName([]byte(raw))
		var fe *Error
		if ok != (err == nil) || (err != nil && (!errors.As(err, &fe) || fe.Reason != "name")) {
			t.Errorf("CheckName(%q) = %v, want ok %v", raw, err, ok)
		}
	}
}
