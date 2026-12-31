package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	panel = "id: Some-Panel_1.0\ninfo:\n  name: x\n  severity: HIGH\n  classification:\n    cve-id: cve-2020-0001,CVE-2020-0002\n    cwe-id: CWE-200,NVD-CWE-noinfo\n" +
		"  metadata:\n    product: some_panel\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/a'\n      - '{{BaseURL}}/b'\n    host-redirects: true\n    max-redirects: 2\n" +
		"    matchers:\n      - type: word\n        name: login\n        words: [a]\n      - type: word\n        name: An Admin 2.x\n        words: [b]\n      - type: word\n        name: login\n        words: [c]\n" +
		"      - type: word\n        name: '<b>'\n        words: [d]\n"
	action = "id: some-reboot\ninfo:\n  name: x\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/reboot'\n"
)

// files lays texts by path under a new folder.
func files(t *testing.T, held map[string]string) string {
	t.Helper()
	folder := t.TempDir()
	for shown, text := range held {
		at := filepath.Join(folder, filepath.FromSlash(shown))
		if err := os.MkdirAll(filepath.Dir(at), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(at, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return folder
}

// listOf is a release's list as `screen list` writes it, and what it left aside.
func listOf(t *testing.T, release string, own ...string) (string, string) {
	t.Helper()
	var out, aside bytes.Buffer
	if len(own) == 0 {
		own = []string{t.TempDir()}
	}
	if err := list(release, own[0], &out, &aside); err != nil {
		t.Fatal(err)
	}
	return out.String(), aside.String()
}

// The list names what passes the screen and nothing else, and says of each what the file says.
func TestTheListNamesEachTemplateThatPassesAndNoOther(t *testing.T) {
	release := files(t, map[string]string{"http/panels/some.yaml": panel, "http/some-reboot.yaml": action, "http/notes.txt": "x",
		"dns/plain.yaml": httpTemplate, "http/plain.yaml": httpTemplate, "http/again.yaml": httpTemplate, "http/a name.yaml": strings.Replace(httpTemplate, "id: x", "id: y", 1)})
	got, aside := listOf(t, release)
	want := "detect\thttp/again.yaml\t" + sumOf([]byte(httpTemplate)) + "\tx\tinfo\t-\t-\t1\t0\t-\t-\n" +
		"detect\thttp/panels/some.yaml\t" + sumOf([]byte(panel)) + "\tSome-Panel_1.0\thigh\tCVE-2020-0001,CVE-2020-0002\tCWE-200\t2\t2\tsome_panel\tAn Admin 2.x|login\n"
	if got != want {
		t.Errorf("want\n%s\ngot\n%s", want, got)
	}
	if want := "http/a name.yaml: its path is no plain one\nhttp/plain.yaml: its id is that of http/again.yaml\n"; aside != want {
		t.Errorf("aside: want %q, got %q", want, aside)
	}
}

// What the list names is laid beside Knight's own templates, byte for byte, and the whole passes the screen.
func TestTheListedFilesAreLaidBesideKnightsOwn(t *testing.T) {
	release := files(t, map[string]string{"http/panels/some.yaml": panel, "http/some-reboot.yaml": action})
	mine, want := map[string]string{}, []string{"detect/http/panels/some.yaml"}
	for _, name := range sets {
		mine[name+"/knight/"+name+".yaml"] = strings.Replace(passing(name), "id: x", "id: own-"+strconv.Itoa(len(mine)), 1)
		want = append(want, name+"/knight/"+name+".yaml")
	}
	slices.Sort(want)
	own := files(t, mine)
	text, _ := listOf(t, release, own)
	at, out := filepath.Join(t.TempDir(), "templates.lock"), filepath.Join(t.TempDir(), "sets")
	if err := os.WriteFile(at, []byte("# Knight's list.\n"+text), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := lay(at, release, own, out); len(got) != 0 {
		t.Fatalf("%q", got)
	}
	var held []string
	if err := filepath.WalkDir(out, func(path string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			held = append(held, strings.TrimPrefix(filepath.ToSlash(path), filepath.ToSlash(out)+"/"))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(held, want) {
		t.Errorf("laid %q", held)
	}
	if data, err := os.ReadFile(filepath.Join(out, "detect/http/panels/some.yaml")); err != nil || string(data) != panel {
		t.Errorf("not the file's own bytes: %v", err)
	}
	if got := problems(out); len(got) != 0 {
		t.Errorf("the laid sets do not pass: %q", got)
	}
	if got := lay(at, release, own, out); !slices.Equal(got, []string{"the folder to lay them in is there already"}) {
		t.Errorf("laid twice: %q", got)
	}
}

// A release whose file, or whose words of itself, are not the list's fails the build.
func TestAReleaseThatIsNotTheListedOneIsRefused(t *testing.T) {
	text, _ := listOf(t, files(t, map[string]string{"http/panels/some.yaml": panel}))
	const other = "http/panels/some.yaml: not the file the list names"
	for _, c := range []struct {
		name, text string
		held       map[string]string
		want       string
	}{
		{"one byte more", text, map[string]string{"http/panels/some.yaml": panel + "\n"}, other},
		{"no such file", text, map[string]string{"http/panels/else.yaml": panel}, other},
		{"a folder of that name", text, map[string]string{"http/panels/some.yaml/x": panel}, other},
		{"a severity the file does not say", strings.Replace(text, "\thigh\t", "\tcritical\t", 1), map[string]string{"http/panels/some.yaml": panel}, "http/panels/some.yaml: says of itself what its line does not"},
		{"fewer requests", strings.Replace(text, "\t2\t2\t", "\t1\t2\t", 1), map[string]string{"http/panels/some.yaml": panel}, "http/panels/some.yaml: says of itself what its line does not"},
		{"a wordlist with other words", text + "helper\thelpers/wordlists/w.txt\t" + sumOf([]byte("a")) + "\n", map[string]string{"http/panels/some.yaml": panel, "helpers/wordlists/w.txt": "b"}, "helpers/wordlists/w.txt: not the file the list names"},
	} {
		at := filepath.Join(files(t, map[string]string{"l": c.text}), "l")
		got := lay(at, files(t, c.held), t.TempDir(), filepath.Join(t.TempDir(), "out"))
		if !slices.Contains(got, c.want) {
			t.Errorf("%s: want %q among %q", c.name, c.want, got)
		}
	}
}

// A link in the release is never followed, neither the file nor a folder on the way to it.
func TestALinkInTheReleaseIsNotFollowed(t *testing.T) {
	text, _ := listOf(t, files(t, map[string]string{"http/panels/some.yaml": panel}))
	at := filepath.Join(files(t, map[string]string{"l": text}), "l")
	own := t.TempDir()
	outside := files(t, map[string]string{"some.yaml": panel})
	file := files(t, map[string]string{"http/panels/x": ""})
	if err := os.Symlink(filepath.Join(outside, "some.yaml"), filepath.Join(file, "http/panels/some.yaml")); err != nil {
		t.Fatal(err)
	}
	folder := files(t, map[string]string{"http/x": ""})
	if err := os.Symlink(outside, filepath.Join(folder, "http/panels")); err != nil {
		t.Fatal(err)
	}
	for _, release := range []string{file, folder} {
		if got := lay(at, release, own, filepath.Join(t.TempDir(), "out")); !slices.Equal(got, []string{"http/panels/some.yaml: not the file the list names"}) {
			t.Errorf("%q", got)
		}
	}
}

// A list has one spelling: any line off its form is refused before a file is read.
func TestAListOffItsFormIsRefused(t *testing.T) {
	sum := sumOf(nil)
	line := func(set, path, id string) string {
		return strings.Join([]string{set, path, sum, id, "info", "-", "-", "1", "0", "-", "-"}, "\t") + "\n"
	}
	a, b := line("detect", "http/a.yaml", "a"), line("detect", "http/b.yaml", "b")
	if templates, _, err := rows("# x\n" + a + b); err != nil || len(templates) != 2 {
		t.Fatalf("a good list: %v", err)
	}
	// kev-verify holds one template that file-read holds too: the same line under another set, and never another one.
	both := line("file-read", "http/a.yaml", "a") + line("kev-verify", "http/a.yaml", "a")
	if templates, _, err := rows(both); err != nil || len(templates) != 2 {
		t.Fatalf("one template in two sets: %v", err)
	}
	for name, text := range map[string]string{
		"nothing":                 "",
		"an id of two files":      line("file-read", "http/a.yaml", "a") + line("kev-verify", "http/b.yaml", "a"),
		"a file of two ids":       line("file-read", "http/a.yaml", "a") + line("kev-verify", "http/a.yaml", "b"),
		"a file of two sums":      line("file-read", "http/a.yaml", "a") + strings.Replace(line("kev-verify", "http/a.yaml", "a"), sum, sumOf([]byte("x")), 1),
		"comments alone":          "# x\n",
		"no line feed at its end": strings.TrimSuffix(a, "\n"),
		"out of order":            b + a,
		"a line twice":            a + a,
		"an id twice":             a + line("detect", "http/b.yaml", "a"),
		"a set the image has not": line("extra", "http/a.yaml", "a"),
		"a path that climbs":      line("detect", "http/../a.yaml", "a"),
		"a path from the root":    line("detect", "/http/a.yaml", "a"),
		"another protocol":        line("detect", "dns/a.yaml", "a"),
		"no hash":                 strings.Replace(a, sum, "x", 1),
		"a column too few":        strings.Replace(a, "\t-\n", "\n", 1),
		"no request":              strings.Replace(a, "\t1\t0\t", "\t0\t0\t", 1),
		"redirects below none":    strings.Replace(a, "\t1\t0\t", "\t1\t-1\t", 1),
		"a comment further down":  a + "# x\n",
		"a wordlist elsewhere":    a + "helper\thelpers/x.txt\t" + sum + "\n",
	} {
		if _, _, err := rows(text); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

// Knight's own templates stand in the list as the release's do: one the list does not name, or names by other bytes, fails the build.
func TestKnightsOwnTemplatesStandInTheListToo(t *testing.T) {
	release := files(t, map[string]string{"http/panels/some.yaml": panel, "http/same-id.yaml": httpTemplate})
	own := files(t, map[string]string{"detect/knight/own.yaml": httpTemplate})
	text, aside := listOf(t, release, own)
	if !strings.Contains(text, "detect\tknight/own.yaml\t") || strings.Contains(text, "same-id") || aside != "http/same-id.yaml: its id is that of knight/own.yaml\n" {
		t.Errorf("list %q, aside %q", text, aside)
	}
	at := filepath.Join(files(t, map[string]string{"l": text}), "l")
	for want, held := range map[string]map[string]string{
		"detect/knight/more.yaml: a template of Knight's own that the list does not name": {"detect/knight/own.yaml": httpTemplate, "detect/knight/more.yaml": panel},
		"detect/own.yaml: a template of Knight's own that the list does not name":         {"detect/knight/own.yaml": httpTemplate, "detect/own.yaml": panel},
		"knight/own.yaml: not the file the list names":                                    {"detect/knight/own.yaml": httpTemplate + "\n"},
	} {
		if got := lay(at, release, files(t, held), filepath.Join(t.TempDir(), "out")); !slices.Equal(got, []string{want}) {
			t.Errorf("want %q, got %q", want, got)
		}
	}
}

// kev-verify is a set of its own with one template, which file-read holds too, so that a plan made for it still runs.
func TestTheOneTemplateOfKevVerifyStandsInFileReadToo(t *testing.T) {
	const reads = "id: CVE-2021-43798\ninfo:\n  name: x\n  severity: high\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/public/plugins/a/../../../../etc/passwd'\n    matchers:\n      - type: regex\n        regex:\n          - 'root:.*:0:0:'\n"
	other := strings.Replace(reads, "CVE-2021-43798", "CVE-2021-00001", 1)
	release := files(t, map[string]string{"http/cves/2021/CVE-2021-43798.yaml": reads, "http/cves/2021/CVE-2021-00001.yaml": other})
	text, aside := listOf(t, release, files(t, map[string]string{"detect/knight/own.yaml": httpTemplate}))
	line := func(set string) string {
		for _, one := range strings.Split(text, "\n") {
			if rest, found := strings.CutPrefix(one, set+"\thttp/cves/2021/CVE-2021-43798.yaml\t"); found {
				return rest
			}
		}
		return ""
	}
	if aside != "" || line("file-read") == "" || line("kev-verify") != line("file-read") || strings.Count(text, "\nkev-verify\t") != 1 || strings.Contains(text, "kev-verify\thttp/cves/2021/CVE-2021-00001") {
		t.Errorf("list %q, aside %q", text, aside)
	}
}

// The two commands of the build and of the maker of the list, by their exit status.
func TestTheListAndLayCommands(t *testing.T) {
	release, own := files(t, map[string]string{"http/panels/some.yaml": panel}), files(t, map[string]string{"detect/knight/own.yaml": httpTemplate})
	var out bytes.Buffer
	if status := run([]string{"list", release, own}, &out); status != 0 {
		t.Fatalf("list: %d, %q", status, out.String())
	}
	at := filepath.Join(files(t, map[string]string{"l": out.String()}), "l")
	to := filepath.Join(t.TempDir(), "out")
	out.Reset()
	if status := run([]string{"lay", at, release, own, to}, &out); status != 0 || out.String() != "" {
		t.Errorf("lay: %d, %q", status, out.String())
	}
	if status := run([]string{"lay", at, own, own, filepath.Join(t.TempDir(), "out")}, &out); status != 1 || out.String() != "http/panels/some.yaml: not the file the list names\n" {
		t.Errorf("lay of another release: %d, %q", status, out.String())
	}
	for _, args := range [][]string{{"list", release}, {"lay", at, release, own}, {"list"}} {
		if status := run(args, &bytes.Buffer{}); status != 2 {
			t.Errorf("%q: %d", args, status)
		}
	}
}

// The list says how far a template's requests may be led on, so that a run can keep to the signed rate: nuclei follows ten where a
// template names no limit.
func TestTheListSaysHowManyRedirectsATemplateMayFollow(t *testing.T) {
	const get = "id: x\ninfo:\n  name: x\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/x'\n"
	for text, want := range map[string]string{
		get:                            "\t1\t0\t-\t-\n",
		get + "    max-redirects: 5\n": "\t1\t0\t-\t-\n",
		get + "    payloads:\n      paths: [/, /admin/, /index.php]\n":                                                "\t1\t0\t-\t-\n",
		get + "    host-redirects: true\n":                                                                            "\t1\t10\t-\t-\n",
		get + "    host-redirects: true\n    max-redirects: 0\n":                                                      "\t1\t10\t-\t-\n",
		get + "    host-redirects: true\n    max-redirects: 4\n":                                                      "\t1\t4\t-\t-\n",
		get + "    host-redirects: true\n    max-redirects: 4\n  - method: GET\n    path:\n      - '{{BaseURL}}/y'\n": "\t2\t4\t-\t-\n",
	} {
		if got, _ := listOf(t, files(t, map[string]string{"http/x.yaml": text})); !strings.HasSuffix(got, want) {
			t.Errorf("%q: want %q at the end of %q", text, want, got)
		}
	}
}

// A list's values count as requests only when a request names the list. In the image nuclei sent the two templates of the release that
// carry a list no request names one request each, and the count of four and of six called every whole run a broken one.
func TestOnlyAListThatARequestNamesMakesMoreRequests(t *testing.T) {
	const get = "id: x\ninfo:\n  severity: info\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/a', '{{BaseURL}}/b']\n    payloads:\n      p: [one, two, three]\n"
	for text, want := range map[string]int{get: 2, strings.Replace(get, "}}/b", "}}/{{p}}", 1): 6} {
		if got, err := described(t.TempDir(), "detect", "http/x.yaml", []byte(text)); err != nil || got.requests != want {
			t.Errorf("%q: want %d requests, got %d, %v", text, want, got.requests, err)
		}
	}
}

// A template with a flow may end after its first request, and one that would follow a redirect to any host is the wrapper's to hold: the
// list says both, reads both back, and takes no other writing of them.
func TestTheListSaysWhatAFlowSendsAtLeastAndWhatTheWrapperHolds(t *testing.T) {
	head := func(id, flow string) string {
		return "id: " + id + "\ninfo:\n  name: x\n  severity: info\n" + flow + "http:\n"
	}
	ask := func(paths, more string) string {
		return "  - method: GET\n    path: [" + paths + "]\n    matchers:\n      - type: status\n        status: [200]\n" + more
	}
	const two, three = "'{{BaseURL}}/a', '{{BaseURL}}/b'", "'{{BaseURL}}/a', '{{BaseURL}}/b', '{{BaseURL}}/c'"
	release := files(t, map[string]string{
		"http/a.yaml": head("a", "flow: http(1) && http(2)\n") + ask(two, "") + ask(three, ""),
		"http/b.yaml": head("b", "flow: http(2) || http(1)\n") + ask(two, "") + ask(three, "    stop-at-first-match: true\n"),
		"http/c.yaml": head("c", "") + ask(two, "    redirects: true\n    max-redirects: 3\n"),
		"http/d.yaml": head("d", "") + ask(two, "    redirects: true\n    host-redirects: true\n"),
		"http/e.yaml": head("e", "flow: http(1)\n") + ask(two, "    redirects: true\n"),
		// All of its first request when nothing matches, or one of it and the whole of the next.
		"http/f.yaml": head("f", "flow: http(1) && http(2)\n") + ask(three, "    stop-at-first-match: true\n") + ask("'{{BaseURL}}/d'", ""),
		"http/g.yaml": head("g", "flow: http(1) && http(2)\n") + ask(two, "    stop-at-first-match: true\n") + ask(three, "    stop-at-first-match: true\n"),
	})
	text, aside := listOf(t, release)
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		cells := strings.Split(line, "\t")
		got = append(got, cells[3]+" "+cells[7]+" "+cells[8])
	}
	if want := []string{"a 2-5 0", "b 5 0", "c 2 held-3", "d 2 10", "e 2 held-10", "f 2-4 0", "g 2-5 0"}; !slices.Equal(got, want) || aside != "" {
		t.Errorf("want %q, got %q and %q", want, got, aside)
	}
	read, _, err := rows(text)
	if err != nil || len(read) != 7 || read[0].least != 2 || read[0].requests != 5 || read[1].least != 5 || !read[2].held || read[2].hops != 3 || read[3].held {
		t.Errorf("%v %v", read, err)
	}
	for _, c := range [][2]string{{"\t2-5\t0", "\t5-2\t0"}, {"\t2-5\t0", "\t5-5\t0"}, {"\t2-5\t0", "\t0-5\t0"}, {"\t2-5\t0", "\t-5\t0"}, {"\t2-5\t0", "\t2-5\theld-0"}, {"held-3", "held-"}, {"held-3", "Held-3"}, {"held-3", "3-held"}, {"held-3", "03"}} {
		if _, _, err := rows(strings.Replace(text, c[0], c[1], 1)); err == nil {
			t.Errorf("%q is read as %q", c[1], c[0])
		}
	}
}
