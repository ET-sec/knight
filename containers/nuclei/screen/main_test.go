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

// A template every rule passes.
const httpTemplate = "id: x\ninfo:\n  name: x\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/login'\n"

// The body of httpTemplate with no id line, for a case that writes its own first key.
var httpBody = strings.TrimPrefix(httpTemplate, "id: x\n")

// The sets of web checks, which hold http templates and no other.
var webSets = []string{"detect", "default-logins", "file-read", "kev-verify"}

// A template the services set takes.
const serviceTemplateText = "id: x\ninfo:\n  name: x\n  severity: info\ntcp:\n  - host: ['{{Hostname}}']\n    port: 21\n    inputs:\n      - data: 00000000\n        type: hex\n    read-size: 1024\n" +
	"    matchers:\n      - type: word\n        words: [FTP]\n"

// passing is a template that passes in a set.
func passing(set string) string {
	if set == services {
		return serviceTemplateText
	}
	return httpTemplate
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// root is a templates root with one passing template in each set, and each file of extra at its path under the root.
func root(t *testing.T, extra map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range sets {
		write(t, filepath.Join(dir, name, "ok.yaml"), passing(name))
	}
	for name, text := range extra {
		write(t, filepath.Join(dir, filepath.FromSlash(name)), text)
	}
	return dir
}

func TestARootOfItsThreePassingSetsPasses(t *testing.T) {
	if got := problems(root(t, map[string]string{"detect/helpers/wordlists/ok.txt": "one\n"})); len(got) != 0 {
		t.Fatalf("problems %q", got)
	}
}

// Knight's own templates pass in the set they stand in; the makers' come by the list, and the build's screen step reads the whole.
func TestKnightsOwnTemplatesPass(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "templates", "detect", "knight", "*.yaml"))
	if err != nil || len(paths) != 6 {
		t.Fatalf("%d templates: %v", len(paths), err)
	}
	held := map[string]string{}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		held["detect/knight/"+filepath.Base(path)] = string(data)
	}
	if got := problems(root(t, held)); len(got) != 0 {
		t.Errorf("problems %q", got)
	}
}

// Each case is one template in detect, and the screen names the problem given. A screen that
// reads lines alone passes them all.
func TestATemplateNucleiMustNotLoadHereIsRefused(t *testing.T) {
	block := func(key string) string {
		return "detect/bad.yaml: a " + key + " block, which this image does not run"
	}
	cases := []struct{ name, text, want string }{
		// Blocks and keys that are no plain request.
		{"javascript alone", "id: x\njavascript:\n  - code: 'x'\n", block("javascript")},
		{"code alone", "id: x\ncode:\n  - engine: [sh]\n", block("code")},
		{"headless alone", "id: x\nheadless:\n  - steps: []\n", block("headless")},
		{"file alone", "id: x\nfile:\n  - extensions: [all]\n", block("file")},
		{"fuzzing", httpTemplate + "    fuzzing:\n      - part: query\n",
			"detect/bad.yaml: a fuzzing section, nuclei's DAST mode, which this image does not run"},
		{"interactsh", strings.Replace(httpTemplate, "/login", "/login?x={{interactsh-url}}", 1),
			"detect/bad.yaml: an interactsh address, an out-of-band callback this image does not make"},
		{"flow", "id: x\nflow: http(1) && http(2)\n" + httpBody, "detect/bad.yaml: a flow that is more than its own requests, each once, joined by && and ||"},
		// Forms a reader of lines missed and nuclei's YAML reader takes as the block.
		{"double quoted key", "id: x\n\"javascript\":\n  - code: 'x'\n" + httpBody, block("javascript")},
		{"single quoted key", "id: x\n'code':\n  - engine: [sh]\n" + httpBody, block("code")},
		{"quoted dns key", "id: x\n\"dns\":\n  - name: '{{FQDN}}'\n" + httpBody, block("dns")},
		{"space before the colon", "id: x\njavascript :\n  - code: 'x'\n" + httpBody, block("javascript")},
		{"explicit key", "id: x\n? javascript\n:\n  - code: 'x'\n" + httpBody, block("javascript")},
		{"merge key", "id: x\ninfo:\n  name: x\n  severity: info\n  metadata: &more\n    tcp:\n      - inputs: [{data: x}]\n<<: *more\n" +
			"http:\n  - method: GET\n    path:\n      - '{{BaseURL}}/'\n", block("tcp")},
		{"fuzzing first in its request", "id: x\nhttp:\n  - fuzzing:\n      - part: query\n    method: GET\n    path:\n      - '{{BaseURL}}/'\n",
			"detect/bad.yaml: a fuzzing section, nuclei's DAST mode, which this image does not run"},
		{"fuzzing quoted", httpTemplate + "    \"fuzzing\":\n      - part: query\n",
			"detect/bad.yaml: a fuzzing section, nuclei's DAST mode, which this image does not run"},
		// No protocol block, a missing wordlist, interactsh in capitals.
		{"no protocol block", "id: x\ninfo:\n  name: x\n  severity: info\n", "detect/bad.yaml: its one protocol block is not http"},
		{"a missing wordlist", httpTemplate + "    payloads:\n      word: helpers/wordlists/missing.txt\n",
			"detect/bad.yaml: names helpers/wordlists/missing.txt, which its set folder does not hold"},
		{"interactsh in capitals", strings.Replace(httpTemplate, "/login", "/login?x={{INTERACTSH-URL}}", 1),
			"detect/bad.yaml: an interactsh address, an out-of-band callback this image does not make"},
		// Read as nuclei reads it: one YAML document, a mapping of known keys.
		{"nuclei's older name for http", "id: x\nrequests:\n  - method: GET\n    path:\n      - '{{BaseURL}}/'\n",
			"detect/bad.yaml: a top-level key requests, which the screen does not allow"},
		{"an unknown top-level key", httpTemplate + "variables:\n  a: b\n", "detect/bad.yaml: a top-level key variables, which the screen does not allow"},
		{"an unknown request key", httpTemplate + "    cookie-reuse: true\n", "detect/bad.yaml: a request key cookie-reuse, which the screen does not allow"},
		{"two documents", httpTemplate + "---\n" + httpTemplate, "detect/bad.yaml: holds more than one YAML document"},
		{"no document", "# nothing\n", "detect/bad.yaml: holds no YAML document"},
		{"a key twice", httpTemplate + "id: y\n", "detect/bad.yaml: cannot be read as a YAML mapping"},
		{"not a mapping", "- id\n- http\n", "detect/bad.yaml: cannot be read as a YAML mapping"},
		{"http not a list of requests", "id: x\nhttp: GET\n", "detect/bad.yaml: its http block is not a list of requests"},
		// Where a request goes: the target alone, asked by path.
		{"redirects followed, in letters", httpTemplate + "    redirects: 'true'\n", "detect/bad.yaml: a redirects that is not true or false"},
		{"a path to another host", strings.Replace(httpTemplate, "'{{BaseURL}}/login'", "'http://other.example/login'", 1),
			"detect/bad.yaml: a path that does not start at {{BaseURL}} or {{RootURL}}"},
		{"another host after the base, as a userinfo", strings.Replace(httpTemplate, "'{{BaseURL}}/login'", "'{{BaseURL}}@other.example/login'", 1),
			"detect/bad.yaml: a path that does not start at {{BaseURL}} or {{RootURL}}"},
		{"a raw request to another host", "id: x\nhttp:\n  - raw:\n      - |\n        GET http://other.example/ HTTP/1.1\n        Host: {{Hostname}}\n",
			"detect/bad.yaml: a raw request that does not ask a path on the target"},
		{"a raw annotation", "id: x\nhttp:\n  - raw:\n      - |\n        @Host: https://other.example:443\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n",
			"detect/bad.yaml: a raw request with an annotation line"},
		{"a raw request's Host", "id: x\nhttp:\n  - raw:\n      - |\n        GET / HTTP/1.1\n        Host: other.example\n",
			"detect/bad.yaml: a raw request whose Host line is not Host: {{Hostname}}"},
		{"a payload file not a wordlist", httpTemplate + "    payloads:\n      user: /etc/passwd\n",
			"detect/bad.yaml: a payload that is neither a list nor a wordlist of its set under helpers/"},
		// nuclei v3.11.1 gives a request's payloads the last word over the variables it makes from the target
		// (build_request.go's finalVars), so a payload named BaseURL puts another host where the path names the target.
		{"a payload in the target's place", httpTemplate + "    payloads:\n      BaseURL:\n        - http://other.example\n",
			"detect/bad.yaml: a payload named BaseURL, a variable nuclei makes from the target, whose place it would take"},
		// nuclei looks a variable up by its exact name, so this one would take no place; the screen refuses it in any case,
		// as it does interactsh.
		{"a payload named for nuclei's Hostname in another case", "id: x\nhttp:\n  - raw:\n      - |\n        GET / HTTP/1.1\n" +
			"        Host: {{Hostname}}\n    payloads:\n      hostname:\n        - other.example\n",
			"detect/bad.yaml: a payload named hostname, a variable nuclei makes from the target, whose place it would take"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := problems(root(t, map[string]string{"detect/bad.yaml": c.text})); !slices.Contains(got, c.want) {
				t.Fatalf("want %q among %q", c.want, got)
			}
		})
	}
}

// Each refused block beside an http block, so the list is held apart from the rule that
// the one protocol block is http.
func TestEachRefusedBlockBesideAnHTTPBlockIsRefused(t *testing.T) {
	for _, key := range []string{"javascript", "code", "headless", "file", "workflows", "self-contained", "dns", "tcp",
		"network", "ssl", "websocket", "whois"} {
		got := problems(root(t, map[string]string{"detect/bad.yaml": httpTemplate + key + ": x\n"}))
		want := "detect/bad.yaml: a " + key + " block, which this image does not run"
		if !slices.Equal(got, []string{want}) {
			t.Errorf("%s: want %q alone, got %q", key, want, got)
		}
	}
}

func TestTheRootHoldsItsThreeSetsAndEachHoldsATemplate(t *testing.T) {
	dir := root(t, map[string]string{"dast/ok.yaml": httpTemplate})
	want := "the templates root holds dast, default-logins, detect, file-read, kev-verify, services, not the sets detect, default-logins, file-read, kev-verify, services"
	if got := problems(dir); !slices.Equal(got, []string{want}) {
		t.Fatalf("got %q", got)
	}
	for _, name := range sets {
		dir = root(t, nil)
		if err := os.Remove(filepath.Join(dir, name, "ok.yaml")); err != nil {
			t.Fatal(err)
		}
		if got := problems(dir); !slices.Equal(got, []string{name + ": holds no template"}) {
			t.Fatalf("got %q", got)
		}
	}
}

// nuclei loads a .json template as well as a .yaml one, and the screen reads only .yaml files, so a file of any other
// kind in a set fails the build; a wordlist under helpers/wordlists/ passes.
func TestAnyFileOfASetButItsTemplatesAndTheirWordlistsIsRefused(t *testing.T) {
	for _, name := range []string{"x.json", "x.yml", "README.md", "helpers/wordlists/x.json", "helpers/other/x.txt"} {
		dir := root(t, map[string]string{"detect/helpers/wordlists/ok.txt": "one\n", "detect/" + name: "{\"id\": \"x\", \"code\": [{\"engine\": [\"sh\"]}]}\n"})
		want := "detect/" + name + ": neither a .yaml template the screen reads nor a wordlist under helpers/"
		if got := problems(dir); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: want %q alone, got %q", name, want, got)
		}
	}
}

func TestALinkInASetIsRefused(t *testing.T) {
	dir := root(t, nil)
	if err := os.Symlink(filepath.Join(dir, "detect", "ok.yaml"), filepath.Join(dir, "detect", "linked.yaml")); err != nil {
		t.Fatal(err)
	}
	if got := problems(dir); !slices.Equal(got, []string{"detect/linked.yaml: a link, which the screen does not follow"}) {
		t.Fatalf("got %q", got)
	}
}

// nuclei renders a raw request (its variables,
// its payloads and the helper functions it calls) before it reads @Host and @tls-sni from the start of any line, and it
// sends a raw request's line breaks as they stand. So the screen refuses those two words anywhere, in any case, in the
// template's text and in what its YAML decodes to; a payload value or a wordlist line that is not one line of text, or
// that holds a marker nuclei evaluates; a request that renders anything but the target's variables and its own payloads;
// a raw line that starts with @, a carriage return that ends no line, and an include directive. Each failed on the
// screen before this commit.
func TestARequestNucleiWouldRenderElsewhereIsRefused(t *testing.T) {
	const bad = "detect/bad.yaml: "
	const raw = "id: x\nhttp:\n  - raw:\n      - |\n        POST / HTTP/1.1\n        Host: {{Hostname}}\n\n"
	annotation := bad + "names @Host or @tls-sni, an annotation nuclei reads from the request it renders"
	renders := func(expression string) string {
		return bad + "a request that renders " + strconv.Quote(expression) + ", neither a variable nuclei makes from the target" +
			" nor a payload of its own request"
	}
	cases := []struct{ name, text, want string }{
		{"@Host in a raw body", raw + "        @Host: https://other.example:443\n", annotation},
		{"@tls-sni in a raw body", raw + "        @tls-sni: other.example\n", annotation},
		{"@timeout in a raw body", raw + "        @timeout: 300s\n", bad + "a raw request with an annotation line"},
		{"@Host in a payload value", raw + "        {{p}}\n    payloads:\n      p:\n        - \"x\\n@Host: https://other.example:443\"\n",
			annotation},
		{"@Host behind a YAML escape", raw + "        {{p}}\n    payloads:\n      p:\n        - \"x\\n\\x40Host: https://other.example\"\n",
			annotation},
		{"@HOST in a matcher", httpTemplate + "    matchers:\n      - type: word\n        words:\n          - '@HOST: x'\n", annotation},
		{"a line break in a payload value", "id: x\nhttp:\n  - raw:\n      - |\n        GET /{{p}} HTTP/1.1\n        Host: {{Hostname}}\n" +
			"    unsafe: true\n    payloads:\n      p:\n        - \"x HTTP/1.1\\r\\nHost: other.example\\r\\nX: y\"\n",
			bad + "a payload value with a carriage return or a line feed"},
		{"a carriage return alone in a header line", "id: x\nhttp:\n  - raw:\n      - \"GET / HTTP/1.1\\r\\nHost: {{Hostname}}\\r\\n" +
			"X: a\\rHost: other.example\\r\\n\\r\\n\"\n    unsafe: true\n", bad + "a raw request with a carriage return that ends no line"},
		{"a helper function's output", raw + "        {{base64_decode('QEhvc3Q6IGh0dHBzOi8vb3RoZXIuZXhhbXBsZQ==')}}\n",
			renders("{{base64_decode('QEhvc3Q6IGh0dHBzOi8vb3RoZXIuZXhhbXBsZQ==')}}")},
		{"an extractor's value", "id: x\nhttp:\n  - raw:\n      - |\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n      - |\n" +
			"        GET /{{token}} HTTP/1.1\n        Host: {{Hostname}}\n    extractors:\n      - type: regex\n        name: token\n" +
			"        internal: true\n        regex:\n          - 'token=(\\w+)'\n", renders("{{token}}")},
		{"a path that renders a helper function", strings.Replace(httpTemplate, "'{{BaseURL}}/login'", "'{{BaseURL}}/{{rand_base(5)}}'", 1),
			renders("{{rand_base(5)}}")},
		{"a § marker", raw + "        §token§\n", bad + "a request with a § marker, which nuclei evaluates"},
		{"a brace that opens no plain expression", raw + "        {{a{{Hostname}}}}\n", bad + "a request with a {{ that opens no plain expression"},
		{"a payload value with a marker", raw + "        {{p}}\n    payloads:\n      p:\n        - \"{{base64_decode('eA==')}}\"\n",
			bad + "a payload value with a {{ or § marker, which nuclei evaluates"},
		{"a payload value that is no text", raw + "        {{p}}\n    payloads:\n      p:\n        - {a: b}\n",
			bad + "a payload value that is not one line of text"},
		{"an include directive", strings.Replace(httpTemplate, "http:\n", "# !include:other.yaml\nhttp:\n", 1),
			bad + "an !include directive, which nuclei's preprocessor splices in before it reads the YAML"},
		{"an include directive in capitals", strings.Replace(httpTemplate, "http:\n", "#!INCLUDE:other.yaml\nhttp:\n", 1),
			bad + "an !include directive, which nuclei's preprocessor splices in before it reads the YAML"},
		// The check of this fix: nuclei pastes each value into the raw text where its expression stands
		// and only then reads the annotations, so a value that opens a line, or a value or two values that finish a
		// header's name, make what no piece holds alone. No raw line starts with {{ or §, and no header name holds {{.
		{"D1: a value that opens a line", raw + "        {{p}}Host: https://other.example:443\n    payloads:\n      p:\n        - \"@\"\n",
			bad + "a raw request with a line that starts with {{ or §, which a value nuclei renders could open"},
		{"D2: two values that open a line", raw + "        {{a}}{{b}}\n    attack: clusterbomb\n    payloads:\n      a:\n        - \"@Ho\"\n" +
			"      b:\n        - \"st: https://other.example:443\"\n",
			bad + "a raw request with a line that starts with {{ or §, which a value nuclei renders could open"},
		{"D3: a value that names a header", "id: x\nhttp:\n  - raw:\n      - |\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n" +
			"        {{p}}: other.example\n    payloads:\n      p:\n        - Host\n",
			bad + "a raw request with a header whose name holds {{, which a value nuclei renders could name"},
		{"a value that finishes a header's name", "id: x\nhttp:\n  - raw:\n      - |\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n" +
			"        Ho{{p}}: other.example\n    payloads:\n      p:\n        - st\n",
			bad + "a raw request with a header whose name holds {{, which a value nuclei renders could name"},
		{"a line that starts with §", raw + "        §token§\n",
			bad + "a raw request with a line that starts with {{ or §, which a value nuclei renders could open"},
		// An alias used a second time as a request's key. The screen's maps keep its last value, and nuclei's
		// structs refuse the template; the screen now refuses every anchor and alias, so the two agree.
		{"an alias as a key a second time", "id: x\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/'\n    &k payloads:\n" +
			"      a: [x]\n    *k :\n      b: [y]\n", bad + "a YAML anchor or alias, which the screen does not allow"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := problems(root(t, map[string]string{"detect/bad.yaml": c.text})); !slices.Contains(got, c.want) {
				t.Fatalf("want %q among %q", c.want, got)
			}
		})
	}
}

// The request line is no header: a colon after a value in its path names nothing, so the header rules start below it.
func TestARequestLineWithAColonAfterAValueIsNoHeader(t *testing.T) {
	text := "id: x\nhttp:\n  - raw:\n      - |\n        GET /a/{{p}}:b HTTP/1.1\n        Host: {{Hostname}}\n    payloads:\n      p:\n        - x\n"
	// The one problem is the second half's (effect.go), asked only of a template the first half passes.
	want := "detect/ok2.yaml: the screen cannot tell what it does to the target, so it is refused: a request that tries values from a list"
	if got := problems(root(t, map[string]string{"detect/ok2.yaml": text})); !slices.Equal(got, []string{want}) {
		t.Fatalf("problems %q", got)
	}
}

// YAML forms, each of which this screen refused with no
// test to hold it, so a later change to how the screen decodes cannot lose one unseen. Each failed on a screen that
// refuses nothing.
func TestTheYAMLFormsTheReadTriedAreRefused(t *testing.T) {
	block := func(key string) string {
		return "detect/bad.yaml: a " + key + " block, which this image does not run"
	}
	fuzzing := "detect/bad.yaml: a fuzzing section, nuclei's DAST mode, which this image does not run"
	cases := []struct{ name, text, want string }{
		{"a merge key inside a request", "id: x\ninfo:\n  name: x\n  severity: info\n  metadata:\n    extra: &f\n      fuzzing:\n" +
			"        - part: query\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/'\n    <<: *f\n", fuzzing},
		{"a flow mapping", "{id: x, javascript: [{code: x}], http: [{method: GET, path: ['{{BaseURL}}/']}]}\n", block("javascript")},
		{"a binary tag on a key", "id: x\n!!binary amF2YXNjcmlwdA==:\n  - code: 'x'\n" + httpBody, block("javascript")},
		{"an alias as the http list", "id: x\ninfo:\n  name: x\n  severity: info\n  metadata:\n    list: &r\n      - method: GET\n" +
			"        path:\n          - '{{BaseURL}}/'\n        fuzzing:\n          - part: query\nhttp: *r\n", fuzzing},
		{"an alias as a top-level key", "id: x\ninfo:\n  name: x\n  severity: info\n  metadata:\n    key: &k javascript\n*k :\n" +
			"  - code: x\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/login'\n", block("javascript")},
		{"a str tag on a key", "id: x\n!!str javascript:\n  - code: 'x'\n" + httpBody, block("javascript")},
		{"a local tag on a key", "id: x\n!x javascript:\n  - code: 'x'\n" + httpBody, block("javascript")},
		{"a document end, then a block", httpTemplate + "...\njavascript:\n  - code: 'x'\n",
			"detect/bad.yaml: holds more than one YAML document"},
		{"a quoted key against a plain one", httpTemplate + "\"id\": y\n", "detect/bad.yaml: cannot be read as a YAML mapping"},
		{"redirects: yes", httpTemplate + "    redirects: yes\n", "detect/bad.yaml: a redirects that is not true or false"},
		{"a byte order mark", "\ufeffid: x\njavascript:\n  - code: 'x'\n" + httpBody, block("javascript")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := problems(root(t, map[string]string{"detect/bad.yaml": c.text})); !slices.Contains(got, c.want) {
				t.Fatalf("want %q among %q", c.want, got)
			}
		})
	}
}

// nuclei puts each line of a wordlist into the request it renders, and renders the
// line too, so a wordlist a template names holds no @Host or @tls-sni, no carriage return (a line feed ends its line)
// and no marker nuclei evaluates. Each failed on the screen before this commit.
func TestAWordlistThatWouldChangeTheRequestIsRefused(t *testing.T) {
	const template = "id: x\nhttp:\n  - raw:\n      - |\n        POST / HTTP/1.1\n        Host: {{Hostname}}\n\n        x={{p}}\n" +
		"    payloads:\n      p: helpers/wordlists/w.txt\n"
	const at = "detect/bad.yaml: names helpers/wordlists/w.txt, a wordlist with "
	for _, c := range []struct{ name, lines, want string }{
		{"@Host", "ok\n@Host: https://other.example:443\n", at + "@Host or @tls-sni in it"},
		{"@tls-sni in capitals", "ok\n@TLS-SNI: other.example\n", at + "@Host or @tls-sni in it"},
		{"a carriage return", "ok\r\nx\n", at + "a carriage return in it"},
		{"a marker", "{{base64_decode('eA==')}}\n", at + "a {{ or § marker in it, which nuclei evaluates"},
		{"a § marker", "§token§\n", at + "a {{ or § marker in it, which nuclei evaluates"},
	} {
		got := problems(root(t, map[string]string{"detect/bad.yaml": template, "detect/helpers/wordlists/w.txt": c.lines}))
		if !slices.Equal(got, []string{c.want}) {
			t.Errorf("%s: want %q alone, got %q", c.name, c.want, got)
		}
	}
	if got := problems(root(t, map[string]string{"detect/bad.yaml": template, "detect/helpers/wordlists/w.txt": "ok\nx\n"})); !slices.Equal(got, []string{
		"detect/bad.yaml: it changes something on the target: its request's method is \"POST\"; no set of this image holds one, and " + needs[changes]}) {
		// The one problem is the second half's (effect.go), asked only of a template the first half passes.
		t.Errorf("a plain wordlist: got %q", got)
	}
	// A wordlist's name behind a YAML escape is in no line of the file's text, and nuclei reads it all the same.
	escaped := strings.Replace(template, "p: helpers/wordlists/w.txt", "p: \"helpers/\\x77ordlists/w.txt\"", 1)
	if got := problems(root(t, map[string]string{"detect/bad.yaml": escaped, "detect/helpers/wordlists/w.txt": "ok\n@Host: https://other.example:443\n"})); !slices.Equal(got, []string{at + "@Host or @tls-sni in it"}) {
		t.Errorf("a wordlist's name behind an escape: got %q", got)
	}
	// The same with a wordlist's line @ in place of the list's value. No line or value
	// holds @Host alone, and nuclei pastes them into one; the rule that no raw line starts with {{ refuses it.
	d4 := "id: x\nhttp:\n  - raw:\n      - |\n        POST / HTTP/1.1\n        Host: {{Hostname}}\n\n        {{p}}Host: https://other.example:443\n" +
		"    payloads:\n      p: helpers/wordlists/w.txt\n"
	want := "detect/bad.yaml: a raw request with a line that starts with {{ or §, which a value nuclei renders could open"
	if got := problems(root(t, map[string]string{"detect/bad.yaml": d4, "detect/helpers/wordlists/w.txt": "@\n"})); !slices.Contains(got, want) {
		t.Errorf("a wordlist's @: want %q among %q", want, got)
	}
}

// The build's step rests on the exit status, so it is held here: 0 and no output when
// the root passes, 1 and one line a problem when it does not, 2 and one line when the screen is not given one folder.
func TestTheExitStatusAndOutput(t *testing.T) {
	var out bytes.Buffer
	if status := run([]string{root(t, nil)}, &out); status != 0 || out.Len() != 0 {
		t.Fatalf("a passing root: status %d, output %q", status, out.String())
	}
	out.Reset()
	bad := root(t, map[string]string{"detect/bad.yaml": "id: x\njavascript:\n  - code: 'x'\n", "detect/x.json": "{}\n"})
	if status := run([]string{bad}, &out); status != 1 || strings.Count(out.String(), "\n") != len(problems(bad)) || len(problems(bad)) != 3 {
		t.Fatalf("a failing root: status %d, output %q", status, out.String())
	}
	for _, args := range [][]string{nil, {"a", "b"}} {
		out.Reset()
		if status := run(args, &out); status != 2 || out.String() != "screen: give one templates folder, or list RELEASE OWN, or lay LIST RELEASE OWN OUT\n" {
			t.Fatalf("%q: status %d, output %q", args, status, out.String())
		}
	}
}

// A redirect is followed on the target's own host and port alone (nuclei's host-redirects), ten times at most, so a list's requests
// and its rate can be told before it runs.
func TestARedirectIsFollowedOnItsOwnHostAloneAndTenTimesAtMost(t *testing.T) {
	const unlimited = "detect/bad.yaml: a request that follows redirects on its own host to a limit that is not a number from 0 to 10"
	const get = "id: x\ninfo:\n  name: x\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/x'\n"
	const raw = "id: x\ninfo:\n  name: x\n  severity: info\nhttp:\n  - raw:\n      - |\n        GET /x HTTP/1.1\n        Host: {{Hostname}}\n"
	for _, c := range []struct{ name, text, want string }{
		{"once", get + "    host-redirects: true\n    max-redirects: 1\n", ""},
		{"three times", get + "    host-redirects: true\n    max-redirects: 3\n", ""},
		{"a raw request", raw + "    host-redirects: true\n    max-redirects: 2\n", ""},
		{"a limit and nothing followed", get + "    max-redirects: 2\n", ""},
		{"not followed, in words", get + "    host-redirects: false\n    max-redirects: 2\n", ""},
		{"no limit, so nuclei's own ten", get + "    host-redirects: true\n", ""},
		{"a limit of none, which nuclei reads as ten", get + "    host-redirects: true\n    max-redirects: 0\n", ""},
		{"ten times", get + "    host-redirects: true\n    max-redirects: 10\n", ""},
		{"eleven times", get + "    host-redirects: true\n    max-redirects: 11\n", unlimited},
		{"less than none", get + "    host-redirects: true\n    max-redirects: -1\n", unlimited},
		{"a limit in letters", get + "    host-redirects: true\n    max-redirects: '2'\n", unlimited},
		{"a part of a time", get + "    host-redirects: true\n    max-redirects: 1.5\n", unlimited},
		{"yes in letters", get + "    host-redirects: 'true'\n    max-redirects: 2\n", "detect/bad.yaml: a host-redirects that is not true or false"},
		{"anywhere, which the wrapper holds to its own host", get + "    redirects: true\n    max-redirects: 2\n", ""},
		{"anywhere beside its own host", get + "    redirects: true\n    host-redirects: true\n    max-redirects: 2\n", ""},
		{"anywhere, eleven times", get + "    redirects: true\n    max-redirects: 11\n", unlimited},
		{"anywhere, sent as it stands", raw + "    unsafe: true\n    redirects: true\n", "detect/bad.yaml: a raw request sent as it stands that follows redirects"},
		{"a raw request sent as it stands", raw + "    unsafe: true\n    host-redirects: true\n    max-redirects: 2\n",
			"detect/bad.yaml: a raw request sent as it stands that follows redirects"},
	} {
		got := problems(root(t, map[string]string{"detect/bad.yaml": c.text}))
		if (c.want == "" && len(got) != 0) || (c.want != "" && !slices.Contains(got, c.want)) {
			t.Errorf("%s: want %q, got %q", c.name, c.want, got)
		}
	}
}

// A sign-in is sent once: a server's 307 or 308 would have the user name and the password sent again to a page it chooses.
func TestASignInFollowsNoRedirect(t *testing.T) {
	text := "id: x\ninfo:\n  name: x\n  severity: high\n  tags: default-login\nhttp:\n  - raw:\n      - |\n        POST /login HTTP/1.1\n        Host: {{Hostname}}\n\n" +
		"        user={{u}}&password={{p}}\n    payloads:\n      u: [admin]\n      p: [admin]\n    host-redirects: true\n    max-redirects: 2\n"
	want := "detect/bad.yaml: the screen cannot tell what it does to the target, so it is refused: a request that is no plain look follows redirects"
	if got := problems(root(t, map[string]string{"detect/bad.yaml": text})); !slices.Contains(got, want) {
		t.Errorf("want %q, got %q", want, got)
	}
}

// The wrapper starts nuclei with one limit for every request of a template it holds to its own host, so each of them must follow alike.
func TestATemplateTheWrapperHoldsFollowsAlikeInEveryRequest(t *testing.T) {
	const get = "id: x\ninfo:\n  name: x\n  severity: info\nhttp:\n"
	ask := func(follows string) string { return "  - method: GET\n    path: ['{{BaseURL}}/a']\n" + follows }
	const anywhere, own = "    redirects: true\n    max-redirects: 2\n", "    host-redirects: true\n    max-redirects: 2\n"
	const want = "detect/bad.yaml: a request that follows redirects beside one that follows others or none"
	for _, c := range []struct{ name, text, want string }{
		{"two alike", get + ask(anywhere) + ask(anywhere), ""}, {"one held and one of its own host", get + ask(anywhere) + ask(own), ""}, {"own host beside none", get + ask(own) + ask(""), ""},
		{"beside none", get + ask(anywhere) + ask(""), want}, {"beside another limit", get + ask(anywhere) + ask("    redirects: true\n    max-redirects: 3\n"), want},
	} {
		got := problems(root(t, map[string]string{"detect/bad.yaml": c.text}))
		if (c.want == "") != (len(got) == 0) || (c.want != "" && !slices.Contains(got, c.want)) {
			t.Errorf("%s: want %q, got %q", c.name, c.want, got)
		}
	}
}

// nuclei runs a flow as JavaScript, so only the names of the template's own requests, each once, and what joins them may stand in one.
func TestAFlowNamesItsOwnRequestsAndDoesNothingElse(t *testing.T) {
	const two = "info:\n  name: x\n  severity: info\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/a']\n  - method: GET\n    path: ['{{BaseURL}}/b']\n"
	for _, flow := range []string{"http(1) && http(2)", "http(1) || http(2)", "http(2) && http(1)", "(http(1) && http(2))", "http(1) && http(2);", "|\n  http(1) && http(2)"} {
		if got := problems(root(t, map[string]string{"detect/bad.yaml": "id: x\nflow: " + flow + "\n" + two})); len(got) != 0 {
			t.Errorf("%q: got %q", flow, got)
		}
	}
	const want = "detect/bad.yaml: a flow that is more than its own requests, each once, joined by && and ||"
	for _, flow := range []string{"http(1)", "http(1) && http(1)", "http(1) && http(3)", "http(1) && http(2) && http(2)", "http()", "http(1); http(2)", "http(1) & http(2)", "(http(1) && http(2)", "[1]", "''",
		"dns(1) && http(2)", "http(1) && set(2)", "http(1) && http(2) && template", "http(1,2)", "http(01) && http(2)", "|\n  http(1) && http(2)\n  http(1)", "\"http(1) \\n&& http(2)\""} {
		if got := problems(root(t, map[string]string{"detect/bad.yaml": "id: x\nflow: " + flow + "\n" + two})); !slices.Contains(got, want) {
			t.Errorf("%q: got %q", flow, got)
		}
	}
}

// The word interactsh names a callback, but for the header its server sends, which a template may look for.
func TestALookForACallbackServersHeaderAsksForNoCallback(t *testing.T) {
	matcher := func(name, part, words string) string {
		return httpTemplate + "    matchers:\n      - type: word\n        name: " + name + "\n        part: " + part + "\n        words: [" + words + "]\n"
	}
	if got := problems(root(t, map[string]string{"detect/bad.yaml": matcher("interactsh", "header", "X-Interactsh-Version")})); len(got) != 0 {
		t.Errorf("got %q", got)
	}
	const want = "detect/bad.yaml: an interactsh address, an out-of-band callback this image does not make"
	for _, text := range []string{matcher("a", "interactsh_protocol", "http"), matcher("a", "body", "'{{interactsh-url}}'"), matcher("a", "interactsh", "http"), matcher("interactsh-url", "body", "a"),
		httpTemplate + "    max-size: 10\n# interactsh\n"} {
		if got := problems(root(t, map[string]string{"detect/bad.yaml": text})); !slices.Contains(got, want) {
			t.Errorf("%q: got %q", text, got)
		}
	}
	for size, passes := range map[string]bool{"100": true, "0": false, "-1": false, "'100'": false, "1.5": false} {
		if got := problems(root(t, map[string]string{"detect/bad.yaml": httpTemplate + "    max-size: " + size + "\n"})); (len(got) == 0) != passes {
			t.Errorf("max-size %s: %q", size, got)
		}
	}
	for _, name := range []string{"Path", "PATH"} {
		text := strings.Replace(httpTemplate, "/login", "/{{"+name+"}}", 1) + "    payloads:\n      " + name + ": [a]\n"
		if got := problems(root(t, map[string]string{"detect/bad.yaml": text})); len(got) == 0 {
			t.Errorf("a list named %s passes", name)
		}
	}
}

// A matcher's own language has words that open a connection, ask a name server or wait, and none of those requests is in nuclei's count or
// goes at its rate. A page's own text may hold the same letters.
func TestAMatcherThatAsksForItselfIsRefused(t *testing.T) {
	const want = "detect/bad.yaml: a matcher or an extractor that asks or waits for itself, with "
	for _, call := range []string{"jarm(Hostname) == \"a\"", "contains(resolve(Host), \"a\")", "public_ip() == \"a\"", "wait_for(5)", "llm_prompt(\"a\", \"b\") == \"c\"", "JARM (Hostname) == \"a\""} {
		for _, kind := range []string{"matchers", "extractors"} {
			text := httpTemplate + "    " + kind + ":\n      - type: dsl\n        dsl: ['" + call + "']\n"
			if got := problems(root(t, map[string]string{"detect/bad.yaml": text})); !slices.ContainsFunc(got, func(line string) bool { return strings.HasPrefix(line, want) }) {
				t.Errorf("%s in %s: got %q", call, kind, got)
			}
		}
	}
	for _, more := range []string{"      - type: word\n        words: ['Promise.resolve(a)']\n", "      - type: dsl\n        dsl: ['contains(body, \"unresolve\")']\n"} {
		if got := problems(root(t, map[string]string{"detect/bad.yaml": httpTemplate + "    matchers:\n" + more})); len(got) != 0 {
			t.Errorf("%q: got %q", more, got)
		}
	}
}

// nuclei leaves some of its own variables empty: RDN, DN, TLD and SD for a target given by its address. A value taken from an answer under
// such a name would then stand in the next request, where nuclei v3.11.1 reads an @Host line of it as the host to ask. No template takes
// one under a name of nuclei's own.
func TestAValueTakenFromAnAnswerIsNeverNamedForTheTarget(t *testing.T) {
	text := func(name, kind string) string {
		return "id: x\ninfo:\n  name: x\n  severity: info\nhttp:\n  - raw:\n      - |\n        GET /a HTTP/1.1\n        Host: {{Hostname}}\n      - |\n        GET /b/{{" + name + "}} HTTP/1.1\n        Host: {{Hostname}}\n" +
			"    extractors:\n      - type: regex\n        name: " + name + "\n        " + kind + ": true\n        regex: ['.+']\n"
	}
	for _, name := range inputVariables {
		want := "detect/bad.yaml: an extractor named " + name + ", a variable nuclei makes from the target, whose place its value could take"
		if got := problems(root(t, map[string]string{"detect/bad.yaml": text(name, "internal")})); !slices.Contains(got, want) {
			t.Errorf("%s: got %q", name, got)
		}
	}
	plain := httpTemplate + "    extractors:\n      - type: regex\n        name: hostname\n        regex: ['.+']\n"
	if got := problems(root(t, map[string]string{"detect/bad.yaml": plain})); len(got) != 0 {
		t.Errorf("another name: %q", got)
	}
}

func TestAMatchersOwnWordsAskNothingEither(t *testing.T) {
	const said = "detect/bad.yaml: a matcher or an extractor that asks or waits for itself"
	for text, want := range map[string]bool{
		"      - type: word\n        words: ['{{wait_for(30)}}']\n": true, "      - type: word\n        words: ['{{resolve(body)}}']\n": true,
		"      - type: dsl\n        dsl: [\"jarm\\t(Hostname) == 'a'\"]\n": true, "      - type: word\n        words: [\"loader.resolve('a')\"]\n": false,
		"      - type: dsl\n        dsl: ['waitfor(30)']\n": true, "      - type: dsl\n        dsl: ['publicip() == body']\n": true, "      - type: dsl\n        dsl: ['llmprompt(body) == body']\n": true,
		"      - type: DSL\n        dsl: [\"jarm(Hostname) == 'a'\"]\n": true, "      - type: ' dsl'\n        dsl: [\"resolve(body) == 'a'\"]\n": true,
	} {
		plain := "id: x\ninfo:\n  name: x\n  severity: info\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/']\n    matchers:\n" + text
		got := slices.ContainsFunc(problems(root(t, map[string]string{"detect/bad.yaml": plain})), func(p string) bool { return strings.HasPrefix(p, said) })
		if got != want {
			t.Errorf("%s: %v", text, got)
		}
	}
}

func TestAYesIsNoTrue(t *testing.T) {
	for _, key := range []string{"disable-path-automerge", "stop-at-first-match", "unsafe"} {
		got := problems(root(t, map[string]string{"detect/bad.yaml": httpTemplate + "    " + key + ": yes\n"}))
		if want := "detect/bad.yaml: a " + key + " that is not true or false"; !slices.Contains(got, want) {
			t.Errorf("%s: %q", key, got)
		}
	}
}
