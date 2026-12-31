package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// talk is a template of the services set with one request: what it sends, and what stands beside that.
func talk(inputs, more string) string {
	return "id: x\ninfo:\n  name: x\n  severity: info\ntcp:\n  - host: ['{{Hostname}}']\n" + inputs + more + "    matchers:\n      - type: word\n        words: [a]\n"
}

// The bytes are the whole of what a check does to a service, so only sequences a person has read pass, whole and in their order.
func TestACheckOfAServiceSendsAKnownGreetingOrNothing(t *testing.T) {
	inputs := func(lines ...string) string {
		out := "    inputs:\n"
		for _, line := range lines {
			out += "      - " + line + "\n"
		}
		return out
	}
	for _, c := range []struct{ name, sent string }{
		{"nothing", ""}, {"four zeros", inputs("{data: 00000000, type: hex}")}, {"an empty line", inputs(`{data: "\r\n"}`)}, {"a line feed", inputs(`{data: "\n", read: 1024}`)},
		{"Redis's state", inputs(`{data: "*1\r\n$4\r\ninfo\r\n"}`)}, {"a Java registry's greeting, in hexadecimal", inputs(`{data: "{{hex_decode('4a524d4900024b')}}"}`)},
		{"a controller asked twice", inputs("{data: '000000000005002b0e0200', type: hex, read: 200}", "{data: '000100000004005a0002', type: hex, read: 200}")},
	} {
		if got := refusals(t, services, talk(c.sent, "    port: 21\n")); len(got) != 0 {
			t.Errorf("%s: got %q", c.name, got)
		}
	}
	const unread = "services/bad.yaml: it sends a service what no person has read as a greeting"
	const odd = "services/bad.yaml: an input that is not plain bytes and how many to read"
	for _, c := range []struct{ name, sent, want string }{
		{"a sign-in", inputs(`{data: "USER anonymous\r\n"}`, `{data: "PASS anonymous\r\n"}`), unread}, {"a setting of a radio", inputs("{data: '01000000070b8140', type: hex}"), unread},
		{"a command", inputs(`{data: "eval 'x' 0\r\n"}`), unread}, {"a known greeting and one thing more", inputs(`{data: "\r\n"}`, `{data: "SHUTDOWN\r\n"}`), unread},
		{"half of a greeting", inputs("{data: '000000000005002b0e0200', type: hex, read: 200}"), unread}, {"a greeting's halves the other way round", inputs("{data: '000100000004005a0002', type: hex}", "{data: '000000000005002b0e0200', type: hex}"), unread},
		{"five zeros", inputs("{data: 0000000000, type: hex}"), unread}, {"zeros as text", inputs("{data: 00000000}"), unread},
		{"an expression", inputs(`{data: "{{randstr}}"}`), odd}, {"an expression beside bytes", inputs(`{data: "{{hex_decode('00')}}a"}`), odd}, {"a name in it", inputs(`{data: "EHLO {{Hostname}}\r\n"}`), odd},
		{"an odd number of digits", inputs("{data: '0', type: hex}"), odd}, {"a kind of its own", inputs("{data: a, type: text}"), odd}, {"a marker", inputs("{data: '§a§'}"), odd}, {"more read than there is room for", inputs(`{data: "\n", read: 99999999}`), odd},
	} {
		if got := refusals(t, services, talk(c.sent, "    port: 21\n")); !slices.Contains(got, c.want) {
			t.Errorf("%s: want %q, got %q", c.name, c.want, got)
		}
	}
	for n, one := range greetings {
		if len(one) == 0 || slices.ContainsFunc(greetings[:n], func(other []string) bool { return slices.Equal(one, other) }) {
			t.Errorf("greeting %d is empty, or there twice", n)
		}
	}
}

// A check of a service asks the call's own port and nothing else, by no other means than its one connection.
func TestACheckOfAServiceStaysAtTheCallsPort(t *testing.T) {
	const line = "    inputs:\n      - data: \"\\n\"\n"
	base := talk(line, "    port: 21,2121\n")
	if got := refusals(t, services, strings.Replace(base, "['{{Hostname}}']", "['{{Hostname}}', 'tls://{{Hostname}}']", 1)); len(got) != 0 {
		t.Errorf("inside TLS too: %q", got)
	}
	for _, c := range [][2]string{
		{"['{{Hostname}}']", "['{{Host}}:22']"}, {"['{{Hostname}}']", "[third.example:21]"}, {"['{{Hostname}}']", "['{{Hostname}}', 'udp://{{Hostname}}']"}, {"['{{Hostname}}']", "[]"},
		{"21,2121", "ftp"}, {"21,2121", "0"}, {"21,2121", "70000"}, {"21,2121", "'21,'"},
		{"    matchers:", "    payloads:\n      a: [b]\n    matchers:"}, {"    matchers:", "    threads: 9\n    matchers:"}, {"    matchers:", "    read-all: true\n    matchers:"}, {"    matchers:", "    read-size: 99999999\n    matchers:"},
		{"words: [a]", "words: [a]\n      - type: dsl\n        dsl: ['jarm(Hostname) == \"a\"']"}, {"tcp:\n", "variables:\n  a: b\ntcp:\n"}, {"tcp:\n", "flow: tcp(1)\ntcp:\n"}, {"tcp:\n", "http:\n  - path: ['{{BaseURL}}']\ntcp:\n"},
		{"      - data: \"\\n\"", "      - data: \"\\n\"\n        tls: true"}, {"words: [a]", "words: ['{{interactsh-url}}']"}, {"tcp:\n", "ssl:\n"}, {"tcp:\n", "network:\n"},
	} {
		text := strings.Replace(base, c[0], c[1], 1)
		if text == base {
			t.Fatalf("%q is not there", c[0])
		}
		if got := refusals(t, services, text); len(got) == 0 {
			t.Errorf("%q passes", c[1])
		}
	}
	// Neither kind stands in a set of the other.
	if got := refusals(t, services, httpTemplate); len(got) == 0 {
		t.Error("a web check stands among the services")
	}
	for _, set := range webSets {
		if got := refusals(t, set, base); len(got) == 0 {
			t.Errorf("a check of a service stands in %s", set)
		}
	}
}

// What a service answers may be a secret too; what it says to every caller, asked nothing, is none.
func TestACheckOfAServiceThatBringsHomeASecretIsRefused(t *testing.T) {
	const line = "    inputs:\n      - data: \"\\n\"\n"
	about := func(text, words string) string { return strings.Replace(text, "name: x", "name: "+words, 1) }
	for _, text := range []string{about(talk(line, ""), "X - Users Listing of usernames"), about(talk(line, ""), "X - Password Disclosure"), strings.Replace(talk(line, ""), "words: [a]", "words: ['password=']", 1)} {
		if got := refusals(t, services, text); len(got) != 1 || !strings.Contains(got[0], "it takes a secret from the target") {
			t.Errorf("got %q", got)
		}
	}
	for _, sent := range []string{"", "    inputs:\n      - data: 00000000\n        type: hex\n"} {
		if got := refusals(t, services, about(talk(sent, ""), "X < 1.2 - Username Enumeration")); len(got) != 0 {
			t.Errorf("a greeting: %q", got)
		}
	}
}

// The list says of a check of a service which ports it is for and how many connections it opens at most: nuclei first looks whether each
// port of a longer list is open, and keeps the call's own port for all of them.
func TestTheListSaysWhichPortsACheckOfAServiceIsFor(t *testing.T) {
	named := func(id, text string) string { return strings.Replace(text, "id: x", "id: "+id, 1) }
	two := talk("", "    port: 7002\n") + strings.SplitAfter(talk("", "    port: 7001\n"), "tcp:\n")[1]
	release := files(t, map[string]string{"network/a.yaml": named("a", serviceTemplateText), "network/b.yaml": named("b", talk("", "    port: 465, 25,465\n")), "network/c.yaml": named("c", talk("", "")),
		"network/d.yaml": named("d", two), "http/e.yaml": named("e", httpTemplate), "network/f.yaml": named("f", httpTemplate), "http/g.yaml": named("g", serviceTemplateText), "ssl/h.yaml": named("h", serviceTemplateText)})
	text, aside := listOf(t, release)
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		cells := strings.Split(line, "\t")
		got = append(got, strings.Join(append([]string{cells[0], cells[3], cells[7]}, cells[11:]...), " "))
	}
	if want := []string{"detect e 1", "services a 1 21", "services b 1 25,465", "services c 1 -", "services d 1-2 7001,7002"}; !slices.Equal(got, want) || aside != "" {
		t.Errorf("want %q, got %q and %q", want, got, aside)
	}
	if read, _, err := rows(text); err != nil || len(read) != 5 || read[2].ports != "25,465" || read[2].String() != strings.Split(text, "\n")[2] {
		t.Errorf("%v %v", read, err)
	}
	for _, c := range [][2]string{{"\t25,465\n", "\n"}, {"\t25,465\n", "\tftp\n"}, {"\t25,465\n", "\t\n"}, {"network/a.yaml", "http/a.yaml"}, {"detect\thttp/e.yaml", "detect\tnetwork/e.yaml"}} {
		if _, _, err := rows(strings.Replace(text, c[0], c[1], 1)); err == nil {
			t.Errorf("%q is read as %q", c[1], c[0])
		}
	}
	at, out := filepath.Join(t.TempDir(), "l"), filepath.Join(t.TempDir(), "sets")
	if err := os.WriteFile(at, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := lay(at, release, t.TempDir(), out); len(got) != 0 {
		t.Errorf("laid: %q", got)
	}
}

// One line end alone is asked of many services; kept open for what follows, it opens the setup menu of a serial gateway. And what a service
// answers never stands in a field of the line that says what matched.
func TestAServiceIsNotAskedForItsSetupMenuNorNamesAFieldOfTheLine(t *testing.T) {
	text := func(inputs, more string) string {
		return "id: x\ninfo:\n  name: x\n  severity: info\ntcp:\n  - inputs:\n" + inputs + "    host: ['{{Hostname}}']\n    port: 9999\n" + more + "    matchers:\n      - type: word\n        words: ['x']\n"
	}
	const enter = "      - data: \"\\r\\n\"\n"
	// Each named input sends a known greeting, so what refuses it is its name, and each refusal is held to its own words.
	named := func(name string) string { return enter + "        read: 1024\n        name: " + name + "\n" }
	kept := func(name string) string {
		return "services/bad.yaml: an answer kept as " + name + ", a field nuclei makes the line of a match from"
	}
	for inputs, want := range map[string]string{
		enter: "", enter + "      - read: 2048\n": "services/bad.yaml: it sends a service what no person has read as a greeting",
		named("hostname"): "", named("template-id"): kept("template-id"), named("Matched"): kept("Matched"),
	} {
		if got := refusals(t, services, text(inputs, "")); strings.Join(got, "\n") != want {
			t.Errorf("%q: got %q, want %q", inputs, got, want)
		}
	}
	if got := refusals(t, services, text(enter, "    extractors:\n      - type: regex\n        name: host\n        regex: ['v([0-9.]+)']\n")); strings.Join(got, "\n") != kept("host") {
		t.Errorf("an extractor named host: got %q", got)
	}
	if got := refusals(t, services, strings.Replace(text(enter, ""), "      - type: word\n", "      - 1: x\n        type: word\n", 1)); !slices.Contains(got, "services/bad.yaml: one of its matchers is not a mapping of plain keys") {
		t.Errorf("a matcher with a key that is no word: got %q", got)
	}
}

// The wrapper writes the call's port over each port a template names, so one it would not find is refused.
func TestAPortStandsOnALineOfItsOwn(t *testing.T) {
	const want = "services/bad.yaml: a port that does not stand on a line of its own as plain numbers"
	for port, passes := range map[string]bool{
		"    port: 21\n": true, "    port: 25, 465,587\n": true, "    port: 21\r\n": true, "": true, "    port: \"21\"\n": false, "    port:  21\n": false, "    \"port\": 21\n": false, "    port: 21 # ftp\n": false,
	} {
		if got := slices.Contains(refusals(t, services, talk("", port)), want); got == passes {
			t.Errorf("%q: %v", port, got)
		}
	}
}
