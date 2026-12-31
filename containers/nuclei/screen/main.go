// Command screen is the nuclei image's template screen. The image's build runs it in the builder stage, with no
// network, over the reviewed template sets, and copies the sets into the image only once it passes, so no image holds a
// template the screen refused.
//
// It reads each template with gopkg.in/yaml.v3, the reader nuclei v3.11.1 parses templates with, so the screen and
// nuclei see the same keys: a quoted key, a space before the colon, an explicit key or a merge key reads here as nuclei
// reads it. A reader of lines would read each of those as no key at all.
//
// The rules. The templates root holds exactly the three set folders, detect, default-logins and kev-verify, one for each
// nuclei profile, and each holds at least one template. A set holds .yaml templates and the wordlists they name under
// helpers/wordlists/ alone, and no link: nuclei loads a .json template too, so any other file fails. Each template is
// one YAML document, a mapping whose keys are id, info and http alone, so it has no javascript, code, headless, file,
// flow, workflows, self-contained, dns, tcp, network, ssl, websocket or whois block, and no requests block, nuclei's
// older name for http. Its http block is a list of requests, each a mapping of the keys Knight's sets use
// (requestKeys), so it has no fuzzing section, nuclei's dynamic application security testing (DAST) mode. No request
// follows redirects; each path starts at {{BaseURL}} or {{RootURL}}; a raw request asks a path on the target, no line
// of it starts with @, {{ or §, no header's name holds {{ (nuclei pastes its values in before it reads a line, so a
// value must never open one or name a header), no carriage return in it ends no line, and it names no Host but
// {{Hostname}}; a path or a raw
// request renders only the variables nuclei makes from the target and its own payloads, so no helper function and no
// value an extractor took; a payload is a list of values, each one line of text with no {{ or § marker, or a wordlist of
// the template's own set under helpers/wordlists/, named for none of the variables nuclei makes from the target
// (inputVariables); and every wordlist a template names is there, with no @Host, @tls-sni, carriage return or marker in
// it. nuclei renders a raw request before it reads its annotations, so no template holds @Host or @tls-sni anywhere,
// in its text or in what its YAML decodes to, in any case; and none holds an !include directive, which nuclei's
// preprocessor splices in before it reads the YAML, or a YAML anchor or alias, which the screen's maps and nuclei's
// structs read apart when an alias is a key twice. No template names interactsh, in any case: an out-of-band callback
// this image does not make.
//
// A template that passes all of this goes where it may. What it does there is the screen's second half, effect.go: it
// looks, signs in or reads a file, each in the set whose profile is approved for it, and one that changes something, runs a
// command or does what the screen cannot tell is refused.
//
// Its exit status is 0 with no output when the root passes, 1 with one line for each problem when it does not, and 2
// with one line when it is not given exactly one folder.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// The three reviewed sets, one for each nuclei profile, as containers/nuclei/scan.py runs them and src/knight/profile.py
// (NUCLEI_SETS) holds the profiles to them.
var sets = []string{"detect", "default-logins", "kev-verify"}

// The top-level keys a template may have.
var topKeys = map[string]bool{"id": true, "info": true, "http": true}

// The top-level blocks of a nuclei template that run something other than an HTTP request Knight reviewed, each refused
// in its own words.
var refusedBlocks = map[string]bool{"javascript": true, "code": true, "headless": true, "file": true, "flow": true,
	"workflows": true, "self-contained": true, "dns": true, "tcp": true, "network": true, "ssl": true, "websocket": true,
	"whois": true}

// The keys an http request may have: those Knight's sets use, and no other.
var requestKeys = map[string]bool{"attack": true, "disable-path-automerge": true, "extractors": true, "matchers": true,
	"matchers-condition": true, "method": true, "path": true, "payloads": true, "raw": true, "redirects": true,
	"stop-at-first-match": true, "threads": true, "unsafe": true}

// The variables nuclei makes from the target it is given: KnownVariables in its pkg/protocols/utils/variables.go, and
// ip from pkg/protocols/common/contextargs/variables.go. nuclei v3.11.1 gives a request's payloads the last word over
// them (finalVars in pkg/protocols/http/build_request.go), so a payload of one of these names would put its own value
// where a template names the target: a path that starts at {{BaseURL}} would ask another host, and a raw request's
// Host: {{Hostname}} would name another site.
var inputVariables = []string{"BaseURL", "RootURL", "Hostname", "Host", "Port", "Path", "Query", "File", "Scheme",
	"Input", "FQDN", "RDN", "DN", "TLD", "SD", "ip"}

var (
	// A wordlist's path in its set, named anywhere in a template; wordlistPath is the same path alone.
	wordlist     = regexp.MustCompile(`helpers/wordlists/[A-Za-z0-9._-]+\.txt`)
	wordlistPath = regexp.MustCompile(`^helpers/wordlists/[A-Za-z0-9._-]+\.txt$`)
	// A raw request's first line: a method, a path on the target, and the HTTP version.
	requestLine = regexp.MustCompile(`^[A-Z]+ /[^ ]* HTTP/[0-9](\.[0-9])?$`)
	// An expression nuclei renders in a request, {{ }} around text with no brace in it.
	expression = regexp.MustCompile(`\{\{([^{}]*)\}\}`)
)

// The two annotations that move a raw request, in lower case: @Host sets the host nuclei connects to and @tls-sni the
// TLS name (pkg/protocols/http/request_annotations.go). nuclei reads them from the start of any line of a raw request
// after it has rendered it, so the screen refuses them anywhere, in any case.
var annotations = []string{"@host", "@tls-sni"}

// onTarget is whether a request path is the target's own: {{BaseURL}} or {{RootURL}}, then nothing, a path or a query,
// so no `@` after it can make another host the URL's (a userinfo) and no other text can lengthen its name.
func onTarget(path string) bool {
	for _, base := range []string{"{{BaseURL}}", "{{RootURL}}"} {
		if rest, ok := strings.CutPrefix(path, base); ok {
			return rest == "" || strings.HasPrefix(rest, "/") || strings.HasPrefix(rest, "?")
		}
	}
	return false
}

// problems is each problem with the templates under root, in fixed words; none when it passes.
func problems(root string) []string {
	var found []string
	entries, err := os.ReadDir(root)
	if err != nil {
		return []string{"the templates root cannot be read"}
	}
	var present []string
	for _, entry := range entries {
		present = append(present, entry.Name())
	}
	want := slices.Clone(sets)
	sort.Strings(want)
	if !slices.Equal(present, want) {
		held := strings.Join(present, ", ")
		if held == "" {
			held = "nothing"
		}
		found = append(found, fmt.Sprintf("the templates root holds %s, not the three sets %s", held, strings.Join(sets, ", ")))
	}
	for _, name := range sets {
		found = append(found, set(filepath.Join(root, name), name)...)
	}
	return found
}

// set is each problem of one set folder.
func set(folder, name string) []string {
	var found, templates []string
	var files []string
	err := filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == folder {
			return nil
		}
		shown := filepath.ToSlash(strings.TrimPrefix(path, folder+string(filepath.Separator)))
		switch {
		case entry.Type()&fs.ModeSymlink != 0:
			found = append(found, fmt.Sprintf("%s/%s: a link, which the screen does not follow", name, shown))
		case entry.IsDir():
		case strings.HasSuffix(shown, ".yaml"):
			templates = append(templates, shown)
		case wordlistPath.MatchString(shown):
			files = append(files, shown)
		default:
			found = append(found, fmt.Sprintf("%s/%s: neither a .yaml template the screen reads nor a wordlist under helpers/wordlists/", name, shown))
		}
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		found = append(found, fmt.Sprintf("%s: cannot be read", name))
	}
	if len(templates) == 0 {
		found = append(found, fmt.Sprintf("%s: holds no template", name))
	}
	for _, shown := range templates {
		found = append(found, template(folder, name, shown)...)
	}
	return found
}

// template is each problem of one template, read as nuclei reads it.
func template(folder, set, shown string) []string {
	at := set + "/" + shown
	data, err := os.ReadFile(filepath.Join(folder, filepath.FromSlash(shown)))
	if err != nil {
		return []string{at + ": cannot be read"}
	}
	// The file's own text, in any case: the words nuclei's DSL and an interactsh address take, the annotations, and the
	// include directive nuclei's preprocessor reads in a comment before it reads the YAML.
	found := checkText(at, string(data))
	if strings.Contains(strings.ToLower(string(data)), "!include") {
		found = append(found, at+": an !include directive, which nuclei's preprocessor splices in before it reads the YAML")
	}
	for _, named := range unique(wordlist.FindAllString(string(data), -1)) {
		found = append(found, checkWordlist(at, folder, named)...)
	}
	// An anchor or an alias: the screen's maps and nuclei's structs do not read an alias used twice as a key alike.
	var node yaml.Node
	if err := yaml.Unmarshal(data, &node); err == nil && hasAnchor(&node) {
		found = append(found, at+": a YAML anchor or alias, which the screen does not allow")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var doc map[string]any
	switch err := decoder.Decode(&doc); {
	case errors.Is(err, io.EOF):
		return append(found, at+": holds no YAML document")
	case err != nil:
		return append(found, at+": cannot be read as a YAML mapping")
	}
	var more any
	if err := decoder.Decode(&more); !errors.Is(err, io.EOF) {
		return append(found, at+": holds more than one YAML document")
	}
	// What the YAML decodes to, every key and value at any depth, read again: an escape such as \x40 hides a word from
	// the file's text and not from nuclei. A line feed between two pieces joins no word the check looks for.
	said := strings.Join(decoded(doc), "\n")
	found = append(found, checkText(at, said)...)
	for _, named := range unique(wordlist.FindAllString(said, -1)) {
		found = append(found, checkWordlist(at, folder, named)...)
	}
	for _, key := range sortedKeys(doc) {
		switch {
		case refusedBlocks[key]:
			found = append(found, fmt.Sprintf("%s: a %s block, which this image does not run", at, key))
		case !topKeys[key]:
			found = append(found, fmt.Sprintf("%s: a top-level key %s, which the screen does not allow", at, key))
		}
	}
	requests, ok := doc["http"]
	if !ok {
		return unique(append(found, at+": its one protocol block is not http"))
	}
	list, ok := requests.([]any)
	if !ok || len(list) == 0 {
		return unique(append(found, at+": its http block is not a list of requests"))
	}
	for _, item := range list {
		request, ok := item.(map[string]any)
		if !ok {
			found = append(found, at+": its http block is not a list of requests")
			continue
		}
		found = append(found, checkRequest(at, request)...)
	}
	// What the template does is asked of one whose requests go where they may, so each problem above is named by itself.
	if len(found) == 0 {
		found = checkEffect(at, folder, set, doc)
	}
	return unique(found)
}

// checkRequest is each problem of one http request: a key the screen does not allow, or a request that could reach past
// the target.
func checkRequest(at string, request map[string]any) []string {
	var found []string
	for _, key := range sortedKeys(request) {
		switch {
		case key == "fuzzing":
			found = append(found, at+": a fuzzing section, nuclei's DAST mode, which this image does not run")
		case !requestKeys[key]:
			found = append(found, fmt.Sprintf("%s: a request key %s, which the screen does not allow", at, key))
		}
	}
	if redirects, ok := request["redirects"]; ok && redirects != false {
		found = append(found, at+": a request that follows redirects")
	}
	// The names a path or a raw request may render: the variables nuclei makes from the target, and its own payloads.
	names := map[string]bool{}
	for _, name := range inputVariables {
		names[name] = true
	}
	payloads, hasPayloads := request["payloads"]
	named, isMap := payloads.(map[string]any)
	for name := range named {
		names[name] = true
	}
	if paths, ok := request["path"]; ok {
		for _, path := range texts(paths) {
			if !onTarget(path) {
				found = append(found, at+": a path that does not start at {{BaseURL}} or {{RootURL}}")
			}
			found = append(found, checkRenders(at, path, names)...)
		}
	}
	if raws, ok := request["raw"]; ok {
		for _, raw := range texts(raws) {
			found = append(found, checkRaw(at, raw)...)
			found = append(found, checkRenders(at, raw, names)...)
		}
	}
	if hasPayloads {
		if !isMap {
			found = append(found, at+": a payload that is neither a list nor a wordlist of its set under helpers/wordlists/")
		}
		for _, name := range sortedKeys(named) {
			if isInputVariable(name) {
				found = append(found, fmt.Sprintf("%s: a payload named %s, a variable nuclei makes from the target, whose place it would take", at, name))
			}
			switch value := named[name].(type) {
			case []any:
				for _, item := range value {
					found = append(found, checkPayloadValue(at, item)...)
				}
			case string:
				if !wordlistPath.MatchString(value) {
					found = append(found, at+": a payload that is neither a list nor a wordlist of its set under helpers/wordlists/")
				}
			default:
				found = append(found, at+": a payload that is neither a list nor a wordlist of its set under helpers/wordlists/")
			}
		}
	}
	return found
}

// checkRaw is each problem of one raw request: its request line asks a path on the target, no line of it, header or
// body, starts with @, which nuclei reads as an annotation such as @Host, or with {{ or §, where a value nuclei pastes
// in could put one, no carriage return in it ends no line, no header's name holds {{, and its Host lines name
// {{Hostname}} alone.
func checkRaw(at, raw string) []string {
	var found []string
	if strings.Contains(strings.ReplaceAll(raw, "\r\n", ""), "\r") {
		found = append(found, at+": a raw request with a carriage return that ends no line")
	}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	start := 0
	for start < len(lines) && strings.TrimSpace(lines[start]) == "" {
		start++
	}
	for _, line := range lines[start:] {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "@") {
			found = append(found, at+": a raw request with an annotation line")
		}
		// nuclei pastes each value where its expression stands and then reads the annotations, so a value that opened a
		// line could open it with @: no line starts with a {{ }} expression or a § marker.
		if strings.HasPrefix(trimmed, "{{") || strings.HasPrefix(trimmed, "§") {
			found = append(found, at+": a raw request with a line that starts with {{ or §, which a value nuclei renders could open")
		}
	}
	first, firstAt := "", len(lines)
	for i := start; i < len(lines); i++ {
		if trimmed := strings.TrimSpace(lines[i]); trimmed != "" && !strings.HasPrefix(trimmed, "@") {
			first, firstAt = trimmed, i
			break
		}
	}
	if !requestLine.MatchString(first) {
		found = append(found, at+": a raw request that does not ask a path on the target")
	}
	for _, line := range lines[min(firstAt+1, len(lines)):] {
		if strings.TrimSpace(line) == "" {
			break // the headers end at the first blank line; what follows is the body
		}
		name, value, ok := strings.Cut(line, ":")
		// A header's name is the template's own text, so the Host rule reads the name nuclei sends.
		if ok && strings.Contains(name, "{{") {
			found = append(found, at+": a raw request with a header whose name holds {{, which a value nuclei renders could name")
		}
		if ok && strings.EqualFold(strings.TrimSpace(name), "host") && strings.TrimSpace(value) != "{{Hostname}}" {
			found = append(found, at+": a raw request whose Host line is not Host: {{Hostname}}")
		}
	}
	return found
}

// texts is the strings of a YAML list, or of one string; anything else gives one empty string, which no check passes.
func texts(value any) []string {
	switch value := value.(type) {
	case string:
		return []string{value}
	case []any:
		var out []string
		for _, item := range value {
			text, ok := item.(string)
			if !ok {
				text = ""
			}
			out = append(out, text)
		}
		return out
	}
	return []string{""}
}

// checkRenders is each problem of a path or a raw request as nuclei renders it: each {{ }} expression in it names a
// variable nuclei makes from the target or a payload of its own request, and no § marker stands in for one, so neither a
// helper function's output nor a value an extractor took from a response is put in the request.
func checkRenders(at, text string, names map[string]bool) []string {
	var found []string
	for _, match := range expression.FindAllStringSubmatch(text, -1) {
		if !names[match[1]] {
			found = append(found, fmt.Sprintf("%s: a request that renders %q, neither a variable nuclei makes from the target"+
				" nor a payload of its own request", at, match[0]))
		}
	}
	if strings.Contains(expression.ReplaceAllString(text, ""), "{{") {
		found = append(found, at+": a request with a {{ that opens no plain expression")
	}
	if strings.Contains(text, "§") {
		found = append(found, at+": a request with a § marker, which nuclei evaluates")
	}
	return found
}

// checkPayloadValue is each problem of one value of a payload list, which nuclei renders and then puts in the request:
// it is one line of text with no marker nuclei evaluates.
func checkPayloadValue(at string, item any) []string {
	var text string
	switch item := item.(type) {
	case string:
		text = item
	case int, int64, uint64, float64, bool:
		text = fmt.Sprint(item)
	default:
		return []string{at + ": a payload value that is not one line of text"}
	}
	var found []string
	if strings.ContainsAny(text, "\r\n") {
		found = append(found, at+": a payload value with a carriage return or a line feed")
	}
	if strings.Contains(text, "{{") || strings.Contains(text, "§") {
		found = append(found, at+": a payload value with a {{ or § marker, which nuclei evaluates")
	}
	return found
}

// checkText is each problem of a template's text, or of one key or value its YAML decodes to, in any case: an
// interactsh address, and an annotation that moves a raw request.
func checkText(at, text string) []string {
	var found []string
	lower := strings.ToLower(text)
	if strings.Contains(lower, "interactsh") {
		found = append(found, at+": an interactsh address, an out-of-band callback this image does not make")
	}
	for _, annotation := range annotations {
		if strings.Contains(lower, annotation) {
			found = append(found, at+": names @Host or @tls-sni, an annotation nuclei reads from the request it renders")
			break
		}
	}
	return found
}

// checkWordlist is each problem of a wordlist a template names: it is a file of the set, and none of its lines, which
// nuclei renders and puts in the request one by one, holds @Host or @tls-sni in any case, a carriage return (a line feed
// ends the line) or a marker nuclei evaluates.
func checkWordlist(at, folder, named string) []string {
	path := filepath.Join(folder, filepath.FromSlash(named))
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return []string{fmt.Sprintf("%s: names %s, which its set folder does not hold", at, named)}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return []string{fmt.Sprintf("%s: names %s, which cannot be read", at, named)}
	}
	var found []string
	lower := strings.ToLower(string(data))
	for _, annotation := range annotations {
		if strings.Contains(lower, annotation) {
			found = append(found, fmt.Sprintf("%s: names %s, a wordlist with @Host or @tls-sni in it", at, named))
			break
		}
	}
	if strings.Contains(lower, "\r") {
		found = append(found, fmt.Sprintf("%s: names %s, a wordlist with a carriage return in it", at, named))
	}
	if strings.Contains(lower, "{{") || strings.Contains(lower, "§") {
		found = append(found, fmt.Sprintf("%s: names %s, a wordlist with a {{ or § marker in it, which nuclei evaluates", at, named))
	}
	return found
}

// wordlistLines is each line of a wordlist checkWordlist has passed.
func wordlistLines(folder, named string) []string {
	data, err := os.ReadFile(filepath.Join(folder, filepath.FromSlash(named)))
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

// decoded is every key and every text value of a decoded YAML document, at any depth.
func decoded(value any) []string {
	switch value := value.(type) {
	case string:
		return []string{value}
	case []any:
		var out []string
		for _, item := range value {
			out = append(out, decoded(item)...)
		}
		return out
	case map[string]any:
		var out []string
		for _, key := range sortedKeys(value) {
			out = append(out, key)
			out = append(out, decoded(value[key])...)
		}
		return out
	case map[any]any:
		var out []string
		for key, item := range value {
			out = append(out, fmt.Sprint(key))
			out = append(out, decoded(item)...)
		}
		return out
	}
	return nil
}

// hasAnchor is whether a YAML node, or any node under it, carries an anchor or is an alias.
func hasAnchor(node *yaml.Node) bool {
	if node.Anchor != "" || node.Kind == yaml.AliasNode {
		return true
	}
	for _, child := range node.Content {
		if hasAnchor(child) {
			return true
		}
	}
	return false
}

// isInputVariable is whether a payload's name is one of the variables nuclei makes from the target, in any case: nuclei
// looks a variable up by its exact name, and the screen refuses the other cases too, as it does interactsh.
func isInputVariable(name string) bool {
	for _, known := range inputVariables {
		if strings.EqualFold(known, name) {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func unique(items []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, item := range items {
		if !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

// run screens the one folder args names, writes a line for each problem to out, and gives the exit status.
func run(args []string, out io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(out, "screen: give one templates folder")
		return 2
	}
	found := problems(args[0])
	for _, line := range found {
		fmt.Fprintln(out, line)
	}
	if len(found) > 0 {
		return 1
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout)) }
