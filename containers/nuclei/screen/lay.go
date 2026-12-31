package main

// The list of the maker's templates, templates.lock, and the two commands that read and make it.
//
// Knight's repository holds none of the maker's templates but this list: one line for each template the screen passed, with
// its set, its path in the maker's release, the SHA-256 of its bytes and what it says of itself. Knight's own templates, under
// knight/ in their set's folder, have a line too, so the list names all the image holds. The image's build unpacks the release and
// runs `screen lay`, which copies the listed files alone, each held to its line. `screen` then judges the whole as it judges any
// set, so a file passes twice: it is the one that was listed, and it is fit.
//
// `screen list` makes the lines from a release and Knight's own folder: every web template that passes the screen, in the first set
// that may hold it. A person reads what a new release changes in the list, and nothing else brings a template in.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// The words that open the two kinds of line, beside a set's own name, and how many columns each has.
const (
	helperRow = "helper"
	columns   = 11
	// A line of the services set ends with the ports its template names, or a dash for one that asks any.
	serviceColumns = 12
	helperCols     = 3
	noValue        = "-"
	// What the national vulnerability database writes where it knows no weakness: NVD-CWE-noinfo and NVD-CWE-Other.
	noWeakness = "NVD-CWE-"
	// What stands before the redirects of a template the wrapper holds to the target's own host.
	heldMark = "held-"
	// Where a set's folder holds the templates Knight wrote itself.
	ownFolder = "knight/"
	// The set that holds one template, which file-read holds too: a plan made for that one check still runs it alone.
	oneCheck         = "kev-verify"
	oneCheckTemplate = "http/cves/2021/CVE-2021-43798.yaml"
)

var (
	templatePath = regexp.MustCompile(`^(http|knight|network)/[A-Za-z0-9._/-]+\.yaml$`)
	templateID   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	cveID        = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)
	cweID        = regexp.MustCompile(`^CWE-[0-9]{1,5}$`)
	hash         = regexp.MustCompile(`^[0-9a-f]{64}$`)
	productName  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	matcherName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._+/-]{0,63}$`)
	sendsForm    = regexp.MustCompile(`^(?:([1-9][0-9]{0,6})-)?([1-9][0-9]{0,6})$`)
	followsForm  = regexp.MustCompile(`^(held-)?(0|[1-9][0-9]?)$`)
	severities   = []string{"info", "low", "medium", "high", "critical", "unknown"}
)

// row is one template of the list, its columns in the file's order.
type row struct {
	set, path, sum, id, severity, cve, cwe string
	// The most requests it sends, without the redirects they follow, and the most redirects one of them may follow.
	requests, hops int
	// The fewest requests a run of it that matches nothing may send: fewer than the most only for one with a flow, which ends early.
	least int
	// Whether it would follow a redirect to any host, so that the wrapper must hold it to the target's own.
	held    bool
	product string
	// The names its matchers go by, which say what a template that knows many products saw, with bars between.
	names string
	// The ports a template of the services set names, with commas between; empty for any other set's.
	ports string
}

func (r row) String() string {
	cells := []string{r.set, r.path, r.sum, r.id, r.severity, r.cve, r.cwe, r.sends(), r.follows(), r.product, r.names}
	if r.set == services {
		cells = append(cells, r.ports)
	}
	return strings.Join(cells, "\t")
}

// sends is the requests column: the most, with the fewest before it when they are not the same, as in 1-3.
func (r row) sends() string {
	if r.least != r.requests {
		return strconv.Itoa(r.least) + "-" + strconv.Itoa(r.requests)
	}
	return strconv.Itoa(r.requests)
}

// follows is the redirects column: the most, with a word before it for a template the wrapper holds to the target's own host.
func (r row) follows() string {
	if r.held {
		return heldMark + strconv.Itoa(r.hops)
	}
	return strconv.Itoa(r.hops)
}

func sumOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// fewest is the least a flow sends when none of its answers is what it waits for: all of a request when nothing in it matches, which
// ends a flow of &&, or, when it stops at its first match, one and then the least of what follows. With an ||
// what does not match goes on to the next, so such a flow sends all it has.
func fewest(folder string, requests []any, order []int) int {
	least := 0
	for i := len(order) - 1; i >= 0; i-- {
		one, _ := requests[order[i]-1].(map[string]any)
		all, stops := sends(folder, one), one["stop-at-first-match"] == true
		switch {
		case i == len(order)-1, !stops:
			least = all
		default:
			least = min(all, 1+least)
		}
	}
	return least
}

// described is a template's line as the file itself says it, or why it can have none.
func described(folder, set, shown string, data []byte) (row, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return row{}, errors.New("cannot be read as a YAML mapping")
	}
	info, _ := doc["info"].(map[string]any)
	id, _ := doc["id"].(string)
	severity, _ := info["severity"].(string)
	got := row{set: set, path: shown, sum: sumOf(data), id: id, severity: strings.ToLower(strings.TrimSpace(severity)), product: noValue, names: noValue}
	if !templateID.MatchString(id) {
		return row{}, errors.New("its id is no plain name")
	}
	if !slices.Contains(severities, got.severity) {
		return row{}, errors.New("its severity is not one of nuclei's")
	}
	classification, _ := info["classification"].(map[string]any)
	for _, one := range []struct {
		key  string
		form *regexp.Regexp
		into *string
	}{{"cve-id", cveID, &got.cve}, {"cwe-id", cweID, &got.cwe}} {
		ids, err := idsOf(classification[one.key], one.form)
		if err != nil {
			return row{}, fmt.Errorf("its %s is not a list of ids", one.key)
		}
		*one.into = ids
	}
	metadata, _ := info["metadata"].(map[string]any)
	if product, ok := metadata["product"].(string); ok && productName.MatchString(product) {
		got.product = product
	}
	var names []string
	block := "http"
	if set == services {
		block = "tcp"
	}
	requests, _ := doc[block].([]any)
	for _, item := range requests {
		request, _ := item.(map[string]any)
		matchers, _ := request["matchers"].([]any)
		for _, one := range matchers {
			matcher, _ := one.(map[string]any)
			if name, ok := matcher["name"].(string); ok && matcherName.MatchString(name) {
				names = append(names, name)
			}
		}
		if set != services {
			got.requests += sends(folder, request)
			got.hops = max(got.hops, hopsOf(request))
		}
	}
	got.least, got.held = got.requests, held(requests)
	if set == services {
		var read service
		if err := yaml.Unmarshal(data, &read); err != nil {
			return row{}, errors.New("does not read as nuclei reads it")
		}
		// nuclei's log leaves out a talk that ended before its last answer, so one line is the least it writes.
		got.requests, got.least, got.ports = connections(read), 1, portsColumn(read)
	}
	// A flow ends at the first of its requests that settles it, so one that matches nothing may send no more than its first.
	if order := flowOrder(doc["flow"], len(requests)); order != nil {
		if flow, _ := doc["flow"].(string); !strings.Contains(flow, "||") {
			got.least = fewest(folder, requests, order)
		}
	}
	if len(names) > 0 {
		slices.Sort(names)
		got.names = strings.Join(slices.Compact(names), "|")
	}
	return got, nil
}

// idsOf is the ids of one kind a template names, in upper case with commas between, or a dash when it names none.
func idsOf(value any, form *regexp.Regexp) (string, error) {
	if value == nil {
		return noValue, nil
	}
	var ids []string
	for _, id := range listed(value) {
		id = strings.ToUpper(id)
		if strings.HasPrefix(id, noWeakness) {
			continue
		}
		if !form.MatchString(id) {
			return "", errors.New("no id")
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return noValue, nil
	}
	return strings.Join(ids, ","), nil
}

// sends is the most requests nuclei sends for one http request of a template: each of its paths or raw texts with each
// value of the payloads they name. A list no request names makes none: nuclei v3.11.1 sent each such request once, whatever the
// list held.
func sends(folder string, request map[string]any) int {
	count := 0
	if paths, ok := request["path"]; ok {
		count += len(texts(paths))
	}
	count += len(rawTexts(request))
	return count * tries(sent(request, payloadValues(folder, request)), request["attack"])
}

// rows reads a list: its templates, and its wordlists by path with their hashes. Every line is held to its one form, in the
// list's one order, so a list has one spelling.
func rows(text string) ([]row, map[string]string, error) {
	var templates []row
	helpers := map[string]string{}
	previous, ids, paths := "", map[string]row{}, map[string]row{}
	body, ended := strings.CutSuffix(text, "\n")
	if !ended {
		return nil, nil, errors.New("the list does not end with a line feed")
	}
	for n, line := range strings.Split(body, "\n") {
		wrong := func(why string) error { return fmt.Errorf("line %d of the list: %s", n+1, why) }
		if strings.HasPrefix(line, "#") {
			if previous != "" {
				return nil, nil, wrong("a comment below the first row")
			}
			continue
		}
		if line <= previous {
			return nil, nil, wrong("out of order")
		}
		previous = line
		cells := strings.Split(line, "\t")
		if cells[0] == helperRow {
			if len(cells) != helperCols || !wordlistPath.MatchString(cells[1]) || !hash.MatchString(cells[2]) || helpers[cells[1]] != "" {
				return nil, nil, wrong("not a wordlist and its hash")
			}
			helpers[cells[1]] = cells[2]
			continue
		}
		wide := columns
		if cells[0] == services {
			wide = serviceColumns
		}
		if len(cells) != wide || !inFolder(cells[0], cells[1]) || !slices.Contains(sets, cells[0]) || !cleanTemplate(cells[1]) || !hash.MatchString(cells[2]) {
			return nil, nil, wrong("not a set, a template and its hash")
		}
		sent, followed := sendsForm.FindStringSubmatch(cells[7]), followsForm.FindStringSubmatch(cells[8])
		if sent == nil || followed == nil {
			return nil, nil, wrong("not a count of requests and of redirects")
		}
		one := row{set: cells[0], path: cells[1], sum: cells[2], id: cells[3], severity: cells[4], cve: cells[5], cwe: cells[6], held: followed[1] != "", product: cells[9], names: cells[10]}
		one.requests, _ = strconv.Atoi(sent[2])
		one.hops, _ = strconv.Atoi(followed[2])
		one.least = one.requests
		if sent[1] != "" {
			one.least, _ = strconv.Atoi(sent[1])
		}
		if cells[0] == services {
			one.ports = cells[11]
			if _, ok := portsOf(one.ports); (!ok && one.ports != noValue) || one.ports == "" {
				return nil, nil, wrong("not a list of ports")
			}
		}
		if one.sends() != cells[7] || one.least > one.requests || (one.held && one.hops < 1) {
			return nil, nil, wrong("not a count of requests and of redirects")
		}
		// A template may stand in a second set, as the same line and no other, so an id says one thing whatever set ran it.
		same := one
		same.set = ""
		if byID, seen := ids[one.id]; seen && byID != same {
			return nil, nil, wrong("a template or an id for the second time")
		}
		if byPath, seen := paths[one.path]; seen && byPath != same {
			return nil, nil, wrong("a template or an id for the second time")
		}
		ids[one.id], paths[one.path] = same, same
		templates = append(templates, one)
	}
	if len(templates) == 0 {
		return nil, nil, errors.New("the list names no template")
	}
	return templates, helpers, nil
}

// inFolder is whether a template's path is one its set may hold: a check of a service from the release's folder of them, any other set's
// from the web checks', or either from Knight's own.
func inFolder(set, shown string) bool {
	return strings.HasPrefix(shown, ownFolder) || (set == services) == strings.HasPrefix(shown, servicesFolder+"/")
}

func cleanTemplate(shown string) bool {
	return templatePath.MatchString(shown) && path.Clean(shown) == shown
}

// plainFile reads a file of the release by its path in it, or refuses it: every step to it is a folder and it is a file, no link.
func plainFile(release, shown string) ([]byte, error) {
	at := release
	steps := strings.Split(shown, "/")
	for i, step := range steps {
		at = filepath.Join(at, step)
		info, err := os.Lstat(at)
		if err != nil || (i < len(steps)-1 && !info.IsDir()) || (i == len(steps)-1 && !info.Mode().IsRegular()) {
			return nil, errors.New("the release holds no such file")
		}
	}
	return os.ReadFile(at)
}

// lay copies Knight's own sets and every file of the list into out, which must not exist, and gives each problem in fixed words.
// A file whose bytes, or whose words of itself, are not its line's is one.
func lay(list, release, own, out string) []string {
	text, err := os.ReadFile(list)
	if err != nil {
		return []string{"the list cannot be read"}
	}
	templates, helpers, err := rows(string(text))
	if err != nil {
		return []string{err.Error()}
	}
	if _, err := os.Lstat(out); err == nil {
		return []string{"the folder to lay them in is there already"}
	}
	var found []string
	named := map[string]bool{}
	for _, one := range templates {
		named[one.set+"/"+one.path] = true
	}
	if err := ownTemplates(own, func(set, shown string) error {
		if !named[set+"/"+shown] {
			found = append(found, set+"/"+shown+": a template of Knight's own that the list does not name")
		}
		return nil
	}); err != nil {
		return []string{"Knight's own templates cannot be read"}
	}
	put := func(set, shown string, data []byte) {
		to := filepath.Join(out, set, filepath.FromSlash(shown))
		if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
			found = append(found, set+"/"+shown+": cannot be laid")
			return
		}
		file, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			found = append(found, set+"/"+shown+": cannot be laid")
			return
		}
		_, err = file.Write(data)
		if err = errors.Join(err, file.Close()); err != nil {
			found = append(found, set+"/"+shown+": cannot be laid")
		}
	}
	held := map[string]bool{}
	for _, one := range templates {
		held[one.set] = true
	}
	for _, shown := range sortedKeysOf(helpers) {
		data, err := plainFile(release, shown)
		if err != nil || sumOf(data) != helpers[shown] {
			found = append(found, shown+": not the file the list names")
			continue
		}
		for _, set := range sets {
			if held[set] {
				put(set, shown, data)
			}
		}
	}
	for _, one := range templates {
		from := release
		if strings.HasPrefix(one.path, ownFolder) {
			from = filepath.Join(own, one.set)
		}
		data, err := plainFile(from, one.path)
		if err != nil || sumOf(data) != one.sum {
			found = append(found, one.path+": not the file the list names")
			continue
		}
		put(one.set, one.path, data)
		if said, err := described(filepath.Join(out, one.set), one.set, one.path, data); err != nil {
			found = append(found, one.path+": "+err.Error())
		} else if said != one {
			found = append(found, one.path+": says of itself what its line does not")
		}
	}
	return found
}

// ownTemplates calls `each` with the set and the path in it of every file under own, Knight's folder of its own templates.
func ownTemplates(own string, each func(set, shown string) error) error {
	return filepath.WalkDir(own, func(at string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		relative, err := filepath.Rel(own, at)
		if err != nil {
			return err
		}
		set, shown, _ := strings.Cut(filepath.ToSlash(relative), "/")
		return each(set, shown)
	})
}

// list writes the line of each web template of a release that the screen passes, in the first set that may hold it and the one of kev-verify there too, of each of
// Knight's own, and of each wordlist one of the release's names. A template with no plain line of its own is left out and named on
// `aside`. Knight's own come first, so no template of the release takes the id of one.
func list(release, own string, out, aside io.Writer) error {
	var lines []string
	helpers, ids := map[string]bool{}, map[string]string{}
	if err := ownTemplates(own, func(set, shown string) error {
		data, err := plainFile(filepath.Join(own, set), shown)
		if err != nil {
			return err
		}
		said, err := described(filepath.Join(own, set), set, shown, data)
		if err != nil || !strings.HasPrefix(shown, ownFolder) || !cleanTemplate(shown) || ids[said.id] != "" {
			return errors.New(set + "/" + shown + " can have no line")
		}
		ids[said.id] = shown
		lines = append(lines, said.String())
		return nil
	}); err != nil {
		return err
	}
	walk := func(at string, entry fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !entry.Type().IsRegular() || !strings.HasSuffix(at, ".yaml") {
			return nil
		}
		relative, err := filepath.Rel(release, at)
		if err != nil {
			return err
		}
		shown := filepath.ToSlash(relative)
		for _, name := range sets {
			if (name == services) != strings.HasPrefix(shown, servicesFolder+"/") || len(template(release, name, shown)) > 0 {
				continue
			}
			data, err := os.ReadFile(at)
			if err != nil {
				return err
			}
			said, err := described(release, name, shown, data)
			switch {
			case err != nil:
				fmt.Fprintf(aside, "%s: %s\n", shown, err)
			case !cleanTemplate(shown):
				fmt.Fprintf(aside, "%s: its path is no plain one\n", shown)
			case ids[said.id] != "":
				fmt.Fprintf(aside, "%s: its id is that of %s\n", shown, ids[said.id])
			default:
				ids[said.id] = shown
				lines = append(lines, said.String())
				if shown == oneCheckTemplate {
					said.set = oneCheck
					lines = append(lines, said.String())
				}
				for _, named := range wordlist.FindAllString(string(data), -1) {
					helpers[named] = true
				}
			}
			break
		}
		return nil
	}
	for _, folder := range []string{"http", servicesFolder} {
		if err := filepath.WalkDir(filepath.Join(release, folder), walk); err != nil {
			return err
		}
	}
	for named := range helpers {
		data, err := plainFile(release, named)
		if err != nil {
			return err
		}
		lines = append(lines, strings.Join([]string{helperRow, named, sumOf(data)}, "\t"))
	}
	slices.Sort(lines)
	var text bytes.Buffer
	for _, line := range lines {
		text.WriteString(line + "\n")
	}
	_, err := out.Write(text.Bytes())
	return err
}

func sortedKeysOf(m map[string]string) []string {
	var keys []string
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
