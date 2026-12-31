package main

// The screen's third part, for the services set: checks of a service that speaks no web request, such as a mail server, a file
// server or a database. nuclei opens a connection to the call's one port, sends what the template says and looks at what comes back.
//
// What such a check does lies in the bytes it sends, and no list of words tells one that asks for a name from one that sets
// a dial. So nothing is let in by a rule of shape: a template passes when everything it sends in one connection is one of the
// sequences of `greetings`, each read by a person against the protocol it speaks, or when it sends nothing. A sign-in, a
// session, a query, a file, a setting and a request to a third host are in none of them. PostgreSQL's begins a sign-in as a user that is not
// there, with no password, and never goes on.
//
// Certificate checks (nuclei's ssl block) have no set. For each certificate nuclei v3.11.1 reads, its client asks the address the
// certificate itself names whether it was withdrawn (projectdiscovery/tlsx v1.2.2, pkg/tlsx/clients/clients.go IsTLSRevoked), whatever
// the options say, so a target could choose a host for this container to call.

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// The set, and the folder of the release its templates come from.
const (
	services       = "services"
	servicesFolder = "network"
	maxReadSize    = 65536
	// What most checks of a file server send before they read its greeting: nothing it takes for a word.
	fourZeros = "\x00\x00\x00\x00"
)

// The keys a template of the set may have, and those of one of its requests.
var (
	serviceKeys = map[string]bool{"id": true, "info": true, "tcp": true}
	askKeys     = map[string]bool{"host": true, "port": true, "inputs": true, "read-size": true, "matchers": true, "matchers-condition": true, "extractors": true}
	inputKeys   = map[string]bool{"data": true, "type": true, "read": true, "name": true}
	// The fields nuclei makes the line of a match from (pkg/protocols/network/operators.go MakeResultEventItem). It copies what an input or an
	// extractor keeps over them, so a service could write its own.
	lineFields = map[string]bool{"template-id": true, "template-path": true, "template-info": true, "type": true, "host": true, "matched": true, "ip": true,
		"port": true, "request": true, "response": true, "raw": true, "data": true, "error": true, "url": true, "path": true, "scheme": true}
	// The target as the call names it, in the open or inside TLS. A host of its own, or the target's name with another port, is neither.
	serviceHosts = map[string]bool{"{{Hostname}}": true, "tls://{{Hostname}}": true}
	// The one expression an input may hold, alone: bytes written in hexadecimal, which nuclei undoes before it sends them.
	hexInput = regexp.MustCompile(`^\{\{hex_decode\(["']((?:[0-9A-Fa-f]{2})+)["']\)\}\}$`)
	portList = regexp.MustCompile(`^[1-9][0-9]{0,4}(, ?[1-9][0-9]{0,4})*$`)
)

// service is a template as nuclei's own structs read it: a number written without quotes stays the text it was, so 00000000 is four
// bytes and not the number none.
type service struct {
	TCP []struct {
		Host   []string `yaml:"host"`
		Port   string   `yaml:"port"`
		Inputs []struct {
			Data string `yaml:"data"`
			Type string `yaml:"type"`
			Read int    `yaml:"read"`
			Name string `yaml:"name"`
		} `yaml:"inputs"`
		ReadSize int `yaml:"read-size"`
	} `yaml:"tcp"`
}

// serviceTemplate is each problem of a template of the services set, whose text the caller has checked for an address of its own.
func serviceTemplate(at string, data []byte, doc map[string]any) []string {
	var found []string
	for _, key := range sortedKeys(doc) {
		if !serviceKeys[key] {
			found = append(found, fmt.Sprintf("%s: a top-level key %s, which a check of a service may not have", at, key))
		}
	}
	list, ok := doc["tcp"].([]any)
	if !ok || len(list) == 0 {
		return append(found, at+": its tcp block is not a list of requests")
	}
	for _, item := range list {
		request, ok := item.(map[string]any)
		if !ok {
			return append(found, at+": its tcp block is not a list of requests")
		}
		for _, key := range sortedKeys(request) {
			if !askKeys[key] {
				found = append(found, fmt.Sprintf("%s: a request key %s, which a check of a service may not have", at, key))
			}
		}
		inputs, _ := request["inputs"].([]any)
		for _, one := range inputs {
			input, _ := one.(map[string]any)
			for _, key := range sortedKeys(input) {
				if !inputKeys[key] {
					found = append(found, fmt.Sprintf("%s: an input key %s, which a check of a service may not have", at, key))
				}
			}
		}
		found = append(found, checkHelpers(at, request)...)
		for _, key := range []string{"inputs", "matchers", "extractors"} {
			items, isList := request[key].([]any)
			if _, there := request[key]; there && !isList {
				found = append(found, fmt.Sprintf("%s: its %s are not a list", at, key))
			}
			for _, item := range items {
				one, plain := item.(map[string]any)
				if !plain {
					found = append(found, fmt.Sprintf("%s: one of its %s is not a mapping of plain keys", at, key))
				}
				if name, _ := one["name"].(string); key != "matchers" && lineFields[strings.ToLower(name)] {
					found = append(found, fmt.Sprintf("%s: an answer kept as %s, a field nuclei makes the line of a match from", at, name))
				}
			}
		}
	}
	var read service
	speaksFirst := true
	if err := yaml.Unmarshal(data, &read); err != nil || len(read.TCP) != len(list) {
		return append(found, at+": its tcp block does not read as nuclei reads it")
	}
	if !onLines(data, read) {
		found = append(found, at+": a port that does not stand on a line of its own as plain numbers")
	}
	for _, request := range read.TCP {
		if len(request.Host) == 0 || slices.ContainsFunc(request.Host, func(host string) bool { return !serviceHosts[host] }) {
			found = append(found, at+": a host that is not the target at the call's own port")
		}
		if _, ok := portsOf(request.Port); !ok {
			found = append(found, at+": a port that is not a list of numbers")
		}
		if request.ReadSize < 0 || request.ReadSize > maxReadSize {
			found = append(found, fmt.Sprintf("%s: a read-size that is not a number from 0 to %d", at, maxReadSize))
		}
		var sent []string
		for _, input := range request.Inputs {
			bytes, ok := bytesOf(input.Data, input.Type)
			if !ok || input.Read < 0 || input.Read > maxReadSize {
				found = append(found, at+": an input that is not plain bytes and how many to read")
			}
			sent = append(sent, bytes)
		}
		speaksFirst = speaksFirst && (len(sent) == 0 || slices.Equal(sent, []string{fourZeros}))
		if !greets(sent) {
			found = append(found, at+": it sends a service what no person has read as a greeting")
		}
	}
	if len(found) > 0 {
		return found
	}
	return serviceHandsOver(at, doc, speaksFirst)
}

// serviceHandsOver is why what a service answers may bring home a secret or data of people, or nothing: the author's word for it, and
// what the matchers and extractors wait for, as for a look of the detect set. A service that is asked nothing says what it says to every
// caller, so of a check that looks at that alone the author's word tells of the hole and not of the answer.
func serviceHandsOver(at string, doc map[string]any, speaksFirst bool) []string {
	said := authorsWord(doc)
	refused := func(why string) []string { return []string{refusal(at, services, finding{takesSecret, why})} }
	if said.secret.effect != "" && !speaksFirst {
		return refused(said.secret.why)
	}
	if said.told != "" && !speaksFirst && !noSecret[said.id] {
		return refused("its author speaks of " + quoted(said.told))
	}
	for _, item := range doc["tcp"].([]any) {
		if word := secretProof.FindString(lookedFor(item.(map[string]any))); word != "" {
			return refused("its matcher looks for the value of " + quoted(word))
		}
	}
	return nil
}

// portsOf is each port a template names, in its order and each once; none for one that names no port. The second value is false for a
// text that is no list of ports.
func portsOf(text string) ([]int, bool) {
	if text == "" {
		return nil, true
	}
	if !portList.MatchString(text) {
		return nil, false
	}
	var out []int
	for _, part := range strings.Split(text, ",") {
		port, _ := strconv.Atoi(strings.TrimSpace(part))
		if port > 65535 {
			return nil, false
		}
		if !slices.Contains(out, port) {
			out = append(out, port)
		}
	}
	return out, true
}

// bytesOf is what nuclei sends for one input, as a Go string of bytes. The second value is false for one it would work out.
func bytesOf(data, kind string) (string, bool) {
	if found := hexInput.FindStringSubmatch(data); found != nil && kind == "" {
		data, kind = found[1], "hex"
	}
	switch kind {
	case "hex":
		undone, err := hex.DecodeString(data)
		return string(undone), err == nil
	case "":
		return data, !strings.Contains(data, "{{") && !strings.Contains(data, "§")
	}
	return "", false
}

// greets is whether what one connection sends is nothing, or one of the sequences a person has read.
func greets(sent []string) bool {
	return len(sent) == 0 || slices.ContainsFunc(greetings, func(known []string) bool { return slices.Equal(known, sent) })
}

// connections is the most connections nuclei opens for a template of the set: one for each host of each request. The wrapper hands nuclei a
// copy that names the call's one port alone (scan.py, at_one_port): for a list of ports nuclei first opens one more connection for each, all at
// the call's own port (pkg/protocols/network/request.go getOpenPorts), and logs none.
func connections(read service) int {
	count := 0
	for _, request := range read.TCP {
		count += len(request.Host)
	}
	return count
}

// portLine is a request's port as the wrapper finds it: on a line of its own, plain numbers with commas between.
var portLine = regexp.MustCompile(`(?m)^ +port: [0-9][0-9, ]*\r?$`)

// onLines is whether each port a template names stands on such a line, and nothing else does, so that the wrapper changes every one.
func onLines(data []byte, read service) bool {
	named := 0
	for _, request := range read.TCP {
		if request.Port != "" {
			named++
		}
	}
	return len(portLine.FindAll(data, -1)) == named
}

// portsColumn is the ports the requests of a template name between them, in rising order with commas between, or a dash when one of them
// names none and so asks any port.
func portsColumn(read service) string {
	var all []int
	for _, request := range read.TCP {
		ports, _ := portsOf(request.Port)
		if len(ports) == 0 {
			return noValue
		}
		all = append(all, ports...)
	}
	slices.Sort(all)
	var out []string
	for _, port := range slices.Compact(all) {
		out = append(out, strconv.Itoa(port))
	}
	return strings.Join(out, ",")
}

// greetings is each sequence of bytes a person has read against the protocol it speaks, and that asks a service who it is or what it
// offers, or says nothing it knows. Each is the whole of what one connection sends, in its order.
var greetings = [][]string{
	// Apple file sharing: its status.
	{"\x00\x03\x00\x01\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x0f\x00"},
	// Cassandra: eight lines it does not know.
	{"/n", "/n", "/n", "/n", "/n", "/n", "/n", "/n"},
	// Db2: which release it is.
	{"\x01\xc2\x00\x00\x00\x04\x00\x00\xb6\x01\x00\x00SQLDB2RA\x00\x01\x00\x00\x04\x01\x01\x00\x05\x00\x1d\x00\x88\x00\x00\x00\x01\x00\x00\x80\x00\x00\x00\x01\x09\x00\x00\x00\x01\x00\x00@\x00\x00\x00\x01\x09\x00\x00\x00\x01\x00\x00@\x00\x00\x00\x01\x08\x00\x00\x00\x04\x00\x00@\x00\x00\x00\x01\x04\x00\x00\x00\x01\x00\x00@\x00\x00\x00@\x04\x00\x00\x00\x04\x00\x00@\x00\x00\x00\x01\x04\x00\x00\x00\x04\x00\x00@\x00\x00\x00\x01\x04\x00\x00\x00\x04\x00\x00@\x00\x00\x00\x01\x04\x00\x00\x00\x02\x00\x00@\x00\x00\x00\x01\x04\x00\x00\x00\x04\x00\x00@\x00\x00\x00\x01\x00\x00\x00\x00\x01\x00\x00@\x00\x00\x00\x00\x04\x00\x00\x00\x04\x00\x00\x80\x00\x00\x00\x01\x04\x00\x00\x00\x04\x00\x00\x80\x00\x00\x00\x01\x04\x00\x00\x00\x03\x00\x00\x80\x00\x00\x00\x01\x04\x00\x00\x00\x04\x00\x00\x80\x00\x00\x00\x01\x08\x00\x00\x00\x01\x00\x00@\x00\x00\x00\x01\x04\x00\x00\x00\x04\x00\x00@\x00\x00\x00\x01\x10\x00\x00\x00\x01\x00\x00\x80\x00\x00\x00\x01\x10\x00\x00\x00\x01\x00\x00\x80\x00\x00\x00\x01\x04\x00\x00\x00\x04\x00\x00@\x00\x00\x00\x01\x09\x00\x00\x00\x01\x00\x00@\x00\x00\x00\x01\x09\x00\x00\x00\x01\x00\x00\x80\x00\x00\x00\x01\x04\x00\x00\x00\x03\x00\x00\x80\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x04\x00\x00\x01\x00\x00\x80\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00@\x00\x00\x00\x01\x00\x00\x00\x00\x01\x00\x00@\x00\x00\x00\x00        \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\xff\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xe4\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x7f"},
	// Docker: whether it is there.
	{"GET /_ping HTTP/1.0\r\n\r\n"},
	// Dubbo: its help.
	{"help\r\n"},
	// Erlang's port mapper: its list.
	{"\x00\x01n"},
	// Kafka: its list of topics.
	{"\x00\x00\x00 \x00\x03\x00\x00\x00\x00\x00\x02\x00\x12kafka-python-2.0.2\x00\x00\x00\x00", "\x00\x00\x00 \x00\x03\x00\x00\x00\x00\x00\x02\x00\x12kafka-python-2.0.2\x00\x00\x00\x00"},
	// Memcached: its counts.
	{"stats\r\n\r\nquit\r\n"},
	// MongoDB: whether it is the first of its set.
	{":\x00\x00\x00\xa7A\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00\x00\x00\x00\x00admin.$cmd\x00\x00\x00\x00\x00\xff\xff\xff\xff\x13\x00\x00\x00\x10ismaster\x00\x01\x00\x00\x00\x00"},
	// MongoDB: which build it is.
	{";\x00\x00\x00<0\x00\x00\xff\xff\xff\xff\xd4\x07\x00\x00\x00\x00\x00\x00admin.$cmd\x00\x00\x00\x00\x00\xff\xff\xff\xff\x14\x00\x00\x00\x10buildinfo\x00\x01\x00\x00\x00\x00"},
	// MySQL: how it takes its own greeting.
	{"J\x00\x00\x00\n5.1.29\x00\x0b\x00\x00\x00!>4\x1bQ?43`\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"},
	// PostgreSQL: its greeting, by a user it does not know.
	{"\x00\x00\x00P\x00\x03\x00\x00user\x00nuclei\x00database\x00nuclei\x00application_name\x00psql\x00client_encoding\x00UTF8\x00\x00", "p\x00\x00\x006SCRAM-SHA-256\x00\x00\x00\x00 n,,n=,r=\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"},
	// Redis: its state.
	{"*1\r\n$4\r\ninfo\r\n"},
	// Redis: its state.
	{"info\r\nquit\r\n"},
	// Redis: to end the talk.
	{"QUIT"},
	// Riak: which version it is.
	{"\x00\x00\x00\x01\x07"},
	// RocketMQ: where a topic lies.
	{"\x00\x00\x00\x82\x00\x00\x00~{\"code\":105,\"flag\":0,\"language\":\"JAVA\",\"opaque\":1,\"serializeTypeCurrentRPC\":\"JSON\",\"version\":441,\"extFields\":{\"topic\":\"TEST\"}}"},
	// SAP's router: who it is.
	{"WHOAREYOU?\n"},
	// WebLogic: its greeting.
	{"t3 12.2.1\nAS:255\nHL:19\nMS:10000000\nPU:t3://us-l-breens:7001\n\n"},
	// WebLogic: its greeting.
	{"t3s 12.2.1\nAS:255\nHL:19\nMS:10000000\nPU:t3://us-l-breens:7001\n\n"},
	// WebLogic: where its name service is.
	{"GIOP\x01\x02\x00\x03\x00\x00\x00\x17\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x0bNameService"},
	// Windows file sharing: its greeting.
	{"\x00\x00\x00E\xffSMBr\x00\x00\x00\x00\x08\x01\xc8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x01\x00\xff\xff\x00\x00\x00\"\x00\x02NT LM 0.12\x00\x02SMB 2.002\x00\x02SMB 2.???\x00"},
	// Windows message queues: their greeting.
	{"\x10\xc0\x0b\x00LIOR<\x02\x00\x00\xff\xff\xff\xff\x00\x00\x02\x00\xd1XsUP\x91\x95\x95I\x97\xb6\xe6\x11\xea&\xc6\x07\x89\xcdCL9\x11\x8fDE\x90x\x90\x9e\xa0\xfcN\xca\xde\x1d\x10\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"},
	// A Java debugger: its greeting and its version.
	{"JDWP-Handshake", "\x00\x00\x00\x0b\x00\x00\x00\x01\x00\x01\x01"},
	// A Java registry: its greeting.
	{"JRMI\x00\x02K"},
	// A TLS greeting.
	{"\x16\x03\x01\x00~\x01\x00\x00z\x03\x03f\x09\xc7\xaf+L\x85\xea\xf3gZ'n\xee\xe7\x02SB\xc2\xe08U\xf0\x7fv\"d^\x02\xf4\x9f\xb1\x00\x00\x10\x13\x01\x13\x02\x13\x03\x00/\x00\n\x00\x13\x009\x00\x04\x01\x00\x00A\x00+\x00\x09\x08\x03\x03\x03\x02\x03\x04\x03\x00\x00\r\x00\x1a\x00\x18\x04\x01\x06\x01\x04\x03\x06\x03\x08\x04\x08\x06\x08\x07\x08\x08\x08\x09\x08\x0b\x02\x01\x02\x03\x003\x00\x02\x00\x00\x00\n\x00\x0c\x00\n\x00\x17\x00\x18\x00\x19\x00\x1d\x01\x00"},
	// A building controller: its greeting.
	{"fox a 1 -1 fox hello\n{\nfox.version=s:1.0\nid=i:1\n};;\n"},
	// A chat server: a line it does not know.
	{"a\n"},
	// A controller: its first register.
	{"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x01"},
	// A controller: its greeting.
	{"\x03\x00\x00\x16\x11\xe0\x00\x00\x00\x04\x00\xc1\x02\x01\x00\xc2\x02\x01\x02\xc0\x01\n"},
	// A controller: its greeting and its module's name.
	{"\x03\x00\x00\x16\x11\xe0\x00\x00\x00\x14\x00\xc1\x02\x01\x00\xc2\x02\x01\x02\xc0\x01\n", "\x03\x00\x00\x19\x02\xf0\x802\x01\x00\x00\x00\x00\x00\x08\x00\x00\xf0\x00\x00\x01\x00\x01\x01\xe0", "\x03\x00\x00!\x02\xf0\x802\x07\x00\x00\x00\x00\x00\x08\x00\x08\x00\x01\x12\x04\x11D\x01\x00\xff\x09\x00\x04\x00\x11\x00\x01"},
	// A controller: its greeting and its module's name.
	{"\x03\x00\x00\x16\x11\xe0\x00\x00\x00\x14\x00\xc1\x02\x01\x00\xc2\x02\x01\x02\xc0\x01\n", "\x03\x00\x00\x19\x02\xf0\x802\x01\x00\x00\x00\x00\x00\x08\x00\x00\xf0\x00\x00\x01\x00\x01\x01\xe0", "\x03\x00\x00!\x02\xf0\x802\x07\x00\x00\x00\x00\x00\x08\x00\x08\x00\x01\x12\x04\x11D\x01\x00\xff\x09\x00\x04\x00\x11\x00\x01", "\x03\x00\x00!\x02\xf0\x802\x07\x00\x00\x00\x00\x00\x08\x00\x08\x00\x01\x12\x04\x11D\x01\x00\xff\x09\x00\x04\x00\x11\x00\x01", "\x03\x00\x00!\x02\xf0\x802\x07\x00\x00\x00\x00\x00\x08\x00\x08\x00\x01\x12\x04\x11D\x01\x00\xff\x09\x00\x04\x00\x1c\x00\x01"},
	// A controller: its maker and its model.
	{"\x00\x04\x01+\x1b\x00", "\x00\x04\x01*\x1a\x00"},
	// A controller: who it is.
	{"c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xc1\xde\xbe\xd1\x00\x00\x00\x00"},
	// A controller: who it is (EtherNet/IP, list identity).
	{"c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"},
	// A controller: who it is (Modbus, read device identification).
	{"\x00\x00\x00\x00\x00\x05\x00+\x0e\x02\x00", "\x00\x01\x00\x00\x00\x04\x00Z\x00\x02"},
	// A controller: who it is and its project's name.
	{"\x00\x00\x00\x00\x00\x05\x00+\x0e\x02\x00", "\x00\x0f\x00\x00\x00\r\x00Z\x00 \x00\x14\x00d\x00\x00\x00\xf6\x00", "\x00\x04\x00\x00\x00\x05\x00Z\x00\x03\x00"},
	// A copy service: a line it does not know.
	{"?\r\n"},
	// A file server: an empty call.
	{"\x80\x00\x00(VER3\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01\x86\xa3\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"},
	// A mail server: its help.
	{"HELP\r\n"},
	// A mail server: what it offers.
	{"ehlo checktls\n"},
	// A mail server: what it offers.
	{"", "EHLO x\r\n", "QUIT\r\n"},
	// A mail server: what it offers.
	{"", "HELP\r\n", "QUIT\r\n"},
	// A message broker: its greeting.
	{"AMQP\x00\x00\x09\x01"},
	// A message broker: its help.
	{"HELP\n\n\x00"},
	// A phone server: what it offers.
	{"OPTIONS sip:nm SIP/2.0\r\nVia: SIP/2.0/TCP nm;branch=foo\r\nFrom: <sip:nm@nm>;tag=root\r\nTo: <sip:nm2@nm2>\r\nCall-ID: 50000\r\nCSeq: 42 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\nContact: <sip:nm@nm>\r\nAccept: application/sdp\r\n\r\n"},
	// A port mapper: its list.
	{"\x80\x00\x00(6\xeddm\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01\x86\xa0\x00\x00\x00\x04\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"},
	// A remote desktop: its greeting.
	{"\x01\x00\x00\x00\x01\x00\x00\x00\x08\x08"},
	// A remote desktop: its greeting.
	{"\x03\x00\x00*%\xe0\x00\x00\x00\x00\x00Cookie: mstshash=test\r\n\x01\x00\x08\x00\x0b\x00\x00\x00"},
	// A router: its greeting.
	{":\x00\x00\x00/\x00\x00\x00\x02\x00\x00@\x02\x0f\x00\x01\x00=\x05\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00/\x00\x00\x00\x00\x00\x00\x00\x00\x00@\x1f\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"},
	// A router: its greeting.
	{"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x00\x1d\x01\x04\x00\xff\xff\x00\x00\xb4\xc0"},
	// A switch: whether it takes orders from a helper.
	{"\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x04\x00\x00\x00\x08\x00\x00\x00\x01\x00\x00\x00\x00"},
	// A system manager: its language.
	{"en_US\r\n"},
	// A tank gauge: its report.
	{"^AI21400"},
	// A work queue: its counts.
	{"stats\r\n"},
	// An SSH server: how it takes a version there is not.
	{"SSH-1337-OpenSSH_9.0\r\n"},
	// Nothing: a dot.
	{"."},
	// Nothing: an empty byte.
	{"\x00"},
	// Nothing: an empty line.
	{"\n"},
	// Nothing: an empty line.
	{"\r\n"},
	// Nothing: four empty bytes, and the service speaks first.
	{"\x00\x00\x00\x00"},
	// The options of a telnet server.
	{"fffc01fffb1ffffa1f00500018fff0fffd01fffd03"},
	// Which version it is.
	{"VERSION"},
}
