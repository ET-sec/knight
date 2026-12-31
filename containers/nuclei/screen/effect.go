package main

// The screen's second half. The first half, main.go, says where a request goes. This one says
// what it makes the target do there, since a GET is no promise: CVE-2017-5638 is a plain GET whose Content-Type header makes
// the server run a command, and the first half passes it with 235 more of upstream's templates that run one.
//
// It is a list of the shapes it knows, never a list of the bad ones. A template has one of three effects the image may
// hold, each a closed shape its every request must fit whole:
//
//   looks        a GET, HEAD or OPTIONS of a plain address or of each of a short list, with plain headers and no body, and nothing in it that names
//                an action, a command, a system file, a secret or another host, or a visit to an address a person has read (visited);
//   signs in     a POST of one user name and one password, in fields of those names, from its own short lists of plain
//                words, to an address whose last step is a sign-in;
//   reads a file a GET of an address one value or step of which ends in a well known system file and no other names a path
//                of the server, whose matcher looks for that file's own words. A value from a list is put in its place and
//                the whole address judged as if it were written so.
//
// Anything else is refused, in the words of what gave it away: it runs a command, it changes something, it takes a secret, or
// the screen cannot tell. The evidence is read from three places, and any one of them is enough to refuse: the author's own words (id, name,
// tags and CWE ids), the words of the request once its percent signs are undone, and what the matchers look for. The
// author's word alone never lets a template in, since a tag can be missing or wrong.
//
// Each effect stands under the approval of the profile that runs its set (setEffects): detect is scan class and needs
// none, so it only looks; default-logins is exploit class with credential_use, and file-read is exploit class. No set may hold a
// template that changes something or runs a command: each would need a set, a class and a signed approval of its own, which
// the catalog does not have.

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	looks       = "looks"
	signsIn     = "signs in"
	readsAFile  = "reads a file"
	takesSecret = "takes a secret"
	changes     = "changes something"
	runsCommand = "runs a command"
	cannotTell  = "cannot tell"
)

// The effects each set may hold beside looking, which every set may: the set's profile, its class and its never-auto effects
// in catalog/tools.yaml are the approval that effect runs under (tests/test_nuclei_folder.py holds the two together).
var setEffects = map[string][]string{"detect": {looks}, "default-logins": {looks, signsIn}, "file-read": {looks, readsAFile}, "kev-verify": {looks, readsAFile}, services: {looks}}

// What a template that runs a command or changes something would need, said in its refusal.
var needs = map[string]string{
	runsCommand: "it needs a set of its own, exploit class, and a signed approval for each call",
	changes:     "it needs a set of its own, exploit class with data_change, and a signed approval for each call",
	takesSecret: "whether a set may hold one is not decided",
}

// finding is one effect a piece of evidence names, and the evidence in fixed words with the template's own word quoted.
type finding struct{ effect, why string }

// The author's tags, whole, and what each says the template does.
var tagEffects = map[string]string{
	"rce": runsCommand, "cmdi": runsCommand, "command-injection": runsCommand, "code-injection": runsCommand, "injection": cannotTell,
	"ssti": runsCommand, "deserialization": runsCommand, "jndi": runsCommand, "log4j": runsCommand, "ognl": runsCommand, "shellshock": runsCommand,
	"backdoor": runsCommand, "webshell": runsCommand, "oast": cannotTell, "oob": cannotTell, "blind": cannotTell,
	"fileupload": changes, "file-upload": changes, "intrusive": changes, "dos": changes, "takeover": changes, "account-takeover": changes,
	"priv-esc": changes, "privesc": changes, "register": changes, "csrf": changes,
	"lfi": readsAFile, "lfr": readsAFile, "traversal": readsAFile, "path-traversal": readsAFile, "file-read": readsAFile, "rfi": runsCommand,
	"default-login": signsIn, "default-logins": signsIn, "creds-stuffing": cannotTell, "bruteforce": cannotTell, "fuzz": cannotTell,
	"sqli": cannotTell, "time-based-sqli": cannotTell, "nosqli": cannotTell, "xxe": cannotTell, "ssrf": cannotTell, "xss": cannotTell,
	"crlf": cannotTell, "redirect": cannotTell, "auth-bypass": cannotTell, "unauth-access": cannotTell, "cache": cannotTell, "smuggling": cannotTell,
	"prototype-pollution": cannotTell, "token": takesSecret, "tokens": takesSecret, "secret": takesSecret, "secrets": takesSecret,
	"credential": takesSecret, "credentials": takesSecret, "apikey": takesSecret, "api-key": takesSecret,
}

// The weaknesses (CWE ids) an author files a template under, and what each says it does.
var cweEffects = map[string]string{
	"CWE-74": runsCommand, "CWE-77": runsCommand, "CWE-78": runsCommand, "CWE-88": runsCommand, "CWE-94": runsCommand, "CWE-95": runsCommand,
	"CWE-96": runsCommand, "CWE-98": runsCommand, "CWE-502": runsCommand, "CWE-917": runsCommand, "CWE-1336": runsCommand, "CWE-119": runsCommand,
	"CWE-120": runsCommand, "CWE-121": runsCommand, "CWE-122": runsCommand, "CWE-787": runsCommand, "CWE-912": runsCommand, "CWE-506": runsCommand,
	"CWE-352": changes, "CWE-400": changes, "CWE-434": changes, "CWE-269": changes, "CWE-770": changes,
	"CWE-22": readsAFile, "CWE-23": readsAFile, "CWE-24": readsAFile, "CWE-36": readsAFile, "CWE-73": readsAFile, "CWE-552": readsAFile,
	"CWE-20": cannotTell, "CWE-79": cannotTell, "CWE-89": cannotTell, "CWE-90": cannotTell, "CWE-91": cannotTell, "CWE-93": cannotTell,
	"CWE-113": cannotTell, "CWE-444": cannotTell, "CWE-601": cannotTell, "CWE-611": cannotTell, "CWE-643": cannotTell, "CWE-918": cannotTell,
	"CWE-943": cannotTell, "CWE-1321": cannotTell,
}

// What an author's title says, in lower case.
var nameEffects = []struct {
	words  *regexp.Regexp
	effect string
}{
	{regexp.MustCompile(`\b(remote (code|command)|code (execution|injection)|command (execution|injection)|rce|template injection|expression language|ognl|deserialization|webshell|backdoor)\b`), runsCommand},
	{regexp.MustCompile(`\b(file upload|arbitrary upload|denial[ -]of[ -]service|takeover|privilege escalation|file deletion|file write|account creation|user registration)\b`), changes},
	{regexp.MustCompile(`\b(file (inclusion|read|disclosure|download|retrieval)|(directory|path) traversal|local file)\b`), readsAFile},
	{regexp.MustCompile(`\b(credentials?|secrets?|passwords?|private keys?|api keys?|access keys?|tokens?)\b.*\b(disclosure|exposure|exposed|leak|leakage)\b`), takesSecret},
	{regexp.MustCompile(`\b(injection|cross[ -]site|request forgery|open redirect|bypass|xxe|smuggling)\b`), cannotTell},
}

// commandWords is what a request says when it makes a server run something: a shell, an interpreter's call, an expression
// language, a server side template, a lookup, or a program people run to prove it. Read in lower case, percent signs undone.
var commandWords = regexp.MustCompile("" +
	`(^|[/ ;|&'"(=,])s?bin/[a-z]|cmd\.exe|powershell|processbuilder|getruntime|java\.lang|javax\.script|scriptengine|shell_exec|passthru|proc_open|popen|pcntl_|` +
	`(^|[^a-z0-9_])(exec|system|eval|assert|print|printf|echo|md5|phpinfo|call_user_func|invokefunction|include|require|import|open|load_file|base64_decode)\s*\(|` +
	`__import__|__class__|__globals__|class\.module|classloader|memberaccess|ognl|freemarker|velocity|thymeleaf|spel|jndi:|ldap://|rmi://|\(\)\s*\{|` +
	`[%#$@*]\{|\{\{|<%|<\?|\{%|\{php|#set\s*\(|` +
	`(^|[^a-z0-9])(whoami|uname|ifconfig|ipconfig|nslookup|curl|wget|netstat|systeminfo|cat|expr|sleep|ping|netcat|busybox|bash|hostname)(\.exe)?([ +;|&]|\$ifs|$)|` +
	"[;|&`]\\s*id([ ;|&`]|$)|`|\\$\\(|\\|\\|?\\s*[a-z]")

// commandNames are the parameter names a server reads a command, or code, from. askedNames are those by which an address
// asks a server to act, to open a file or to ask another server, in a word only that server knows: what follows one, the
// screen cannot tell.
var (
	commandNames = regexp.MustCompile(`[?&;]([a-z0-9_.\[\]-]*[_.-])?(cmd|command|commands|exec|execute|eval|shell|auto_prepend_file|allow_url_include)=`)
	askedNames   = regexp.MustCompile(`[?&;](action|act|do|op|oper|operation|task|job|todo|event|process|method|methodtocall|func|function|call|callback|code|expression|expr|run|script|payload|ping|daemon|` +
		`file|files|filename|filepath|path|dir|folder|doc|document|include|inc|css|template|templatefile|url|uri|link|host|ip|target|dest|destination|redirect|return|next|src|source|proxy|remote|domain|dns|query|sql|filter)=`)
)

// actionWords are the words an address holds when asking for it does something, each matched as a whole word of the address,
// with a change of case, as in SysToolReboot, ending one.
var actionWords = map[string]bool{"add": true, "adduser": true, "activate": true, "apply": true, "approve": true, "backup": true, "ban": true, "cancel": true,
	"change": true, "clean": true, "clear": true, "clone": true, "commit": true, "configure": true, "copy": true, "create": true, "cron": true, "deactivate": true,
	"debug": true, "del": true, "delete": true, "deploy": true, "destroy": true, "disable": true, "drop": true, "edit": true, "enable": true, "erase": true, "exec": true,
	"execute": true, "factory": true, "flush": true, "format": true, "generate": true, "import": true, "init": true, "initialize": true, "insert": true,
	"install": true, "installer": true, "invoke": true, "kill": true, "logoff": true, "logout": true, "move": true, "patch": true, "purge": true, "put": true, "reboot": true,
	"rebuild": true, "recover": true, "refresh": true, "register": true, "registration": true, "reload": true, "remove": true, "rename": true, "replace": true, "reset": true,
	"restart": true, "restore": true, "resume": true, "revoke": true, "rollback": true, "run": true, "save": true, "send": true, "set": true, "setup": true,
	"shutdown": true, "signout": true, "signup": true, "start": true, "stop": true, "submit": true, "subscribe": true, "suspend": true, "sync": true,
	"terminate": true, "toggle": true, "trigger": true, "truncate": true, "uninstall": true, "unlock": true, "unsubscribe": true, "update": true, "upgrade": true,
	"upload": true, "uploader": true, "write": true, "wipe": true, "poweroff": true, "halt": true, "unlink": true, "mkdir": true, "rmdir": true, "rm": true, "mv": true, "chmod": true, "chown": true}

// softWords are the action words that are a page's own name as often as an action, such as /install/ or /setup.php, where an
// installer still stands open: they count only beside a query or another action word. hardWords are looked
// for inside other words too, as in /deleteuser.
var (
	softWords = map[string]bool{"install": true, "installer": true, "setup": true, "debug": true, "start": true, "backup": true, "init": true,
		"register": true, "registration": true, "signup": true}
	hardWords = regexp.MustCompile(`delete|remove|erase|wipe|reset|reboot|restart|shutdown|poweroff|factorydefault`)
)

// A template takes a secret when it asks for a page that is kept for one: by its address, a file or a page of passwords, keys
// or tokens, or a copy or a dump that holds them; or by what its author, its matcher or its extractor says of a page of its
// own. The name of a password field on a sign-in page is none. No value leaves the container either way but a version number
// (containers/nuclei/scan.py, withheld), so a key looked for in the home page, which every visitor is sent, is a look.
var (
	secretAddress = regexp.MustCompile(`(^|[/_-])[a-z0-9]*\.env([./?_-]|$)|credential|secret|passw|private[._-]?key|access[._-]?tokens?\b|authorized_keys|_history|heapdump|wp-config|exportcfg|exportallsettings|` +
		`\.git/config|(^|/)\.(ssh|aws|netrc|npmrc|pgpass|pypirc|s3cfg|docker|dockercfg|ftpconfig|esmtprc|msmtprc|terraformrc)([/.?]|$)|(config|settings)\.(dat|exp|bin)|(parameters|databases?)\.yml|` +
		`\.(key|pem|ppk|pfx|p12|jks|keystore|kdbx|pwd|sql|sqlite3?|db|tfstate|hprof|bak|zip|tar|tgz|gz|rar|7z)([.?]|$)`)
	secretWord  = `(passw(or)?d|passwd|pwd|secret([_-]?key)?(_base)?|(api|access|private)[_-]?key([_-]?id)?|(access|auth|refresh|session|bearer|secret|api)[_-]?token)`
	secretProof = regexp.MustCompile(`begin [a-z ]*private key|akia|aws_(secret_)?access_key|` + secretWord + `["']?(</?|s[*+]|[ \t])*[:=]|<` + secretWord + `>|passphrase[a-z0-9_]*["']?[ \t]*=`)
	// The home page, and the pages of the pinned release that a word gives away and that hold no secret, each a whole address
	// read by a person: public keys, a sign-in or an installer's page, a page of small pictures.
	openPages = regexp.MustCompile(`^/?$|^/(\.well-known/(openid-configuration/)?)?jwks(\.json)?$|^/(_/)?\.ssh/(authorized_keys|known_hosts(\.old)?)$|^/\.?authorized_keys$|` +
		`^/thumbs\.db$|^/arcgis/tokens/$|^/password-page/ovf/account-credentials-ovf$|^/\.settings/rules\.json\?auth=firebase_secret$|^/login\.cs$|^/backend/admin/users\?username=anonymous$`)
	secretTaken = regexp.MustCompile(secretWord + `|passphrase|akia|(jdbc|mysql|mongodb):|credential|private key`)
)

// A sign-in: the last step of its address, less its ending, the shape of what it sends, one user name and one password, each
// a payload of the request, as form fields or as flat JSON, the names those two fields may have, and what a value may be made
// of, so no value ends a text, adds a field or carries an expression. A template tries maxPairs pairs at most over all its
// requests, since more would lock accounts.
var (
	signInStep   = regexp.MustCompile(`^_?((do|user|check|verify)[_-]?)?(login|logon|signin|auth|authenticate|sessions?|token)([_-]?(handler|action|verify|check|do))?$`)
	verifyStep   = regexp.MustCompile(`^(user)?verify$`)
	signInBody   = regexp.MustCompile(`^(?:([A-Za-z0-9_.-]+)=VALUE&([A-Za-z0-9_.-]+)=VALUE|\{\s*"([A-Za-z0-9_.-]+)"\s*:\s*"VALUE"\s*,\s*"([A-Za-z0-9_.-]+)"\s*:\s*"VALUE"\s*\})$`)
	userField    = regexp.MustCompile(`^(j_)?(id|uid|usr|user|uname|name|user[_-]?(name|id)(id)?|login([_-]?name)?|e?mail|account|whopwd)$`)
	passField    = regexp.MustCompile(`^(j_)?(the|user[_-]?|login[_-]?)?(pass|passwd|password|pwd)(id)?$`)
	plainSecret  = regexp.MustCompile(`^[A-Za-z0-9@._!/-]*$`)
	maxPairs     = 16
	maxFileTries = 400
)

// A system file whose reading shows a hole and gives nothing away, and the words of it a matcher looks for. A command prints
// the same words, so the request must name the file too.
var (
	systemFile  = regexp.MustCompile(`/etc/passwd|(windows|winnt)/win\.ini`)
	endsInFile  = regexp.MustCompile(`(/etc/passwd|(windows|winnt)/win\.ini)/?$`)
	serverPath  = regexp.MustCompile(`(^|/)(etc|root|home|proc|var)/|\.ssh|\.\.`)
	pathAside   = regexp.MustCompile(`^/*(etc|root|home|proc|var)/|\.ssh|\.\.`)
	queryName   = regexp.MustCompile(`[?&][^=&#]*=`)
	ownName     = regexp.MustCompile(`\?=passwd(&|$)`)
	inAValue    = regexp.MustCompile(`([a-z0-9+.-]*):`)
	inAPath     = regexp.MustCompile(`([a-z0-9+.-]+):/`)
	atTheStart  = regexp.MustCompile(`(?:^|:)//+([^/]*)`)
	furtherOn   = regexp.MustCompile(`//+([^/]*)`)
	onThisHost  = regexp.MustCompile(`^(\.*|etc|windows|winnt|[a-z]:)$`)
	fileProof   = regexp.MustCompile(`root:|\[\(?(fonts|extensions|mail|files)|for 16-bit app|bit app support`)
	commandSign = regexp.MustCompile(`uid=|gid=|nt authority|volume serial|directory of|linux version|gnu/linux|windows ip|\bduration(_[0-9]+)?["') ]*[<>=!]|[<>=] *duration|total-seconds|\b[0-9a-f]{32}\b`)
	// The hash of a page's own bytes, held to a known one: how a picture is told.
	bodyHash = regexp.MustCompile(`["'][0-9a-f]{32}["'] ?== ?md5\(body(_[0-9]+)?\)|md5\(body(_[0-9]+)?\) ?== ?["'][0-9a-f]{32}["']`)
	// The first bytes of a page, a million at most: a range that ends past every number a server can hold has stopped servers.
	firstBytes = regexp.MustCompile(`^bytes=0-[0-9]{1,6}$`)
	// An address that sends a key, a token or a password of the template's own.
	ownKey = regexp.MustCompile(`[?&][a-z0-9_.-]*(key|token|passw(or)?d|pwd)=[^&#]`)
	// An address whose answer may have no end, so that nuclei waits for it until its time is over and calls it lost.
	noEnd = regexp.MustCompile(`(^|/)(sse|stream|events)/?$`)
	// The names by which a sign-in page is told where to send its visitor afterwards, with a page of the site itself or nothing.
	returnNames = map[string]bool{"next": true, "return": true, "redirect": true}
	ownPage     = regexp.MustCompile(`^(/|/[a-z0-9._~-]+(/[a-z0-9._~-]+)*/?)?$`)
	// The files a project's makers publish with it, that hold no key by their kind: what it is built from and which files a tool skips.
	projectFile = regexp.MustCompile(`(^|/)(readme\.(md|txt)|htaccess\.txt|package(-lock)?\.json|cakefile|gruntfile\.js|bower\.json|bun\.lockb|yarn\.lock|pnpm-lock\.yaml|cargo\.toml|rakefile|requirements\.txt|` +
		`packages\.config|webpack\.mix\.js|blazor\.boot\.json|\.(prettierignore|prettierrc|npmignore|hgignore|stylelintignore|testignore|php_cs\.cache|yarn-integrity|styleci\.yml|buildpath|apdisk|snyk)|gpc\.json)$`)
)

// The headers a request of a known shape may send, in lower case, and what a value of one may be made of: no brace, quote,
// angle bracket, dollar, percent or number sign, so no expression of any language fits in one.
var (
	plainHeaders = map[string]bool{"host": true, "accept": true, "accept-encoding": true, "accept-language": true, "cache-control": true, "connection": true,
		"content-type": true, "fastly-debug": true, "pragma": true, "range": true, "referer": true, "user-agent": true, "x-requested-with": true}
	plainValue = regexp.MustCompile(`^[A-Za-z0-9 ,.;:/=*()+_-]*$`)
	// A plain address: names, dots and dashes between slashes, and a query of plain names and values.
	plainAddress = regexp.MustCompile(`^/?[A-Za-z0-9._~/-]*(\?([A-Za-z0-9._~-]+(=/?[A-Za-z0-9._~/-]*)?(&[A-Za-z0-9._~-]+(=/?[A-Za-z0-9._~/-]*)?)*)?)?(#[A-Za-z0-9!._~/?=&-]*)?$`)
	// An address that may name a system file: the same, with the marks a traversal is written with.
	fileAddress = regexp.MustCompile(`^/?[A-Za-z0-9._~/\\#?=&:-]*$`)
	// A query with no = in it is the command line of an old web program: these few are known to be none.
	bareQueries = map[string]bool{"pretty": true, "v": true, "stats": true, "json": true, "full": true, "wsdl": true, "torrent": true}
	// A value or a step that reads as an address or a host's name, unless it ends as a file or a web program does.
	ipv4 = regexp.MustCompile(`(^|[^0-9.])([0-9]{1,3}\.){3}[0-9]{1,3}([^0-9.]|$)`)
	// A host's address written as one number, whole, in hexadecimal or in octal.
	oneNumber   = regexp.MustCompile(`^(0x[0-9a-f]{1,8}|0[0-7]{8,11}|[1-9][0-9]{7,9})$`)
	hostName    = regexp.MustCompile(`^([a-z0-9-]+\.)+([a-z][a-z0-9-]+)$`)
	webEndings  = endings("php html htm jsp aspx asp cgi asmx nsf cfm do action svc wsc json xml js css txt")
	fileEndings = endings("shtml xhtml dhtml yml yaml toml ini conf config cfg properties log ico png jpg gif svg map lock dist prisma json5 axd ashx jspa jsf seam " +
		"view vm zul exe rb pl py sh old csv xsl xsd atom ber reg cs codekit codekit3 settings dockerfile rc plist neon ru inc project mod cache data tf cnf php5 esp stm " +
		"act rsp sms sws event dcw em7 ns jsn http cookies all forward dat db php-dist osx debug snp gch cmd users additional pinpoint tugboat profile")
	// Pieces that put a word together inside a matcher, where the screen looks for whole words.
	pieced = regexp.MustCompile(`["'][ \t]*\+[ \t]*["']|(hex_decode|base64_decode|url_decode|concat|join|reverse|replace_regex)\(["']`)
	// The text file every WordPress plugin ships, whose name for the plugin says nothing of what asking for it does.
	pluginReadme = regexp.MustCompile(`^/wp-content/plugins/[a-z0-9-]+/readme\.txt$`)
	// The one use of concat that hides no word: a version the page gave, held to the newest one a payload names.
	newer     = regexp.MustCompile(`compare_versions\([a-z_]+, ?concat\("[<>=]{1,2} ?", ?[a-z_]+\)\)`)
	wordBreak = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	notAWord  = regexp.MustCompile(`[^a-z0-9]+`)
)

func endings(list string) map[string]bool {
	out := map[string]bool{}
	for _, ending := range strings.Fields(list) {
		out[ending] = true
	}
	return out
}

// visited is each address a person has read that a word of it, or of its author, speaks against, and where asking for it with a plain GET
// shows a page and does no more. Each is the whole address, as its template writes it.
var visited = map[string]bool{
	"/%c0": true, "/&?=?": true, "/+CSCOE+/logon.html": true,
	"/.github/workflows/deploy.yml": true, "/.pre-commit-config.yaml": true,
	"/?dev": true, "/?path=/settings/about": true, "/?src=connect": true,
	"/CACHE/sdesktop/install/start.htm": true, "/CGI/Java/Serviceability?adapter=device.statistics.configuration": true, "/CHANGELOG.md": true,
	"/CgiStart?page=Single": true, "/Gruntfile.coffee": true, "/PMA/server_import.php": true, "/README.md": true, "/Start?0": true, "/UPGRADING.md": true,
	"/WelcomeActions.jsp?action=ajaxGetWelcomeViewInfo": true, "/_fragment": true, "/_vti_bin/Authentication.asmx?op=Mode": true,
	"/_vti_txt/default.wti/All.cat": true, "/account/signin?/": true, "/actuator/jolokia/search/*:test=test": true, "/admin": true,
	"/admin/index.php?login": true, "/admin/install.php?action=welcome": true, "/admin/phpMyAdmin/server_import.php": true, "/admin/pma/server_import.php": true,
	"/admin/server_import.php": true, "/akuiteo.collabs/login/login.html": true, "/am/json/serverinfo/*": true, "/ampps-admin/index.php?act=login": true,
	"/ampps/index.php?act=login": true, "/analytics/saw.dll?Dashboard": true, "/analytics/saw.dll?bieehome&startPage=1": true, "/api/application.wadl": true,
	"/api/beszel/first-run": true, "/api/graphql?query={__typename}": true, "/api/jsonws/invoke": true, "/api/system/options/core.email": true,
	"/api/systeminfo": true, "/api/v1": true, "/api/v1/application.wadl": true,
	"/api/v1/data?chart=system.cpu&format=json&points=125&group=average&gtime=0&options=ms%7Cflip%7Cjsonwrap%7Cnonzero&after=-120&dimensions=iowait": true,
	"/api/v2": true, "/api/v2.0/systeminfo": true, "/api/v2/application.wadl": true,
	"/application.wadl": true, "/application.wadl?detail=true": true, "/archibus/login.axvw": true, "/artifactory/ui/repodata?deploy=true": true, "/auth": true,

	"/bitrix/components/bitrix/map.yandex.view/settings/settings.php": true, "/bun.lockb": true,
	"/cgi-bin/upload/web-ftp.cgi": true, "/cgi-bin/webcm?getpage=../html/login.html": true, "/cgi-bin/wwwctrl.cgi?action=home": true, "/configure": true,
	"/configure/app/landing/welcome-srm-va.html": true, "/core/profiles/testing/testing.info": true, "/crx/explorer/ui/search.jsp?Path=&Query=": true,
	"/crx/explorer/ui/search.jsp?Path=&amp;Query=": true,
	"/dashboard/UserControl/CMS/Page/Telerik.Web.UI.DialogHandler.aspx/Desktopmodules/Admin/dnnWerk.Users/DialogHandler.aspx?dp=1": true,
	"/db/server_import.php": true, "/desktopmodules/dnnwerk.radeditorprovider/dialoghandler.aspx?dp=1": true, "/ecrire/?exec=install": true,
	"/etc/acs-commons/workflow-remover.html":    true,
	"/ghost/api/admin/authentication/setup/":    true,
	"/ghost/api/v3/admin/authentication/setup/": true, "/go/admin/pipelines/create?group=defaultGroup": true,
	"/graphql?query={__typename}":  true,
	"/hp/device/this.LCDispatcher": true, "/i/?rid": true, "/icons/site.webmanifest": true, "/index.php?/installer": true,
	"/index.php?action=Login&module=Users": true, "/index.php?login": true, "/index.php?module=Install&view=Index": true,
	"/index.php?option=com_users&view=registration": true, "/index.php?owa_do=base.loginForm": true, "/index.php?page=install": true,
	"/index.php?r=installer/welcome": true, "/index.php?route=account/login": true, "/index.php?route=common/home": true,
	"/index.php?s=/install/index/index": true, "/install.php?a=check": true, "/install/?step=1": true, "/install/page_start.php": true,
	"/ipython/tree": true, "/jmx-console/HtmlAdaptor?action=displayMBeans": true, "/jolokia/search/*:test=test": true,
	"/jquery-file-upload/server/php/": true, "/jw/web/;": true, "/lander": true, "/ldlogon.dll": true, "/lib/upgrade.txt": true,
	"/login%3Acomponent%3ALoginApp": true, "/login.cgi?uri=/": true,
	"/login?route=%2Fworkspaces%2Fdefault%3F": true, "/login?url=%2F": true, "/logo_login.shtm?!App-Language=1": true,
	"/monitorix-cgi/monitorix.cgi?mode=localhost&graph=all&when=1day": true, "/my.policy": true, "/node_modules/whet.extend/Cakefile": true,
	"/op/generate.aspx": true, "/openam/json/serverinfo/*": true, "/owa/auth/logon.aspx?replaceCurrent=1&url={{BaseURL}}/ecp": true,
	"/phpMyAdmin/server_import.php": true, "/phpmyadmin/server_import.php": true, "/ping": true,
	"/pma/server_import.php": true, "/pre-commit-config.yaml": true,
	"/psp/CT920/?cmd=login&languageCd=ENG&": true, "/psp/csprd/?cmd=login&languageCd=ENG&": true, "/psp/esshrprd/?cmd=login&languageCd=ENG&": true,
	"/psp/fscmprod/?cmd=login&languageCd=ENG&": true, "/psp/ps/?&cmd=login&languageCd=ENG&": true, "/psp/retess/?cmd=login&languageCd=ENG&": true,
	"/register": true, "/saw.dll?bieehome&startPage=1": true, "/secure/SetupMode!default.jspa": true, "/server_import.php": true, "/setup/install.php": true,
	"/setup/register": true, "/setup/setupcluster-start.action": true, "/setup/start": true, "/sign-up": true, "/signup": true, "/sqlite/": true,
	"/sqlitemanager/": true, "/swagger-ui/swagger-ui-standalone-preset.js": true, "/upload/setup/install.php": true,
	"/userlogin!doDefault.action?os_destination=%2Fstart.action": true, "/web/index.html?start=wizard#!/wizard/wizardstart.html": true,
	"/webapi/entry.cgi?api=SYNO.API.Info&version=1&method=query&query=all": true, "/webapi/ping": true, "/wp-admin/install.php?step=1": true,
	"/wp-content/plugins/add-search-to-menu/admin/class-is-list-table.php":                         true,
	"/wp-content/plugins/add-search-to-menu/includes/class-is-admin-public.php":                    true,
	"/wp-content/plugins/add-search-to-menu/includes/class-is-customizer.php":                      true,
	"/wp-content/plugins/add-search-to-menu/includes/class-is-index-manager.php":                   true,
	"/wp-content/plugins/add-search-to-menu/includes/class-is-index-options.php":                   true,
	"/wp-content/plugins/add-search-to-menu/includes/class-is-widget.php":                          true,
	"/wp-content/plugins/add-search-to-menu/includes/compatibility/class-is-tablepress-compat.php": true, "/wp-content/plugins/add-to-any/add-to-any.php": true,
	"/wp-content/plugins/add-to-any/addtoany.php": true, "/wp-content/plugins/add-to-any/admin/class-addtoany-admin.php": true,
	"/wp-content/plugins/add-to-any/admin/settings.php": true, "/wp-content/plugins/add-to-any/includes/addtoany.class.php": true,

	"/wp-content/plugins/members/admin/class-role-edit.php":           true,
	"/wp-content/plugins/svg-support/vendor/composer/ClassLoader.php": true, "/wp-login.php": true, "/wt2parser.cgi?home_en": true,
	"/www/admin/install.php?action=welcome": true,
}

// asked is one request as the target gets it: its method, its address with the target's name off it, its headers and its
// body, each payload of the template's own still in its {{ }}.
type asked struct {
	method, address, body string
	headers               [][2]string
	unsafe                bool
	// Whether the value of its list stands in its place already.
	spelled bool
}

// The most values of a list a look may try, each judged as if the address were written so.
const maxLookTries = 200

// spelled is a request list with each request that puts one list's values in its address written out, one request for each value, when
// every one of them is a plain look by itself. Any other request stays as it is, and is judged with its list.
func spelled(list []asked, values map[string][]string, proof string, said authored) []asked {
	var out []asked
	for _, one := range list {
		written := writtenOut(one, values)
		for _, each := range written {
			if effectOf(each, nil, proof, said).effect != looks {
				written = nil
				break
			}
		}
		if written == nil {
			written = []asked{one}
		}
		out = append(out, written...)
	}
	return out
}

// writtenOut is one request for each value of the one list its address names, or nothing for a request that is not so.
func writtenOut(one asked, values map[string][]string) []asked {
	var named []string
	for _, name := range sortedNames(values) {
		if strings.Contains(one.address, "{{"+name+"}}") {
			named = append(named, name)
		}
	}
	if len(named) != 1 || len(values[named[0]]) > maxLookTries || one.unsafe || one.body != "" || strings.Contains(one.method, "{{") {
		return nil
	}
	for _, header := range one.headers {
		if strings.Contains(header[1], "{{"+named[0]+"}}") {
			return nil
		}
	}
	var out []asked
	for _, value := range values[named[0]] {
		out = append(out, asked{method: one.method, address: strings.ReplaceAll(one.address, "{{"+named[0]+"}}", value), headers: one.headers, spelled: true})
	}
	return out
}

// visit is whether a request is no more than a visit to an address a person has read: a GET or a HEAD of it with plain headers, no body
// and no list. What such a request does is known, so no word of its author, its address or its matcher says otherwise; what
// its page may hold is asked all the same.
func visit(one asked) bool {
	if (one.method != "GET" && one.method != "HEAD" && one.method != "OPTIONS") || one.body != "" || one.unsafe {
		return false
	}
	for _, header := range one.headers {
		if name := strings.ToLower(header[0]); !plainHeaders[name] || name == "range" || (name != "host" && !plainValue.MatchString(blank(header[1], nil))) {
			return false
		}
	}
	return front(one) || pluginReadme.MatchString(one.address) || visited[one.address]
}

// front is whether a request asks for the target's front page.
func front(one asked) bool { return one.address == "" || one.address == "/" }

// allFront is whether every request of a list visits the front page alone, which every visitor is sent, so what its matcher looks for
// says nothing of what the request does.
func allFront(list []asked, values map[string][]string) bool {
	for _, one := range list {
		if !front(one) || !visit(one) {
			return false
		}
	}
	return true
}

// checkEffect is each problem of what a template of this set does, asked once the first half has passed it.
func checkEffect(at, folder, set string, doc map[string]any) []string {
	said := authorsWord(doc)
	said.signed = len(setEffects[set]) > 1
	var found []string
	pairs, reads := 0, 0
	kept, onlyLooks := finding{}, true
	form := looksOnly(doc)
	for _, item := range doc["http"].([]any) {
		request := item.(map[string]any)
		all := payloadValues(folder, request)
		values := sent(request, all)
		proof := lookedFor(request)
		list, problem := requestsOf(request)
		if problem != "" {
			found = append(found, refusal(at, set, finding{cannotTell, problem}))
		}
		if problem := hidden(request, proof); problem != "" && (said.signed || !allFront(list, values)) {
			found = append(found, refusal(at, set, finding{cannotTell, problem}))
		}
		taken := strings.ToLower(strings.Join(decoded(request["extractors"]), "\n"))
		for _, one := range spelled(list, values, proof, said) {
			values := values
			if one.spelled {
				values = nil
			}
			got := effectOf(one, values, proof, said)
			// What a sign-in or an open page answers may be looked through: the wrapper lets no value of it out.
			if word := secretTaken.FindString(taken); word != "" && one.method != "POST" && !openPage(one, values) {
				got = worse(got, finding{takesSecret, "its extractor takes " + quoted(word)})
			}
			// A 307 or 308 sends a request again as it was, to an address the target chooses: only a plain look may be sent so.
			if follows(request) && got.effect != looks {
				got = worse(got, finding{cannotTell, "a request that is no plain look follows redirects"})
			}
			if form != "" && (got.effect == signsIn || got.effect == readsAFile) {
				got = finding{cannotTell, "a request that is no plain look has " + form}
			}
			onlyLooks = onlyLooks && got.effect == looks
			if why := handsOver(one, values, proof, said); why != "" && kept.effect == "" {
				kept = finding{takesSecret, why}
			}
			switch got.effect {
			case signsIn:
				pairs += tries(all, request["attack"])
			case readsAFile:
				reads = max(reads, tries(all, request["attack"]))
			}
			if !slices.Contains(setEffects[set], got.effect) {
				found = append(found, refusal(at, set, got))
			}
		}
	}
	// A template that signs in or reads a file speaks of a password by its nature, and runs on a signature: this is for a template
	// that would run on none.
	if onlyLooks && kept.effect != "" {
		found = append(found, refusal(at, set, kept))
	}
	if pairs > maxPairs {
		found = append(found, refusal(at, set, finding{cannotTell, fmt.Sprintf("it tries %d pairs of a user name and a password, over the %d a sign-in may, and more would lock accounts", pairs, maxPairs)}))
	}
	if reads > maxFileTries {
		found = append(found, refusal(at, set, finding{cannotTell, fmt.Sprintf("it asks for a file with %d values of a list, over the %d a set may", reads, maxFileTries)}))
	}
	return found
}

// looksOnly is the form a template has that only a plain look may have, or nothing: a sign-in or a file read runs on a signature, and
// what it was read for stands in its requests as they are written.
func looksOnly(doc map[string]any) string {
	if doc["flow"] != nil {
		return "a flow"
	}
	for _, item := range doc["http"].([]any) {
		request := item.(map[string]any)
		if request["headers"] != nil {
			return "headers beside its address"
		}
		if named, _ := request["payloads"].(map[string]any); named["path"] != nil {
			return "a list named path"
		}
		for _, path := range texts(request["path"]) {
			if request["path"] != nil && !onTarget(path) {
				return "a list right behind the target's name"
			}
		}
	}
	return ""
}

// tries is how many times nuclei sends one request for its payloads: the longest list for a pitchfork, which walks its lists
// side by side, and else every value with every other.
func tries(values map[string][]string, attack any) int {
	longest, product := 1, 1
	for _, list := range values {
		longest = max(longest, len(list))
		product = min(product*max(len(list), 1), 1<<30)
	}
	if attack == "pitchfork" {
		return longest
	}
	return product
}

// hidden is why a request's matchers cannot be read as whole words, or nothing.
func hidden(request map[string]any, proof string) string {
	matchers, _ := request["matchers"].([]any)
	for _, item := range matchers {
		if matcher, ok := item.(map[string]any); ok && matcher["encoding"] != nil {
			return "its matcher's words are encoded"
		}
	}
	if word := pieced.FindString(newer.ReplaceAllString(proof, "")); word != "" {
		return "its matcher puts its words together from pieces, with " + quoted(word)
	}
	return ""
}

// authored is what a template's author says it does: the heaviest of every effect but a secret, and the secret by itself, since
// a page that holds none (openPages) is still held to the rest.
type authored struct {
	finding
	secret finding
	told   string // the author's word for a secret, or for data of people, anywhere in the template's title, description or impact
	id     string
	// Whether it stands in a set that runs on a signature, where no word of its author is set aside for a visit (visit).
	signed bool
}

// A plain read can still bring home a secret, or data of people, that its address does not name: an unsigned look may not. So a
// template whose every request looks is refused when its author speaks of one, in the title, the description or the impact, when its
// matcher waits for a file to be handed over, or when its address asks for an export, a copy, a dump, a log or a list of
// people. A folder called backup is a look: its page lists names. The author's word is broad on purpose: "sensitive information" is refused with the rest.
var (
	toldSecret = regexp.MustCompile(`\b(credentials?|passwords?|passwd|secrets?|(private|api|access|encryption|secret|ssh) keys?|tokens?|session ids?|cookies|personal(ly)? (data|details|information|identifiable)|pii|` +
		`e ?mail address(es)?|phone numbers?|user ?names?|user ?(lists?|listing|enum(eration)?|data|details|information)|(list|enumerate|enumeration) (of )?(all )?(the )?(registered )?users|sensitive)\b`)
	handedOver  = regexp.MustCompile(`attachment|filename=|application/(x-)?(zip|gzip|tar|7z|rar|sql)`)
	keptAddress = regexp.MustCompile(`export([^e]|$)|download([^e]|$)|(^|[/_.-])dump|backups?([._-]|$)|\.(log|csv|xlsx?)([.?]|$)|(error|debug|access)_log|/logs?/|` +
		`/(users|accounts|members|people)/?(\?|$)|user_?(list|data|info|select)|/authors?([/?]|$)|[?&]author=|` +
		`phpinfo|_debugbar/|__clockwork/latest|debug/default|[?&]pp=env|_all_docs|/(pods|deployments)/?$`)
	// PHP's own page of its settings, which prints the server's environment too.
	printedPage = regexp.MustCompile(`php extension`)
	// A settings file, and the name of a key in it. The same word on another page is most often a sign-in's field.
	settingsFile = regexp.MustCompile(`\.(ya?ml|tf|tfvars|ini|conf|cfg|properties|toml)$`)
	settingsKey  = regexp.MustCompile(secretWord + `|access_key`)
	// Templates read by a person whose author speaks of a secret and whose page holds none: a sign-in page, or a version, of a
	// product that is about passwords or keys.
	noSecret = map[string]bool{"allegro-rompager-panel": true, "avatier-password-management": true, "evilginx": true, "delinea-secret-server-panel": true,
		"flowise-panel": true, "huawei-hg532e-panel": true, "langfuse-panel": true, "mageai-panel": true, "one-identity-safeguard-spp-panel": true,
		"oipm-detect": true, "sap-netweaver-portal": true, "tools4ever-ssrpm-panel": true, "windmill-panel": true, "arcgis-token-service-detect": true, "langflow-detect": true,
		"magento-downloader-panel": true, "jira-serverinfo": true, "motive-eim-panel": true, "google-adk-webui-exposed": true,
		// Read with the closer rules: a server's own path in an error page, a list of beans, a sign-up page, a project's readme.
		"CVE-2025-14847": true, "graphql-get-method": true, "jboss-jmx-console-unauth": true, "readme-md": true, "wp-add-search-to-menu-fpd": true,
		"wp-registration-enabled": true, "wp-svg-support-fpd": true}
	// Templates read by a person that bring home a secret, or data of people, and that no word above gives away.
	holdsSecret = map[string]bool{
		"CNVD-2020-67113": true, "CVE-2018-0127": true, "CVE-2020-11710": true, "CVE-2020-9039": true, "CVE-2021-45232": true, "CVE-2024-21644": true, "CVE-2024-9617": true,
		"adobe-connect-username-exposure": true, "aem-security-users": true, "airflow-configuration-exposure": true, "amazon-docker-config": true, "ansible-config-disclosure": true,
		"apache-couchdb-unauth": true, "aws-ecs-container-agent-tasks": true, "axiom-digitalocean-key-exposure": true, "bsphp-info": true, "cakephp-config": true,
		"cgi-printenv": true, "circleci-ssh-config": true, "cloud-config": true, "collibra-properties": true, "db-xml-file": true, "dbeaver-database-connections": true,
		"docker-compose-config": true, "elasticsearch": true, "elmah-log-file": true, "exposed-filezilla-config": true, "filezilla-exposed": true, "flowise-chatflows-exposure": true,
		"google-services-json": true, "hp-ilo-serial-key-disclosure": true, "idea-logs-exposure": true, "javascript-env": true, "javascript-env-config": true,
		"jenkins-async-people": true, "jetbrains-datasource": true, "jira-unauthenticated-user-picker": true, "jsapi-ticket-json": true, "keycloak-json": true,
		"langflow-api-exposure": true, "laravel-telescope": true, "mailpit-app-info-disclosure": true, "nacos-info-leak": true, "oracle-cgi-printenv": true,
		"phinx-config": true, "redmine-issues-exposure": true, "s3cmd-config": true, "servicestack-requestlogs": true, "springboot-auditevents": true, "springboot-httpexchanges": true,
		"springboot-httptrace": true, "springboot-logfile": true, "springboot-threaddump": true, "springboot-trace": true, "system-properties-exposure": true,
		"teampass-ldap": true, "token-info-json": true, "trace-axd-expose": true, "unauthenticated-mongo-express": true, "uwsgi-ini": true, "wordpress-installer-log": true,
		"wordpress-rdf-user-enum": true, "xampp-environment-variables": true, "zhiyuan-oa-info-leak": true, "zoneminder-system-log": true,
		// Read a second time: what a server says of itself or of its last visitor, lists of people, and settings that often hold a key.
		"CVE-2019-17671": true, "CVE-2024-10486": true, "administrate-dashboard": true, "apollo-adminservice-unauth": true, "chroma-api-exposure": true,
		"clockwork-dashboard-exposure": true, "codeception-config": true, "couchdb-adminparty": true, "dockerrun-aws-json-exposure": true, "exposed-bitkeeper": true,
		"exposed-bzr": true, "exposed-gitmodules": true, "exposed-hg": true, "gcloud-config-default": true, "kube-api-deployments": true, "kube-api-pods": true,
		"kubelet-pods": true, "laragon-phpinfo": true, "openvpn-monitor": true, "phoenix-contact-charx-api": true, "photoprism-unauth-exposure": true,
		"php-debugbar-exposure": true, "prisma-schema-exposure": true, "prometheus-unauth": true, "rack-mini-profiler": true, "reactapp-env-js": true,
		"redis-config": true, "redmine-cli-detect": true, "redmine-config": true, "ruijie-phpinfo": true, "supabase-studio-exposure": true, "symfony-security-config": true,
		"terraform-detect": true, "unauth-wavink-panel": true, "victoriametrics-vmagent-api-exposure": true, "wamp-xdebug-detect": true, "wgetrc-config": true, "yii-debugger": true,
		// Read with the closer rules: accounts, a user's courses, a database's statements, a machine's log, and settings that hold keys.
		"CVE-2024-33939": true, "CVE-2026-49060": true, "CVE-2026-5032": true, "alibaba-canal-info-leak": true, "cockroachdb-information-disclosure": true,
		"cockroachdb-unauth-exposure": true, "gitlab-api-user-enum": true, "lvmeng-uts-disclosure": true, "tekon-info-leak": true,
		// Read by a second person: lists of people and of their jobs, a question to a database, and a page that runs a spelling program.
		"clickhouse-unauth-api": true, "kubeflow-dashboard-unauth": true, "manage-engine-ad-search": true, "nostr-json-exposure": true, "unauth-temporal-web-ui": true, "webeditors-check-detect": true,
	}
	// Templates read by a person that open a session on the target with one plain read.
	opensSession = map[string]bool{"teamcity-guest-login-enabled": true}
)

// handsOver is why a plain read may bring home a secret or data of people, or nothing.
func handsOver(one asked, values map[string][]string, proof string, said authored) string {
	if holdsSecret[said.id] {
		return "a person read it: its page holds a secret or data of people"
	}
	if openPage(one, values) || pluginReadme.MatchString(one.address) {
		return ""
	}
	if said.told != "" && !noSecret[said.id] {
		return "its author speaks of " + quoted(said.told)
	}
	if word := handedOver.FindString(proof); word != "" {
		return "its matcher waits for a file, by " + quoted(word)
	}
	address, _ := undone(blank(one.address, values))
	if word := printedPage.FindString(proof); word != "" {
		return "its matcher waits for " + quoted(word)
	}
	if word := keptAddress.FindString(strings.ToLower(address)); word != "" {
		return "its request's address asks for " + quoted(word)
	}
	if word := settingsKey.FindString(proof); word != "" && settingsFile.MatchString(strings.ToLower(address)) {
		return "its matcher waits for " + quoted(word) + " in a settings file"
	}
	return ""
}

// openPage is whether a request asks for a page that holds no secret whatever is said of it.
func openPage(one asked, values map[string][]string) bool {
	address, _ := undone(blank(one.address, values))
	return openPages.MatchString(strings.ToLower(address))
}

// refusal is a template's problem in words: what it does, how the screen knows, and what stands in its way.
func refusal(at, set string, got finding) string {
	switch got.effect {
	case cannotTell:
		return fmt.Sprintf("%s: the screen cannot tell what it does to the target, so it is refused: %s", at, got.why)
	case takesSecret:
		return fmt.Sprintf("%s: it takes a secret from the target: %s; no set of this image holds one, and %s", at, got.why, needs[takesSecret])
	case changes, runsCommand:
		return fmt.Sprintf("%s: it %s on the target: %s; no set of this image holds one, and %s", at, got.effect, got.why, needs[got.effect])
	}
	return fmt.Sprintf("%s: it %s: %s; the %s set holds templates that %s alone", at, got.effect, got.why, set, strings.Join(plural(setEffects[set]), " or "))
}

func plural(effects []string) []string {
	words := map[string]string{looks: "look", signsIn: "sign in", readsAFile: "read a file"}
	var out []string
	for _, effect := range effects {
		out = append(out, words[effect])
	}
	return out
}

// worse is the heavier of two findings: a command over a change, a change over a secret, a secret over what the screen cannot
// tell, and that over the three shapes it knows.
func worse(a, b finding) finding {
	order := []string{"", looks, signsIn, readsAFile, cannotTell, takesSecret, changes, runsCommand}
	if slices.Index(order, b.effect) > slices.Index(order, a.effect) {
		return b
	}
	return a
}

// authorsWord is what the template's id, name, tags and CWE ids say it does, the heaviest first; no effect when they say none.
func authorsWord(doc map[string]any) authored {
	var got authored
	note := func(effect, why string) {
		if effect == takesSecret {
			got.secret = worse(got.secret, finding{effect, why})
			return
		}
		got.finding = worse(got.finding, finding{effect, why})
	}
	info, _ := doc["info"].(map[string]any)
	for _, tag := range listed(info["tags"]) {
		if effect := tagEffects[strings.ToLower(tag)]; effect != "" {
			note(effect, fmt.Sprintf("its author's tag %q", tag))
		}
	}
	classification, _ := info["classification"].(map[string]any)
	for _, id := range listed(classification["cwe-id"]) {
		if effect := cweEffects[strings.ToUpper(id)]; effect != "" {
			note(effect, fmt.Sprintf("its author files it under %s", strings.ToUpper(id)))
		}
	}
	for _, text := range []any{info["name"], doc["id"]} {
		title := strings.ToLower(strings.ReplaceAll(fmt.Sprint(text), "-", " "))
		for _, row := range nameEffects {
			if word := row.words.FindString(title); word != "" {
				note(row.effect, fmt.Sprintf("its author's title says %q", word))
			}
		}
	}
	got.id = fmt.Sprint(doc["id"])
	if opensSession[got.id] {
		note(changes, "a person read it: it opens a session as guest")
	}
	for _, text := range []any{info["name"], doc["id"], info["description"], info["impact"]} {
		if word := toldSecret.FindString(strings.ToLower(strings.ReplaceAll(fmt.Sprint(text), "-", " "))); word != "" && got.told == "" {
			got.told = word
		}
	}
	return got
}

// listed is a list written as nuclei's info block writes one: a YAML list, or one text with commas.
func listed(value any) []string {
	var out []string
	for _, item := range texts(value) {
		for _, part := range strings.Split(item, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

// payloadValues is every value the request's payloads can put in it, a wordlist's lines among them, and the names of those
// written as a list in the template.
func payloadValues(folder string, request map[string]any) map[string][]string {
	out := map[string][]string{}
	named, _ := request["payloads"].(map[string]any)
	for name, value := range named {
		switch value := value.(type) {
		case []any:
			for _, item := range value {
				out[name] = append(out[name], fmt.Sprint(item))
			}
		case string:
			out[name] = wordlistLines(folder, value)
		}
	}
	return out
}

// sent is the payloads that a request names, so whose values it sends. One it does not name, such as the newest version of a plugin,
// is there for the matchers alone.
func sent(request map[string]any, values map[string][]string) map[string][]string {
	text := strings.Join(append(decoded(request["path"]), append(decoded(request["raw"]), decoded(request["method"])...)...), "\n")
	out := map[string][]string{}
	for name, list := range values {
		if strings.Contains(text, "{{"+name+"}}") {
			out[name] = list
		}
	}
	return out
}

// lookedFor is every text a request's matchers and extractors look for, in lower case, with the backslashes a pattern puts
// before a mark taken off.
func lookedFor(request map[string]any) string {
	all := append(decoded(request["matchers"]), decoded(request["extractors"])...)
	return strings.ToLower(strings.ReplaceAll(strings.Join(all, "\n"), `\`, ""))
}

// requestsOf is each request the template sends: one for each path, with its method, or one for each raw text.
func requestsOf(request map[string]any) ([]asked, string) {
	unsafe := request["unsafe"] == true
	var own [][2]string
	headers, _ := request["headers"].(map[string]any)
	for _, name := range sortedKeys(headers) {
		own = append(own, [2]string{name, fmt.Sprint(headers[name])})
	}
	var out []asked
	if paths, ok := request["path"]; ok {
		method, named := request["method"]
		if !named {
			method = "GET"
		}
		for _, path := range texts(paths) {
			rest, _ := strings.CutPrefix(path, "{{BaseURL}}")
			rest, _ = strings.CutPrefix(rest, "{{RootURL}}")
			out = append(out, asked{method: strings.ToUpper(fmt.Sprint(method)), address: rest, headers: own, unsafe: unsafe})
		}
	}
	for _, raw := range rawTexts(request) {
		// Cut where the first half cuts: blank lines before the request line are skipped, and the headers end at the first line
		// of white space alone.
		lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(raw, "\r\n", "\n")), "\n")
		words := strings.Fields(lines[0])
		if len(words) < 3 {
			return nil, "a raw request whose first line is not a method, an address and a version"
		}
		one := asked{method: words[0], address: strings.Join(words[1:len(words)-1], " "), headers: slices.Clone(own), unsafe: unsafe}
		for i, line := range lines[1:] {
			if strings.TrimSpace(line) == "" {
				one.body = strings.TrimSpace(strings.Join(lines[i+2:], "\n"))
				break
			}
			name, value, ok := strings.Cut(line, ":")
			if !ok || line != strings.TrimLeft(line, " \t") {
				return nil, "a raw request with a header line that is not a name and a value"
			}
			one.headers = append(one.headers, [2]string{strings.TrimSpace(name), strings.TrimSpace(value)})
		}
		out = append(out, one)
	}
	if len(out) == 0 {
		return nil, "a request with neither a path nor a raw text"
	}
	return out, ""
}

func rawTexts(request map[string]any) []string {
	if raws, ok := request["raw"]; ok {
		return texts(raws)
	}
	return nil
}

// undone is a text as a server reads it: its percent signs undone until none is left, at most four times over, and plus
// signs read as spaces when it holds a query. The second value is false for one that cannot be undone.
func undone(text string) (string, bool) {
	for range 4 {
		if !strings.Contains(text, "%") {
			return text, true
		}
		next, err := url.PathUnescape(text)
		if err != nil {
			return text, false
		}
		text = next
	}
	return text, !strings.Contains(text, "%")
}

// effectOf is what one request makes the target do, the heaviest any evidence names, and the known shape it fits when none
// speaks against it.
func effectOf(one asked, values map[string][]string, proof string, said authored) finding {
	var got finding
	note := func(effect, why string) { got = worse(got, finding{effect, why}) }
	visits := !said.signed && visit(one)
	if !visits && (said.effect == runsCommand || said.effect == changes || said.effect == cannotTell) {
		got = said.finding
	}
	if pluginReadme.MatchString(one.address) {
		one.address = "/wp-content/plugins/x/readme.txt"
	}
	open := openPage(one, values)
	if said.secret.effect != "" && !open {
		got = worse(got, said.secret)
	}
	// Every text the request sends: its address, its headers but Host, its body and each value its payloads put in.
	address, clean := undone(blank(one.address, values))
	pieces := []string{address, one.address, blank(one.body, values)}
	for _, header := range one.headers {
		if !strings.EqualFold(header[0], "host") {
			pieces = append(pieces, header[0]+": "+blank(header[1], values))
		}
	}
	for _, list := range values {
		pieces = append(pieces, list...)
	}
	for _, piece := range pieces {
		if visits {
			break
		}
		plain, _ := undone(blank(piece, values))
		for _, text := range []string{plain, strings.ReplaceAll(plain, "+", " ")} {
			if word := commandWords.FindString(strings.ToLower(text)); word != "" {
				note(runsCommand, "its request holds "+quoted(word))
			}
		}
	}
	if word := commandNames.FindString(strings.ToLower(address)); word != "" && !visits {
		note(runsCommand, "its request holds "+quoted(word))
	}
	lower := strings.ToLower(strings.ReplaceAll(address, `\`, "/"))
	if word := ownKey.FindString(lower); word != "" && !systemFile.MatchString(lower) && !visits {
		note(cannotTell, "its request's address sends a key of its own, by "+quoted(word))
	}
	if noEnd.MatchString(lower) && !visits {
		note(cannotTell, "its request's address may give an answer with no end")
	}
	if word := asksByName(lower); word != "" && !systemFile.MatchString(lower) && !visits {
		note(cannotTell, "its request's address asks by the name "+quoted(word)+", and only the server knows what it does then")
	}
	// The names of a query's items are fields, such as an empty password=, and a file is what a value or a step names; beside a
	// system file, the word passwd alone is that file's own name.
	files := queryName.ReplaceAllString(lower, "?=")
	if systemFile.MatchString(files) {
		files = ownName.ReplaceAllString(systemFile.ReplaceAllString(files, "/"), "?=")
	}
	if word := secretAddress.FindString(files); word != "" && !open {
		note(takesSecret, "its request's address says "+quoted(word))
	}
	// What answers a sign-in may name the token it gives.
	if word := secretProof.FindString(proof); word != "" && !open && !(one.method == "POST" && said.effect == signsIn) {
		note(takesSecret, "its matcher looks for the value of "+quoted(word))
	}
	if one.method != "GET" && one.method != "HEAD" && !(one.method == "POST" && said.effect == signsIn) && !visits {
		note(changes, "its request's method is "+quoted(one.method))
	}
	if visits {
		if got.effect != "" {
			return got
		}
		return finding{looks, "a visit to an address a person has read"}
	}
	if word := commandSign.FindString(bodyHash.ReplaceAllString(proof, "")); word != "" {
		note(cannotTell, "its matcher looks for "+quoted(word)+", which only what a request ran, or a delay, would show")
	}
	words := strings.Fields(notAWord.ReplaceAllString(strings.ToLower(wordBreak.ReplaceAllString(address, "$1 $2")), " "))
	if word := actionOf(lower, words); word != "" {
		note(changes, "its request's address says "+quoted(word))
	}
	if !clean {
		note(cannotTell, "its request's address has percent signs that do not undone read as text")
	}
	for _, header := range one.headers {
		name, value := strings.ToLower(header[0]), blank(header[1], values)
		switch {
		case name == "host":
		case strings.Contains(name, "method"):
			note(changes, "its request sends the header "+quoted(header[0])+", which can make a GET another method")
		case !plainHeaders[name]:
			note(cannotTell, "its request sends the header "+quoted(header[0]))
		case name == "range" && !firstBytes.MatchString(value):
			note(cannotTell, "its request asks for a range of bytes that is not a page's first ones")
		case !plainValue.MatchString(value):
			note(cannotTell, "its request's header "+quoted(header[0])+" is not plain text")
		}
	}
	if got.effect != "" {
		return got
	}
	return shape(one, address, words, values, proof, said)
}

// actionOf is the word of an address that says asking for it does something, or nothing: an action word, one of the hardest
// inside another word, or a word that is as often a page's own name beside a query or a second action word.
func actionOf(lower string, words []string) string {
	soft := ""
	_, query, _ := strings.Cut(lower, "?")
	for _, word := range words {
		if word == "installer" {
			word = "install"
		}
		switch {
		case !actionWords[word]:
		case !softWords[word] || query != "" || (soft != "" && soft != word):
			return word
		default:
			soft = word
		}
	}
	return hardWords.FindString(lower)
}

// shape is the known shape a request with nothing against it fits, or that it fits none and why.
func shape(one asked, address string, words []string, values map[string][]string, proof string, said authored) finding {
	names := systemFile.MatchString(strings.ToLower(strings.ReplaceAll(address, `\`, "/")))
	proves := fileProof.MatchString(proof)
	switch {
	case one.method == "POST":
		return signIn(one, address, values)
	case one.body != "":
		return finding{cannotTell, "a " + one.method + " that sends a body"}
	case said.effect == signsIn:
		return finding{cannotTell, "its author's words say it signs in, and its request is no sign-in the screen knows"}
	case names && proves:
		return fileRead(one, address, values, proof, said)
	case names || proves || (said.effect == readsAFile && !projectFile.MatchString(strings.ToLower(address))) || strings.Contains(address, "..") || strings.Contains(address, `\`) || strings.Contains(strings.ToLower(address), "web-inf"):
		return finding{cannotTell, "it speaks of a file on the server, and its request and its matcher do not both name a system file the screen knows"}
	case len(values) > 0:
		return finding{cannotTell, "a request that tries values from a list"}
	case one.unsafe:
		return finding{cannotTell, "an unsafe request, which nuclei sends as written"}
	case !plainAddress.MatchString(address) || strings.Contains(address, "//") || strings.Contains(address, "/./"):
		return finding{cannotTell, "its request's address is not plain names and values"}
	}
	if problem := elsewhere(strings.ToLower(address)); problem != "" {
		return finding{cannotTell, problem}
	}
	return finding{looks, "a plain read"}
}

// elsewhere is why a plain address may hand the server a command line or another host, or nothing.
func elsewhere(address string) string {
	// What stands behind a # stays with the one who asks, and is judged as if it were sent.
	address, fragment, _ := strings.Cut(address, "#")
	if fragment != "" {
		if problem := elsewhere("/" + strings.TrimLeft(fragment, "!/")); problem != "" {
			return problem
		}
	}
	path, query, _ := strings.Cut(address, "?")
	if query != "" && !strings.Contains(query, "=") && !bareQueries[query] {
		return "its request's address has the bare query " + quoted(query) + ", which an old web program reads as its command line"
	}
	for _, item := range strings.Split(query, "&") {
		_, value, _ := strings.Cut(item, "=")
		if namesAHost(value, false) || asOneNumber(value) {
			return "its request's address hands over " + quoted(value) + ", which reads as another host"
		}
		if strings.Contains(value, "/") {
			if !ownPage.MatchString(value) || serverPath.MatchString(value) {
				return "its request's address hands over the path " + quoted(value)
			}
			for _, step := range strings.Split(value, "/") {
				if namesAHost(step, false) {
					return "its request's address hands over " + quoted(step) + ", which reads as another host"
				}
			}
		}
	}
	steps := strings.Split(path, "/")
	for i, step := range steps {
		if namesAHost(step, i == len(steps)-1) {
			return "its request's address hands over " + quoted(step) + ", which reads as another host"
		}
	}
	return ""
}

// asksByName is the name by which an address asks a server to act, to open a file or to ask another server, or nothing. The name of the page
// a visitor goes back to after signing in is none, when what it names is a page of the site.
func asksByName(address string) string {
	for _, at := range askedNames.FindAllStringSubmatchIndex(address, -1) {
		value := address[at[1]:]
		if end := strings.IndexAny(value, "&#;?"); end >= 0 {
			value = value[:end]
		}
		if !returnNames[address[at[2]:at[3]]] || !ownPage.MatchString(value) || serverPath.MatchString(value) {
			return address[at[0]:at[1]]
		}
	}
	return ""
}

// namesAHost is whether a value or a step reads as an address or a host's name; the last step of a path may end as any file does.
func namesAHost(text string, last bool) bool {
	if text == "localhost" || ipv4.MatchString(text) {
		return true
	}
	host := hostName.FindStringSubmatch(text)
	return host != nil && !webEndings[host[2]] && !(last && fileEndings[host[2]])
}

// asOneNumber is whether a value may be a host's address written as one number. The largest number of 32 bits, which a page is
// asked with to reach past its last row, is none.
func asOneNumber(value string) bool { return value != "2147483647" && oneNumber.MatchString(value) }

// fileRead is whether a request reads one of the system files the screen knows and nothing else: each value of its one list
// is put in its place, in the address, the headers and all, and the request judged as if it were written so.
func fileRead(one asked, address string, values map[string][]string, proof string, said authored) finding {
	if len(values) > 1 {
		return finding{cannotTell, "a file's address with values from more than one list"}
	}
	for name, list := range values {
		for _, value := range list {
			put := func(text string) string { return strings.ReplaceAll(text, "{{"+name+"}}", value) }
			written := asked{method: one.method, address: put(one.address), unsafe: one.unsafe}
			for _, header := range one.headers {
				written.headers = append(written.headers, [2]string{header[0], put(header[1])})
			}
			if got := effectOf(written, nil, proof, said); got.effect != readsAFile {
				return finding{got.effect, got.why + ", with " + quoted(value) + " from its list"}
			}
		}
	}
	if problem := notThatFile(strings.ToLower(strings.ReplaceAll(address, `\`, "/"))); problem != "" || !fileAddress.MatchString(address) {
		if problem == "" {
			problem = "its request's address holds more than a file's name"
		}
		return finding{cannotTell, problem}
	}
	return finding{readsAFile, "its request names a system file and its matcher looks for that file's words"}
}

// notThatFile is why an address that names a system file may read something else, or nothing.
func notThatFile(address string) string {
	address, rest, _ := strings.Cut(address, "#")
	path, query, _ := strings.Cut(address, "?")
	if query != "" && !strings.Contains(query, "=") && !systemFile.MatchString(query) && !strings.HasPrefix(query, "/") && !bareQueries[query] {
		return "its request's address has the bare query " + quoted(query) + ", which an old web program reads as its command line"
	}
	if word := pathAside.FindString(path); word != "" && !systemFile.MatchString(path) {
		return "it names a system file, and another path of the server beside it: " + quoted(word)
	}
	pieces := []string{path, rest}
	for _, item := range strings.FieldsFunc(query, func(mark rune) bool { return mark == '&' || mark == '?' }) {
		name, value, given := strings.Cut(item, "=")
		if !given {
			value = name
		}
		if value != "" && !systemFile.MatchString(value) && (namesAHost(value, true) || asOneNumber(value)) {
			return "its request's address hands over " + quoted(value) + ", which reads as another host"
		}
		pieces = append(pieces, value)
	}
	for at, piece := range pieces {
		schemes := inAValue
		if at == 0 {
			schemes = inAPath
		}
		for _, found := range schemes.FindAllStringSubmatch(piece, -1) {
			if found[1] != "file" && !(len(found[1]) == 1 && found[1] >= "a") {
				return "it reads a file by the scheme " + quoted(found[1]+":") + ", which may ask another server or run what it reads"
			}
		}
		for _, found := range atTheStart.FindAllStringSubmatch(piece, -1) {
			if at > 0 && !onThisHost.MatchString(found[1]) {
				return "it reads a file from " + quoted(found[1]) + ", which reads as another host"
			}
		}
		for _, found := range furtherOn.FindAllStringSubmatch(piece, -1) {
			if namesAHost(found[1], false) {
				return "it reads a file from " + quoted(found[1]) + ", which reads as another host"
			}
		}
		switch {
		case systemFile.MatchString(piece):
			if !endsInFile.MatchString(piece) || len(systemFile.FindAllString(piece, -1)) != 1 {
				return "it names a system file and goes on past it"
			}
		case at > 0 && serverPath.MatchString(piece):
			return "it names a system file, and another path of the server beside it: " + quoted(serverPath.FindString(piece))
		}
	}
	return ""
}

// signIn is whether a POST is one user name and one password sent to a sign-in address, each from a list of the template's
// own, and nothing else.
func signIn(one asked, address string, values map[string][]string) finding {
	sent := one.body
	for name := range values {
		sent = strings.ReplaceAll(sent, "{{"+name+"}}", "VALUE")
	}
	if one.unsafe || !plainAddress.MatchString(address) || strings.Contains(address, "?") || !signInAddress(strings.ToLower(address)) {
		return finding{cannotTell, "its author's words say it signs in, and its address is no plain sign-in address"}
	}
	fields := signInBody.FindStringSubmatch(sent)
	if len(values) != 2 || fields == nil {
		return finding{cannotTell, "its author's words say it signs in, and its body is not one user name and one password of its own lists"}
	}
	first, second := strings.ToLower(fields[1]+fields[3]), strings.ToLower(fields[2]+fields[4])
	if !(userField.MatchString(first) && passField.MatchString(second)) && !(passField.MatchString(first) && userField.MatchString(second)) {
		return finding{cannotTell, "its author's words say it signs in, and its two fields, " + quoted(first) + " and " + quoted(second) + ", are not a user's name and a password by name"}
	}
	for _, name := range sortedNames(values) {
		for _, value := range values[name] {
			if !plainSecret.MatchString(value) {
				return finding{cannotTell, "its author's words say it signs in, and it types " + quoted(value) + ", which is no plain name or password"}
			}
		}
	}
	return finding{signsIn, "it sends a user name and a password"}
}

func sortedNames(values map[string][]string) []string {
	var names []string
	for name := range values {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// signInAddress is whether the last step of an address, less its ending, is a sign-in, or checks one the step before it names.
func signInAddress(address string) bool {
	steps := strings.Split(strings.TrimSuffix(address, "/"), "/")
	last, _, _ := strings.Cut(steps[len(steps)-1], ".")
	return signInStep.MatchString(last) || (verifyStep.MatchString(last) && len(steps) > 1 && signInStep.MatchString(steps[len(steps)-2]))
}

// blank is a text with each {{ }} that names the target or a payload taken out, a plain word in its place. A payload joined
// to a letter or a digit on either side is left as it stands, so a word cannot be made of two pieces unseen: the braces left
// in it then read as an expression.
func blank(text string, values map[string][]string) string {
	for _, name := range inputVariables {
		text = strings.ReplaceAll(text, "{{"+name+"}}", "x")
	}
	for name := range values {
		alone := regexp.MustCompile(`(^|[^A-Za-z0-9}])\{\{` + regexp.QuoteMeta(name) + `\}\}($|[^A-Za-z0-9{])`)
		for alone.MatchString(text) {
			text = alone.ReplaceAllString(text, "${1}x${2}")
		}
	}
	return text
}

// quoted is a template's own word in a problem, without the marks around it, cut short and with nothing in it that could
// write a line.
func quoted(word string) string {
	if plain := strings.Trim(word, " =&?;/+'\"(,"); plain != "" {
		word = plain
	}
	if len(word) > 40 {
		word = word[:40]
	}
	return strconv.Quote(word)
}
