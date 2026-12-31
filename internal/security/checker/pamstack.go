// internal/security/checker/pamstack.go

package checker

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/fspath"
)

const (
	// pamAuth is the management group that decides who is admitted, and
	// pamChauthtok the one that changes a password, named for the call that
	// runs it (pam_chauthtok).
	pamAuth      = "auth"
	pamChauthtok = "password"

	// pamOther is the service whose rules a management group takes where the
	// service asked for has no rule of it. pam.conf(5) of OpenPAM: "If no
	// entries are found for the specified service, the other service is
	// used", and Linux-PAM was seen to do the same.
	pamOther = "other"

	// pamInclude is the control that puts another file's rules in a stack's
	// place, and pamOptionalPrefix begins the type of a rule whose module may
	// be missing.
	pamInclude        = "include"
	pamOptionalPrefix = "-"

	// pamModuleSuffix ends a module's file name, ahead of a version where
	// the name carries one.
	pamModuleSuffix = ".so"

	// pamIncludeLimit is how many includes deep libpam goes from a service's
	// policy (pam_private.h, PAM_SUBSTACK_MAX_LEVEL, which counts the policy).
	// A rule that includes deeper fails: a substack in every release, and an
	// include from release 1.6.0. No manual states it.
	pamIncludeLimit = 15

	// pamISA stands in a module's path for a directory libpam was built
	// with, which it puts in its place where the path as written loads
	// nothing (pam_handlers.c, _pam_load_module).
	pamISA = "$ISA"
)

type (
	// pamLibrary reads a host's PAM configuration as its PAM library does.
	// Linux-PAM and OpenPAM split a rule into words, match its names, resolve
	// an include, find a service's policy and treat a rule they cannot use
	// each in their own way, so each is written once and both are asked the
	// same thing.
	pamLibrary interface {
		// services names every service the configuration holds a policy
		// for.
		services() []string

		// chain returns the rules service runs for facility, or for every
		// facility when it is empty, in the order the library reads them and
		// with included policies in place. It returns why instead where the
		// library uses none of the policy.
		chain(service, facility string) ([]pamEntry, string)

		// included reports whether service is a policy file its family ships
		// only for other policies to include.
		included(service string) bool

		// namesModule reports whether target, as a rule writes its module, is
		// the module installed as file.
		namesModule(target, file string) bool

		// unread states what of the configuration could not be read or
		// followed.
		unread() []string

		// unseen states what of it this run could not open, where a rule
		// may stand that was not read. What the library itself cannot use
		// is not among it.
		unseen() []string

		// unjudged states the files the library loads that this run could
		// not tell, so that who controls them was not judged.
		unjudged() []string
	}

	// pamEntry is one rule of a chain: the facility it belongs to, as the
	// library names it, and the file that holds it, relative to the root of
	// the file system read. A rule reached under another name of its file is
	// in the file as it was first found.
	pamEntry struct {
		pamRule
		facility string
		file     string
	}

	// pamLayout is where a host's Linux-PAM takes its configuration. dirs are
	// the service directories in the order libpam opens a service in them,
	// and atInclude is set where libpam carries Debian's @include directive,
	// which also resolves a relative include in the first directory only.
	// modules are patterns of the directories libpam loads a module named
	// without a path from. Paths are relative to the root of the file system
	// read.
	pamLayout struct {
		dirs      []string
		conf      string
		atInclude bool
		included  []string
		modules   []string
	}

	// linuxPAM is Linux-PAM's reading of a configuration. Its services come
	// from the service directories when any of them exists and from pam.conf
	// only when none does (pam_handlers.c, _pam_init_handlers). A rule it
	// cannot use is passed over and stated, as libpam installs such a rule to
	// fail and goes on. moduleDirs are the module directories the host has,
	// and unresolved the modules and directories whose files could not be
	// told.
	linuxPAM struct {
		fsys       fs.ReadLinkFS
		files      *fspath.Files
		layout     pamLayout
		names      []string
		fromConf   bool
		conf       []pamRule
		confFile   string
		policies   *splitPolicies[pamRule]
		reading    includeChain[string]
		problems   pamProblems
		hidden     pamProblems
		unresolved pamProblems
		moduleDirs []string
		entries    []pamEntry
	}

	// splitPolicies keeps what each file of a PAM configuration was split
	// into, so a file many stacks reach is read and split once. L is a line
	// as the library splits one.
	splitPolicies[L any] struct {
		files *fspath.Files
		split func([]byte) ([]L, error)
		kept  map[string]splitPolicy[L]
	}

	// splitPolicy is the lines of one file. unfinished is why the split ended
	// before the file did, and unread why the file could not be read, which
	// leaves it no line.
	splitPolicy[L any] struct {
		lines      []L
		unfinished error
		unread     error
	}

	// pamProblems is what a library could not read or follow, each stated
	// once however many services or rule types reach it.
	pamProblems []string

	// pamStack records the rules that name one of the modules it was read
	// for, keyed by where the rule is, with the services that reach it.
	pamStack struct {
		rules    map[pamRuleKey]*pamReached
		order    []pamRuleKey
		problems []string
		unseen   []string
		unjudged []string
	}

	// pamReached is one recorded rule and the services whose chains hold it.
	pamReached struct {
		rule     pamEntry
		services map[string]bool
	}

	// pamRuleKey identifies one rule naming a module: its type, the file
	// name the module is installed as, and the file and line the rule is on.
	pamRuleKey struct {
		typ    string
		module string
		file   string
		line   int
	}

	// pamWire is one rule naming a module, as evidence records it, with the
	// file it is in, relative to the root of the file system read, and the
	// control and the arguments the rule gives the module.
	pamWire struct {
		subject  string
		line     string
		services string
		file     string
		facility string
		control  string
		args     []string
	}

	// pamRule is one rule as its library reads it: the service field, present
	// only in pam.conf, then type, control, the module or the included
	// policy, and the arguments the module is given.
	pamRule struct {
		line    int
		service string
		typ     string
		control string
		target  string
		args    []string
	}
)

// pamTypes are the management groups pam.conf(5) lists. A rule with any other
// type is installed by libpam to fail, so it names no module.
var pamTypes = []string{"account", pamAuth, pamChauthtok, "session"}

// at names where the rule is, as path:line.
func (e pamEntry) at() string {
	return lineRef("/"+e.file, e.line)
}

// pamModuleName returns the name a rule's module goes by: its file name
// without the directory, the .so suffix and a version after it.
func pamModuleName(target string) string {
	name := path.Base(target)
	if cut := strings.LastIndex(name, pamModuleSuffix); cut >= 0 {
		version := strings.TrimPrefix(name[cut+len(pamModuleSuffix):], ".")
		if strings.Trim(version, "0123456789") == "" {
			return name[:cut]
		}
	}
	return name
}

// readPAMStack reads the chain of every service lib holds and returns the
// rules naming one of modules, and what could not be read.
func readPAMStack(lib pamLibrary, modules []string) *pamStack {
	s := &pamStack{rules: map[pamRuleKey]*pamReached{}}
	var unused []string
	for _, service := range lib.services() {
		entries, why := lib.chain(service, "")
		if why != "" {
			unused = append(unused, why)
			continue
		}
		for _, entry := range entries {
			at := slices.IndexFunc(modules, func(module string) bool { return lib.namesModule(entry.target, module) })
			if at < 0 {
				continue
			}
			key := pamRuleKey{typ: entry.facility, module: modules[at], file: entry.file, line: entry.line}
			if s.rules[key] == nil {
				s.rules[key] = &pamReached{rule: entry, services: map[string]bool{}}
				s.order = append(s.order, key)
			}
			s.rules[key].services[service] = true
		}
	}
	for _, reached := range s.rules {
		asked := func(service string) bool { return !lib.included(service) }
		if slices.ContainsFunc(slices.Collect(maps.Keys(reached.services)), asked) {
			maps.DeleteFunc(reached.services, func(service string, _ bool) bool { return lib.included(service) })
		}
	}
	s.problems = slices.Concat(lib.unread(), unused)
	s.unseen = lib.unseen()
	s.unjudged = lib.unjudged()
	return s
}

// newLinuxPAM returns Linux-PAM's reading of the configuration layout names.
func newLinuxPAM(fsys fs.ReadLinkFS, layout pamLayout) *linuxPAM {
	l := &linuxPAM{fsys: fsys, files: fspath.In(fsys), layout: layout}
	l.policies = newSplitPolicies(l.files, func(data []byte) ([]pamRule, error) { return parsePAMRules(data, false) })
	l.moduleDirs = l.modulesIn()
	if names, found := l.list(); found {
		l.names = names
		return l
	}
	l.fromConf = true
	l.readConf()
	return l
}

func (l *linuxPAM) services() []string { return l.names }

func (l *linuxPAM) included(service string) bool { return slices.Contains(l.layout.included, service) }

func (l *linuxPAM) unread() []string { return l.problems }

func (l *linuxPAM) unseen() []string { return l.hidden }

// unjudged states the modules whose file could not be told and the module
// directories that could not be searched.
func (l *linuxPAM) unjudged() []string { return l.unresolved }

// modulesIn walks each directory the layout's patterns match and returns
// them.
func (l *linuxPAM) modulesIn() []string {
	var dirs []string
	for _, pattern := range l.layout.modules {
		matches, err := fspath.Glob(l.fsys, pattern)
		if err != nil {
			l.unresolved.add("/%s could not be searched: %v", pattern, fspath.Cause(err))
		}
		for _, dir := range matches {
			l.files.Search(dir, fspath.SeeksFile)
			dirs = append(dirs, dir)
		}
	}
	return dirs
}

// walkModule walks the file libpam loads for a rule's module: a path that
// begins with a slash as written, and any other name in the module
// directories (pam_handlers.c, _pam_add_handler). A name is walked in each
// directory whether or not it is there, since a file put there is loaded.
// What libpam puts in the place of pamISA is not read, so a path holding it
// is walked as written and stated as unresolved.
func (l *linuxPAM) walkModule(entry pamEntry) {
	if strings.Contains(entry.target, pamISA) {
		l.unresolved.add("%s names the module %s, and what libpam reads %s as was not established", entry.at(), entry.target, pamISA)
	}
	if strings.HasPrefix(entry.target, "/") {
		l.files.Walk(fspath.FromRoot(entry.target))
		return
	}
	for _, dir := range l.moduleDirs {
		l.files.Walk(fspath.Below(dir, entry.target))
	}
}

// hide records what could not be opened, as a problem and as unseen.
func (l *linuxPAM) hide(format string, args ...any) {
	l.problems.add(format, args...)
	l.hidden.add(format, args...)
}

// namesModule holds for the file name alone: libpam loads a module by the name a
// rule writes, in its module directory where the rule gives no path.
func (l *linuxPAM) namesModule(target, file string) bool { return path.Base(target) == file }

// chain returns service's rules of facility, with those of the other service
// for each management group service has no rule of. Linux-PAM uses what it
// can of a stack, so no reason is ever returned in place of the rules. A file
// is read once for each group its rules are taken of, and a rule stands where
// the stack first has it. One that includes deeper than pamIncludeLimit is
// followed and stated, since the release of libpam is not read.
func (l *linuxPAM) chain(service, facility string) ([]pamEntry, string) {
	l.entries, l.reading = nil, includeChain[string]{limit: pamIncludeLimit}
	l.load(service, facility)
	for _, group := range pamTypes {
		held := slices.ContainsFunc(l.entries, func(e pamEntry) bool { return e.facility == group })
		if service != pamOther && !held && (facility == "" || facility == group) {
			l.load(pamOther, group)
		}
	}
	if l.reading.past {
		l.problems.add("the policy of %s goes more than %d includes deep, where libpam fails a rule that includes a substack, and from release 1.6.0 any that includes", service, pamIncludeLimit)
	}
	return l.entries, ""
}

// load adds service's own rules of facility to the chain being read.
func (l *linuxPAM) load(service, facility string) {
	switch {
	case l.fromConf:
		// No file is being read here, so this one is always to read, and it
		// is never read to its end: it holds other services' rules as well.
		leave, _ := l.reading.enter(l.confFile, facility)
		defer leave(false)
		for _, rule := range l.conf {
			if rule.service == service {
				l.follow(rule, l.confFile, facility)
			}
		}
	default:
		if file, ok := l.open(service, false); ok {
			l.read(file, facility)
		}
	}
}

// list returns the name of every service file in the service directories,
// and whether any directory exists. Each directory is walked, whether or not
// it is there or could be listed.
func (l *linuxPAM) list() ([]string, bool) {
	var names []string
	var found bool
	for _, dir := range l.layout.dirs {
		entries, err := l.files.List(dir, fspath.SeeksFile)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			found = true
			l.hide("%s could not be listed: %v", "/"+dir, fspath.Cause(err))
			continue
		}
		found = true
		for _, entry := range entries {
			if !entry.IsDir() && !slices.Contains(names, entry.Name()) {
				names = append(names, entry.Name())
			}
		}
	}
	slices.Sort(names)
	return names, found
}

// open returns the file libpam reads for name, a service or an included file.
// An absolute name is read as written. A relative one is the first of the
// service directories holding it, or, for Debian's directives, the first
// directory only (pam_handlers.c, _pam_open_config_file; Debian patch
// 031_pam_include). A link that leads nowhere or back to itself is stated
// and passed over: libpam was seen to go on as it does where the name is
// absent. A name that could not be walked for any other cause is not known
// to be absent, and is stated as unseen.
func (l *linuxPAM) open(name string, include bool) (fspath.Found, bool) {
	var candidates []string
	switch {
	case strings.HasPrefix(name, "/"):
		candidates = []string{fspath.FromRoot(name)}
	case include && l.layout.atInclude:
		candidates = []string{fspath.Below(l.layout.dirs[0], name)}
	default:
		for _, dir := range l.layout.dirs {
			candidates = append(candidates, fspath.Below(dir, name))
		}
	}
	for _, file := range candidates {
		found, err := l.files.Find(file)
		switch {
		case err == nil:
			return found, true
		case errors.Is(err, fspath.ErrNowhere) || errors.Is(err, fspath.ErrLoop):
			l.problems.add("/%s is %v", file, fspath.Cause(err))
		case fspath.Unfinished(err):
			l.hide("/%s could not be examined: %v", file, fspath.Cause(err))
		}
	}
	return fspath.Found{}, false
}

// readConf reads pam.conf, whose rules each begin with the service they
// belong to, and names its services in the order the file first has them.
func (l *linuxPAM) readConf() {
	found, err := l.files.Find(l.layout.conf)
	var data []byte
	if err == nil {
		l.confFile = found.File
		data, err = l.files.Read(found)
	}
	switch {
	case errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fspath.ErrNowhere):
		return
	case err != nil:
		l.hide("%s could not be read: %v", "/"+l.layout.conf, fspath.Cause(err))
		return
	}
	l.conf, err = parsePAMRules(data, true)
	if err != nil {
		l.problems.add("%s: %v", "/"+l.layout.conf, err)
	}
	for _, rule := range l.conf {
		if !slices.Contains(l.names, rule.service) {
			l.names = append(l.names, rule.service)
		}
	}
}

// read reads the file found as one file of a stack, keeping the rules of
// typ, or of every type when typ is empty. A file already being read is not
// read again: libpam would include it without end.
func (l *linuxPAM) read(found fspath.Found, typ string) {
	file := found.File
	leave, step := l.reading.enter(file, typ)
	switch step {
	case includeLoop:
		l.problems.add("/%s is included from a file it includes; the inclusion was not followed", file)
		return
	case includeRead:
		return
	}
	defer leave(true)

	for _, rule := range l.rulesOf(found) {
		l.follow(rule, file, typ)
	}
}

// rulesOf returns the rules of the file found. A file that could not be read
// is stated and has none.
func (l *linuxPAM) rulesOf(found fspath.Found) []pamRule {
	policy := l.policies.of(found)
	if policy.unread != nil {
		l.hide("/%s could not be read: %v", found.File, fspath.Cause(policy.unread))
	}
	if policy.unfinished != nil {
		l.problems.add("/%s: %v", found.File, policy.unfinished)
	}
	return policy.lines
}

// follow adds a rule to the chain being read, or reads the file a rule
// includes. A type libpam does not know installs a rule that fails, which
// names no module; Debian's @include stands in the type field and includes the
// requested type, or every type at the top of a stack.
func (l *linuxPAM) follow(rule pamRule, file, typ string) {
	ruleType := strings.ToLower(strings.TrimPrefix(rule.typ, pamOptionalPrefix))
	switch {
	case ruleType == "@include" && l.layout.atInclude:
		l.include(rule.control, file, typ)
		return
	case !slices.Contains(pamTypes, ruleType):
		return
	case typ != "" && ruleType != typ:
		return
	}
	switch strings.ToLower(rule.control) {
	case pamInclude, "substack":
		l.include(rule.target, file, ruleType)
	default:
		if rule.target != "" {
			entry := pamEntry{pamRule: rule, facility: ruleType, file: file}
			l.walkModule(entry)
			l.entries = append(l.entries, entry)
		}
	}
}

// include reads the file name names, as part of the stack file is in.
func (l *linuxPAM) include(name, file, typ string) {
	if name == "" {
		l.problems.add("/%s includes no file", file)
		return
	}
	target, ok := l.open(name, true)
	if !ok {
		l.problems.add("/%s includes %s, which is not present", file, name)
		return
	}
	l.read(target, typ)
}

// newSplitPolicies returns the files of a configuration, none read yet, each
// to be split by split.
func newSplitPolicies[L any](files *fspath.Files, split func([]byte) ([]L, error)) *splitPolicies[L] {
	return &splitPolicies[L]{files: files, split: split, kept: map[string]splitPolicy[L]{}}
}

// of returns the file found as it was split the first time it was asked for.
func (s *splitPolicies[L]) of(found fspath.Found) splitPolicy[L] {
	if policy, kept := s.kept[found.File]; kept {
		return policy
	}
	var policy splitPolicy[L]
	data, err := s.files.Read(found)
	if policy.unread = err; err == nil {
		policy.lines, policy.unfinished = s.split(data)
	}
	s.kept[found.File] = policy
	return policy
}

// add records a problem unless it is already there.
func (p *pamProblems) add(format string, args ...any) {
	if text := fmt.Sprintf(format, args...); !slices.Contains(*p, text) {
		*p = append(*p, text)
	}
}

// parsePAMRules splits a PAM configuration file into rules as libpam reads it
// (pam_handlers.c, _pam_assemble_line and _pam_parse_conf_file; pam_misc.c,
// _pam_StrTok). Blank lines and lines beginning with # are skipped, text from
// # to the end of a line is a comment, and a line ending in a backslash is
// joined to the next. Tokens are separated by spaces and tabs, and a token
// beginning with [ runs to the first ], with \] standing for ]. A rule's line
// is the first line it is written on. A file ending inside a joined line is an
// error, which libpam also reports, with the rules before it returned.
func parsePAMRules(data []byte, withService bool) ([]pamRule, error) {
	var rules []pamRule
	var joined strings.Builder
	first := 0
	for i, raw := range strings.Split(string(data), "\n") {
		text := strings.TrimLeft(raw, " \t")
		if text == "" || text[0] == '#' {
			continue
		}
		if first == 0 {
			first = i + 1
		}
		if comment := strings.IndexByte(text, '#'); comment >= 0 {
			joined.WriteString(text[:comment])
		} else if trimmed := strings.TrimRight(text, " \t\r"); strings.HasSuffix(trimmed, `\`) {
			joined.WriteString(strings.TrimSuffix(trimmed, `\`) + " ")
			continue
		} else {
			joined.WriteString(trimmed)
		}
		if rule, ok := splitPAMRule(joined.String(), withService); ok {
			rule.line = first
			rules = append(rules, rule)
		}
		joined.Reset()
		first = 0
	}
	if first != 0 {
		return rules, fmt.Errorf("line %d is continued past the end of the file", first)
	}
	return rules, nil
}

// splitPAMRule takes the fields of one rule from its text.
func splitPAMRule(text string, withService bool) (pamRule, bool) {
	tokens := pamTokens(text)
	var rule pamRule
	if withService {
		if len(tokens) == 0 {
			return rule, false
		}
		rule.service, tokens = tokens[0], tokens[1:]
	}
	fields := []*string{&rule.typ, &rule.control, &rule.target}
	for i := range fields {
		if i < len(tokens) {
			*fields[i] = tokens[i]
		}
	}
	if len(tokens) > len(fields) {
		rule.args = tokens[len(fields):]
	}
	return rule, rule.typ != ""
}

// pamTokens splits text as _pam_StrTok does.
func pamTokens(text string) []string {
	var tokens []string
	for {
		text = strings.TrimLeft(text, " \t")
		if text == "" {
			return tokens
		}
		if text[0] != '[' {
			end := strings.IndexAny(text, " \t")
			if end < 0 {
				end = len(text)
			}
			tokens = append(tokens, text[:end])
			text = text[end:]
			continue
		}
		var token strings.Builder
		i := 1
		for ; i < len(text) && text[i] != ']'; i++ {
			if text[i] == '\\' && i+1 < len(text) && text[i+1] == ']' {
				i++
			}
			token.WriteByte(text[i])
		}
		tokens = append(tokens, token.String())
		if i < len(text) {
			i++
		}
		text = text[i:]
	}
}

// wiring returns, for each rule naming module, its subject, its line and the
// services that reach it, in the order the rules were first reached.
func (s *pamStack) wiring(module string) []pamWire {
	var out []pamWire
	for _, key := range s.order {
		if key.module != module {
			continue
		}
		reached := s.rules[key]
		out = append(out, pamWire{
			subject:  key.typ + " " + key.module,
			line:     lineRef("/"+key.file, key.line),
			services: strings.Join(slices.Sorted(maps.Keys(reached.services)), ", "),
			file:     key.file,
			facility: key.typ,
			control:  reached.rule.control,
			args:     reached.rule.args,
		})
	}
	return out
}
