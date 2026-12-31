// internal/security/checker/openpam.go

// OpenPAM's reading of a service's policy, written from its source
// (openpam_configure.c, openpam_readword.c, openpam_dynamic.c and
// openpam_check_owner_perms.c) and held to what su did with each form on
// FreeBSD 15.1. OpenPAM uses a policy whole or not at all: a line it cannot
// use ends pam_start in "System error", and the service admits no one.

package checker

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/fspath"
)

const (
	// openPAMDirMark ends an entry of the policy path that is a directory of
	// policy files; any other entry is a file in the style of pam.conf.
	openPAMDirMark = "/"

	// portableFilename is the POSIX portable filename character set, which is
	// all a service name may hold, and a module name beside the separator.
	portableFilename = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"

	// openPAMBlank separates words within a line (openpam_ctype.h, is_lws).
	openPAMBlank = " \t\f\r"

	// unsafeWrite is the access to a policy or module file that OpenPAM
	// refuses the file for.
	unsafeWrite = groupWrite | otherWrite
)

type (
	// openPAMLayout is where a host's OpenPAM looks: policies in the order
	// it searches them for a service, and the directories it loads a module
	// from. Paths are relative to the root of the file system read.
	openPAMLayout struct {
		policies []string
		modules  []string
	}

	// openPAM is OpenPAM's reading of a configuration, as a program running
	// as root is given it. reading is the services whose policies are being
	// read, each once for each facility its rules are taken of: a rule
	// includes a service and no file, and a pam.conf holds the policies of
	// many. OpenPAM has no limit on how deep they go.
	openPAM struct {
		fsys     fs.ReadLinkFS
		files    *fspath.Files
		policies *splitPolicies[openPAMLine]
		layout   openPAMLayout
		owner    fileOwner
		service  string
		reading  includeChain[string]
		loaded   map[string]error
		problems pamProblems
		hidden   pamProblems
	}

	// openPAMLine is the words of one line and the line its first word is
	// on.
	openPAMLine struct {
		line  int
		words []string
	}

	// refusal is why OpenPAM does not use a file that is there. Any other
	// error of examining a file leaves what OpenPAM does with it unknown.
	refusal string

	// openPAMWords reads a policy word by word.
	openPAMWords struct {
		data []byte
		pos  int
		line int
	}
)

var (
	// freeBSDPAM is OpenPAM as FreeBSD builds it (openpam_constants.c,
	// openpam_policy_path and openpam_module_path, with /usr/local as the
	// local base).
	freeBSDPAM = openPAMLayout{
		policies: []string{"etc/pam.d/", "etc/pam.conf", "usr/local/etc/pam.d/", "usr/local/etc/pam.conf"},
		modules:  []string{"usr/lib", "usr/local/lib", "usr/local/lib/security"},
	}

	// openPAMControls are the control flags pam.conf(5) lists. OpenPAM
	// matches them, and the facilities, letter for letter.
	openPAMControls = []string{"binding", "optional", "required", "requisite", "sufficient"}

	// errNoPAMPolicy says no policy was found, which OpenPAM passes over
	// where it refuses every other failure.
	errNoPAMPolicy = errors.New("no policy")
)

// newOpenPAM returns OpenPAM's reading of the configuration layout names.
func newOpenPAM(fsys fs.ReadLinkFS, layout openPAMLayout, owner fileOwner) *openPAM {
	files := fspath.In(fsys)
	return &openPAM{fsys: fsys, files: files, policies: newSplitPolicies(files, openPAMLines), layout: layout, owner: owner, loaded: map[string]error{}}
}

func (r refusal) Error() string { return string(r) }

func (o *openPAM) unread() []string { return o.problems }

func (o *openPAM) included(string) bool { return false }

func (o *openPAM) unseen() []string { return o.hidden }

// unjudged is empty: OpenPAM names every file it loads, so each was walked.
func (o *openPAM) unjudged() []string { return nil }

// hide records what could not be opened, as a problem and as unseen.
func (o *openPAM) hide(format string, args ...any) {
	o.problems.add(format, args...)
	o.hidden.add(format, args...)
}

// namesModule holds with or without the .so a module's file name ends in, which
// OpenPAM adds where a rule leaves it out (openpam_dynamic), and with a
// version after it, which a path may give.
func (o *openPAM) namesModule(target, file string) bool {
	return pamModuleName(target)+pamModuleSuffix == file
}

// services names every file in the policy directories and every service a
// pam.conf has a line for.
func (o *openPAM) services() []string {
	var names []string
	for _, place := range o.layout.policies {
		if dir, isDir := strings.CutSuffix(place, openPAMDirMark); isDir {
			names = append(names, o.policyFiles(dir)...)
			continue
		}
		for _, line := range o.confLines(place) {
			names = append(names, line.words[0])
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// policyFiles names the files of a policy directory, which is walked whether
// or not it holds one.
func (o *openPAM) policyFiles(dir string) []string {
	entries, err := o.files.List(dir, fspath.SeeksFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		o.hide("/%s could not be listed: %v", dir, fspath.Cause(err))
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	return names
}

// confLines returns the lines of a pam.conf, and states what of it could not
// be read. A file that ends inside a quotation is refused where a service is
// loaded from it; its lines before that are returned.
func (o *openPAM) confLines(file string) []openPAMLine {
	found, err := o.files.Find(file)
	var policy splitPolicy[openPAMLine]
	if err == nil {
		policy = o.policies.of(found)
		err = policy.unread
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		o.hide("/%s could not be read: %v", file, fspath.Cause(err))
		return nil
	}
	if policy.unfinished != nil {
		o.problems.add("/%s %v", file, policy.unfinished)
	}
	return policy.lines
}

// chain returns service's rules of facility as openpam_configure assembles
// them: the service's own policy, then for each facility it has no rule of,
// the chain of the other service. Any failure but a missing policy of the
// service itself leaves the service with no policy at all.
func (o *openPAM) chain(service, facility string) ([]pamEntry, string) {
	if !portable(service, "") {
		return nil, fmt.Sprintf("%q is not the name of a service", service)
	}
	o.service, o.reading = service, includeChain[string]{}

	var policy []pamEntry
	if err := o.load(service, "", &policy); err != nil && !errors.Is(err, errNoPAMPolicy) {
		return nil, err.Error()
	}
	for _, fallback := range pamTypes {
		if slices.ContainsFunc(policy, func(e pamEntry) bool { return e.facility == fallback }) {
			continue
		}
		switch err := o.load(pamOther, fallback, &policy); {
		case errors.Is(err, errNoPAMPolicy):
			return nil, o.refused("no policy of %s or of %s has a rule of %s", service, pamOther, fallback).Error()
		case err != nil:
			return nil, err.Error()
		}
	}

	if facility == "" {
		return policy, ""
	}
	return slices.DeleteFunc(policy, func(e pamEntry) bool { return e.facility != facility }), ""
}

// policyOf returns the file service's policy is taken from: the first place
// of the policy path that holds one for it, or for the other service where
// none does. It is empty where neither has a policy.
func (o *openPAM) policyOf(service string) string {
	for _, name := range []string{service, pamOther} {
		for _, place := range o.layout.policies {
			if dir, isDir := strings.CutSuffix(place, openPAMDirMark); isDir {
				if found, err := o.files.Find(path.Join(dir, name)); err == nil {
					return found.File
				}
				continue
			}
			if slices.ContainsFunc(o.confLines(place), func(l openPAMLine) bool { return l.words[0] == name }) {
				return place
			}
		}
	}
	return ""
}

// refused is the error for what makes OpenPAM use none of a policy.
func (o *openPAM) refused(format string, args ...any) error {
	return fmt.Errorf("OpenPAM refuses the policy of %s, so it admits no one: %s", o.service, fmt.Sprintf(format, args...))
}

// load adds service's rules of facility, once: a rule stands where the policy
// first has it. A policy that leads back to a service being read is not
// followed: pam.conf(5) warns that "there is currently no loop detection in
// place".
func (o *openPAM) load(service, facility string, policy *[]pamEntry) error {
	leave, step := o.reading.enter(service, facility)
	switch step {
	case includeLoop:
		return fmt.Errorf("the policy of %s is included from a policy it includes", service)
	case includeRead:
		return nil
	}
	err := o.search(service, facility, policy)
	leave(err == nil)
	return err
}

// search adds service's rules of facility from the first place of the policy
// path that has them (openpam_load_chain). A policy file in a directory is
// taken though it holds no such rule; a pam.conf is taken only where it
// holds one.
func (o *openPAM) search(service, facility string, policy *[]pamEntry) error {
	for _, place := range o.layout.policies {
		file, conf := place, true
		if strings.HasSuffix(place, openPAMDirMark) {
			file, conf = place+service, false
		}
		switch found, err := o.loadFile(service, facility, file, conf, policy); {
		case errors.Is(err, errNoPAMPolicy):
		case err != nil:
			return err
		case found > 0 || !conf:
			return nil
		}
	}
	return errNoPAMPolicy
}

// loadFile adds the rules of service and facility that the file name leads
// to holds and returns how many it holds itself, apart from those it
// includes (openpam_load_file and openpam_parse_chain).
func (o *openPAM) loadFile(service, facility, name string, conf bool, policy *[]pamEntry) (int, error) {
	file, split, err := o.open(name)
	if err != nil {
		return 0, err
	}
	var found int
	for _, line := range split.lines {
		entry, ok := openPAMEntry(line, service, file, conf)
		if !ok {
			continue
		}
		added, err := o.apply(entry, facility, policy)
		if err != nil {
			return 0, err
		}
		if added {
			found++
		}
	}
	if split.unfinished != nil {
		return 0, o.refused("/%s %v", file, split.unfinished)
	}
	return found, nil
}

// open returns the policy file name leads to and its lines where OpenPAM
// uses it, errNoPAMPolicy where the file is not there, and why where OpenPAM
// does not trust it. OpenPAM opens a policy with links followed and goes on
// to the next place only where the system says nothing is there
// (openpam_load_chain): a link that leads nowhere is stated and is no
// policy, and one that leads back to itself fails the open, which refuses
// the policy.
func (o *openPAM) open(name string) (string, splitPolicy[openPAMLine], error) {
	var none splitPolicy[openPAMLine]
	found, err := o.files.Find(name)
	if err == nil {
		err = o.distrust(found.File, found)
	}
	var refused refusal
	switch {
	case errors.Is(err, fspath.ErrLoop):
		return "", none, o.refused("/%s is %v", name, fspath.Cause(err))
	case errors.Is(err, fspath.ErrNowhere):
		o.problems.add("/%s is %v", name, fspath.Cause(err))
		return "", none, errNoPAMPolicy
	case errors.Is(err, fs.ErrNotExist):
		return "", none, errNoPAMPolicy
	case errors.As(err, &refused):
		return "", none, o.refused("%s", refused)
	case err != nil:
		o.hidden.add("/%s could not be examined: %v", name, fspath.Cause(err))
		return "", none, fmt.Errorf("/%s could not be examined: %w", name, fspath.Cause(err))
	}
	policy := o.policies.of(found)
	if policy.unread != nil {
		o.hidden.add("/%s could not be read: %v", name, fspath.Cause(policy.unread))
		return "", none, fmt.Errorf("/%s could not be read: %w", name, fspath.Cause(policy.unread))
	}
	return found.File, policy, nil
}

// openPAMEntry returns the rule a line of file holds for service. A line of
// a pam.conf begins with the service it belongs to, and is no rule of any
// other.
func openPAMEntry(line openPAMLine, service, file string, conf bool) (pamEntry, bool) {
	words := line.words
	if conf {
		if words[0] != service {
			return pamEntry{}, false
		}
		words = words[1:]
	}
	rule := pamRule{line: line.line, service: service}
	fields := []*string{&rule.typ, &rule.control, &rule.target}
	for i, field := range fields {
		if i < len(words) {
			*field = words[i]
		}
	}
	if len(words) > len(fields) {
		rule.args = words[len(fields):]
	}
	return pamEntry{pamRule: rule, facility: strings.TrimPrefix(rule.typ, pamOptionalPrefix), file: file}, true
}

// apply adds a rule to the policy, or the chain it includes, and reports
// whether the rule itself was added. A rule of another facility than the one
// asked for is passed over once its facility is seen to be one OpenPAM has,
// and a rule whose type begins with the optional prefix is passed over where
// its module is not installed.
func (o *openPAM) apply(entry pamEntry, facility string, policy *[]pamEntry) (bool, error) {
	optional := entry.facility != entry.typ
	switch {
	case !slices.Contains(pamTypes, entry.facility):
		return false, o.refused("%s has the facility %q", entry.at(), entry.typ)
	case facility != "" && entry.facility != facility:
		return false, nil
	case entry.control == pamInclude:
		return false, o.include(entry, optional, policy)
	case !slices.Contains(openPAMControls, entry.control):
		return false, o.refused("%s has the control flag %q", entry.at(), entry.control)
	case entry.target == "" || !portable(entry.target, "/"):
		return false, o.refused("%s has the module name %q", entry.at(), entry.target)
	}

	var refused refusal
	switch err := o.module(entry.target); {
	case errors.Is(err, fs.ErrNotExist) && optional:
		return false, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, o.refused("%s names the module %s, which is not installed", entry.at(), entry.target)
	case errors.As(err, &refused):
		return false, o.refused("%s names the module %s, and %v", entry.at(), entry.target, refused)
	case err != nil:
		o.hidden.add("the module %s could not be examined: %v", entry.target, err)
		return false, fmt.Errorf("%s names the module %s, which could not be examined: %w", entry.at(), entry.target, err)
	}
	*policy = append(*policy, entry)
	return true, nil
}

// include adds the chain of the service a rule includes, of the rule's own
// facility. pam.conf(5): "The include form of entry causes entries from a
// different chain (specified by other-system-name) to be included in the
// current one." The name is a service and never a path, and nothing follows
// it.
func (o *openPAM) include(entry pamEntry, optional bool, policy *[]pamEntry) error {
	switch {
	case entry.target == "" || !portable(entry.target, ""):
		return o.refused("%s includes %q, which is not the name of a service", entry.at(), entry.target)
	case len(entry.args) > 0:
		return o.refused("%s has %q after the service it includes", entry.at(), entry.args[0])
	}
	switch err := o.load(entry.target, entry.facility, policy); {
	case errors.Is(err, errNoPAMPolicy) && optional:
		return nil
	case errors.Is(err, errNoPAMPolicy):
		return o.refused("%s includes the policy of %s, which is not present", entry.at(), entry.target)
	default:
		return err
	}
}

// distrust is nil for a file OpenPAM uses, and a refusal for one that is
// there and that it does not use: one that is no regular file, belongs to an
// account other than root, or can be written by its group or by everyone
// (openpam_check_desc_owner_perms). A file that passes the rest with an owner
// that cannot be told is not taken as root's. The file is judged as the walk
// that found it met it, and named as file. Where the walk went back up to a
// directory, the last element it met is a link or a directory, and is
// refused as the directory is.
func (o *openPAM) distrust(file string, found fspath.Found) error {
	info, _ := found.Trail.Reached()
	uid, _, known := o.owner(info)
	switch {
	case !info.Mode().IsRegular():
		return refusal(fmt.Sprintf("/%s is not a regular file", file))
	case known && uid != 0:
		return refusal(fmt.Sprintf("/%s does not belong to root", file))
	case info.Mode().Perm()&unsafeWrite != 0:
		return refusal(fmt.Sprintf("/%s can be written by its group or by every account", file))
	case !known:
		return errors.New("its owner could not be determined")
	}
	return nil
}

// module reports whether OpenPAM loads the module a rule names: nil where it
// does, fs.ErrNotExist where no file is found for it, and why where a file
// is found and not trusted. A name with a separator is an absolute path,
// read as written. Any other is looked for in each module directory, with
// .so added where the name does not end in it, first with the library's
// version after it and then without (openpam_dynamic). Which version the
// library was built with is not read, so a file with any is taken.
func (o *openPAM) module(name string) error {
	if err, ok := o.loaded[name]; ok {
		return err
	}
	err := o.findModule(name)
	o.loaded[name] = err
	return err
}

func (o *openPAM) findModule(name string) error {
	if strings.Contains(name, "/") {
		if !strings.HasPrefix(name, "/") {
			return refusal("a module is named by an absolute path or by no path")
		}
		return o.examine(fspath.FromRoot(name))
	}
	if !strings.HasSuffix(name, pamModuleSuffix) {
		name += pamModuleSuffix
	}
	for _, dir := range o.layout.modules {
		versioned, err := fspath.Matching(o.fsys, path.Join(dir, name)+".[0-9]*")
		if err != nil {
			return err
		}
		for _, file := range append(versioned, path.Join(dir, name)) {
			if err := o.examine(file); !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return fs.ErrNotExist
}

// examine walks file and reports whether OpenPAM uses what is there, as
// distrust says it.
func (o *openPAM) examine(file string) error {
	found, err := o.files.Find(file)
	if err != nil {
		return err
	}
	return o.distrust(file, found)
}

// portable reports whether name is made of the portable filename characters
// and those of also alone.
func portable(name, also string) bool {
	return strings.Trim(name, portableFilename+also) == ""
}

// openPAMLines splits a policy into lines of words as openpam_readlinev
// does, leaving out the lines with no word. It returns an error, with the
// lines before it, where the file ends inside a quotation or after a
// backslash within a word, which OpenPAM refuses the file for.
func openPAMLines(data []byte) ([]openPAMLine, error) {
	r := openPAMWords{data: data, line: 1}
	var lines []openPAMLine
	for r.pos < len(r.data) {
		var current openPAMLine
		for {
			at, word, ok, err := r.word()
			if err != nil {
				return lines, err
			}
			if !ok {
				break
			}
			if len(current.words) == 0 {
				current.line = at
			}
			current.words = append(current.words, word)
		}
		if r.pos < len(r.data) {
			r.pos++
			r.line++
		}
		if len(current.words) > 0 {
			lines = append(lines, current)
		}
	}
	return lines, nil
}

// word returns the next word of the line and the line it begins on, or false
// at the end of the line, which is left unread (openpam_readword). Words are
// split by the shell's quoting rules: a quotation in single or double quotes
// keeps its blanks, a backslash keeps the character after it and joins a
// line to the next, and a # begins a comment only where a word would begin.
func (r *openPAMWords) word() (line int, word string, ok bool, err error) {
	escape, begins := r.begin()
	if !begins {
		return 0, "", false, nil
	}
	line = r.line
	word, err = r.text(escape)
	return line, word, err == nil, err
}

// begin passes over the blanks, joined lines and comment ahead of a word. It
// reports whether a word begins before the line ends, and whether a
// backslash stands ahead of the word's first character.
func (r *openPAMWords) begin() (escape, begins bool) {
	for r.pos < len(r.data) {
		switch ch := r.data[r.pos]; {
		case ch == '\n' && !escape:
			return false, false
		case ch == '\n':
			r.line++
			escape = false
		case escape:
			return true, true
		case ch == '#':
			for r.pos < len(r.data) && r.data[r.pos] != '\n' {
				r.pos++
			}
			return false, false
		case ch == '\\':
			escape = true
		case strings.IndexByte(openPAMBlank, ch) < 0:
			return false, true
		}
		r.pos++
	}
	return false, false
}

// endsOpenPAMWord reports whether ch ends a word outside a quotation: a blank
// or the end of the line (openpam_ctype.h, is_ws).
func endsOpenPAMWord(ch byte) bool {
	return ch == '\n' || strings.IndexByte(openPAMBlank, ch) >= 0
}

// text reads a word to the blank or line end that closes it. A file that
// ends inside a quotation or after a backslash is an error.
func (r *openPAMWords) text(escape bool) (string, error) {
	var text strings.Builder
	var quote byte
	for r.pos < len(r.data) {
		ch := r.data[r.pos]
		if quote == 0 && !escape && endsOpenPAMWord(ch) {
			break
		}
		r.pos++
		switch {
		case ch == '\\' && !escape && quote != '\'':
			escape = true
		case (ch == '\'' || ch == '"') && quote == 0 && !escape:
			quote = ch
		case ch == quote && !escape:
			quote = 0
		case ch == '\n' && escape:
			escape = false
		default:
			if escape && quote != 0 && ch != '\\' && ch != quote {
				text.WriteByte('\\')
			}
			text.WriteByte(ch)
			escape = false
		}
		if ch == '\n' {
			r.line++
		}
	}
	if r.pos >= len(r.data) && (escape || quote != 0) {
		return "", errors.New("ends inside a quotation or after a backslash")
	}
	return text.String(), nil
}
