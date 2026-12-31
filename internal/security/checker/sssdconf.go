// internal/security/checker/sssdconf.go

package checker

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"unicode"

	"github.com/papa0four/orkowatch/internal/fspath"
)

// Where SSSD reads its configuration, relative to the root of the file
// system read.
const (
	sssdConfDir    = "etc/sssd"
	sssdConfFile   = sssdConfDir + "/sssd.conf"
	sssdSnippetDir = sssdConfDir + "/conf.d"

	// sssdAbsent is why a rule on the configuration was not checked on a
	// host with none.
	sssdAbsent = "neither /" + sssdConfFile + " nor a snippet in /" + sssdSnippetDir + " is present"
)

type (
	// sssdConfig is the configuration SSSD assembles from sssd.conf and the
	// snippets in conf.d (sssd.conf(5)). files are the files read, each as
	// its walk met it, in the order SSSD first applies them and once however
	// many names lead to it. Each option holds every setting of it in the order applied, so the
	// last is the one in force and the earlier ones show which files
	// disagree. malformed says why a file could not be read as the manual
	// describes, in which case what SSSD takes from it is not known. skipped
	// names each snippet that is a link to no file, which SSSD passes over.
	// walked is every path the reader walked, conf.d among them whether or
	// not it holds a snippet.
	sssdConfig struct {
		files     []fspath.Found
		walked    *fspath.Files
		sections  map[string]map[string][]setting
		malformed []string
		skipped   []string
	}
)

// readSSSDConfig reads sssd.conf and then every snippet in conf.d whose name
// ends in .conf and does not begin with a dot, in the order of their names: a
// snippet overrides sssd.conf, and a later snippet an earlier one
// (sssd.conf(5)). A name that leads to a file another name led to is applied
// again where it stands, and what it sets is recorded at that file. A snippet
// or an sssd.conf that is a link to no file is passed over, as SSSD was seen
// to pass over it and use the rest. It returns fs.ErrNotExist when there is neither a file
// nor a snippet that is read.
func readSSSDConfig(fsys fs.ReadLinkFS) (sssdConfig, error) {
	files := fspath.In(fsys)
	config := sssdConfig{sections: map[string]map[string][]setting{}, walked: files}
	snippets, snippetsErr := sssdSnippets(files.List(sssdSnippetDir, fspath.SeeksFile))
	var names []string
	if _, err := files.Find(sssdConfFile); err == nil {
		names = append(names, sssdConfFile)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return config, err
	} else if errors.Is(err, fspath.ErrNowhere) {
		config.skipped = append(config.skipped, fmt.Sprintf("/%s is %v", sssdConfFile, fspath.Cause(err)))
	}

	if snippetsErr != nil {
		return config, snippetsErr
	}
	for _, name := range append(names, snippets...) {
		found, err := files.Find(name)
		if name != sssdConfFile && (errors.Is(err, fspath.ErrNowhere) || errors.Is(err, fspath.ErrLoop)) {
			config.skipped = append(config.skipped, fmt.Sprintf("/%s is %v", name, fspath.Cause(err)))
			continue
		}
		if err != nil {
			return config, err
		}
		data, err := files.Read(found)
		if err != nil {
			return config, err
		}
		if !slices.ContainsFunc(config.files, func(read fspath.Found) bool { return read.File == found.File }) {
			config.files = append(config.files, found)
		}
		config.malformed = append(config.malformed, parseSSSDFile(config.sections, found.File, data)...)
	}
	if len(config.files) == 0 {
		return config, fs.ErrNotExist
	}
	return config, nil
}

// sssdSnippets returns the snippets SSSD reads from conf.d, of the entries and
// the error listing it gave, in the order of their names: "Any file placed in
// conf.d that ends in ".conf" and does not begin with a dot" (sssd.conf(5)). A
// host with no conf.d has none.
func sssdSnippets(entries []fs.DirEntry, err error) ([]string, error) {
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	var snippets []string
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() && strings.HasSuffix(name, ".conf") && !strings.HasPrefix(name, ".") {
			snippets = append(snippets, path.Join(sssdSnippetDir, name))
		}
	}
	slices.Sort(snippets)
	return snippets, nil
}

// parseSSSDFile adds one file's settings to sections and returns the lines it
// could not read as the manual describes. The syntax is the one sssd.conf(5)
// gives: a section name in square brackets, key = value, and a comment line
// beginning with # or ;. Inline comments are not supported, so the value runs
// to the end of the line.
func parseSSSDFile(sections map[string]map[string][]setting, file string, data []byte) []string {
	var malformed []string
	section := ""
	for i, raw := range strings.Split(string(data), "\n") {
		text := strings.TrimSpace(raw)
		switch {
		case text == "" || text[0] == '#' || text[0] == ';':
		case text[0] == '[' && strings.HasSuffix(text, "]"):
			section = strings.TrimSpace(text[1 : len(text)-1])
		default:
			key, value, ok := strings.Cut(text, "=")
			set := setting{value: strings.TrimSpace(value), file: file, line: i + 1}
			if !ok || section == "" {
				malformed = append(malformed, set.at()+" is neither a section nor a key = value inside one")
				continue
			}
			key = strings.TrimSpace(key)
			if sections[section] == nil {
				sections[section] = map[string][]setting{}
			}
			sections[section][key] = append(sections[section][key], set)
		}
	}
	return malformed
}

// get returns the setting of key in section that is in force, and whether any
// file sets it.
func (c sssdConfig) get(section, key string) (setting, bool) {
	settings := c.sections[section][key]
	if len(settings) == 0 {
		return setting{}, false
	}
	return settings[len(settings)-1], true
}

// undecided reports whether which setting of key is in force depends on the
// locale. sssd.conf(5) orders snippets "in alphabetical order (based on
// locale)", and a locale's order ignores case and punctuation where the order
// of bytes does not. Two snippets that set the option differently are in a
// known order only when their names compare the same way both ways.
func (c sssdConfig) undecided(section, key string) bool {
	settings := c.sections[section][key]
	if len(settings) == 0 {
		return false
	}
	last := settings[len(settings)-1]
	for _, other := range settings[:len(settings)-1] {
		if other.file == sssdConfFile || other.file == last.file || other.value == last.value {
			continue
		}
		if a, b := collationKey(other.file), collationKey(last.file); a >= b {
			return true
		}
	}
	return false
}

// collationKey is name as a locale's first comparison sees it: letters and
// digits only, without regard to case.
func collationKey(name string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, path.Base(name))
}

// activeDomains returns the domains SSSD serves, in the order first named: a
// domain "is enabled only if it is listed in the domains option in the [sssd]
// section", unless its own enabled option says otherwise (sssd.conf(5)).
func (c sssdConfig) activeDomains() []string {
	var names []string
	if listed, ok := c.get("sssd", "domains"); ok {
		for _, name := range strings.Split(listed.value, ",") {
			if name = strings.TrimSpace(name); name != "" && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	var sections []string
	for section := range c.sections {
		sections = append(sections, section)
	}
	slices.Sort(sections)
	for _, section := range sections {
		name, isDomain := strings.CutPrefix(section, "domain/")
		if !isDomain || strings.Contains(name, "/") {
			continue
		}
		enabled, set := c.get(section, "enabled")
		switch {
		case set && strings.EqualFold(enabled.value, "false"):
			names = slices.DeleteFunc(names, func(n string) bool { return n == name })
		case set && strings.EqualFold(enabled.value, "true") && !slices.Contains(names, name):
			names = append(names, name)
		}
	}
	return slices.DeleteFunc(names, func(name string) bool { return c.sections["domain/"+name] == nil })
}

// sssdBool reads a boolean option, which sssd.conf(5) writes as TRUE or FALSE.
func sssdBool(value string) (bool, bool) {
	switch strings.ToLower(value) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}

// parseSSSDVersion reads the release sssd --version prints, such as 2.9.9.
func parseSSSDVersion(output string) (programRelease, error) {
	text := strings.TrimSpace(output)
	release, ok := parseRelease(text)
	if !ok {
		return programRelease{}, fmt.Errorf("sssd --version printed %q, which is not a release", text)
	}
	return release, nil
}

// sssdRunsAsServiceUser reports whether v is SSSD 2.10.0 or later. From that
// release the service runs as the sssd user and its configuration may belong
// to that user, and ldap_id_use_start_tls defaults to true; before it the
// configuration is root's alone and the default is false (SSSD 2.10.0 release
// notes).
func sssdRunsAsServiceUser(v programRelease) bool {
	const major, minor = 2, 10
	return v.atLeast(major, minor)
}
