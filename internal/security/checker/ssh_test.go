// internal/security/checker/ssh_test.go

package checker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
	"github.com/papa0four/orkowatch/internal/sockets"
)

// writeConfig writes files, keyed by name, into a new directory and returns it.
func writeConfig(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// parseIn parses sshd_config in dir, resolving includes against dir.
func parseIn(t *testing.T, dir string) (sshConfig, error) {
	t.Helper()
	return parseAs(t, dir, sshdReading{})
}

// parseAs is parseIn for a release that reads as release says.
func parseAs(t *testing.T, dir string, release sshdReading) (sshConfig, error) {
	t.Helper()
	path := filepath.Join(dir, "sshd_config")
	p, main, err := openSSHDConfig(t.Context(), path, dir)
	if err != nil {
		return p.config, err
	}
	return p.parse(t.Context(), main, path, release)
}

// noSSHD is a host with a configuration and no sshd to ask, under which a
// line is read only where every release splits it alike.
func noSSHD() sshdHost {
	return sshdAt("", nil, errors.New("no sshd is installed"))
}

// The global value the parser takes is the one sshd uses. Each expectation is
// what sshd -T printed for the same file (OpenSSH 10.2p1 on Ubuntu, and
// OpenSSH for Windows 9.5p2 for keyword and value case).
func TestParseMatchesSSHD(t *testing.T) {
	cases := map[string]struct {
		config, keyword, want string
	}{
		"the first value wins":           {"PermitRootLogin no\nPermitRootLogin yes\n", keywordRootLogin, "no"},
		"a keyword in lower case":        {"permitrootlogin yes\n", keywordRootLogin, "yes"},
		"a keyword in upper case":        {"PERMITROOTLOGIN Yes\n", keywordRootLogin, "Yes"},
		"a quoted value":                 {"PermitRootLogin \"no\"\n", keywordRootLogin, "no"},
		"an equals sign":                 {"PermitRootLogin=yes\n", keywordRootLogin, "yes"},
		"an equals sign with spaces":     {"PermitRootLogin = yes\n", keywordRootLogin, "yes"},
		"tabs around an equals sign":     {"PermitRootLogin\t=\tyes\n", keywordRootLogin, "yes"},
		"a trailing comment":             {"PermitRootLogin no # comment\n", keywordRootLogin, "no"},
		"leading white space":            {"   PermitRootLogin yes\n", keywordRootLogin, "yes"},
		"an indented comment":            {"  # PermitRootLogin yes\nPermitRootLogin no\n", keywordRootLogin, "no"},
		"CRLF line endings":              {"PasswordAuthentication no\r\n", keywordPasswordAuth, "no"},
		"a carriage return in the line":  {"PermitRootLogin\rno\n", keywordRootLogin, "no"},
		"a value in another case":        {"PasswordAuthentication No\n", keywordPasswordAuth, "No"},
		"a Match value is not global":    {"PermitRootLogin no\nMatch User alice\n  PermitRootLogin yes\n", keywordRootLogin, "no"},
		"global lines before Match only": {"Match User alice\nPermitRootLogin yes\n", keywordRootLogin, ""},
	}
	for name, c := range cases {
		dir := writeConfig(t, map[string]string{"sshd_config": c.config})
		config, err := parseIn(t, dir)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := config.global[c.keyword]; got.value != c.want || got.rejected != "" {
			t.Errorf("%s: %s = %+v, want %q", name, c.keyword, got, c.want)
		}
	}
}

// A line is split as the host's release of sshd splits it. Each expectation
// is what sshd -T did with the line: before 8.7 on OpenSSH 8.0 and 8.2, and
// from it on 8.9, 9.2, 9.6, and 9.9. The empty value is a line sshd refused.
// With the release not known, a line the two read alike is read and any
// other is not.
func TestLineIsSplitAsTheReleaseSplitsIt(t *testing.T) {
	const refused = ""
	cases := map[string]struct{ before, from string }{
		`no`:          {"no", "no"},
		`"no"`:        {"no", "no"},
		`n"o"`:        {"no", "no"},
		`"no" # c`:    {"no", "no"},
		"no\r":        {"no", "no"},
		"no\f":        {"no", "no"},
		`= no`:        {"no", "no"},
		`yes extra`:   {refused, refused},
		`""`:          {refused, refused},
		`"" no`:       {refused, refused},
		`no=x`:        {refused, refused},
		`'no'`:        {refused, "no"},
		`n'o'`:        {refused, "no"},
		`''`:          {refused, refused},
		`'no`:         {refused, refused},
		`"no`:         {refused, refused},
		`no#x`:        {"no", refused},
		`yes#no`:      {"yes", refused},
		`"no" "#x"`:   {"no", refused},
		`no ""`:       {"no", refused},
		`no "" extra`: {"no", refused},
		`"n"o`:        {refused, "no"},
		`"no"x`:       {refused, refused},
		`n\o`:         {refused, refused},
		`no\ x`:       {refused, refused},
		`= = no`:      {refused, refused},
		`==no`:        {refused, refused},
		`'n o'`:       {refused, refused},
		`"n o"`:       {refused, refused},
	}
	read := func(args string, quoting sshdQuoting) string {
		dir := writeConfig(t, map[string]string{"sshd_config": "PermitRootLogin " + args + "\n"})
		config, err := parseAs(t, dir, sshdReading{quoting: quoting})
		if set := config.global[keywordRootLogin]; err == nil && set.found && set.rejected == "" {
			return set.value
		}
		return refused
	}
	for args, want := range cases {
		before, from := read(args, quotingDouble), read(args, quotingShell)
		if before != want.before || from != want.from {
			t.Errorf("PermitRootLogin %s: %q before 8.7 and %q from it, want %q and %q", args, before, from, want.before, want.from)
		}
		unknown := refused
		if want.before == want.from {
			unknown = want.before
		}
		if got := read(args, quotingUnknown); got != unknown {
			t.Errorf("PermitRootLogin %s: %q with the release not known, want %q", args, got, unknown)
		}
	}
}

// The release is read from what sshd -V printed on each host, and decides
// how a line is split from 8.7 and what a loop is to an Include from 10.7.
func TestSSHDReleaseDecidesTheReading(t *testing.T) {
	for output, want := range map[string]sshdReading{
		"unknown option -- V\nOpenSSH_8.0p1, OpenSSL 1.1.1k  FIPS 25 Mar 2021\nusage: sshd [-46DdeiqTt]": {quotingDouble, loopsPassed},
		"unknown option -- V\nOpenSSH_8.2p1 Ubuntu-4ubuntu0.13, OpenSSL 1.1.1f  31 Mar 2020\n":           {quotingDouble, loopsPassed},
		"unknown option -- V\nOpenSSH_8.9p1 Ubuntu-3ubuntu0.18, OpenSSL 3.0.2 15 Mar 2022\n":             {quotingShell, loopsPassed},
		"OpenSSH_9.2, OpenSSL 3.0.22 25 Aug 2026\n":                                                      {quotingShell, loopsPassed},
		"OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2\n":                                                    {quotingShell, loopsPassed},
		"OpenSSH_8.7p1, OpenSSL 3.0.1\n":                                                                 {quotingShell, loopsPassed},
		"OpenSSH_10.6p2, OpenSSL 3.5.10 1 Dec 2026\n":                                                    {quotingShell, loopsPassed},
		"OpenSSH_10.7p2, OpenSSL 3.5.10 1 Dec 2026\n":                                                    {quotingShell, loopsRefused},
		"OpenSSH_8.6p1, OpenSSL 1.1.1k\n":                                                                {quotingDouble, loopsPassed},
	} {
		release, ok := parseSSHDRelease(output)
		if !ok {
			t.Errorf("%q: no release read", output)
			continue
		}
		if got := readingOf(release, nil); got != want {
			t.Errorf("%q: release %+v reads as %+v, want %+v", output, release, got, want)
		}
	}
	if _, ok := parseSSHDRelease("usage: sshd [-46DdeiqTt]\n"); ok {
		t.Error("a release was read from output that names none")
	}
	if got := readingOf(programRelease{}, errors.New("not installed")); got != (sshdReading{}) {
		t.Errorf("an unread release reads as %+v, want not known", got)
	}
}

// A value sshd refuses is recorded as refused, with what sshd -T objected to,
// and is not taken for a value.
func TestParseRecordsWhatSSHDRefuses(t *testing.T) {
	for config, want := range map[string]string{
		"PermitRootLogin maybe\n":                          "not one sshd accepts",
		"PasswordAuthentication\n":                         "no value",
		"PermitRootLogin \"\"\n":                           "no value",
		"PermitRootLogin \"forced-commands-only\" extra\n": "more than one value",
	} {
		dir := writeConfig(t, map[string]string{"sshd_config": config})
		parsed, err := parseIn(t, dir)
		if err != nil {
			t.Errorf("%q: %v", config, err)
			continue
		}
		var setting sshSetting
		for _, s := range parsed.global {
			setting = s
		}
		if !setting.found || !strings.Contains(setting.rejected, want) {
			t.Errorf("%q: setting %+v, want one refused for %q", config, setting, want)
		}
	}
	for _, config := range []string{"PermitRootLogin \"no\n", "Match\n"} {
		dir := writeConfig(t, map[string]string{"sshd_config": config})
		if _, err := parseIn(t, dir); err == nil {
			t.Errorf("%q: sshd refuses this line and the parser accepted it", config)
		}
	}
}

// Included files are read in place, a glob in lexical order, so the first value
// may come from an included file; an Include that matches nothing is skipped;
// a relative Include is resolved against the configuration's directory.
func TestParseFollowsInclude(t *testing.T) {
	dir := writeConfig(t, map[string]string{
		"sshd_config":         "Include conf.d/*.conf\nInclude conf.d/none-*.conf\nInclude missing.conf\nPermitRootLogin no\n",
		"conf.d/20-b.conf":    "PermitRootLogin yes\n",
		"conf.d/10-a.conf":    "PermitRootLogin forced-commands-only\nPasswordAuthentication no\n",
		"conf.d/30-c.conf.no": "PasswordAuthentication yes\n",
	})
	config, err := parseIn(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := config.global[keywordRootLogin].value; got != "forced-commands-only" {
		t.Errorf("PermitRootLogin = %q, want the lexically first included value", got)
	}
	if got := config.global[keywordPasswordAuth].value; got != "no" {
		t.Errorf("PasswordAuthentication = %q, want no", got)
	}

	absolute := writeConfig(t, map[string]string{"x.conf": "PermitRootLogin yes\n"})
	dir = writeConfig(t, map[string]string{
		"sshd_config": "Include " + filepath.ToSlash(strings.TrimPrefix(absolute, filepath.VolumeName(absolute))) + "/x.conf\n",
	})
	config, err = parseIn(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := config.global[keywordRootLogin].value; got != "yes" {
		t.Errorf("an Include beginning with a slash was not read: PermitRootLogin = %q", got)
	}
}

// An Include that begins with a tilde leaves the configuration unread to its
// end: sshd was seen to take it from the directory it was started in, so the
// file of that name beside the configuration is not the one it reads.
func TestIncludeWithATildeIsNotRead(t *testing.T) {
	dir := writeConfig(t, map[string]string{"sshd_config": "Include ~/x.conf\nPermitRootLogin no\n", "~/x.conf": "PermitRootLogin yes\n"})
	config, err := parseIn(t, dir)
	if err == nil || !strings.Contains(err.Error(), "included pattern ~/x.conf: sshd looks for it under the directory it was started in") {
		t.Errorf("error %v, want the pattern stated as not read", err)
	}
	if set := config.global[keywordRootLogin]; set.found {
		t.Errorf("PermitRootLogin was read as %q", set.value)
	}
}

// A Match block holds what is set under it, an Include inside it, and a Match
// begun in an included file ends with that file. Only the first value in a
// block is kept.
func TestParseScopesMatchBlocks(t *testing.T) {
	dir := writeConfig(t, map[string]string{
		"sshd_config": "Include m.conf\nPermitRootLogin no\nMatch User bob\nInclude inner.conf\nPermitRootLogin forced-commands-only\nMatch Address 10.0.0.0/8\nPasswordAuthentication yes\n",
		"m.conf":      "Match Group admins\n PasswordAuthentication no\n",
		"inner.conf":  "PermitRootLogin yes\n",
	})
	config, err := parseIn(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := config.global[keywordRootLogin].value; got != "no" {
		t.Errorf("global PermitRootLogin = %q: a Match in an included file did not end with it", got)
	}
	want := []struct{ criteria, keyword, value string }{
		{"Group admins", keywordPasswordAuth, "no"},
		{"User bob", keywordRootLogin, "yes"},
		{"Address 10.0.0.0/8", keywordPasswordAuth, "yes"},
	}
	if len(config.blocks) != len(want) {
		t.Fatalf("blocks = %+v", config.blocks)
	}
	for i, w := range want {
		block := config.blocks[i]
		if block.criteria != w.criteria || block.settings[w.keyword].value != w.value {
			t.Errorf("block %d = %+v, want %s with %s %s", i, block, w.criteria, w.keyword, w.value)
		}
	}
}

// A file included from a Match block sets nothing for a connection the block
// does not match (sshd_config(5), "conditional inclusion"), whatever the file's
// own Match lines say, as sshd -T was seen to answer for each case here on
// Linux, FreeBSD, and Windows.
func TestAnIncludeInAMatchIsConditional(t *testing.T) {
	const open, closed = "PasswordAuthentication yes\nPermitRootLogin no\n", "PasswordAuthentication no\n"
	for name, tc := range map[string]struct {
		files    map[string]string
		want     finding.Result
		criteria string
	}{
		"Match all where the block matches some": {map[string]string{
			"sshd_config": open + "Match User alice\nInclude a\n", "a": "Match all\n" + closed,
		}, finding.ResultFail, ""},
		"a file further in": {map[string]string{
			"sshd_config": open + "Match User alice\nInclude a\n", "a": "Match all\nInclude b\n", "b": "Match all\n" + closed,
		}, finding.ResultFail, ""},
		"a block below another": {map[string]string{
			"sshd_config": open + "Match all\nX11Forwarding no\nMatch User alice\nInclude a\n", "a": "Match all\n" + closed,
		}, finding.ResultFail, ""},
		"Match all where the block is Match all": {map[string]string{
			"sshd_config": open + "Match all\nInclude a\n", "a": "Match all\n" + closed,
		}, finding.ResultPass, ""},
		"both criteria are named": {map[string]string{
			"sshd_config": "PermitRootLogin no\n" + closed + "Match User alice\nInclude a\n", "a": "Match Address 192.0.2.0/24\nPasswordAuthentication yes\n",
		}, finding.ResultFail, "User alice and Address 192.0.2.0/24"},
		"the block's own value is first": {map[string]string{
			"sshd_config": "PermitRootLogin no\n" + closed + "Match User alice\n" + closed + "Include a\n", "a": "Match all\nPasswordAuthentication yes\n",
		}, finding.ResultPass, ""},
		"an earlier criterion under Match all": {map[string]string{
			"sshd_config": "PermitRootLogin no\n" + closed + "Match all\nInclude a\n", "a": "Match User alice\nPasswordAuthentication yes\nMatch all\n" + closed,
		}, finding.ResultFail, "User alice"},
		"a block in the file is read before a line below the Include": {map[string]string{
			"sshd_config": "PermitRootLogin no\nMatch all\nInclude a\n" + closed, "a": "Match User alice\nPasswordAuthentication yes\n",
		}, finding.ResultFail, "User alice"},
		"and after a line above it": {map[string]string{
			"sshd_config": "PermitRootLogin no\nMatch all\n" + closed + "Include a\n", "a": "Match User alice\nPasswordAuthentication yes\n",
		}, finding.ResultPass, ""},
	} {
		dir := writeConfig(t, tc.files)
		r := newReport(checkIdentity{osCtx: registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}})
		checkSSHDConfig(t.Context(), r, filepath.Join(dir, "sshd_config"), sshdPlatform{}, noSSHD(), Listeners{View: loopbackSSHD()})
		got := conditions(r)[ruleSSHPassword]
		if got.Result != tc.want {
			t.Errorf("%s: %s (%s), want %s", name, got.Result, got.Reason, tc.want)
		}
		if tc.want != finding.ResultFail {
			continue
		}
		if !slices.ContainsFunc(got.Evidence, func(e finding.Evidence) bool { return factValue(e, finding.FactMatch) == tc.criteria }) {
			t.Errorf("%s: no evidence set for %q in %+v", name, tc.criteria, got.Evidence)
		}
	}

	dir := writeConfig(t, map[string]string{"sshd_config": "Match User alice\nInclude a\n", "a": "Match all\nPort 2222\n"})
	if _, err := parseIn(t, dir); err == nil || !strings.Contains(err.Error(), "not allowed within a Match block") {
		t.Errorf("a Port under Match all in a file included from a Match block: %v, want it refused", err)
	}
}

// The configuration is read as deep as sshd follows an Include, 16 deep, and
// no deeper, whether or not a connection meets the block it is in, as each
// sshd measured accepted the first and refused the second. A file is read once
// for each block, so files that each include the next one three times come to
// an end, and what they set is set once.
func TestIncludesGoAsDeepAsSSHDFollows(t *testing.T) {
	const times = 3
	for name, tc := range map[string]struct {
		main, line string
		deep       int
		refused    bool
		blocks     int
	}{
		"as deep as sshd follows":            {"Include f1\n", "Include f%s\n", sshdIncludeLimit, false, 0},
		"one deeper":                         {"Include f1\n", "Include f%s\n", sshdIncludeLimit + 1, true, 0},
		"one deeper in a Match":              {"Match User alice\nInclude f1\n", "Include f%s\n", sshdIncludeLimit + 1, true, 1},
		"each in a Match of its own":         {"Include f1\n", "Match all\nInclude f%s\n", sshdIncludeLimit, false, times * (sshdIncludeLimit - 1)},
		"each in a Match some do not meet":   {"Include f1\n", "Match User bob\nInclude f%s\n", sshdIncludeLimit, false, times * (sshdIncludeLimit - 1)},
		"a Match some do not meet, one deep": {"Match User alice\nInclude f1\n", "Match User bob\nInclude f%s\n", 2, false, 1 + times},
	} {
		files := includeLadder("f", tc.deep, times, tc.line, "PermitRootLogin no\n")
		files["sshd_config"] = tc.main
		config, err := parseIn(t, writeConfig(t, files))
		if refused := err != nil && strings.Contains(err.Error(), "more than 16 includes deep"); refused != tc.refused || !refused && err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if len(config.blocks) != tc.blocks {
			t.Errorf("%s: %d blocks, want %d", name, len(config.blocks), tc.blocks)
		}
	}

	files := includeLadder("f", sshdIncludeLimit, times, "Include f%s\n", "Port 2222\n")
	files["sshd_config"] = "Include f1\n"
	if config, err := parseIn(t, writeConfig(t, files)); err != nil || !slices.Equal(config.ports, []string{"2222"}) {
		t.Errorf("a Port in a file included again and again: %v, %v", config.ports, err)
	}
}

// A file included from two blocks sets what it sets in each, and one included
// both from a block some connections do not match and from outside any decides
// for every connection.
func TestAFileIncludedFromTwoPlaces(t *testing.T) {
	const set = "PasswordAuthentication yes\n"
	config, err := parseIn(t, writeConfig(t, map[string]string{
		"sshd_config": "Match User alice\nInclude a\nMatch User bob\nInclude a\nInclude b\n", "a": set, "b": "Include a\n",
	}))
	if err != nil || len(config.blocks) != 2 {
		t.Fatalf("%+v, %v", config.blocks, err)
	}
	for _, block := range config.blocks {
		if got := block.settings[keywordPasswordAuth].value; got != "yes" {
			t.Errorf("Match %s: PasswordAuthentication %q, want yes", block.criteria, got)
		}
	}

	config, err = parseIn(t, writeConfig(t, map[string]string{
		"sshd_config": "Include b\nInclude a\n", "b": "Match User alice\nInclude a\n", "a": "Match Address 192.0.2.0/24\n" + set + "Match all\n" + set,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if setting, _, _ := config.inEffect(keywordPasswordAuth); setting.value != "yes" {
		t.Errorf("PasswordAuthentication for every connection is %q, want yes from the file included outside any block", setting.value)
	}
	var criteria []string
	for _, block := range config.blocks {
		criteria = append(criteria, block.criteria)
	}
	if want := []string{"User alice", "User alice and Address 192.0.2.0/24", "Address 192.0.2.0/24", "all"}; !slices.Equal(criteria, want) {
		t.Errorf("blocks %q, want %q", criteria, want)
	}
}

// An Include takes a file whose name begins with a period only where its
// pattern names the period, as sshd -T did on OpenSSH 8.0 and 9.2.
func TestIncludeSkipsHiddenFiles(t *testing.T) {
	for include, want := range map[string]string{"d/*.conf": "no", "d/.*.conf": "yes"} {
		dir := writeConfig(t, map[string]string{
			"sshd_config":    "Include " + include + "\nPermitRootLogin no\n",
			"d/.hidden.conf": "PermitRootLogin yes\n",
		})
		config, err := parseIn(t, dir)
		if err != nil {
			t.Errorf("Include %s: %v", include, err)
			continue
		}
		if got := config.global[keywordRootLogin].value; got != want {
			t.Errorf("Include %s: PermitRootLogin = %q, want %q", include, got, want)
		}
	}
}

// An Include with an exclamation mark between brackets takes every file but
// those named, and a circumflex there names itself, as sshd was seen to read
// both on Linux, FreeBSD, and Windows.
func TestIncludeLeavesOutWhatABracketNames(t *testing.T) {
	for include, want := range map[string]string{"d/[!a].conf": "yes", "d/[^a].conf": "no"} {
		dir := writeConfig(t, map[string]string{
			"sshd_config": "Include " + include + "\nPermitRootLogin prohibit-password\n",
			"d/a.conf":    "PermitRootLogin no\n",
			"d/b.conf":    "PermitRootLogin yes\n",
		})
		config, err := parseIn(t, dir)
		if got := config.global[keywordRootLogin].value; err != nil || got != want {
			t.Errorf("Include %s: PermitRootLogin = %q, %v, want %q", include, got, err, want)
		}
	}
}

// An Include that leads back to a file being read is refused, as sshd refuses
// it, rather than followed without end.
func TestParseRefusesIncludeLoop(t *testing.T) {
	dir := writeConfig(t, map[string]string{
		"sshd_config": "Include a.conf\n",
		"a.conf":      "Include b.conf\n",
		"b.conf":      "Include sshd_config\n",
	})
	if _, err := parseIn(t, dir); err == nil || !strings.Contains(err.Error(), "leads back") {
		t.Errorf("error %v, want a refused loop", err)
	}
}

// The rules follow the configuration sshd assembles: an unsafe value in a
// Match block fails the rule with its criteria, a value sshd refuses is not
// judged, and a value in any case is judged as sshd reads it.
func TestCheckSSHDConfigJudgesTheAssembledConfiguration(t *testing.T) {
	cases := map[string]struct {
		config    string
		key       string
		result    finding.Result
		wantMatch string
	}{
		"a Match block permits root":        {"PermitRootLogin no\nPasswordAuthentication no\nMatch User alice\n PermitRootLogin yes\n", "ssh.root_login_permitted", finding.ResultFail, "User alice"},
		"global and Match both permit root": {"PermitRootLogin yes\nPasswordAuthentication no\nMatch User alice\n PermitRootLogin yes\n", "ssh.root_login_permitted", finding.ResultFail, "User alice"},
		"a refused value is not judged":     {"PermitRootLogin maybe\nPasswordAuthentication no\n", "ssh.root_login_permitted", finding.ResultUnknown, ""},
		"NO in upper case disables root":    {"PermitRootLogin NO\nPasswordAuthentication no\n", "ssh.root_login_permitted", finding.ResultPass, ""},
		"Yes enables passwords":             {"PermitRootLogin no\nPasswordAuthentication Yes\n", "ssh.password_auth_enabled", finding.ResultFail, ""},
		"a quoted no disables root":         {"PermitRootLogin \"no\"\nPasswordAuthentication no\n", "ssh.root_login_permitted", finding.ResultPass, ""},
		"an included value is the one used": {"Include d/*.conf\nPermitRootLogin no\nPasswordAuthentication no\n", "ssh.password_auth_enabled", finding.ResultFail, ""},
	}
	for name, c := range cases {
		dir := writeConfig(t, map[string]string{"sshd_config": c.config, "d/50-cloud.conf": "PasswordAuthentication yes\n"})
		linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
		r := &report{osCtx: linux, index: make(map[registry.FindingKey]int)}
		checkSSHDConfig(context.Background(), r, filepath.Join(dir, "sshd_config"), sshdPlatformFor(linux), noSSHD(), Listeners{View: loopbackSSHD()})
		condition := r.result.Conditions[r.index[registry.FindingKey(c.key)]]
		if condition.Result != c.result {
			t.Errorf("%s: %s is %s (%s), want %s", name, c.key, condition.Result, condition.Reason, c.result)
			continue
		}
		reach := evidenceOfKind(condition, finding.KindListening)
		if condition.Result == finding.ResultFail && (len(reach) != 1 || factValue(reach[0], finding.FactListening) != finding.ListeningLoopbackOnly) {
			t.Errorf("%s: where sshd listens is recorded as %+v, want once, loopback-only", name, reach)
		}
		if c.wantMatch == "" {
			continue
		}
		var match string
		for _, e := range evidenceOfKind(condition, finding.KindDirective) {
			if criteria := factValue(e, finding.FactMatch); criteria != "" {
				match = criteria
			}
		}
		if match != c.wantMatch {
			t.Errorf("%s: evidence %+v, want the Match criteria %q", name, condition.Evidence, c.wantMatch)
		}
	}
}

// A configuration with a fault below the directives judged is not read to the
// end, so no rule holds on the part that was read: sshd -T on OpenSSH 9.2
// refused each of these files at the faulty line. A failure seen above the
// fault stands, and the fault is stated in the narration whatever the rules
// conclude.
func TestCheckSSHDConfigStatesAnUnfinishedRead(t *testing.T) {
	const fault = "Port notaport\n"
	cases := map[string]struct {
		config string
		want   map[registry.FindingKey]finding.Result
	}{
		"safe values above the fault": {"PermitRootLogin no\nPasswordAuthentication no\n" + fault, map[registry.FindingKey]finding.Result{
			ruleSSHRootLogin: finding.ResultError, ruleSSHPassword: finding.ResultError,
			ruleSSHRootLoginUnset: finding.ResultError, ruleSSHPasswordUnset: finding.ResultError,
		}},
		"an unsafe value above the fault": {"PermitRootLogin yes\nPasswordAuthentication no\n" + fault, map[registry.FindingKey]finding.Result{
			ruleSSHRootLogin: finding.ResultFail, ruleSSHPassword: finding.ResultError,
		}},
		"nothing set above the fault": {fault + "PermitRootLogin yes\n", map[registry.FindingKey]finding.Result{
			ruleSSHRootLogin: finding.ResultError, ruleSSHRootLoginUnset: finding.ResultError,
		}},
	}
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	for name, c := range cases {
		dir := writeConfig(t, map[string]string{"sshd_config": c.config})
		r := &report{osCtx: linux, index: make(map[registry.FindingKey]int)}
		checkSSHDConfig(context.Background(), r, filepath.Join(dir, "sshd_config"), sshdPlatformFor(linux), noSSHD(), Listeners{View: loopbackSSHD()})
		for key, want := range c.want {
			if condition := r.result.Conditions[r.index[key]]; condition.Result != want {
				t.Errorf("%s: %s is %s (%s), want %s", name, key, condition.Result, condition.Reason, want)
			}
		}
		if !slices.ContainsFunc(r.result.Details, func(line string) bool { return strings.Contains(line, "could not be read in full") }) {
			t.Errorf("%s: the narration %q does not state the unfinished read", name, r.result.Details)
		}
	}
}

// Match all is met by every connection, so the first one that sets a keyword
// replaces the value outside the blocks and shadows every block below it,
// while a block above it still decides for the connections it matches. Each
// expectation is what sshd -T printed on OpenSSH 8.0 and 9.2, with -C naming
// the user where a block names one.
func TestMatchAllDecidesForEveryConnection(t *testing.T) {
	const safe = "PasswordAuthentication no\n"
	cases := map[string]struct {
		config string
		want   map[registry.FindingKey]finding.Result
		match  string
	}{
		"set only under Match all": {safe + "Match all\nPermitRootLogin yes\n", map[registry.FindingKey]finding.Result{
			ruleSSHRootLogin: finding.ResultFail, ruleSSHRootLoginUnset: finding.ResultPass,
		}, "all"},
		"Match all replaces an unsafe value outside the blocks": {safe + "PermitRootLogin yes\nMatch ALL\nPermitRootLogin no\n", map[registry.FindingKey]finding.Result{
			ruleSSHRootLogin: finding.ResultPass, ruleSSHRootLoginUnset: finding.ResultPass,
		}, ""},
		"Match all replaces a safe value outside the blocks": {safe + "PermitRootLogin no\nMatch all\nPermitRootLogin yes\n", map[registry.FindingKey]finding.Result{
			ruleSSHRootLogin: finding.ResultFail,
		}, "all"},
		"the first Match all wins": {safe + "Match all\nPermitRootLogin no\nMatch all\nPermitRootLogin yes\n", map[registry.FindingKey]finding.Result{
			ruleSSHRootLogin: finding.ResultPass,
		}, ""},
		"a block below Match all is shadowed": {"PermitRootLogin no\nMatch all\nPasswordAuthentication no\nMatch User alice\nPasswordAuthentication yes\n", map[registry.FindingKey]finding.Result{
			ruleSSHPassword: finding.ResultPass, ruleSSHPasswordUnset: finding.ResultPass,
		}, ""},
		"a block above Match all decides for its connections": {"PermitRootLogin no\nMatch User alice\nPasswordAuthentication yes\nMatch all\nPasswordAuthentication no\n", map[registry.FindingKey]finding.Result{
			ruleSSHPassword: finding.ResultFail,
		}, "User alice"},
	}
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	for name, c := range cases {
		dir := writeConfig(t, map[string]string{"sshd_config": c.config})
		r := &report{osCtx: linux, index: make(map[registry.FindingKey]int)}
		checkSSHDConfig(context.Background(), r, filepath.Join(dir, "sshd_config"), sshdPlatformFor(linux), noSSHD(), Listeners{View: loopbackSSHD()})
		for key, want := range c.want {
			condition := r.result.Conditions[r.index[key]]
			if condition.Result != want {
				t.Errorf("%s: %s is %s (%s), want %s", name, key, condition.Result, condition.Reason, want)
				continue
			}
			var match []string
			for _, e := range evidenceOfKind(condition, finding.KindDirective) {
				match = append(match, factValue(e, finding.FactMatch))
			}
			if want == finding.ResultFail && !slices.Equal(match, []string{c.match}) {
				t.Errorf("%s: %s names the criteria %q, want %q alone", name, key, match, c.match)
			}
		}
	}
}

// sshd takes Port and ListenAddress under Match all and refuses them under
// any other Match, and refuses all beside another criterion, as sshd -T
// printed on OpenSSH 8.0 and 9.2.
func TestMatchAllTakesGlobalDirectives(t *testing.T) {
	dir := writeConfig(t, map[string]string{"sshd_config": "Match all\nPort 2222\nListenAddress 192.0.2.5\n"})
	config, err := parseIn(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := config.listeningPorts(); !slices.Equal(got, []string{"2222"}) {
		t.Errorf("ports = %q, want 2222", got)
	}
	for _, refused := range []string{"Match User alice\nPort 2222\n", "Match all User alice\nPermitRootLogin yes\n", "Match User alice all\nPermitRootLogin yes\n"} {
		dir := writeConfig(t, map[string]string{"sshd_config": refused})
		if _, err := parseIn(t, dir); err == nil {
			t.Errorf("%q: sshd refuses this file and the parser accepted it", refused)
		}
	}
}

// Each verdict is read from what sshd -t printed and how it ended on the
// host named: an accepted file as root and as a regular account, a fault, a
// deprecated keyword in an accepted file, and an end that says nothing of the
// configuration.
func TestSSHDVerdictIsReadFromWhatSSHDPrinted(t *testing.T) {
	const accepted, refused, undetermined = "accepted", "refused", "undetermined"
	status := func(code int) error { return fmt.Errorf("exit status %d", code) }
	cases := map[string]struct {
		stderr string
		failed error
		want   string
	}{
		"accepted as root":                              {"", nil, accepted},
		"a deprecated keyword as root":                  {"/etc/ssh/sshd_config line 2: Deprecated option RSAAuthentication\n", nil, accepted},
		"accepted, regular account, Linux 8.0 to 9.9":   {"sshd: no hostkeys available -- exiting.\n", status(1), accepted},
		"accepted, regular account, Windows 9.5":        {"sshd: no hostkeys available -- exiting.\r\n", status(1), accepted},
		"accepted, regular account, FreeBSD 10.0":       {"No host key files found\n", status(255), accepted},
		"deprecated, regular account, FreeBSD 10.0":     {"/tmp/c line 2: Deprecated option RSAAuthentication\nNo host key files found\n", status(255), accepted},
		"deprecated, regular account, OpenBSD 10.6":     {"/tmp/c line 2: Deprecated option RSAAuthentication\nsshd: no hostkeys available -- exiting.\n", status(1), accepted},
		"an unknown keyword":                            {"/etc/ssh/sshd_config: line 2: Bad configuration option: NoSuchKeyword\n/etc/ssh/sshd_config: terminating, 1 bad configuration options\n", status(255), refused},
		"a value sshd does not take":                    {"/etc/ssh/sshd_config line 1: unsupported option \"maybe\".\n", status(255), refused},
		"a directive not allowed in a Match block":      {"/etc/ssh/sshd_config line 2: Directive 'UsePAM' is not allowed within a Match block\n", status(255), refused},
		"a deprecated keyword above a fault":            {"/tmp/c line 1: Deprecated option RSAAuthentication\n/tmp/c line 2: unsupported option \"maybe\".\n", status(255), refused},
		"no privilege separation directory, Debian 9.2": {"Missing privilege separation directory: /run/sshd\n", status(255), undetermined},
		"a configuration the account may not read":      {"/etc/ssh/sshd_config: Permission denied\n", status(1), undetermined},
		"includes deeper than sshd follows":             {"Too many recursive configuration includes\n", status(255), refused},
		"an address that does not resolve":              {"bad addr or host: no.such.host.invalid (Name or service not known)\n", status(255), refused},
		"a Match on an address with too long a mask":    {"Invalid Match address argument '192.0.2.1/33' at line 1\n", status(255), refused},
		"the same of the server's address":              {"Invalid Match localaddress argument '192.0.2.1/33' at line 1\n", status(255), refused},
		"a run that printed nothing":                    {"", status(255), undetermined},
	}
	for name, c := range cases {
		verdict := sshdVerdictOf(c.stderr, c.failed)
		got := accepted
		switch {
		case verdict.refused != "":
			got = refused
		case verdict.undetermined != "":
			got = undetermined
		}
		if got != c.want {
			t.Errorf("%s: %s (%+v), want %s", name, got, verdict, c.want)
		}
	}
}

// A configuration sshd refuses is not judged: every directive rule is
// unknown with what sshd said, whatever the file sets. One it accepts, and
// one it gave no answer on, are judged as read, and the narration says when
// there was no answer.
func TestCheckSSHDConfigAsksSSHD(t *testing.T) {
	const config = "PermitRootLogin yes\nPasswordAuthentication no\nNoSuchKeyword yes\n"
	const said = "/etc/ssh/sshd_config: line 3: Bad configuration option: NoSuchKeyword"
	release := func(context.Context) (programRelease, error) { return programRelease{major: 9, minor: 2}, nil }
	cases := map[string]struct {
		verdict  sshdVerdict
		want     finding.Result
		narrated string
	}{
		"refused":      {sshdVerdict{refused: said}, finding.ResultUnknown, ""},
		"accepted":     {sshdVerdict{}, finding.ResultFail, ""},
		"undetermined": {sshdVerdict{undetermined: "exit status 255: Missing privilege separation directory: /run/sshd"}, finding.ResultFail, "was not determined"},
	}
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	for name, c := range cases {
		dir := writeConfig(t, map[string]string{"sshd_config": config})
		r := &report{osCtx: linux, index: make(map[registry.FindingKey]int)}
		host := sshdHost{release: release, accepts: func(context.Context, string) sshdVerdict { return c.verdict }}
		checkSSHDConfig(context.Background(), r, filepath.Join(dir, "sshd_config"), sshdPlatformFor(linux), host, Listeners{View: loopbackSSHD()})
		condition := r.result.Conditions[r.index[ruleSSHRootLogin]]
		if condition.Result != c.want {
			t.Errorf("%s: %s is %s (%s), want %s", name, ruleSSHRootLogin, condition.Result, condition.Reason, c.want)
		}
		if c.verdict.refused != "" && !strings.Contains(condition.Reason, said) {
			t.Errorf("%s: the reason %q does not carry what sshd said", name, condition.Reason)
		}
		stated := slices.ContainsFunc(r.result.Details, func(line string) bool { return strings.Contains(line, "was not determined") })
		if stated != (c.narrated != "") {
			t.Errorf("%s: the narration %q, want no answer stated: %t", name, r.result.Details, c.narrated != "")
		}
	}
}

// A host whose sshd cannot be run lacks two answers, and the narration states
// each: its release, and whether it accepts the file.
func TestCheckSSHDConfigStatesEachAnswerItLacks(t *testing.T) {
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	dir := writeConfig(t, map[string]string{"sshd_config": "PermitRootLogin yes\nNoSuchKeyword yes\n"})
	r := &report{osCtx: linux, index: make(map[registry.FindingKey]int)}
	checkSSHDConfig(context.Background(), r, filepath.Join(dir, "sshd_config"), sshdPlatformFor(linux), noSSHD(), Listeners{View: loopbackSSHD()})

	for _, want := range []string{"The sshd release could not be read", "Whether sshd accepts the configuration was not determined"} {
		if !slices.ContainsFunc(r.result.Details, func(line string) bool { return strings.Contains(line, want) }) {
			t.Errorf("the narration %q does not state %q", r.result.Details, want)
		}
	}
	if condition := r.result.Conditions[r.index[ruleSSHRootLogin]]; condition.Result != finding.ResultFail {
		t.Errorf("%s is %s (%s), want it judged as read", ruleSSHRootLogin, condition.Result, condition.Reason)
	}
}

// loopbackSSHD is a host whose port 22 is held on loopback only, by systemd
// rather than sshd, as a socket-activated sshd is, with sockets on port 22
// that are not listening and a UDP socket on 22 that sshd does not use.
func loopbackSSHD() *sockets.View {
	v := sockets.NewView([]sockets.Socket{
		{Protocol: sockets.TCP, State: sockets.StateListen, Local: "127.0.0.1:22", Scope: sockets.ScopeLoopback, Processes: []sockets.Process{{PID: 1, Name: "systemd"}}},
		{Protocol: sockets.TCP6, State: sockets.StateListen, Local: "[::1]:22", Scope: sockets.ScopeLoopback},
		{Protocol: sockets.TCP, State: sockets.StateEstablished, Local: "10.0.0.5:22", Remote: "10.0.0.9:50000", Scope: sockets.ScopeSpecific},
		{Protocol: sockets.UDP, State: sockets.StateUnconnected, Local: "0.0.0.0:22", Scope: sockets.ScopeWildcard},
		{Protocol: sockets.TCP, State: sockets.StateListen, Local: "0.0.0.0:2222", Scope: sockets.ScopeWildcard},
	})
	return &v
}

// evidenceOfKind returns the evidence of one kind a condition carries.
func evidenceOfKind(condition finding.Condition, kind finding.EvidenceKind) []finding.Evidence {
	var out []finding.Evidence
	for _, e := range condition.Evidence {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

// factValue returns the value e records for name, or empty.
func factValue(e finding.Evidence, name finding.FactName) string {
	for _, f := range e.Facts {
		if f.Name == name {
			return f.Value
		}
	}
	return ""
}

// The ports sshd listens on follow sshd: every Port, the default when there is
// none, a service name as its port, and a ListenAddress replacing the set with
// its own port or every Port. Each expectation is what sshd -T printed.
func TestListeningPortsMatchSSHD(t *testing.T) {
	for config, want := range map[string]string{
		"":                                         "22",
		"Port 2200\n":                              "2200",
		"Port 2222\nPort 22\n":                     "2222 22",
		"Port ssh\n":                               "22",
		"ListenAddress 127.0.0.1:2222\n":           "2222",
		"Port 2200\nListenAddress 127.0.0.1\n":     "2200",
		"ListenAddress 127.0.0.1\nPort 2200\n":     "2200",
		"ListenAddress [::1]:2223\n":               "2223",
		"ListenAddress ::1\n":                      "22",
		"ListenAddress 127.0.0.1:2224 rdomain x\n": "2224",
	} {
		dir := writeConfig(t, map[string]string{"sshd_config": config})
		parsed, err := parseIn(t, dir)
		if err != nil {
			t.Errorf("%q: %v", config, err)
			continue
		}
		if got := strings.Join(parsed.listeningPorts(), " "); got != want {
			t.Errorf("%q: ports %q, want %q", config, got, want)
		}
	}
	dir := writeConfig(t, map[string]string{"sshd_config": "Include p.conf\n", "p.conf": "Port 2201\n"})
	if parsed, err := parseIn(t, dir); err != nil || strings.Join(parsed.listeningPorts(), " ") != "2201" {
		t.Errorf("a Port in an included file: %v, %v", parsed.listeningPorts(), err)
	}
	for _, config := range []string{"Port 22 2222\n", "Match User bob\n Port 2222\n", "Match User bob\n ListenAddress 127.0.0.1\n", "Port\n", "ListenAddress 127.0.0.1 extra\n"} {
		dir := writeConfig(t, map[string]string{"sshd_config": config})
		if _, err := parseIn(t, dir); err == nil {
			t.Errorf("%q: sshd refuses this configuration and the parser accepted it", config)
		}
	}
}

// Where sshd listens is the TCP sockets listening on its ports whoever holds
// them, loopback-only when every one is on loopback; unread sockets or an
// unread configuration leave it undetermined; a server with nothing listening
// on its ports is none.
func TestSSHDListening(t *testing.T) {
	r := &report{index: make(map[registry.FindingKey]int)}
	parse := func(config string) sshConfig {
		parsed, err := parseIn(t, writeConfig(t, map[string]string{"sshd_config": config}))
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	network := sockets.NewView(append(loopbackSSHD().Internet,
		sockets.Socket{Protocol: sockets.TCP6, State: sockets.StateListen, Local: "[::]:22", Scope: sockets.ScopeWildcard}))

	for name, c := range map[string]struct {
		config  sshConfig
		readErr error
		view    *sockets.View
		want    string
	}{
		"loopback only, held by systemd": {parse(""), nil, loopbackSSHD(), finding.ListeningLoopbackOnly},
		"also on the wildcard":           {parse(""), nil, &network, finding.ListeningNetwork},
		"on a port it names":             {parse("Port 2222\n"), nil, loopbackSSHD(), finding.ListeningNetwork},
		"nothing on its port":            {parse("Port 2022\n"), nil, loopbackSSHD(), finding.ListeningNone},
		"sockets not read":               {parse(""), nil, nil, finding.ListeningUndetermined},
		"configuration not read in full": {parse(""), errors.New("partial"), loopbackSSHD(), finding.ListeningUndetermined},
	} {
		got := sshdListening(r, c.config, c.readErr, Listeners{View: c.view, Unread: "not read"})
		if v := factValue(got, finding.FactListening); v != c.want || got.Kind != finding.KindListening {
			t.Errorf("%s: %+v, want %s", name, got, c.want)
		}
	}
	got := sshdListening(r, parse(""), nil, Listeners{View: loopbackSSHD()})
	if addresses := factValue(got, finding.FactAddresses); addresses != "tcp 127.0.0.1:22, tcp6 [::1]:22" {
		t.Errorf("addresses %q", addresses)
	}
}

// The host listens on the network when any TCP socket listens or UDP socket is
// bound beyond loopback, and on loopback only when none is.
func TestHostListening(t *testing.T) {
	r := &report{index: make(map[registry.FindingKey]int)}
	loopback := sockets.NewView([]sockets.Socket{
		{Protocol: sockets.TCP, State: sockets.StateListen, Local: "127.0.0.1:631", Scope: sockets.ScopeLoopback},
		{Protocol: sockets.TCP, State: sockets.StateEstablished, Local: "10.0.0.5:51000", Remote: "1.1.1.1:443", Scope: sockets.ScopeSpecific},
	})
	dhcp := sockets.NewView(append(loopback.Internet,
		sockets.Socket{Protocol: sockets.UDP, State: sockets.StateUnconnected, Local: "0.0.0.0:68", Scope: sockets.ScopeWildcard}))
	for view, want := range map[*sockets.View]string{&loopback: finding.ListeningLoopbackOnly, &dhcp: finding.ListeningNetwork, {}: finding.ListeningNone} {
		if got := factValue(hostListening(r, Listeners{View: view}), finding.FactListening); got != want {
			t.Errorf("host listening %s, want %s", got, want)
		}
	}
}

// On FreeBSD a directive the configuration leaves unset is judged by the
// default sshd_config(5) states, and a password is accepted through
// PasswordAuthentication or through keyboard-interactive authentication that
// PAM answers. Each case is a configuration sshd on FreeBSD 15.1 was given,
// and the rules answer as sshd admitted or refused: root, an account by its
// password, and what PermitEmptyPasswords says of an empty one.
func TestFreeBSDJudgesDefaultsAndKeyboardInteractive(t *testing.T) {
	freebsd := registry.OSContext{Platform: registry.PlatformUnix, Families: []registry.Distro{registry.DistroFreeBSD}}
	const pass, fail = finding.ResultPass, finding.ResultFail

	cases := []struct {
		name                  string
		config                string
		root, password, empty finding.Result
	}{
		{"as shipped", "AuthorizedKeysFile .ssh/authorized_keys\n", pass, fail, pass},
		{"keyboard-interactive off", "KbdInteractiveAuthentication no\n", pass, pass, pass},
		{"the deprecated alias off", "ChallengeResponseAuthentication no\n", pass, pass, pass},
		{"passwords on", "PasswordAuthentication yes\n", pass, fail, pass},
		{"both off", "KbdInteractiveAuthentication no\nPasswordAuthentication no\n", pass, pass, pass},
		{"PAM off", "UsePAM no\n", pass, pass, pass},
		{"PAM off, passwords on", "UsePAM no\nPasswordAuthentication yes\n", pass, fail, pass},
		{"empty passwords permitted", "PermitEmptyPasswords yes\nKbdInteractiveAuthentication no\n", pass, pass, fail},
		{"root permitted", "PermitRootLogin yes\nKbdInteractiveAuthentication no\n", fail, pass, pass},
		{"root by key only", "PermitRootLogin prohibit-password\nKbdInteractiveAuthentication no\n", fail, pass, pass},
		{"root refused outright", "PermitRootLogin no\nKbdInteractiveAuthentication no\n", pass, pass, pass},
		{"a Match block turns the method on", "KbdInteractiveAuthentication no\nMatch User alice\n KbdInteractiveAuthentication yes\n", pass, fail, pass},
	}
	unread := Listeners{Unread: "not read on this platform"}
	for _, c := range cases {
		dir := writeConfig(t, map[string]string{"sshd_config": c.config})
		r := &report{osCtx: freebsd, index: make(map[registry.FindingKey]int)}
		checkSSHDConfig(context.Background(), r, filepath.Join(dir, "sshd_config"), sshdPlatformFor(freebsd), noSSHD(), unread)

		for key, want := range map[registry.FindingKey]finding.Result{
			ruleSSHRootLogin: c.root, ruleSSHPassword: c.password, ruleSSHEmptyPasswords: c.empty,
		} {
			i, ok := r.index[key]
			if !ok || r.result.Conditions[i].Result != want {
				t.Errorf("%s: %s is not %s: %+v", c.name, key, want, r.result.Conditions)
			}
		}
		for _, key := range []registry.FindingKey{ruleSSHRootLoginUnset, ruleSSHPasswordUnset} {
			if _, ok := r.index[key]; ok {
				t.Errorf("%s: %s was concluded on a platform that does not define it", c.name, key)
			}
		}
	}

	// The stock host fails by the default, and the evidence says which
	// directives let a password in and that neither is set.
	dir := writeConfig(t, map[string]string{"sshd_config": "Subsystem sftp /usr/libexec/sftp-server\n"})
	r := &report{osCtx: freebsd, index: make(map[registry.FindingKey]int)}
	checkSSHDConfig(context.Background(), r, filepath.Join(dir, "sshd_config"), sshdPlatformFor(freebsd), noSSHD(), unread)
	way := evidenceOfKind(r.result.Conditions[r.index[ruleSSHPassword]], finding.KindDirective)
	if len(way) != 2 || way[0].Subject != directiveKeyboard || way[1].Subject != directiveUsePAM {
		t.Fatalf("the way a password gets in is recorded as %+v", way)
	}
	for _, e := range way {
		if factValue(e, finding.FactValue) != "yes" || factValue(e, finding.FactState) != sshdDefaultState {
			t.Errorf("%s is recorded as %+v, want yes by default", e.Subject, e.Facts)
		}
	}
}

// A platform that states no default leaves an unset directive as it was: not
// checked, with the rule the platform has for it, and the directives only
// FreeBSD is judged by conclude nothing there.
func TestUnsetDirectiveWithoutAStatedDefault(t *testing.T) {
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	dir := writeConfig(t, map[string]string{"sshd_config": "KbdInteractiveAuthentication yes\nUsePAM yes\nPermitEmptyPasswords yes\n"})
	r := &report{osCtx: linux, index: make(map[registry.FindingKey]int)}
	checkSSHDConfig(context.Background(), r, filepath.Join(dir, "sshd_config"), sshdPlatformFor(linux), noSSHD(), Listeners{View: loopbackSSHD()})

	for key, want := range map[registry.FindingKey]finding.Result{
		ruleSSHRootLogin: finding.ResultNotChecked, ruleSSHPassword: finding.ResultNotChecked,
		ruleSSHRootLoginUnset: finding.ResultFail, ruleSSHPasswordUnset: finding.ResultFail,
	} {
		if got := r.result.Conditions[r.index[key]].Result; got != want {
			t.Errorf("%s: %s, want %s", key, got, want)
		}
	}
	if _, ok := r.index[ruleSSHEmptyPasswords]; ok {
		t.Error("the empty password rule was concluded on Linux, which does not define it")
	}
}

// An Include that matches a directory sets nothing where the platform's sshd
// takes one for an empty file, as 9.9, 10.0, and 10.6 were seen to on Linux
// and 10.0 on FreeBSD. It leaves the configuration unread where its sshd was
// seen to end on one, as 9.5 did on Windows.
func TestAnIncludeThatMatchesADirectory(t *testing.T) {
	for _, include := range []string{"*.conf", "d.conf", "d.conf/"} {
		dir := writeConfig(t, map[string]string{
			"sshd_config":   "Include " + include + "\nPermitRootLogin no\nPasswordAuthentication no\n",
			"d.conf/x.conf": "PermitRootLogin yes\n",
		})
		for _, tc := range []struct {
			platform registry.Platform
			family   registry.Distro
			want     finding.Result
		}{
			{registry.PlatformLinux, registry.DistroGeneric, finding.ResultPass},
			{registry.PlatformUnix, registry.DistroFreeBSD, finding.ResultPass},
			{registry.PlatformWindows, registry.DistroGeneric, finding.ResultError},
		} {
			osCtx := registry.OSContext{Platform: tc.platform, Families: []registry.Distro{tc.family}}
			r := newReport(checkIdentity{osCtx: osCtx})
			checkSSHDConfig(t.Context(), r, filepath.Join(dir, "sshd_config"), sshdPlatformFor(osCtx), noSSHD(), Listeners{View: loopbackSSHD()})
			if got := conditions(r)[ruleSSHRootLogin]; got.Result != tc.want {
				t.Errorf("Include %s on %s %s: %s (%s), want %s", include, tc.platform, tc.family, got.Result, got.Reason, tc.want)
			}
		}
	}
}

// A link that leads back to itself holds nothing to an Include that looks for
// a name past it, in every release. One a wildcard has to list holds nothing
// up to 10.6, as sshd -T on 9.5, 9.9, 10.0, and 10.6 went on past it, and
// leaves the configuration unread from 10.7, which refused it, and where the
// release is not known. One where the file is was refused by each. Another
// file that is matched is judged beside a loop that is passed over.
func TestAnIncludeThatMeetsALoop(t *testing.T) {
	dir := writeConfig(t, map[string]string{
		"good/x.conf":  "PermitRootLogin yes\n",
		"other/x.conf": "PasswordAuthentication no\n",
		"file/x.conf":  "PasswordAuthentication no\n",
	})
	for _, link := range []string{"good/self", "other/self", "file/self.conf"} {
		if err := os.Symlink(filepath.Base(link), filepath.Join(dir, filepath.FromSlash(link))); err != nil {
			t.Skipf("this host does not let a link be made: %v", err)
		}
	}
	const refused, unknown = "sshd from OpenSSH 10.7 does not start", "its release is not known"
	type outcome struct {
		result finding.Result
		reason string
	}
	pass, fail := outcome{result: finding.ResultPass}, outcome{result: finding.ResultFail}
	unread := func(reason string) outcome { return outcome{finding.ResultError, reason} }
	for include, want := range map[string]struct{ before, from, unknown outcome }{
		"other/*/y.conf good/x.conf": {fail, fail, fail},
		"other/self/y.conf":          {pass, pass, pass},
		"other/*/*.conf good/x.conf": {fail, unread(refused), unread(unknown)},
		"other/self/*.conf":          {pass, unread(refused), unread(unknown)},
		"other/self/*/y.conf":        {pass, unread(refused), unread(unknown)},
		"file/*.conf":                {unread("self.conf"), unread("self.conf"), unread("self.conf")},
		"file/self.conf":             {unread("self.conf"), unread("self.conf"), unread("self.conf")},
	} {
		config := filepath.Join(dir, "sshd_config")
		if err := os.WriteFile(config, []byte("Include "+include+"\nPermitRootLogin no\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name    string
			release programRelease
			err     error
			want    outcome
		}{
			{"10.6", programRelease{major: 10, minor: 6}, nil, want.before},
			{"10.7", programRelease{major: 10, minor: 7}, nil, want.from},
			{"an unknown release", programRelease{}, errors.New("not read"), want.unknown},
		} {
			host := sshdHost{
				release: func(context.Context) (programRelease, error) { return tc.release, tc.err },
				accepts: func(context.Context, string) sshdVerdict { return sshdVerdict{undetermined: "not asked"} },
			}
			osCtx := registry.OSContext{Platform: registry.PlatformLinux}
			r := newReport(checkIdentity{osCtx: osCtx})
			checkSSHDConfig(t.Context(), r, config, sshdPlatformFor(osCtx), host, Listeners{View: loopbackSSHD()})
			if got := conditions(r)[ruleSSHRootLogin]; got.Result != tc.want.result || !strings.Contains(got.Reason, tc.want.reason) {
				t.Errorf("Include %s on %s: %s (%s), want %s (%s)", include, tc.name, got.Result, got.Reason, tc.want.result, tc.want.reason)
			}
		}
	}
}

// Where sshd refuses the configuration, or reading it stopped at a line, every
// path its Include lines name is still walked, those after the line and those
// of the files included among them, and files that include one another, or a
// file that includes itself, come to an end.
func TestIncludesAreWalkedWhereReadingStopped(t *testing.T) {
	const include = "Include a/*.conf b/one.conf\nInclude ~/x none/*.conf\n"
	files := map[string]string{
		"a/x.conf":   "NoSuchKeyword yes\nInclude c/*.conf\nInclude a/*.conf\n",
		"a/z":        "Include e/*.conf\n",
		"b/one.conf": "Include d/two.conf\n",
		"c/y.conf":   "PermitRootLogin \"no\nInclude b/one.conf\nInclude c/gone.conf a/*\n",
		"d/two.conf": "Include b/one.conf\n",
	}
	want := []string{"a", "a/x.conf", "a/z", "b/one.conf", "c", "c/gone.conf", "c/y.conf", "d/two.conf", "e", "none"}
	refused := sshdHost{
		release: func(context.Context) (programRelease, error) { return programRelease{major: 9, minor: 2}, nil },
		accepts: func(context.Context, string) sshdVerdict { return sshdVerdict{refused: "line 1: said"} },
	}
	for name, tc := range map[string]struct {
		config string
		host   sshdHost
	}{
		"refused":                     {include, refused},
		"refused for a line before":   {"PermitRootLogin \"no\n" + include, refused},
		"stopped with no sshd to ask": {"PermitRootLogin \"no\n" + include, noSSHD()},
		"stopped in an included file": {include, noSSHD()},
	} {
		files["sshd_config"] = tc.config
		dir := writeConfig(t, files)
		path := filepath.Join(dir, "sshd_config")
		p, main, err := openSSHDConfig(t.Context(), path, dir)
		if err != nil {
			t.Fatal(err)
		}
		release, releaseErr := tc.host.release(t.Context())
		reading := readingOf(release, releaseErr)
		if tc.host.accepts(t.Context(), path).refused == "" {
			if _, err := p.parse(t.Context(), main, path, reading); err == nil {
				t.Errorf("%s: read to its end", name)
			}
		}
		p.walkIncludes(main, reading)
		var got []string
		for walked := range p.files.Walks() {
			if at, err := filepath.Rel(dir, fspath.HostPath(p.root, walked.Name)); err == nil && at != "sshd_config" {
				got = append(got, filepath.ToSlash(at))
			}
		}
		slices.Sort(got)
		if got = slices.Compact(got); !slices.Equal(got, want) {
			t.Errorf("%s: walked %q, want %q", name, got, want)
		}
	}
}

// An included file reached by a link is read as the file the link leads to,
// so a line sshd refuses is named there, and an Include that is a link to no
// file is named as that, with a wildcard and without, as sshd -T refused the
// configuration for either on OpenSSH for Ubuntu.
func TestParseFollowsAnIncludeThatIsALink(t *testing.T) {
	dir := writeConfig(t, map[string]string{
		"sshd_config": "Include link.conf\n",
		"real.conf":   "PermitRootLogin \"no\n",
	})
	if err := os.Symlink("real.conf", filepath.Join(dir, "link.conf")); err != nil {
		t.Skipf("this host does not let a link be made: %v", err)
	}
	if _, err := parseIn(t, dir); err == nil || !strings.Contains(err.Error(), "real.conf line 1") {
		t.Errorf("error %v, want the refused line named in real.conf", err)
	}

	for _, include := range []string{"gone.conf", "gon*.conf"} {
		dir = writeConfig(t, map[string]string{"sshd_config": "Include " + include + "\n"})
		if err := os.Symlink("absent.conf", filepath.Join(dir, "gone.conf")); err != nil {
			t.Skipf("this host does not let a link be made: %v", err)
		}
		if _, err := parseIn(t, dir); err == nil || !strings.Contains(err.Error(), "gone.conf: a link that leads nowhere") {
			t.Errorf("Include %s: error %v, want the link named as one that leads nowhere", include, err)
		}
	}
}
