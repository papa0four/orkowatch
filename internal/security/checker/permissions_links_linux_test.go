//go:build linux

// internal/security/checker/permissions_links_linux_test.go

package checker

import (
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/papa0four/orkowatch/internal/security/finding"
)

// A line is read as sysctl.d(5) gives it, and its name comes out with dots.
func TestSysctlDAssignment(t *testing.T) {
	for line, want := range map[string][2]string{
		"fs.protected_hardlinks = 0":            {"fs.protected_hardlinks", "0"},
		"fs/protected_hardlinks=0":              {"fs.protected_hardlinks", "0"},
		"  -fs.protected_symlinks=1  ":          {"fs.protected_symlinks", "1"},
		"net/ipv4/conf/eth0.100/rp_filter = 1":  {"net.ipv4.conf.eth0/100.rp_filter", "1"},
		"net.ipv4.conf.eth0/100.rp_filter = 1":  {"net.ipv4.conf.eth0/100.rp_filter", "1"},
		"fs.protected_*links = 0":               {"fs.protected_*links", "0"},
		"kernel.core_pattern = |/bin/false a=b": {"kernel.core_pattern", "|/bin/false a=b"},
		"# fs.protected_hardlinks = 0":          {},
		"; fs.protected_hardlinks = 0":          {},
		"-fs.protected_hardlinks":               {},
		" = 0":                                  {},
		"":                                      {},
	} {
		key, value, ok := sysctlDAssignment(line)
		if wantOK := want != [2]string{}; ok != wantOK || ok && [2]string{key, value} != want {
			t.Errorf("%q: %q = %q, %t; want %q", line, key, value, ok, want)
		}
	}
}

// Linux's places are read with its own lines: a name written with slashes,
// one behind a hyphen, and one taken in by a pattern each set the value. A
// pattern's wildcard stays within one part of a name, and a directory two
// names lead to is read once.
func TestLinuxSysctlPlaces(t *testing.T) {
	const hard, sym = "fs.protected_hardlinks", "fs.protected_symlinks"
	fsys := fstest.MapFS{
		"etc/sysctl.conf":                    {Data: []byte("# fs.protected_hardlinks = 0\n")},
		"etc/sysctl.d/90-off.conf":           {Data: []byte("fs/protected_hardlinks = 0\n-fs.protected_symlinks=0\n")},
		"etc/sysctl.d/99-sysctl.conf":        linkTo("../sysctl.conf"),
		"run/sysctl.d/10-pattern.conf":       {Data: []byte("fs.protected_*links = 0\nfs.*.protected_hardlinks = 0\n-fs.protected_hardlinks\nf*hardlinks = 0\n")},
		"usr/lib/sysctl.d/50-default.conf":   {Data: []byte("fs.protected_hardlinks = 1\nfs.protected_symlinks = 1\n")},
		"usr/local/lib/sysctl.d/50-own.conf": {Data: []byte("fs.protected_symlinks = 1\n")},
		"lib":                                linkTo("usr/lib"),
	}
	read := readSysctlFiles(fsys, linuxSysctlPlaces, hard, sym)
	at := func(lines []sysctlLine) []string {
		var where []string
		for _, line := range lines {
			where = append(where, line.at()+" "+line.value+" "+line.pattern)
		}
		return where
	}
	wantHard := []string{
		"/etc/sysctl.d/90-off.conf:1 0 ",
		"/run/sysctl.d/10-pattern.conf:1 0 fs.protected_*links",
		"/usr/lib/sysctl.d/50-default.conf:1 1 ",
	}
	wantSym := []string{
		"/etc/sysctl.d/90-off.conf:2 0 ",
		"/run/sysctl.d/10-pattern.conf:1 0 fs.protected_*links",
		"/usr/local/lib/sysctl.d/50-own.conf:1 1 ",
		"/usr/lib/sysctl.d/50-default.conf:2 1 ",
	}
	if got := at(read.sets[hard]); !slices.Equal(got, wantHard) {
		t.Errorf("%s:\n got %q\nwant %q", hard, got, wantHard)
	}
	if got := at(read.sets[sym]); !slices.Equal(got, wantSym) {
		t.Errorf("%s:\n got %q\nwant %q", sym, got, wantSym)
	}
	if len(read.unread) != 0 {
		t.Errorf("unread: %q, want none", read.unread)
	}
}

// The rule is concluded by the kernel's own word, and a value it does not
// state, or states as none it documents, does not pass.
func TestLinkProtectionConclude(t *testing.T) {
	absent := &fs.PathError{Op: "open", Path: "/proc/sys/fs/protected_hardlinks", Err: fs.ErrNotExist}
	off := sysctlLine{setting: setting{value: "0", file: "etc/sysctl.d/90-off.conf", line: 1}}
	on := sysctlLine{setting: setting{value: "1", file: "usr/lib/sysctl.d/50-default.conf", line: 51}}
	pattern := sysctlLine{setting: setting{value: "0", file: "run/sysctl.d/10-p.conf", line: 3}, pattern: "fs.protected_*links"}
	for name, tc := range map[string]struct {
		value string
		err   error
		lines []sysctlLine
		want  finding.Result
		warns int
		says  []string
	}{
		"on":                {"1", nil, []sysctlLine{on}, finding.ResultPass, 0, []string{"on 1 ", "1 /usr/lib/sysctl.d/50-default.conf:51"}},
		"on, a file off":    {"1", nil, []sysctlLine{off, on, on}, finding.ResultPass, 1, []string{"fs.protected_hardlinks is 1 now, and /etc/sysctl.d/90-off.conf:1 sets it to 0", "0 /etc/sysctl.d/90-off.conf:1"}},
		"on, a pattern off": {"1", nil, []sysctlLine{pattern}, finding.ResultPass, 1, []string{"fs.protected_hardlinks is 1 now, and /run/sysctl.d/10-p.conf:3 sets the pattern fs.protected_*links to 0"}},
		"off":               {"0", nil, []sysctlLine{off, on, pattern}, finding.ResultFail, 0, []string{"off 0 ", "0 /etc/sysctl.d/90-off.conf:1", "1 /usr/lib/sysctl.d/50-default.conf:51", "0 /run/sysctl.d/10-p.conf:3 fs.protected_*links"}},
		"off, no file":      {"0", nil, nil, finding.ResultFail, 0, []string{"off 0 "}},
		"not stated":        {"", absent, nil, finding.ResultUnknown, 0, []string{"the kernel states no fs.protected_hardlinks"}},
		"not to be read":    {"", errors.New("input/output error"), nil, finding.ResultError, 0, []string{"fs.protected_hardlinks could not be read: input/output error"}},
		"no value there is": {"2", nil, nil, finding.ResultUnknown, 0, []string{`fs.protected_hardlinks is "2", which is no value the kernel documents`}},
		"empty":             {"", nil, nil, finding.ResultUnknown, 0, []string{`is ""`}},
	} {
		r := newReport(checkIdentity{osCtx: hostContext})
		linkProtections[0].conclude(tc.value, tc.err, tc.lines, r)
		result := r.finish(t.Context())
		said := strings.Join(result.Details, "\n")
		for _, c := range result.Conditions {
			said += "\n" + c.Reason
			for _, e := range c.Evidence {
				said += "\n" + strings.Join([]string{factValue(e, finding.FactState), factValue(e, finding.FactValue), factValue(e, finding.FactLine), factValue(e, finding.FactMatch)}, " ")
			}
		}
		if len(result.Conditions) != 1 || result.Conditions[0].Key != string(ruleHardLinks) || result.Conditions[0].Result != tc.want {
			t.Errorf("%s: %+v, want %s", name, result.Conditions, tc.want)
		}
		for _, says := range tc.says {
			if !strings.Contains(said, says) {
				t.Errorf("%s: said %q, want %q in it", name, said, says)
			}
		}
		if got := strings.Count(said, " now, and "); got != tc.warns {
			t.Errorf("%s: %d warnings in %q, want %d: one for each line that sets 0 while the kernel has 1", name, got, said, tc.warns)
		}
	}
}

// Each protection has its own rule and reads its own setting.
func TestLinkProtectionsNameTheirRules(t *testing.T) {
	want := []linkProtection{{ruleHardLinks, "fs.protected_hardlinks"}, {ruleSymlinks, "fs.protected_symlinks"}}
	if !slices.Equal(linkProtections, want) {
		t.Errorf("%+v, want %+v", linkProtections, want)
	}
	for _, p := range linkProtections {
		r := newReport(checkIdentity{osCtx: hostContext})
		p.conclude("0", nil, nil, r)
		got := r.finish(t.Context()).Conditions
		if len(got) != 1 || got[0].Key != string(p.rule) || got[0].Finding == nil || len(got[0].Evidence) != 1 || got[0].Evidence[0].Subject != p.name {
			t.Errorf("%s: %+v, want its own finding on %s", p.rule, got, p.name)
		}
	}
}

// A scan whose root cannot be resolved concludes every rule the host has,
// the link rules and, on a family that defines it, the SELinux rule.
func TestPlatformPermissionRules(t *testing.T) {
	if got, want := platformPermissionRules(hostContext), []string{string(ruleSSHDir), string(ruleHardLinks), string(ruleSymlinks)}; !sameKeys(got, want) {
		t.Errorf("on Debian: %v, want %v", got, want)
	}
	if got, want := platformPermissionRules(rhelContext), []string{string(ruleSSHDir), string(ruleHardLinks), string(ruleSymlinks), string(ruleSELinux)}; !sameKeys(got, want) {
		t.Errorf("on a Red Hat family: %v, want %v", got, want)
	}
}
