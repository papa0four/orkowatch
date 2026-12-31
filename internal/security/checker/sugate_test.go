// internal/security/checker/sugate_test.go

package checker

import (
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// The policies of the su and system services as FreeBSD 15.1 ships them.
const (
	suPolicyShipped = `#
#
# PAM configuration for the "su" service
#

# auth
auth		sufficient	pam_rootok.so		no_warn
auth		sufficient	pam_self.so		no_warn
auth		requisite	pam_group.so		no_warn group=wheel root_only fail_safe ruser
auth		include		system

# account
account		include		system

# session
session		required	pam_permit.so
`

	systemPolicyShipped = `#
# System-wide defaults
#

# auth
#auth		sufficient	pam_krb5.so		no_warn try_first_pass
auth		required	pam_unix.so		no_warn try_first_pass nullok

# account
account		required	pam_login_access.so
account		required	pam_unix.so
`

	otherPolicyShipped = `auth		required	pam_unix.so		no_warn try_first_pass
account		required	pam_nologin.so
account		required	pam_login_access.so
account		required	pam_unix.so
session		required	pam_permit.so
password	required	pam_permit.so
`

	// absent marks a file a host is to be without.
	absent = "\x00"
)

// freeBSDModules are the modules the policies here name, installed as
// FreeBSD installs a module: under its version, with a link by its name.
// OpenPAM loads either, so pam_permit is here under its version alone and
// pam_krb5 by its name alone.
var freeBSDModules = []string{
	"pam_deny", "pam_group", "pam_login_access", "pam_nologin",
	"pam_rootok", "pam_self", "pam_unix",
}

// freeBSDHost is OpenPAM on a host with the shipped policies of su, system
// and other, the modules they name, and files in place of or beside them.
// Every file belongs to root unless its Sys names another user, and alter
// changes what a file is once all are in place.
func freeBSDHost(files map[string]string, alter ...func(fstest.MapFS)) *openPAM {
	fsys := fstest.MapFS{}
	for _, module := range freeBSDModules {
		fsys["usr/lib/"+module+".so"] = &fstest.MapFile{Mode: 0o444}
		fsys["usr/lib/"+module+".so.6"] = &fstest.MapFile{Mode: 0o444}
	}
	fsys["usr/lib/pam_permit.so.6"] = &fstest.MapFile{Mode: 0o444}
	fsys["usr/local/lib/pam_krb5.so"] = &fstest.MapFile{Mode: 0o444}
	shipped := map[string]string{
		"etc/pam.d/su":     suPolicyShipped,
		"etc/pam.d/system": systemPolicyShipped,
		"etc/pam.d/other":  otherPolicyShipped,
	}
	for _, policies := range []map[string]string{shipped, files} {
		for name, policy := range policies {
			if policy == absent {
				delete(fsys, name)
				continue
			}
			fsys[name] = &fstest.MapFile{Data: []byte(policy), Mode: 0o644}
		}
	}
	for _, change := range alter {
		change(fsys)
	}
	return newOpenPAM(fsys, freeBSDPAM, ownerInSys)
}

// deniedFS refuses to open the files named, as a host does of a file this run
// lacks the privilege to read. The file is still there to be examined.
type deniedFS struct {
	fs.ReadLinkFS
	denied []string
}

func (d deniedFS) Stat(name string) (fs.FileInfo, error) { return fs.Stat(d.ReadLinkFS, name) }

func (d deniedFS) Open(name string) (fs.File, error) {
	if slices.Contains(d.denied, name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return d.ReadLinkFS.Open(name)
}

// linkTo is a link that holds target.
func linkTo(target string) *fstest.MapFile {
	return &fstest.MapFile{Data: []byte(target), Mode: fs.ModeSymlink}
}

// statCounted counts how often each name is asked for through Stat, which a
// reader that judges the file its walk met does not call for that file.
type statCounted struct {
	fs.ReadLinkFS
	stats map[string]int
}

func (s statCounted) Stat(name string) (fs.FileInfo, error) {
	s.stats[name]++
	return fs.Stat(s.ReadLinkFS, name)
}

// opened counts how often each name of a file system is opened, to show a
// reader that reads a file once.
type opened struct {
	fs.ReadLinkFS
	times map[string]int
}

func (o opened) Stat(name string) (fs.FileInfo, error) { return fs.Stat(o.ReadLinkFS, name) }

func (o opened) Open(name string) (fs.File, error) {
	o.times[name]++
	return o.ReadLinkFS.Open(name)
}

// ownerInSys takes a file's owner from its Sys, and root where it has none.
func ownerInSys(info fs.FileInfo) (uid, gid uint32, ok bool) {
	uid, _ = info.Sys().(uint32)
	return uid, 0, true
}

// refusedSU is the reason a policy OpenPAM refuses leaves su undecided.
func refusedSU(what string) string {
	return "OpenPAM refuses the policy of su, so it admits no one: " + what
}

// The group su requires is the one the pam_group rule of its auth chain
// names, with included chains in place. Each form decided here is one su was
// seen to follow on FreeBSD 15.1; any other is left undecided.
func TestReadSUGate(t *testing.T) {
	const (
		su     = "/etc/pam.d/su"
		group  = "auth requisite pam_group.so no_warn group=wheel root_only fail_safe ruser\n"
		system = "auth include system\n"
		rest   = "account include system\nsession required pam_permit.so\n"
		rootok = "auth sufficient pam_rootok.so\n"
	)
	replaced := func(old, new string) string { return strings.Replace(suPolicyShipped, old, new, 1) }
	grouped := func(option string) string { return "auth requisite pam_group.so " + option + "\n" + rootok + rest }

	mode := func(file string, mode fs.FileMode) func(fstest.MapFS) {
		return func(fsys fstest.MapFS) { fsys[file].Mode = mode }
	}

	cases := []struct {
		name      string
		su        string
		system    string
		files     map[string]string
		alter     func(fstest.MapFS)
		want      suGate
		undecided string
	}{
		{name: "as shipped", su: suPolicyShipped, want: suGate{group: "wheel", failSafe: true, file: su}},
		{name: "another group", su: replaced("group=wheel", "group=sugroup"), want: suGate{group: "sugroup", failSafe: true, file: su}},
		{name: "no group named", su: "auth required pam_group.so no_warn\n" + system + rest, want: suGate{group: "wheel", file: su}},
		{name: "a module path", su: "auth requisite /usr/lib/pam_group.so group=staff\n" + rest, want: suGate{group: "staff", file: su}},
		{name: "a module path with its version", su: "auth requisite /usr/lib/pam_group.so.6 group=staff\n" + rest, want: suGate{group: "staff", file: su}},
		{name: "a module without its suffix", su: "auth requisite pam_group group=staff\n" + rest, want: suGate{group: "staff", file: su}},
		{name: "an optional facility", su: "-auth requisite pam_group.so group=staff\n" + rest, want: suGate{group: "staff", file: su}},
		{name: "the rule in an included policy", su: system + rest, system: group + systemPolicyShipped,
			want: suGate{group: "wheel", failSafe: true, file: "/etc/pam.d/system"}},
		{name: "no rule", su: replaced("pam_group.so", "pam_permit.so"), want: suGate{open: true, file: su}},
		{name: "a rule of another facility", su: "account requisite pam_group.so group=wheel\n" + system + rest, want: suGate{open: true, file: su}},
		{name: "the rule in a comment", su: "#" + group + system + rest, want: suGate{open: true, file: su}},
		{name: "reversed", su: "auth requisite pam_group.so group=wheel deny\n" + rest,
			undecided: su + ":1 gives pam_group the option deny"},
		{name: "by target", su: "auth requisite pam_group.so group=wheel luser\n" + rest,
			undecided: su + ":1 gives pam_group the option luser"},
		{name: "a control that does not refuse", su: "auth sufficient pam_group.so group=wheel\n" + rest,
			undecided: su + ":1 gives pam_group the control sufficient"},
		{name: "admitted ahead of the rule", su: "auth sufficient pam_permit.so\n" + group + rest,
			undecided: su + ":1 admits by pam_permit, and no pam_group rule is ahead of it"},
		{name: "admitted by an included policy", su: system + rest, system: "auth sufficient pam_krb5.so\n" + systemPolicyShipped,
			undecided: "/etc/pam.d/system:1 admits by pam_krb5, and no pam_group rule is ahead of it"},
		{name: "two rules", su: group + "auth requisite pam_group.so group=staff\n" + rest,
			undecided: su + ":2 is a second pam_group rule"},
		{name: "a policy included twice", su: system + system + group + rest, want: suGate{group: "wheel", failSafe: true, file: su}},

		// Where a policy is found.
		{name: "the policy under the local base alone", files: map[string]string{"etc/pam.d/su": absent, "usr/local/etc/pam.d/su": suPolicyShipped},
			want: suGate{group: "wheel", failSafe: true, file: "/usr/local/etc/pam.d/su"}},
		{name: "an included policy under the local base alone", su: "auth include local\n" + rest,
			files: map[string]string{"usr/local/etc/pam.d/local": group},
			want:  suGate{group: "wheel", failSafe: true, file: "/usr/local/etc/pam.d/local"}},
		{name: "no policy of su", files: map[string]string{"etc/pam.d/su": absent},
			want: suGate{open: true, file: "/etc/pam.d/other"}},
		{name: "no auth rule in the policy of su", su: rest, want: suGate{open: true, file: su}},
		{name: "no auth rule in any policy", su: rest, files: map[string]string{"etc/pam.d/other": "password required pam_permit.so\n"},
			undecided: "no policy gives su a rule of auth"},
		{name: "the policy in pam.conf alone",
			files: map[string]string{"etc/pam.d/su": absent, "etc/pam.conf": "login auth required pam_deny.so\nsu auth requisite pam_group.so group=staff\nsu account required pam_permit.so\n"},
			want:  suGate{group: "staff", file: "/etc/pam.conf"}},
		{name: "pam.conf ahead of the local base",
			files: map[string]string{"etc/pam.d/su": absent, "etc/pam.conf": "su auth requisite pam_group.so group=staff\n", "usr/local/etc/pam.d/su": group},
			want:  suGate{group: "staff", file: "/etc/pam.conf"}},
		{name: "an empty policy file ahead of pam.conf", su: "# nothing\n",
			files: map[string]string{"etc/pam.conf": "su auth requisite pam_group.so group=staff\n"},
			want:  suGate{open: true, file: su}},
		{name: "an included policy that is not there", su: "auth include local\n" + group + rest,
			undecided: refusedSU(su + ":1 includes the policy of local, which is not present")},
		{name: "an optional include of a policy that is not there", su: "-auth include local\n" + group + rest,
			want: suGate{group: "wheel", failSafe: true, file: su}},
		{name: "no policy of other for a facility su has no rule of", files: map[string]string{"etc/pam.d/other": absent},
			undecided: refusedSU("no policy of su or of other has a rule of password")},
		{name: "a policy that includes itself", su: "auth include su\n" + rest,
			undecided: "the policy of su is included from a policy it includes"},
		{name: "a policy in pam.conf that includes another there",
			files: map[string]string{"etc/pam.d/su": absent, "etc/pam.conf": "su auth include staff\nstaff auth requisite pam_group.so group=staff\n"},
			want:  suGate{group: "staff", file: "/etc/pam.conf"}},
		{name: "two policies in pam.conf that include each other",
			files:     map[string]string{"etc/pam.d/su": absent, "etc/pam.conf": "su auth include staff\nstaff auth include su\n"},
			undecided: "the policy of su is included from a policy it includes"},
		{name: "an absent policy included again without the optional prefix", su: "-auth include local\nauth include local\n" + group + rest,
			undecided: refusedSU(su + ":2 includes the policy of local, which is not present")},
		{name: "a policy with the group rule included twice", su: "auth include staff\nauth include staff\n" + rest,
			files: map[string]string{"etc/pam.d/staff": "auth requisite pam_group.so group=staff\n"},
			want:  suGate{group: "staff", file: "/etc/pam.d/staff"}},
		{name: "two policies that include each other", su: system + rest, system: "auth include su\n",
			undecided: "the policy of su is included from a policy it includes"},

		// Words, as openpam_readword splits them.
		{name: "an option in quotes", su: grouped(`"group=staff"`), want: suGate{group: "staff", file: su}},
		{name: "a value in quotes", su: grouped(`group="staff"`), want: suGate{group: "staff", file: su}},
		{name: "an escaped letter", su: grouped(`group=st\aff`), want: suGate{group: "staff", file: su}},
		{name: "a module in quotes", su: "auth requisite 'pam_group.so' group=staff\n" + rest, want: suGate{group: "staff", file: su}},
		{name: "a facility and a control in quotes", su: `"auth" requi"site" pam_group.so group=staff` + "\n" + rest, want: suGate{group: "staff", file: su}},
		{name: "a rule on two lines", su: "auth requisite \\\npam_group.so group=staff\n" + rest, want: suGate{group: "staff", file: su}},
		{name: "a comment ending in a backslash", su: "# note \\\n" + group + rest, want: suGate{group: "wheel", failSafe: true, file: su}},
		{name: "a bracket ahead of the group", su: grouped("[x group=nobody]"), want: suGate{group: "nobody]", file: su}},
		{name: "a bracket ahead of wheel", su: grouped("[x group=wheel]"), want: suGate{group: "wheel]", file: su}},
		{name: "a bracket joined to the option", su: grouped("[group=nobody x]"), want: suGate{group: "wheel", file: su}},
		{name: "a hash inside the module", su: "auth sufficient pam_rootok.so#x\n" + rest,
			undecided: refusedSU(su + `:1 has the module name "pam_rootok.so#x"`)},
		{name: "a hash inside the control flag", su: "auth sufficient#x pam_rootok.so\n" + rest,
			undecided: refusedSU(su + `:1 has the control flag "sufficient#x"`)},
		{name: "a quotation never closed", su: rootok + rest + `auth required pam_deny.so "open` + "\n",
			undecided: refusedSU(su + " ends inside a quotation or after a backslash")},

		// Lines OpenPAM refuses.
		{name: "an included path", su: "auth include /etc/pam.d/system\n" + group + rest,
			undecided: refusedSU(su + `:1 includes "/etc/pam.d/system", which is not the name of a service`)},
		{name: "a word after an included service", su: "auth include system extra\n" + group + rest,
			undecided: refusedSU(su + `:1 has "extra" after the service it includes`)},
		{name: "a facility in another case", su: replaced("auth\t\trequisite", "Auth\t\trequisite"),
			undecided: refusedSU(su + `:9 has the facility "Auth"`)},
		{name: "a facility OpenPAM does not have", su: suPolicyShipped + "bogus required pam_permit.so\n",
			undecided: refusedSU(su + `:17 has the facility "bogus"`)},
		{name: "a control flag in another case", su: replaced("requisite", "Requisite"),
			undecided: refusedSU(su + `:9 has the control flag "Requisite"`)},
		{name: "an include in another case", su: replaced("auth\t\tinclude", "auth\t\tInclude"),
			undecided: refusedSU(su + `:10 has the control flag "Include"`)},
		{name: "a substack", su: replaced("auth\t\tinclude", "auth\t\tsubstack"),
			undecided: refusedSU(su + `:10 has the control flag "substack"`)},
		{name: "a refused line in an included policy", su: suPolicyShipped, system: "Account required pam_unix.so\n",
			undecided: refusedSU(`/etc/pam.d/system:1 has the facility "Account"`)},
		{name: "a module that is not installed", su: "auth sufficient pam_nosuch.so\n" + group + rest,
			undecided: refusedSU(su + ":1 names the module pam_nosuch.so, which is not installed")},
		{name: "an optional rule whose module is not installed", su: "-auth sufficient pam_nosuch.so\n" + group + rest,
			want: suGate{group: "wheel", failSafe: true, file: su}},
		{name: "a module named with its version", su: "auth requisite pam_group.so.6 group=staff\n" + rest,
			undecided: refusedSU(su + ":1 names the module pam_group.so.6, which is not installed")},
		{name: "a module file its group can write", su: suPolicyShipped, alter: mode("usr/lib/pam_self.so.6", 0o464),
			undecided: refusedSU(su + ":8 names the module pam_self.so, and /usr/lib/pam_self.so.6 can be written by its group or by every account")},

		// Files OpenPAM does not trust.
		{name: "a policy its group can write", su: suPolicyShipped, alter: mode("etc/pam.d/su", 0o664),
			undecided: refusedSU(su + " can be written by its group or by every account")},
		{name: "a policy every account can write", su: suPolicyShipped, alter: mode("etc/pam.d/su", 0o646),
			undecided: refusedSU(su + " can be written by its group or by every account")},
		{name: "a policy of another account", su: suPolicyShipped, alter: func(fsys fstest.MapFS) { fsys["etc/pam.d/su"].Sys = uint32(65534) },
			undecided: refusedSU(su + " does not belong to root")},
		{name: "a policy that is a directory", su: suPolicyShipped, alter: mode("etc/pam.d/su", fs.ModeDir|0o755),
			undecided: refusedSU(su + " is not a regular file")},
		{name: "an included policy its group can write", su: suPolicyShipped, alter: mode("etc/pam.d/system", 0o664),
			undecided: refusedSU("/etc/pam.d/system can be written by its group or by every account")},
		{name: "a rule of every facility and no policy of other", su: suPolicyShipped + "password required pam_permit.so\n",
			files: map[string]string{"etc/pam.d/other": absent}, want: suGate{group: "wheel", failSafe: true, file: su}},
		{name: "a policy of other with no rule of the facility", files: map[string]string{"etc/pam.d/other": "auth required pam_deny.so\n"},
			want: suGate{group: "wheel", failSafe: true, file: su}},
		{name: "a module by a relative path", su: "auth sufficient usr/lib/pam_rootok.so\n" + group + rest,
			undecided: refusedSU(su + ":1 names the module usr/lib/pam_rootok.so, and a module is named by an absolute path or by no path")},
	}

	for _, tc := range cases {
		files := map[string]string{}
		if tc.su != "" {
			files["etc/pam.d/su"] = tc.su
		}
		if tc.system != "" {
			files["etc/pam.d/system"] = tc.system
		}
		for name, policy := range tc.files {
			files[name] = policy
		}
		var alter []func(fstest.MapFS)
		if tc.alter != nil {
			alter = append(alter, tc.alter)
		}
		got := readSUGate(freeBSDHost(files, alter...))
		tc.want.undecided = tc.undecided
		if got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}
