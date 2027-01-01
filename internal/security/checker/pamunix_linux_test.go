//go:build linux

// internal/security/checker/pamunix_linux_test.go

package checker

import (
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// built is a pam_unix of release, built with the salt generator or without.
func built(release string, salts bool) pamUnixBuild {
	parsed, ok := parseRelease(release)
	if !ok {
		panic("not a release: " + release)
	}
	return pamUnixBuild{release: parsed, salts: salts}
}

// throughEconf is build with a libpam that reads login.defs through libeconf,
// and unlinked is build with a libpam that could not be read.
func throughEconf(build pamUnixBuild) pamUnixBuild {
	build.econf = true
	return build
}

func unlinked(build pamUnixBuild) pamUnixBuild {
	build.unlinked = "libpam could not be opened"
	return build
}

// unreleased is a pam_unix whose release and build could not be read.
var unreleased = pamUnixBuild{unknown: "no package installs it", unsalted: "it could not be opened"}

// statedLine is the line of /etc/login.defs the tests' setting is on. Any
// line serves; the sources the tests expect cite it as /etc/login.defs:3.
const statedLine = 3

// defs is ENCRYPT_METHOD as /etc/login.defs states it to every build, and no
// setting for the empty value.
func defs(value string) encryptMethods {
	if value == "" {
		return encryptMethods{}
	}
	stated := &setting{value: value, file: loginDefs, line: statedLine}
	return encryptMethods{plain: stated, econf: stated}
}

// The method is the one each release stored a password by under the same
// arguments and login.defs: Linux-PAM 1.1.8 on Ubuntu 18.04 and Amazon Linux
// 2, 1.3.0 on openSUSE Leap 15.6, 1.3.1 on Debian 10, Ubuntu 20.04 and
// AlmaLinux 8, 1.4.0 on Debian 11 and Ubuntu 22.04, 1.5.1 on AlmaLinux 9,
// 1.5.2 on Debian 12, 1.6.0 on Alpine 3.20, 1.6.1 on Fedora 41, 1.7.3 on Arch
// and 1.7.4 on openSUSE Tumbleweed.
func TestHashMethodChosen(t *testing.T) {
	old, middle, sha, latest := built("1.3.1-5", true), built("1.5.2-6+deb12u3", true), built("1.7.3-1", true), built("1.7.4+git1-1.1", true)
	for _, tc := range []struct {
		name    string
		build   pamUnixBuild
		args    string
		methods encryptMethods
		want    string
	}{
		{"no argument, no setting, before 1.7.3", middle, "", defs(""), hashDES},
		{"no argument, no setting, 1.7.3", sha, "", defs(""), hashSHA512},
		{"no argument, no setting, 1.7.4", latest, "try_first_pass nullok shadow", defs(""), hashSHA512},
		{"the setting MD5", middle, "obscure", defs("MD5"), hashMD5},
		{"the setting in lower case", middle, "", defs("md5"), hashMD5},
		{"the setting DES names no method, before 1.7.3", middle, "", defs("DES"), hashDES},
		{"the setting DES names no method, 1.7.3", sha, "", defs("DES"), hashSHA512},
		{"the setting YESCRYPT", middle, "", defs("YESCRYPT"), "yescrypt"},
		{"the setting YESCRYPT before the release that knows it", old, "", defs("YESCRYPT"), hashDES},
		{"the setting BCRYPT before the release that knows it", middle, "", defs("BCRYPT"), hashDES},
		{"the setting BCRYPT", latest, "", defs("BCRYPT"), hashBcrypt},
		{"an argument over the setting", middle, "md5", defs("SHA512"), hashMD5},
		{"the last argument, sha512", middle, "md5 sha512", defs("MD5"), hashSHA512},
		{"the last argument, md5", middle, "use_authtok sha512 md5 shadow", defs("SHA512"), hashMD5},
		{"yescrypt", middle, "obscure yescrypt", defs("SHA512"), "yescrypt"},
		{"yescrypt before the release that reads it", old, "obscure yescrypt", defs("SHA512"), hashSHA512},
		{"yescrypt before it, after md5", old, "md5 yescrypt", defs("SHA512"), hashMD5},
		{"gost_yescrypt", middle, "gost_yescrypt", defs("SHA512"), "gost-yescrypt"},
		{"bigcrypt", middle, "bigcrypt", defs("SHA512"), hashBigcrypt},
		{"bigcrypt from the release that dropped it", sha, "bigcrypt", defs("SHA512"), hashSHA512},
		{"an argument a method's word begins", middle, "md5extra", defs("SHA512"), hashMD5},
		{"sha256", middle, "sha256", defs("MD5"), "SHA256"},
		{"blowfish", middle, "blowfish", defs("MD5"), hashBcrypt},
		{"blowfish in 1.7.4", latest, "blowfish", defs("MD5"), hashBcrypt},
		{"bcrypt in 1.7.4", latest, "bcrypt", defs("MD5"), hashBcrypt},
		{"bcrypt before the release that reads it", sha, "bcrypt", defs("MD5"), hashMD5},
		{"blowfish before 1.4.0 with the salt generator", old, "blowfish", defs("SHA512"), hashBcrypt},
		{"blowfish before 1.4.0 without it", built("1.3.0-150000.6.86.1", false), "blowfish", defs("SHA512"), hashMD5},
		{"blowfish from 1.4.0 without it", built("1.6.0-r0", false), "blowfish", defs("SHA512"), hashBcrypt},
		{"nullok alone is no method", middle, "nullok", defs("SHA512"), hashSHA512},

		// A method every release reads needs no release.
		{"md5 on an unread release", unreleased, "md5", defs(""), hashMD5},
		{"sha512 on an unread release", unreleased, "yescrypt sha512", defs(""), hashSHA512},
		{"the setting SHA512 on an unread release", unreleased, "", defs("SHA512"), hashSHA512},
		{"the setting MD5 on an unread release", unreleased, "", defs("MD5"), hashMD5},
	} {
		got := tc.build.chosen(strings.Fields(tc.args), tc.methods)
		if got.undecided != "" || got.method != tc.want {
			t.Errorf("%s: %+v, want %s", tc.name, got, tc.want)
		}
		if weak := tc.want == hashDES || tc.want == hashMD5 || tc.want == hashBigcrypt; got.weak() != weak {
			t.Errorf("%s: %s weak %v, want %v", tc.name, got.method, got.weak(), weak)
		}
	}
}

// The method is left untold only where it depends on what could not be
// read, and the reason names it.
func TestHashMethodUndecided(t *testing.T) {
	dropIn := setting{value: "MD5", file: "etc/login.defs.d/site.defs", line: 1}
	main := &setting{value: "SHA512", file: loginDefs, line: statedLine}
	stated := encryptMethods{plain: main, econf: main}
	overridden := encryptMethods{plain: main, econf: main, others: []setting{dropIn}}
	unsalted := built("1.3.1-5", false)
	unsalted.unsalted = "it could not be opened"
	alma, debian := throughEconf(built("1.5.1-29.el9", true)), built("1.5.2-6+deb12u3", true)
	disagree := "pam_unix stores by SHA512 (ENCRYPT_METHOD SHA512 at /etc/login.defs:3) or by MD5 (ENCRYPT_METHOD MD5 at /etc/login.defs.d/site.defs:1), and which of them this build reads is not established"
	denied := "/etc/login.defs.d/site.defs could not be read: permission denied"

	for _, tc := range []struct {
		name    string
		build   pamUnixBuild
		args    string
		methods encryptMethods
		want    string
	}{
		{"a word only some releases read", unreleased, "yescrypt", defs("SHA512"), "whether pam_unix reads the argument yescrypt depends on its release: no package installs it"},
		{"bigcrypt", unreleased, "sha512 bigcrypt", defs("SHA512"), "whether pam_unix reads the argument bigcrypt depends on its release: no package installs it"},
		{"the built-in method", unreleased, "", defs(""), "with no hash argument and no ENCRYPT_METHOD the method is the one built into pam_unix, which depends on its release: no package installs it"},
		{"a setting only some releases know", unreleased, "", defs("YESCRYPT"), "whether pam_unix knows ENCRYPT_METHOD YESCRYPT at /etc/login.defs:3 depends on its release: no package installs it"},
		{"blowfish on an unread release", unreleased, "blowfish", defs(""), "whether pam_unix can store by bcrypt (the argument blowfish) depends on its release: no package installs it"},
		{"blowfish before 1.4.0 on an unread build", unsalted, "blowfish", defs(""), "whether pam_unix can store by bcrypt (the argument blowfish) depends on how it was built: it could not be opened"},
		{"a drop-in file that disagrees, read through libeconf", alma, "", overridden, disagree},
		{"a drop-in file that disagrees, libpam not read", unlinked(debian), "", overridden, disagree},
		{"login.defs not read", debian, "", encryptMethods{unread: "/etc/login.defs could not be read: permission denied"}, "/etc/login.defs could not be read: permission denied"},
		{"a drop-in file not read, read through libeconf", alma, "", encryptMethods{plain: main, econf: main, unreadOthers: denied}, denied},
		{
			// A key in lower case is a setting to one build and none to the other.
			"the two readings disagree, libpam not read", unlinked(debian), "", encryptMethods{plain: main},
			"pam_unix stores by SHA512 (ENCRYPT_METHOD SHA512 at /etc/login.defs:3) or by DES (no hash argument and no ENCRYPT_METHOD, so the method built into Linux-PAM 1.5.2-6+deb12u3), and which of them this build reads is not established",
		},
	} {
		if got := tc.build.chosen(strings.Fields(tc.args), tc.methods); got.undecided != tc.want || got.method != "" {
			t.Errorf("%s: %+v\nwant undecided %q", tc.name, got, tc.want)
		}
	}

	// What a build does not read decides nothing for it, files that would have
	// it store by methods of the same standing leave the first, and an
	// argument is decided without any file.
	for _, tc := range []struct {
		name    string
		build   pamUnixBuild
		args    string
		methods encryptMethods
		want    string
	}{
		{"a drop-in file without libeconf", debian, "", overridden, hashSHA512},
		{"a drop-in file not read without libeconf", debian, "", encryptMethods{plain: main, econf: main, unreadOthers: denied}, hashSHA512},
		{"a key only a build without libeconf reads", debian, "", encryptMethods{plain: &dropIn}, hashMD5},
		{"the same key read through libeconf", alma, "", encryptMethods{plain: &dropIn}, hashDES},
		{"the two readings both weak, libpam not read", unlinked(debian), "", encryptMethods{plain: &dropIn}, hashMD5},
		{"the two readings both strong, libpam not read", unlinked(built("1.7.4", true)), "", encryptMethods{plain: main}, hashSHA512},
		{"files of the same standing", throughEconf(built("1.7.4", true)), "", encryptMethods{plain: main, econf: main, others: []setting{{value: "YESCRYPT", file: "etc/login.defs.d/site.defs", line: 2}}}, hashSHA512},
		{"a drop-in file over the built-in method, both weak", alma, "", encryptMethods{others: []setting{dropIn}}, hashDES},
		{"an argument with login.defs not read", debian, "sha512", encryptMethods{unread: "unread"}, hashSHA512},
		{"an argument with files that disagree", alma, "yescrypt", overridden, "yescrypt"},
		{"login.defs alone, read through libeconf", alma, "", stated, hashSHA512},
	} {
		if got := tc.build.chosen(strings.Fields(tc.args), tc.methods); got.undecided != "" || got.method != tc.want {
			t.Errorf("%s: %+v, want %s", tc.name, got, tc.want)
		}
	}

	// With /etc/login.defs absent, openSUSE Tumbleweed read the vendor file of
	// /usr/etc and AlmaLinux 9 that of /usr/share.
	vendor := encryptMethods{others: []setting{{value: "MD5", file: "usr/etc/login.defs", line: 1}}}
	absent := throughEconf(built("1.7.4+git1-1.1", true)).chosen(nil, vendor)
	if !strings.Contains(absent.undecided, "by SHA512 (no hash argument and no ENCRYPT_METHOD, so the method built into Linux-PAM 1.7.4+git1-1.1) or by MD5 (ENCRYPT_METHOD MD5 at /usr/etc/login.defs:1)") {
		t.Errorf("a vendor file alone: %+v", absent)
	}
}

// What decided a method is stated with it.
func TestHashMethodSource(t *testing.T) {
	for _, tc := range []struct {
		build   pamUnixBuild
		args    string
		methods encryptMethods
		want    string
	}{
		{built("1.5.2", true), "obscure md5", defs("SHA512"), "the argument md5"},
		{built("1.5.2", true), "", defs("MD5"), "ENCRYPT_METHOD MD5 at /etc/login.defs:3"},
		{built("1.5.2-6", true), "", defs(""), "no hash argument and no ENCRYPT_METHOD, so the method built into Linux-PAM 1.5.2-6"},
		{built("1.5.2-6", true), "", defs("DES"), "ENCRYPT_METHOD DES at /etc/login.defs:3, which names no method this pam_unix knows, so the method built into Linux-PAM 1.5.2-6"},
		{built("1.3.0-15", false), "blowfish", defs(""), "the argument blowfish, which Linux-PAM 1.3.0-15 built without crypt_gensalt cannot store by, and stores MD5 in its place"},
	} {
		if got := tc.build.chosen(strings.Fields(tc.args), tc.methods); got.source != tc.want {
			t.Errorf("%q with %+v: source %q, want %q", tc.args, tc.methods.plain, got.source, tc.want)
		}
	}
}

// login.defs is searched as each build stored a password under it: a build
// without libeconf on Debian 12, and one with it on AlmaLinux 9, Fedora 41,
// and openSUSE Tumbleweed. A line of zero is no setting.
func TestLoginDefsKey(t *testing.T) {
	// found is a setting by its value and the line of the data it is on,
	// counted from one as a file's lines are; none is no setting.
	type found struct {
		value string
		line  int
	}
	md5, none := found{value: "MD5", line: 1}, found{}
	for _, tc := range []struct {
		data         string
		plain, econf found
	}{
		{"ENCRYPT_METHOD MD5\n", md5, md5},
		{"ENCRYPT_METHOD=MD5\n", md5, none},
		{"ENCRYPT_METHOD = MD5\n", md5, found{value: "= MD5", line: 1}},
		{"ENCRYPT_METHOD\tMD5\n", md5, md5},
		{"  ENCRYPT_METHOD MD5\n", md5, md5},
		{"ENCRYPT_METHOD MD5 # note\n", md5, md5},
		{"ENCRYPT_METHOD MD5#note\n", md5, md5},
		{"encrypt_method MD5\n", md5, none},
		{"Encrypt_Method MD5\n", md5, none},
		{"ENCRYPT_METHOD md5\n", found{value: "md5", line: 1}, found{value: "md5", line: 1}},
		{"ENCRYPT_METHOD \"MD5\"\n", found{value: `"MD5"`, line: 1}, md5},
		{"ENCRYPT_METHOD MD5\nENCRYPT_METHOD SHA256\n", md5, md5},
		{"ENCRYPT_METHOD SHA256\nENCRYPT_METHOD MD5\n", found{value: "SHA256", line: 1}, found{value: "SHA256", line: 1}},
		{"encrypt_method SHA256\nENCRYPT_METHOD MD5\n", found{value: "SHA256", line: 1}, found{value: "MD5", line: 2}},
		{"[section]\nENCRYPT_METHOD MD5\n", found{value: "MD5", line: 2}, none},
		{"# ENCRYPT_METHOD MD5\n\nUMASK 022\nENCRYPT_METHOD YESCRYPT\nENCRYPT_METHOD MD5\n", found{value: "YESCRYPT", line: 4}, found{value: "YESCRYPT", line: 4}},
		{"  ENCRYPT_METHOD\tsha512  \r\n", found{value: "sha512", line: 1}, found{value: "sha512", line: 1}},
		{"ENCRYPT_METHOD_NEW SHA512\n#ENCRYPT_METHOD MD5\n", none, none},
		{"", none, none},
	} {
		for econf, want := range map[bool]found{false: tc.plain, true: tc.econf} {
			got := loginDefsKey([]byte(tc.data), loginDefs, encryptMethodKey, econf)
			switch {
			case want == none && got != nil:
				t.Errorf("%q through libeconf %v: %+v, want no setting", tc.data, econf, got)
			case want != none && (got == nil || *got != setting{value: want.value, file: loginDefs, line: want.line}):
				t.Errorf("%q through libeconf %v: %+v, want %q on line %d", tc.data, econf, got, want.value, want.line)
			}
		}
	}
}

// The settings of the two readings stand for what each build stored by: an
// equals sign after the key leaves a build with libeconf its built-in
// method, and a quoted value a build without it.
func TestLoginDefsReadingsNamed(t *testing.T) {
	plain, econf := built("1.5.2-6+deb12u3", true), throughEconf(built("1.5.1-29.el9", true))
	for _, tc := range []struct {
		data  string
		build pamUnixBuild
		want  string
	}{
		{"ENCRYPT_METHOD = MD5\n", plain, hashMD5},
		{"ENCRYPT_METHOD = SHA512\n", econf, hashDES},
		{"ENCRYPT_METHOD=SHA512\n", econf, hashDES},
		{"ENCRYPT_METHOD \"SHA512\"\n", plain, hashDES},
		{"ENCRYPT_METHOD \"SHA512\"\n", econf, hashSHA512},
		{"encrypt_method SHA512\n", plain, hashSHA512},
		{"encrypt_method SHA512\n", econf, hashDES},
		{"[section]\nENCRYPT_METHOD SHA512\n", econf, hashDES},
	} {
		methods := readEncryptMethods(fstest.MapFS{loginDefs: {Data: []byte(tc.data)}})
		if got := tc.build.chosen(nil, methods); got.undecided != "" || got.method != tc.want {
			t.Errorf("%q through libeconf %v: %+v, want %s", tc.data, tc.build.econf, got, tc.want)
		}
	}
}

// ENCRYPT_METHOD is read from /etc/login.defs each way, from each drop-in
// file that states it, and from the vendor files only with /etc/login.defs
// absent; a file that cannot be read is named.
func TestReadEncryptMethods(t *testing.T) {
	files := func(without ...string) fstest.MapFS {
		fsys := fstest.MapFS{
			"etc/login.defs":              {Data: []byte("UMASK 022\nencrypt_method SHA512\nENCRYPT_METHOD SHA256\n")},
			"usr/etc/login.defs":          {Data: []byte("ENCRYPT_METHOD YESCRYPT\n")},
			"usr/share/login.defs":        {Data: []byte("ENCRYPT_METHOD=MD5\n")},
			"etc/login.defs.d/a.defs":     {Data: []byte("UMASK 077\n")},
			"etc/login.defs.d/b.defs":     {Data: []byte("ENCRYPT_METHOD MD5\n")},
			"etc/login.defs.d/c.conf":     {Data: []byte("ENCRYPT_METHOD MD5\n")},
			"etc/login.defs.d/sub/x.txt":  {Data: []byte("ENCRYPT_METHOD MD5\n")},
			"usr/etc/login.defs.d/z.defs": {Data: []byte("ENCRYPT_METHOD \"BLOWFISH\"\n")},
		}
		for _, file := range without {
			delete(fsys, file)
		}
		return fsys
	}
	// Each line is the one the key is on in its file above: the lower-case
	// key of /etc/login.defs on its second line, and the upper-case on its third.
	dropIns := []setting{{value: "MD5", file: "etc/login.defs.d/b.defs", line: 1}, {value: "BLOWFISH", file: "usr/etc/login.defs.d/z.defs", line: 1}}
	plain, econf := setting{value: "SHA512", file: "etc/login.defs", line: 2}, setting{value: "SHA256", file: "etc/login.defs", line: 3}

	got := readEncryptMethods(files())
	if got.plain == nil || *got.plain != plain || got.econf == nil || *got.econf != econf || !slices.Equal(got.others, dropIns) || got.unread != "" || got.unreadOthers != "" {
		t.Errorf("settings %+v %+v %+v, unread %q %q", got.plain, got.econf, got.others, got.unread, got.unreadOthers)
	}

	got = readEncryptMethods(files("etc/login.defs"))
	if want := append(slices.Clone(dropIns), setting{value: "YESCRYPT", file: "usr/etc/login.defs", line: 1}); got.plain != nil || got.econf != nil || !slices.Equal(got.others, want) || got.unread != "" || got.unreadOthers != "" {
		t.Errorf("no /etc/login.defs: %+v %+v %+v, unread %q %q", got.plain, got.econf, got.others, got.unread, got.unreadOthers)
	}

	if got := readEncryptMethods(fstest.MapFS{}); got.plain != nil || got.econf != nil || len(got.others) != 0 || got.unread != "" || got.unreadOthers != "" {
		t.Errorf("no file: %+v", got)
	}

	// A file that exists and cannot be read is not an absent one, so the
	// vendor files stay unread beside it.
	got = readEncryptMethods(deniedFS{files(), []string{"etc/login.defs"}})
	if got.plain != nil || got.econf != nil || !slices.Equal(got.others, dropIns) || got.unread != "/etc/login.defs could not be read: permission denied" || got.unreadOthers != "" {
		t.Errorf("login.defs not read: %+v %+v, unread %q %q", got.plain, got.others, got.unread, got.unreadOthers)
	}

	got = readEncryptMethods(deniedFS{files(), []string{"etc/login.defs.d/b.defs"}})
	if got.plain == nil || !slices.Equal(got.others, dropIns[1:]) || got.unread != "" || got.unreadOthers != "/etc/login.defs.d/b.defs could not be read: permission denied" {
		t.Errorf("a drop-in file not read: %+v %+v, unread %q %q", got.plain, got.others, got.unread, got.unreadOthers)
	}

	// A directory of drop-ins that cannot be listed may hold one.
	got = readEncryptMethods(deniedFS{files(), []string{"etc/login.defs.d"}})
	if !slices.Equal(got.others, dropIns[1:]) || got.unreadOthers != "/etc/login.defs.d could not be listed: permission denied" {
		t.Errorf("a drop-in directory not listed: %+v, unread %q", got.others, got.unreadOthers)
	}
}

// A module that names libeconf reads login.defs through it, and one that
// names no libpam leaves how it is read untold.
func TestReadsThroughEconf(t *testing.T) {
	if econf, why := readsThroughEconf("/usr/lib64/security/pam_unix.so", []string{"libpam.so.0", "libeconf.so.0", "libc.so.6"}); !econf || why != "" {
		t.Errorf("a module that names libeconf: %v %q", econf, why)
	}
	if econf, why := readsThroughEconf("/usr/lib64/security/pam_unix.so", []string{"libc.so.6"}); econf || why != "/usr/lib64/security/pam_unix.so names no libpam.so" {
		t.Errorf("a module that names no libpam: %v %q", econf, why)
	}
	if econf, why := readsThroughEconf("/nowhere/security/pam_unix.so", []string{"libpam.so.0"}); econf || !strings.HasPrefix(why, "what /nowhere/libpam.so.0 takes from other libraries could not be read: ") {
		t.Errorf("a libpam that is not there: %v %q", econf, why)
	}
}

// A package's version is a release of Linux-PAM past an epoch, and one that
// is not says so.
func TestPackageRelease(t *testing.T) {
	for version, want := range map[string]programRelease{
		"1.5.2-6+deb12u3":   {major: 1, minor: 5, patch: 2, text: "1.5.2-6+deb12u3"},
		"1:1.7.3-1":         {major: 1, minor: 7, patch: 3, text: "1.7.3-1"},
		"1.3.1-40.el8_10":   {major: 1, minor: 3, patch: 1, text: "1.3.1-40.el8_10"},
		"1.6.0-r0":          {major: 1, minor: 6, text: "1.6.0-r0"},
		"1.1.8-3.6ubuntu2":  {major: 1, minor: 1, patch: 8, text: "1.1.8-3.6ubuntu2"},
		"1.7.4+git1-1.1":    {major: 1, minor: 7, patch: 4, text: "1.7.4+git1-1.1"},
		"1.3.0-150000.6.86": {major: 1, minor: 3, text: "1.3.0-150000.6.86"},
	} {
		if got, why := packageRelease(version, "pam"); why != "" || got != want {
			t.Errorf("%s: %+v %q, want %+v", version, got, why, want)
		}
	}
	if _, why := packageRelease("", "libpam-modules"); why != `the version "" of the package libpam-modules is not a release of Linux-PAM` {
		t.Errorf("no version: %q", why)
	}
}

// A password rule that stores by a weak method is a finding with the method
// and what decided it. With none, a method that could not be told, or a file
// that could not be opened, leaves the rule an error; a host with no policy
// has no rule to judge.
func TestApplyHashMethod(t *testing.T) {
	apply := func(policies map[string]string, build pamUnixBuild, methods encryptMethods) hostAccounts {
		var host hostAccounts
		host.applyHashMethod(readPAMUnix(newLinuxPAM(linuxHost(policies), debianPAM), pamUnixNullok), build, methods)
		return host
	}
	rule := []registry.FindingKey{platformRules.weakHash}
	modern := built("1.5.2-6+deb12u3", true)

	// Debian 12 as shipped stores by yescrypt, and the rule of vlock, which
	// names no method, by what login.defs names.
	if host := apply(nil, modern, defs("SHA512")); len(host.hostwide) != 0 || len(host.unjudged) != 0 {
		t.Errorf("shipped: %+v %+v", host.hostwide, host.unjudged)
	}

	host := apply(nil, modern, defs("MD5"))
	want := []observation{{rule: platformRules.weakHash, evidence: finding.Evidence{Kind: finding.KindPAMRule, Subject: "password pam_unix.so", Facts: []finding.Fact{
		{Name: finding.FactLine, Value: "/etc/pam.d/vlock:2"},
		{Name: finding.FactValue, Value: hashMD5},
		{Name: finding.FactSource, Value: "ENCRYPT_METHOD MD5 at /etc/login.defs:3"},
		{Name: finding.FactServices, Value: "vlock"},
	}}}}
	if len(host.hostwide) != 1 || host.hostwide[0].rule != want[0].rule || len(host.unjudged) != 0 {
		t.Fatalf("a weak setting: %+v %+v", host.hostwide, host.unjudged)
	}
	for i, fact := range want[0].evidence.Facts {
		if got := host.hostwide[0].evidence; got.Subject != want[0].evidence.Subject || got.Facts[i] != fact {
			t.Errorf("a weak setting: fact %d of %+v, want %+v", i, got, fact)
		}
	}

	// The shipped rule's yescrypt depends on the release; the weak rule is
	// reported all the same, and without it the unread release is why.
	host = apply(map[string]string{"etc/pam.d/vlock": "password required pam_unix.so md5\n"}, unreleased, defs("SHA512"))
	if len(host.hostwide) != 1 || len(host.unjudged) != 0 {
		t.Errorf("a weak rule beside one not told: %+v %+v", host.hostwide, host.unjudged)
	}
	host = apply(map[string]string{"etc/pam.d/vlock": absent}, unreleased, defs("SHA512"))
	reason := "/etc/pam.d/common-password:1: whether pam_unix reads the argument yescrypt depends on its release: no package installs it"
	if len(host.hostwide) != 0 || len(host.unjudged) != 1 || host.unjudged[0].result != finding.ResultError || host.unjudged[0].reason != reason {
		t.Errorf("a rule not told: %+v %+v", host.hostwide, host.unjudged)
	}

	var bare hostAccounts
	bare.applyHashMethod(readPAMUnix(newLinuxPAM(fstest.MapFS{}, debianPAM), pamUnixNullok), modern, defs(""))
	if want := []unjudged{{rules: rule, result: finding.ResultNotApplicable, reason: noPAMPolicy}}; len(bare.hostwide) != 0 || len(bare.unjudged) != 1 || bare.unjudged[0].result != want[0].result || bare.unjudged[0].reason != want[0].reason {
		t.Errorf("no policy: %+v %+v", bare.hostwide, bare.unjudged)
	}

	var denied hostAccounts
	denied.applyHashMethod(readPAMUnix(newLinuxPAM(deniedFS{linuxHost(nil), []string{"etc/pam.d/su"}}, debianPAM), pamUnixNullok), modern, defs("SHA512"))
	if len(denied.hostwide) != 0 || len(denied.unjudged) != 1 || denied.unjudged[0].result != finding.ResultError {
		t.Errorf("a file not opened: %+v %+v", denied.hostwide, denied.unjudged)
	}
}

// Linux-PAM takes an argument for nullok where it begins with the word, as
// nullok_secure and nullokx did on every release from 1.3.0 tried, and
// nullresetok is another word.
func TestLinuxNullok(t *testing.T) {
	for arg, want := range map[string]bool{"nullok": true, "nullok_secure": true, "nullokx": true, "nullresetok": false, "nonull": false, "Nullok": false, "": false} {
		if got := pamUnixNullok(arg); got != want {
			t.Errorf("%q: %v, want %v", arg, got, want)
		}
	}
}

// On this host the installed module is found, its release is the one its
// package states, and what it and its libpam take from other libraries is
// read.
func TestInstalledPAMUnixOnThisHost(t *testing.T) {
	build := installedPAMUnix(t.Context(), linuxPAMModules)
	if build.module == "" {
		t.Skip("no pam_unix.so on this host: " + build.unknown)
	}
	// Linux-PAM has had no release 0.x since 0.99, so a major number of zero
	// is a release that was not read.
	if build.unknown != "" || build.release.major == 0 {
		t.Errorf("release of %s: %+v, unknown %q", build.module, build.release, build.unknown)
	}
	if build.unsalted != "" || build.unlinked != "" {
		t.Errorf("build of %s not read: %q %q", build.module, build.unsalted, build.unlinked)
	}
}

// A drop-in file reached under two names is read once. One that is a link to
// no file fails libeconf's whole reading, as passwd stored by the built-in
// method on AlmaLinux 9 and openSUSE Tumbleweed: a build with libeconf then
// takes its method from no file, one without it reads /etc/login.defs as
// before, and one whose reading was not seen is told only where both agree.
func TestEncryptMethodThroughLinks(t *testing.T) {
	fsys := fstest.MapFS{
		loginDefs:                 text("ENCRYPT_METHOD SHA512\n"),
		"etc/login.defs.d/a.defs": text("ENCRYPT_METHOD MD5\n"),
		"etc/login.defs.d/b.defs": linkTo("a.defs"),
	}
	whole := readEncryptMethods(fsys)
	if want := []setting{{value: "MD5", file: "etc/login.defs.d/a.defs", line: 1}}; !slices.Equal(whole.others, want) || whole.broken != "" {
		t.Errorf("a drop-in under two names: %+v, broken %q", whole.others, whole.broken)
	}

	fsys["etc/login.defs.d/c.defs"] = linkTo("absent")
	fsys["etc/login.defs.d/d.defs"] = linkTo("d.defs")
	methods := readEncryptMethods(fsys)
	const broken = "/etc/login.defs.d/c.defs is a link that leads nowhere; /etc/login.defs.d/d.defs is a link that leads back to itself"
	if methods.broken != broken || methods.unreadOthers != "" {
		t.Fatalf("broken %q, unread %q; want %q and none", methods.broken, methods.unreadOthers, broken)
	}

	alma, tumbleweed := built("1.5.1-29.el9", true), built("1.7.4+git1-1.1", true)
	for _, tc := range []struct {
		name  string
		build pamUnixBuild
		want  string
	}{
		{"libeconf before SHA512 was built in", throughEconf(alma), hashDES},
		{"libeconf with SHA512 built in", throughEconf(tumbleweed), hashSHA512},
		{"no libeconf", alma, hashSHA512},
	} {
		if got := tc.build.chosen(nil, methods); got.undecided != "" || got.method != tc.want {
			t.Errorf("%s: %+v, want %s", tc.name, got, tc.want)
		}
	}
	if got := throughEconf(alma).chosen(nil, methods); !strings.Contains(got.source, broken) {
		t.Errorf("the source %q does not name the links", got.source)
	}
	if got := unlinked(alma).chosen(nil, methods); got.undecided == "" {
		t.Errorf("a build whose reading was not seen, where the two disagree: %+v", got)
	}
	if got := unlinked(tumbleweed).chosen(nil, methods); got.undecided != "" || got.method != hashSHA512 {
		t.Errorf("a build whose reading was not seen, where the two agree: %+v", got)
	}

	// The links are warned of where libeconf may read them, whether the rule
	// passes or not, and not where it does not.
	warning := broken + ", on which libeconf fails, so that pam_unix reads no file's ENCRYPT_METHOD"
	for _, tc := range []struct {
		name   string
		build  pamUnixBuild
		weak   int
		warned []string
	}{
		{"a weak built-in method", throughEconf(alma), 1, []string{warning}},
		{"a built-in method that passes", throughEconf(tumbleweed), 0, []string{warning}},
		{"no libeconf", alma, 0, nil},
	} {
		var host hostAccounts
		host.applyHashMethod(readPAMUnix(newLinuxPAM(linuxHost(nil), debianPAM), pamUnixNullok), tc.build, methods)
		if len(host.hostwide) != tc.weak || len(host.unjudged) != 0 || !slices.Equal(host.warnings, tc.warned) {
			t.Errorf("%s: %d findings, unjudged %+v, warnings %q", tc.name, len(host.hostwide), host.unjudged, host.warnings)
		}
	}
}

// pamPathsOf is what the rule on who controls PAM's files concludes of a
// host with the files of fsys.
func pamPathsOf(t *testing.T, fsys fs.ReadLinkFS) finding.Condition {
	t.Helper()
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	r := &report{osCtx: linux, index: make(map[registry.FindingKey]int)}
	judgePAMPaths(r, newLinuxPAM(fsys, pamLayoutFor(nil)), testControl(), onRoot())
	at, concluded := r.index[rulePAMPaths]
	if !concluded {
		t.Fatalf("%s was not concluded: %+v", rulePAMPaths, r.result.Conditions)
	}
	return r.result.Conditions[at]
}

// A module on a network mount is named with it, and a host with no policy has
// nothing the rule applies to.
func TestPAMPathOnNetwork(t *testing.T) {
	policy := &fstest.MapFile{Data: []byte("auth required /net/pam_own.so\n"), Mode: 0o644, Sys: byRoot}
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	for name, tc := range map[string]struct {
		fsys fstest.MapFS
		want finding.Result
		at   []string
	}{
		"a module on one": {fsys: fstest.MapFS{"etc/pam.d/su": policy, "net/pam_own.so": rootFile()}, want: finding.ResultFail, at: []string{"/net"}},
		"no policy":       {fsys: fstest.MapFS{"etc/passwd": rootFile()}, want: finding.ResultNotApplicable},
	} {
		r := newReport(checkIdentity{osCtx: linux})
		judgePAMPaths(r, newLinuxPAM(rootOwned(tc.fsys), pamLayoutFor(nil)), testControl(), onRoot(share("/net")))
		if got := conditions(r)[rulePAMNetwork]; got.Result != tc.want || !slices.Equal(subjects(got), tc.at) {
			t.Errorf("%s: %s (%s) at %q, want %s at %q", name, got.Result, got.Reason, subjects(got), tc.want, tc.at)
		}
	}
}

// The rule passes on a host as installed, fails with the component an
// account controls, is in error where a policy could not be opened or a
// module's file could not be told, and does not apply to a host with no
// policy.
func TestPAMPathControlled(t *testing.T) {
	policy := func(rules string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(rules), Mode: 0o644, Sys: byRoot}
	}
	installed := func(extra fstest.MapFS) fstest.MapFS {
		fsys := fstest.MapFS{"etc/pam.d/su": policy("auth required pam_unix.so\n"), "usr/lib/security/pam_unix.so": rootFile()}
		maps.Copy(fsys, extra)
		return rootOwned(fsys)
	}
	for name, tc := range map[string]struct {
		fsys    fs.ReadLinkFS
		want    finding.Result
		subject string
		reason  string
	}{
		"as installed": {fsys: installed(nil), want: finding.ResultPass},
		"a module in an account's directory": {
			fsys: installed(fstest.MapFS{
				"etc/pam.d/login":       policy("auth required /home/alice/pam_own.so\n"),
				"home/alice":            {Mode: fs.ModeDir | 0o755, Sys: byAlice},
				"home/alice/pam_own.so": rootFile(),
			}),
			want: finding.ResultFail, subject: "/home/alice",
		},
		"a policy that is an account's link": {
			fsys: installed(fstest.MapFS{"etc/pam.d/login": ownedLink("su", byAlice)}),
			want: finding.ResultFail, subject: "/etc/pam.d/login",
		},
		"a policy that could not be opened": {
			fsys: deniedFS{installed(nil), []string{"etc/pam.d/su"}}, want: finding.ResultError,
		},
		"a policy that could not be examined": {
			fsys: refusing{MapFS: installed(nil), unseen: "etc/pam.d/su"}, want: finding.ResultError,
			reason: "/etc/pam.d/su could not be examined: permission denied",
		},
		"a module that could not be examined": {
			fsys: refusing{MapFS: installed(nil), unseen: "usr/lib/security/pam_unix.so"}, want: finding.ResultError,
			reason: "not walked to its end: /usr/lib/security/pam_unix.so (permission denied)",
		},
		"no policy, and a policy directory that could not be examined": {
			fsys: refusing{MapFS: rootOwned(fstest.MapFS{"etc/passwd": rootFile()}), unseen: "etc/pam.d"}, want: finding.ResultError,
			reason: "/etc/pam.d could not be listed: permission denied",
		},
		"a module path that holds $ISA": {
			fsys: installed(fstest.MapFS{"etc/pam.d/login": policy("auth required /lib/security/$ISA/pam_unix.so\n")}),
			want: finding.ResultError,
		},
		"no policy": {fsys: rootOwned(fstest.MapFS{"etc/passwd": rootFile()}), want: finding.ResultNotApplicable},
		"no policy in an account's directory": {
			fsys: rootOwned(fstest.MapFS{"etc/pam.d": {Mode: fs.ModeDir | 0o755, Sys: byAlice}}),
			want: finding.ResultFail, subject: "/etc/pam.d",
		},
	} {
		got := pamPathsOf(t, tc.fsys)
		if got.Result != tc.want || !strings.Contains(got.Reason, tc.reason) {
			t.Errorf("%s: %s (%s), want %s (%s)", name, got.Result, got.Reason, tc.want, tc.reason)
		}
		if tc.subject != "" && (len(got.Evidence) != 1 || got.Evidence[0].Subject != tc.subject) {
			t.Errorf("%s: evidence %+v, want %s alone", name, got.Evidence, tc.subject)
		}
	}
}
