//go:build linux

// internal/security/checker/pamunix_linux.go

// The method Linux-PAM's pam_unix stores a new password by (support.c,
// _set_ctrl; passverify.c, create_password_hash). ENCRYPT_METHOD of login.defs
// is taken first, each hash argument of the rule then replaces what stands,
// and with neither the module's built-in method applies. Which arguments a
// module reads and what it has built in changed between releases, so the
// release is asked for only where the method depends on it. How login.defs is
// read depends on whether libpam was built with libeconf, which the library
// itself shows.

package checker

import (
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
	"github.com/papa0four/orkowatch/internal/softwarelist"
)

const (
	// encryptMethodKey is the login.defs setting pam_unix takes its method
	// from where a rule names none.
	encryptMethodKey = "ENCRYPT_METHOD"

	// loginDefs is the file every build reads.
	loginDefs = "etc/login.defs"

	// loginDefsSeparators end a key in login.defs as a build without libeconf
	// splits a line, and loginDefsBlanks as one with it does, which takes a
	// key with an equals sign after it for another key.
	loginDefsSeparators = " \t="
	loginDefsBlanks     = " \t"

	// econfLibrary begins the file name of libeconf, and libpamLibrary that
	// of libpam, which reads login.defs for the module.
	econfLibrary  = "libeconf.so"
	libpamLibrary = "libpam.so"

	// saltGenerator begins the names of libcrypt's functions that make the
	// salt of a method, which a module built without them cannot make for
	// bcrypt.
	saltGenerator = "crypt_gensalt"

	hashDES      = "DES"
	hashBigcrypt = "bigcrypt"
	hashMD5      = "MD5"
	hashBcrypt   = "bcrypt"
	hashSHA512   = "SHA512"
)

type (
	// pamUnixHash is one method pam_unix stores a password by: the word a
	// rule or login.defs names it with, and the releases that read the word.
	// from is the first that does and gone the first that no longer does;
	// nil is no bound.
	pamUnixHash struct {
		token      string
		method     string
		from, gone *programRelease
	}

	// pamUnixBuild is the installed module and what of it its method depends
	// on. unknown says why the release was not read and is empty where it was.
	// salts is whether the module was built with libcrypt's salt generator,
	// and unsalted why that was not read. econf is whether login.defs is read
	// through libeconf, and unlinked why that was not read.
	pamUnixBuild struct {
		module   string
		release  programRelease
		unknown  string
		salts    bool
		unsalted string
		econf    bool
		unlinked string
	}

	// hashChoice is the method a password rule stores by and what decided
	// it. undecided says why the method could not be told and is empty
	// where it was.
	hashChoice struct {
		method    string
		source    string
		undecided string
	}

	// encryptMethods is ENCRYPT_METHOD as a build may read it. plain is
	// loginDefs's setting as a build without libeconf reads the file, and
	// econf as one with it does; each is nil where the file or the key is
	// absent. others are the settings of the drop-in files, and with loginDefs
	// absent of the vendor files, which only a build with libeconf reads.
	// unread says why loginDefs could not be read, and unreadOthers which of
	// the others could not. broken names each drop-in file that is a link to
	// no file: libeconf fails the whole reading on one (check_conf_dir), and
	// pam_unix then takes its method from no file, as passwd stored by the
	// built-in method on AlmaLinux 9 and openSUSE Tumbleweed.
	encryptMethods struct {
		plain        *setting
		econf        *setting
		others       []setting
		unread       string
		unreadOthers string
		broken       string
	}
)

var (
	// The releases pam_unix changed in: 1.4.0 added yescrypt and stopped
	// storing MD5 for a method libcrypt could not produce, 1.7.3 removed
	// bigcrypt and made SHA512 the built-in method in place of DES, and
	// 1.7.4 added the word bcrypt for blowfish.
	linuxPAMYescrypt = programRelease{major: 1, minor: 4}
	linuxPAMSHA512   = programRelease{major: 1, minor: 7, patch: 3}
	linuxPAMBcrypt   = programRelease{major: 1, minor: 7, patch: 4}

	// pamUnixHashes are the methods in the order pam_unix tries their words.
	pamUnixHashes = []pamUnixHash{
		{token: "md5", method: hashMD5},
		{token: "bigcrypt", method: hashBigcrypt, gone: &linuxPAMSHA512},
		{token: "sha256", method: "SHA256"},
		{token: "sha512", method: hashSHA512},
		{token: "blowfish", method: hashBcrypt},
		{token: "gost_yescrypt", method: "gost-yescrypt", from: &linuxPAMYescrypt}, // #nosec G101 -- the word that names a hash method, not a credential
		{token: "yescrypt", method: "yescrypt", from: &linuxPAMYescrypt},
		{token: "bcrypt", method: hashBcrypt, from: &linuxPAMBcrypt},
	}

	// weakHashes are the methods crypt(5) says are not to be used for new
	// passwords.
	weakHashes = []string{hashDES, hashBigcrypt, hashMD5}

	// loginDefsDropIns are the files a build with libeconf was seen to read
	// beside loginDefs, those of /etc on AlmaLinux 9 and openSUSE Tumbleweed
	// and those of /usr/etc on Tumbleweed. loginDefsVendors are the files one
	// was seen to read with loginDefs absent and at no other time, that of
	// /usr/share on AlmaLinux 9 and that of /usr/etc on Tumbleweed. Fedora 41
	// read none of them.
	loginDefsDropIns = []string{"etc/login.defs.d/*.defs", "usr/etc/login.defs.d/*.defs"}
	loginDefsVendors = []string{"usr/etc/login.defs", "usr/share/login.defs"}

	// pamModuleDirs are the directories the Linux families install a PAM
	// module in.
	pamModuleDirs = []string{
		"/usr/lib/security", "/usr/lib64/security", "/usr/lib/*/security",
		"/lib/security", "/lib64/security", "/lib/*/security",
	}

	// linuxNullokShips is where each family was seen to ship nullok on an
	// auth rule of pam_unix: Debian 11 and 12 and Ubuntu 20.04 and 22.04,
	// AlmaLinux 8 and 9, Fedora 41, Arch, Alpine 3.20 with its linux-pam
	// package, and openSUSE Leap 15.6 and Tumbleweed, which ship none.
	linuxNullokShips = nullokShips{
		registry.DistroDebian: {"etc/pam.d/common-auth"},
		registry.DistroRHEL:   {"etc/pam.d/system-auth", "etc/pam.d/password-auth"},
		registry.DistroFedora: {"etc/pam.d/system-auth", "etc/pam.d/password-auth"},
		registry.DistroArch:   {"etc/pam.d/system-auth"},
		registry.DistroAlpine: {"etc/pam.d/base-auth"},
		registry.DistroSUSE:   {},
	}
)

// pamUnixNullok reports whether pam_unix reads arg as nullok. The module
// takes an argument for the first of its words the argument begins with
// (support.c, _set_ctrl), so nullok_secure is nullok to it.
func pamUnixNullok(arg string) bool {
	return strings.HasPrefix(arg, nullokOption)
}

// installedPAMUnix reads what of the installed pam_unix its method depends
// on: its release, from the package that installs the module, whether it was
// built with the salt generator, and whether the libpam beside it reads
// login.defs through libeconf.
func installedPAMUnix(ctx context.Context) pamUnixBuild {
	modules := installedLibraries(ctx, pamModuleDirs, []string{pamUnixModule})
	if len(modules) == 0 {
		missing := pamUnixModule + " was not found in " + strings.Join(pamModuleDirs, ", ")
		return pamUnixBuild{unknown: missing, unsalted: missing, unlinked: missing}
	}
	build := pamUnixBuild{module: modules[0]}
	build.release, build.unknown = moduleRelease(ctx, build.module)

	libraries, symbols, err := linked(build.module)
	if err != nil {
		unread := fmt.Sprintf("what %s takes from other libraries could not be read: %v", build.module, fspath.Cause(err))
		build.unsalted, build.unlinked = unread, unread
		return build
	}
	build.salts = slices.ContainsFunc(symbols, func(name string) bool { return strings.HasPrefix(name, saltGenerator) })
	build.econf, build.unlinked = readsThroughEconf(build.module, libraries)
	return build
}

// readsThroughEconf reports whether login.defs is read through libeconf: by
// the module, which names libraries, or by the libpam it names, which is
// installed in the directory above the module's. It says why where that
// libpam could not be read.
func readsThroughEconf(module string, libraries []string) (bool, string) {
	named := func(libraries []string, prefix string) int {
		return slices.IndexFunc(libraries, func(name string) bool { return strings.HasPrefix(name, prefix) })
	}
	if named(libraries, econfLibrary) >= 0 {
		return true, ""
	}
	at := named(libraries, libpamLibrary)
	if at < 0 {
		return false, module + " names no " + libpamLibrary
	}
	libpam := filepath.Join(filepath.Dir(filepath.Dir(module)), libraries[at])
	needed, _, err := linked(libpam)
	if err != nil {
		return false, fmt.Sprintf("what %s takes from other libraries could not be read: %v", libpam, fspath.Cause(err))
	}
	return named(needed, econfLibrary) >= 0, ""
}

// moduleRelease is the release of the package that installs module, or why
// it was not read.
func moduleRelease(ctx context.Context, module string) (programRelease, string) {
	owners, err := softwarelist.Owners(ctx, module)
	if err != nil {
		return programRelease{}, fmt.Sprintf("the package that installs %s could not be asked for: %v", module, err)
	}
	packages := owners[module].Packages
	if len(packages) == 0 {
		return programRelease{}, "no package installs " + module
	}
	return packageRelease(packages[0].Version, packages[0].Name)
}

// packageRelease reads the release a package's version begins with, past an
// epoch, or says why it is none.
func packageRelease(version, name string) (programRelease, string) {
	upstream := version
	if epoch, rest, found := strings.Cut(version, ":"); found && strings.Trim(epoch, "0123456789") == "" {
		upstream = rest
	}
	release, ok := parseRelease(upstream)
	if !ok {
		return programRelease{}, fmt.Sprintf("the version %q of the package %s is not a release of Linux-PAM", version, name)
	}
	return release, ""
}

// linked is what the shared object at file takes from others: the libraries
// it names, and the functions it imports.
func linked(file string) (libraries, symbols []string, err error) {
	object, err := elf.Open(file)
	if err != nil {
		return nil, nil, err
	}
	defer func() { err = errors.Join(err, object.Close()) }()

	libraries, err = object.ImportedLibraries()
	if err != nil {
		return nil, nil, err
	}
	imported, err := object.ImportedSymbols()
	if err != nil {
		return nil, nil, err
	}
	for _, symbol := range imported {
		symbols = append(symbols, symbol.Name)
	}
	return libraries, symbols, nil
}

// readEncryptMethods reads ENCRYPT_METHOD from each file a build of pam_unix
// may take it from, each way a build reads it. A file is read once however
// many names lead to it, and its setting is at the file that holds it.
func readEncryptMethods(fsys fs.ReadLinkFS) encryptMethods {
	var methods encryptMethods
	files := fspath.In(fsys)
	read := func(name string) (string, []byte, error) {
		found, err := files.Find(name)
		if err != nil {
			return "", nil, err
		}
		data, err := files.Read(found)
		return found.File, data, err
	}
	absent := func(err error) bool { return errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fspath.ErrNowhere) }
	unreadable := func(name string, err error) string {
		return fmt.Sprintf("/%s could not be read: %v", name, fspath.Cause(err))
	}

	var unread, unreadOthers, broken []string
	file, data, mainErr := read(loginDefs)
	if mainErr != nil && !absent(mainErr) {
		unread = append(unread, unreadable(loginDefs, mainErr))
	}
	methods.plain = loginDefsKey(data, file, encryptMethodKey, false)
	methods.econf = loginDefsKey(data, file, encryptMethodKey, true)

	var dropIns []string
	for _, pattern := range loginDefsDropIns {
		matches, err := fspath.Matching(fsys, pattern)
		if err != nil {
			unreadOthers = append(unreadOthers, fmt.Sprintf("/%s could not be listed: %v", path.Dir(pattern), fspath.Cause(err)))
		}
		dropIns = append(dropIns, matches...)
	}
	others := dropIns
	if absent(mainErr) {
		others = slices.Concat(dropIns, loginDefsVendors)
	}
	taken := map[string]bool{}
	for i, name := range others {
		file, other, err := read(name)
		switch {
		case i < len(dropIns) && (errors.Is(err, fspath.ErrNowhere) || errors.Is(err, fspath.ErrLoop)):
			broken = append(broken, fmt.Sprintf("/%s is %v", name, fspath.Cause(err)))
			continue
		case err != nil && !absent(err):
			unreadOthers = append(unreadOthers, unreadable(name, err))
			continue
		case err != nil || taken[file]:
			continue
		}
		taken[file] = true
		if found := loginDefsKey(other, file, encryptMethodKey, true); found != nil {
			methods.others = append(methods.others, *found)
		}
	}
	methods.unread, methods.unreadOthers = strings.Join(unread, "; "), strings.Join(unreadOthers, "; ")
	methods.broken = strings.Join(broken, "; ")
	return methods
}

// loginDefsKey returns the first setting of key in the content of a
// login.defs, as libpam searches it. A comment begins at any hash sign and
// the value is the rest of the line. Without libeconf
// (pam_modutil_search_key) a key ends at a blank or an equals sign and is
// matched whatever its case. With it a key ends at a blank and is matched as
// written, a value within double quotes is taken without them, and a key
// under a group header is not found. Both are as passwd stored a password
// under each on Debian 12, AlmaLinux 9, Fedora 41 and openSUSE Tumbleweed.
func loginDefsKey(data []byte, file, key string, econf bool) *setting {
	separators, same := loginDefsSeparators, strings.EqualFold
	if econf {
		separators, same = loginDefsBlanks, func(a, b string) bool { return a == b }
	}
	number := 0
	for line := range strings.SplitSeq(string(data), "\n") {
		number++
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimLeft(line, " \t\r\v\f")
		if econf && strings.HasPrefix(line, "[") {
			return nil
		}
		end := strings.IndexAny(line, separators)
		name, value := line, ""
		if end >= 0 {
			name, value = line[:end], strings.Trim(line[end:], separators+"\r\v\f")
		}
		if name == "" || !same(name, key) {
			continue
		}
		if unquoted, quoted := strings.CutPrefix(value, `"`); econf && quoted {
			value = strings.TrimSuffix(unquoted, `"`)
		}
		return &setting{value: value, file: file, line: number}
	}
	return nil
}

// reads reports whether the build's release reads the word of hash, and
// whether that could be told: a word every release reads needs no release.
func (b pamUnixBuild) reads(hash pamUnixHash) (reads, known bool) {
	switch {
	case hash.from == nil && hash.gone == nil:
		return true, true
	case b.unknown != "":
		return false, false
	}
	return (hash.from == nil || b.release.notBefore(*hash.from)) && (hash.gone == nil || !b.release.notBefore(*hash.gone)), true
}

// chosen is the method a password rule with args stores by.
func (b pamUnixBuild) chosen(args []string, methods encryptMethods) hashChoice {
	for _, arg := range slices.Backward(args) {
		at := slices.IndexFunc(pamUnixHashes, func(hash pamUnixHash) bool { return strings.HasPrefix(arg, hash.token) })
		if at < 0 {
			continue
		}
		switch reads, known := b.reads(pamUnixHashes[at]); {
		case !known:
			return hashChoice{undecided: fmt.Sprintf("whether pam_unix reads the argument %s depends on its release: %s", arg, b.unknown)}
		case reads:
			return b.stored(pamUnixHashes[at], "the argument "+arg)
		}
	}
	return b.configured(methods)
}

// configured is the method a rule with no hash argument stores by: the one
// login.defs names, or the built-in one. A build without libeconf reads
// loginDefs alone. One with it reads other files too, and which of them
// differs between builds: where they would have it store by a weak method
// and by one that is not, the method is not told. With a drop-in file broken
// a build with libeconf reads no file and stores by its built-in method, and
// one whose reading was not seen may.
func (b pamUnixBuild) configured(methods encryptMethods) hashChoice {
	fails := methods.broken != "" && b.mayReadThroughEconf()
	unconfigured := func() hashChoice {
		return b.builtIn(fmt.Sprintf("no hash argument, and %s, on which libeconf fails, so that no file's %s is read", methods.broken, encryptMethodKey))
	}
	if fails && b.econf {
		return unconfigured()
	}
	mains, others, unread := b.readings(methods)
	if unread != "" {
		return hashChoice{undecided: unread}
	}
	var choices []hashChoice
	for _, main := range mains {
		choices = append(choices, b.named(main))
	}
	for _, other := range others {
		choices = append(choices, b.named(&other))
	}
	if fails {
		choices = append(choices, unconfigured())
	}
	for _, choice := range choices {
		switch {
		case choice.undecided != "":
			return choice
		case choice.weak() != choices[0].weak():
			return hashChoice{undecided: fmt.Sprintf(
				"pam_unix stores by %s (%s) or by %s (%s), and which of them this build reads is not established",
				choices[0].method, choices[0].source, choice.method, choice.source)}
		}
	}
	return choices[0]
}

// mayReadThroughEconf reports whether the build reads login.defs through
// libeconf, or could not be seen not to.
func (b pamUnixBuild) mayReadThroughEconf() bool {
	return b.econf || b.unlinked != ""
}

// readings are the settings the build may take its method from: loginDefs's
// as the build reads it, or each way where how it reads was not read, the
// other files a build with libeconf may read, and what of them could not be
// read. With a drop-in file broken libeconf reads none of them, which leaves
// a build whose reading was not seen loginDefs's setting as one without
// libeconf reads it. Every build has a reading of loginDefs.
func (b pamUnixBuild) readings(methods encryptMethods) (mains []*setting, others []setting, unread string) {
	both := strings.Join(slices.DeleteFunc([]string{methods.unread, methods.unreadOthers}, func(s string) bool { return s == "" }), "; ")
	switch {
	case methods.broken != "" && b.unlinked != "":
		return []*setting{methods.plain}, nil, methods.unread
	case b.unlinked != "":
		return []*setting{methods.plain, methods.econf}, methods.others, both
	case b.econf:
		return []*setting{methods.econf}, methods.others, both
	default:
		return []*setting{methods.plain}, nil, methods.unread
	}
}

// named is the method the setting of ENCRYPT_METHOD stands for. A value
// begins with a method's word, whatever its case; any other value, and no
// setting, leaves the built-in method.
func (b pamUnixBuild) named(method *setting) hashChoice {
	source := "no hash argument and no " + encryptMethodKey
	if method != nil {
		at := slices.IndexFunc(pamUnixHashes, func(hash pamUnixHash) bool {
			return len(method.value) >= len(hash.token) && strings.EqualFold(method.value[:len(hash.token)], hash.token)
		})
		source = fmt.Sprintf("%s %s at %s", encryptMethodKey, method.value, method.at())
		if at >= 0 {
			switch reads, known := b.reads(pamUnixHashes[at]); {
			case !known:
				return hashChoice{undecided: fmt.Sprintf("whether pam_unix knows %s depends on its release: %s", source, b.unknown)}
			case reads:
				return b.stored(pamUnixHashes[at], source)
			}
		}
		source += ", which names no method this pam_unix knows"
	}
	return b.builtIn(source)
}

// builtIn is the method built into pam_unix, which it stores by where source
// gives it no other.
func (b pamUnixBuild) builtIn(source string) hashChoice {
	switch {
	case b.unknown != "":
		return hashChoice{undecided: fmt.Sprintf("with %s the method is the one built into pam_unix, which depends on its release: %s", source, b.unknown)}
	case b.release.notBefore(linuxPAMSHA512):
		return hashChoice{method: hashSHA512, source: source + ", so the method built into Linux-PAM " + b.release.text}
	default:
		return hashChoice{method: hashDES, source: source + ", so the method built into Linux-PAM " + b.release.text}
	}
}

// stored is the method the module stores by where hash is asked of it.
// Linux-PAM before 1.4.0 stores MD5 where libcrypt does not return the method
// asked for, which is so for bcrypt in a module built without the salt
// generator: Debian 10, Ubuntu 18.04 and openSUSE Leap 15.6 stored MD5, and
// Amazon Linux 2 refused the change.
func (b pamUnixBuild) stored(hash pamUnixHash, source string) hashChoice {
	choice := hashChoice{method: hash.method, source: source}
	switch {
	case hash.method != hashBcrypt || b.unsalted == "" && b.salts:
		return choice
	case b.unknown != "":
		return hashChoice{undecided: fmt.Sprintf("whether pam_unix can store by %s (%s) depends on its release: %s", hash.method, source, b.unknown)}
	case b.release.notBefore(linuxPAMYescrypt):
		return choice
	case b.unsalted != "":
		return hashChoice{undecided: fmt.Sprintf("whether pam_unix can store by %s (%s) depends on how it was built: %s", hash.method, source, b.unsalted)}
	}
	return hashChoice{
		method: hashMD5,
		source: fmt.Sprintf("%s, which Linux-PAM %s built without %s cannot store by, and stores MD5 in its place", source, b.release.text, saltGenerator),
	}
}

// weak reports whether the method is one not to be used for a new password.
func (c hashChoice) weak() bool {
	return slices.Contains(weakHashes, c.method)
}

// applyHashMethod records the password rules that have pam_unix store by a
// weak method. A weak rule is reported whatever else could not be told; with
// none, a rule whose method could not be told or a file that could not be
// opened leaves the rule without a judgment. A drop-in file libeconf fails on
// is warned of whatever the rule concludes, since a rule that passes by the
// built-in method names no file.
func (h *hostAccounts) applyHashMethod(use pamUnixUse, build pamUnixBuild, methods encryptMethods) {
	rule := []registry.FindingKey{platformRules.weakHash}
	if !use.policies {
		h.unjudged = append(h.unjudged, unjudged{rules: rule, result: finding.ResultNotApplicable, reason: noPAMPolicy})
		return
	}
	if methods.broken != "" && build.mayReadThroughEconf() {
		h.warnings = append(h.warnings, fmt.Sprintf(
			"%s, on which libeconf fails, so that pam_unix reads no file's %s", methods.broken, encryptMethodKey))
	}

	var weak bool
	var undecided []string
	for _, storing := range use.storing {
		choice := build.chosen(storing.args, methods)
		switch {
		case choice.undecided != "":
			undecided = append(undecided, storing.line+": "+choice.undecided)
		case choice.weak():
			weak = true
			h.hostwide = append(h.hostwide, observation{rule: platformRules.weakHash, evidence: evidence(finding.KindPAMRule, storing.subject,
				fact(finding.FactLine, storing.line),
				fact(finding.FactValue, choice.method),
				fact(finding.FactSource, choice.source),
				fact(finding.FactServices, storing.services),
			)})
		}
	}

	switch {
	case weak:
	case len(undecided) > 0:
		h.unjudged = append(h.unjudged, unjudged{rules: rule, result: finding.ResultError, reason: strings.Join(undecided, "; ")})
	case len(use.unseen) > 0:
		h.unjudged = append(h.unjudged, unjudged{rules: rule, result: finding.ResultError, reason: use.unseenReason()})
	}
}
