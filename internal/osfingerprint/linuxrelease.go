// internal/osfingerprint/linuxrelease.go

// The distribution a Linux host is, read from the files each distribution
// states itself in, at their fixed paths. gopsutil reads the same files
// under the directory HOST_ETC names and runs lsb_release with the caller's
// environment, so a variable set where owatch runs would choose what the
// host is reported as.

package osfingerprint

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/papa0four/orkowatch/internal/fspath"
)

const (
	// lsbReleasePath is the file a distribution following the LSB states
	// itself in. It is the only source of lsb_release's answer read: the
	// program is not run, and where the file is absent its answer is the
	// one Debian's lsb_release gives from os-release.
	lsbReleasePath = "etc/lsb-release"

	// raspiConfigPath is the program Raspbian is told from Debian by.
	raspiConfigPath = "usr/bin/raspi-config"
)

// osReleasePaths are where os-release(5) places the file, the first that
// exists being the one read.
var osReleasePaths = []string{"etc/os-release", "usr/lib/os-release"}

// lsbPlatforms are the platforms a host with /etc/debian_version is when its
// LSB identifier is one of these, which is then its version's source too.
var lsbPlatforms = map[string]string{
	"Ubuntu":        "ubuntu",
	"LinuxMint":     "linuxmint",
	"Kylin":         "Kylin",
	"Cumulus Linux": "cumuluslinux",
	"uos":           "uos",
	"Deepin":        "Deepin",
}

// lsbOnlyPlatforms are the platforms of a host that has no os-release and
// whose /etc/lsb-release names one of these.
var lsbOnlyPlatforms = map[string]string{
	"RedHat":       "redhat",
	"Amazon":       "amazon",
	"ScientificSL": "scientific",
	"XenServer":    "xenserver",
}

// The families the audit chooses its rules, PAM layout, and directory
// client files by.
const (
	FamilyDebian = "debian"
	FamilyRHEL   = "rhel"
	FamilyFedora = "fedora"
	FamilyArch   = "arch"
	FamilySUSE   = "suse"
	FamilyAlpine = "alpine"
)

// linuxFamilies are the families of the distributions owatch knows, by
// identifier in lower case: the platforms the fingerprint names, the
// os-release identifiers and ID_LIKE names of the distributions built on
// them, and the families themselves. Deepin and openKylin state no ID_LIKE,
// and install and authenticate as Debian does, with dpkg, apt, and PAM's
// common files.
var linuxFamilies = map[string]string{
	"debian": FamilyDebian, "ubuntu": FamilyDebian, "linuxmint": FamilyDebian, "raspbian": FamilyDebian,
	"kylin": FamilyDebian, "cumuluslinux": FamilyDebian, "uos": FamilyDebian, "deepin": FamilyDebian,
	"openkylin": FamilyDebian, "pop": FamilyDebian, "kali": FamilyDebian, "parrot": FamilyDebian,
	"elementary": FamilyDebian, "zorin": FamilyDebian,
	"fedora": FamilyFedora,
	"rhel":   FamilyRHEL, "oracle": FamilyRHEL, "ol": FamilyRHEL, "centos": FamilyRHEL, "centos-stream": FamilyRHEL, "redhat": FamilyRHEL,
	"scientific": FamilyRHEL, "enterpriseenterprise": FamilyRHEL, "amazon": FamilyRHEL, "amzn": FamilyRHEL,
	"xenserver": FamilyRHEL, "cloudlinux": FamilyRHEL, "ibm_powerkvm": FamilyRHEL, "rocky": FamilyRHEL,
	"almalinux": FamilyRHEL,
	"suse":      FamilySUSE, "opensuse": FamilySUSE, "opensuse-leap": FamilySUSE, "opensuse-tumbleweed": FamilySUSE,
	"opensuse-tumbleweed-kubic": FamilySUSE, "sles": FamilySUSE, "sled": FamilySUSE, "caasp": FamilySUSE,
	"arch": FamilyArch, "manjaro": FamilyArch, "endeavouros": FamilyArch, "garuda": FamilyArch, "artix": FamilyArch,
	"alpine": FamilyAlpine,
	"gentoo": "gentoo", "slackware": "slackware", "exherbo": "exherbo", "coreos": "coreos",
	"solus": "solus", "neokylin": "neokylin", "anolis": "anolis", "nixos": "nixos",
}

// LinuxFamily is the family of the distribution id names, in any case: a
// platform the fingerprint names, or an os-release ID or ID_LIKE name. It is
// empty where owatch knows of none.
func LinuxFamily(id string) string {
	return linuxFamilies[strings.ToLower(id)]
}

var (
	// redhatishRelease is the version in a Red Hat style release line,
	// "<name> release <version> (<codename>)", read lowercased.
	redhatishRelease = regexp.MustCompile(`release (\w[\d.]*)`)

	// suseVersion and susePatchLevel are the version and its patch level in
	// /etc/SuSE-release.
	suseVersion    = regexp.MustCompile(`VERSION = ([\d.]+)`)
	susePatchLevel = regexp.MustCompile(`PATCHLEVEL = (\d+)`)
)

type (
	// releaseFiles reads a host's release files from fsys. The first file
	// that exists but cannot be read is err, after which nothing more is
	// read: what such a file states is not known, so neither is the host.
	releaseFiles struct {
		fsys fs.FS
		err  error
	}

	// lsbRelease is what lsb_release states of a host.
	lsbRelease struct {
		id, release string
	}
)

// errNoOSRelease is why a host with no os-release states nothing of itself
// in one.
var errNoOSRelease = fmt.Errorf("no os-release at /%s or /%s", osReleasePaths[0], osReleasePaths[1])

// OSRelease is what the host's os-release file assigns, or why it states
// nothing: the file is at neither of its paths, or could not be read.
func OSRelease() (map[string]string, error) {
	release, err := osRelease(fspath.Host("/"))
	if err == nil && release == nil {
		return nil, errNoOSRelease
	}
	return release, err
}

// osRelease is what the os-release file fsys holds assigns, and nil where
// fsys holds none.
func osRelease(fsys fs.FS) (map[string]string, error) {
	for _, path := range osReleasePaths {
		text, err := fs.ReadFile(fsys, path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return nil, unreadable(path, err)
		}
		return assignments(string(text)), nil
	}
	return nil, nil
}

// unreadable is why the file at path, relative to the root, could not be
// read, named by its absolute path.
func unreadable(path string, err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return fmt.Errorf("/%s could not be read: %w", path, err)
}

// linuxPlatform is the distribution of the Linux host whose files fsys holds,
// its family, and its version, read in gopsutil's order: a distribution's
// own release file first, then os-release, then /etc/lsb-release alone. A
// file that cannot be read, or a host none of them names, fails it.
func linuxPlatform(fsys fs.FS) (platform, family, version string, err error) {
	files := &releaseFiles{fsys: fsys}
	platform, version = files.distribution()
	if files.err != nil {
		return "", "", "", files.err
	}
	platform = strings.Trim(platform, `"`)
	if platform == "" {
		return "", "", "", errors.New("no release file names the distribution, os-release and /etc/lsb-release among them")
	}
	return platform, LinuxFamily(platform), version, nil
}

// distribution is the host's platform and version as the first file that
// states them does.
func (r *releaseFiles) distribution() (platform, version string) {
	lsbText, lsbHeld := r.read(lsbReleasePath)
	lsb := lsbOf(assignments(lsbText))

	if text, ok := r.held("etc/oracle-release"); ok {
		return "oracle", redhatishVersion(text)
	}
	if text, ok := r.held("etc/enterprise-release"); ok {
		return "oracle", redhatishVersion(text)
	}
	if text, ok := r.held("etc/slackware-version"); ok {
		return "slackware", strings.Replace(joined(text), "slackware ", "", 1)
	}
	if text, ok := r.held("etc/debian_version"); ok {
		if !lsbHeld {
			lsb = r.debianLSB()
		}
		return r.debian(text, lsb)
	}
	for _, path := range []string{"etc/neokylin-release", "etc/redhat-release", "etc/system-release"} {
		if text, ok := r.held(path); ok {
			return redhatishPlatform(text), redhatishVersion(text)
		}
	}
	if text, ok := r.held("etc/gentoo-release"); ok {
		return "gentoo", redhatishVersion(text)
	}
	if text, ok := r.held("etc/SuSE-release"); ok {
		return susePlatform(text), suseVersionOf(text)
	}
	if _, ok := r.held("etc/arch-release"); ok {
		return "arch", lsb.release
	}
	if text, ok := r.held("etc/alpine-release"); ok {
		return "alpine", firstLine(text)
	}
	if release := r.osRelease(); release["ID"] != "" {
		return osReleasePlatform(release), release["VERSION_ID"]
	}
	if platform, ok := lsbOnlyPlatforms[lsb.id]; ok {
		return platform, lsb.release
	}
	return strings.ToLower(lsb.id), lsb.release
}

// debian is the platform and version of a host with /etc/debian_version,
// whose text is version: the one lsb names where it names one of
// lsbPlatforms, and otherwise Raspbian or Debian at the version the file
// states.
func (r *releaseFiles) debian(version string, lsb lsbRelease) (string, string) {
	if platform, ok := lsbPlatforms[lsb.id]; ok {
		return platform, lsb.release
	}
	if r.present(raspiConfigPath) {
		return "raspbian", firstLine(version)
	}
	return "debian", firstLine(version)
}

// debianLSB is what Debian's lsb_release states of a host with no
// /etc/lsb-release, from its os-release: the identifier with its first
// letter capitalized, or the name where the name is the identifier in other
// capitals, and the version.
func (r *releaseFiles) debianLSB() lsbRelease {
	release := r.osRelease()
	id := release["ID"]
	if first, size := utf8.DecodeRuneInString(id); size > 0 {
		id = string(unicode.ToUpper(first)) + id[size:]
	}
	if name, ok := release["NAME"]; ok && strings.EqualFold(name, id) {
		id = name
	}
	return lsbRelease{id: id, release: release["VERSION_ID"]}
}

// osRelease is what the host's os-release assigns, and nothing where it has
// none.
func (r *releaseFiles) osRelease() map[string]string {
	if r.err != nil {
		return nil
	}
	release, err := osRelease(r.fsys)
	r.err = err
	return release
}

// read is the text of the file at path and whether it exists.
func (r *releaseFiles) read(path string) (string, bool) {
	if r.err != nil {
		return "", false
	}
	text, err := fs.ReadFile(r.fsys, path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", false
	case err != nil:
		r.err = unreadable(path, err)
		return "", false
	}
	return string(text), true
}

// held is the text of the file at path and whether it states anything, which
// a file holding only white space does not: Arch's /etc/arch-release is
// empty, and a distribution's release file is read only where it says what
// the distribution is.
func (r *releaseFiles) held(path string) (string, bool) {
	text, ok := r.read(path)
	return text, ok && strings.TrimSpace(text) != ""
}

// present reports whether path is a file that is not empty, which is all
// that is asked of a program.
func (r *releaseFiles) present(path string) bool {
	if r.err != nil {
		return false
	}
	info, err := fs.Stat(r.fsys, path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false
	case err != nil:
		r.err = unreadable(path, err)
		return false
	}
	return info.Mode().IsRegular() && info.Size() > 0
}

// lsbOf is the identifier and release of an /etc/lsb-release's assignments.
func lsbOf(values map[string]string) lsbRelease {
	return lsbRelease{id: values["DISTRIB_ID"], release: values["DISTRIB_RELEASE"]}
}

// assignments are the variables a release file assigns, as os-release(5)
// states them: one NAME=value a line, the value bare, in single quotes
// taken as written, or in double quotes, where a backslash escapes $, ", \,
// and `. Blank lines, comments, and lines that assign nothing are passed
// over.
func assignments(text string) map[string]string {
	values := make(map[string]string)
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		name, value, ok := strings.Cut(line, "=")
		if !ok || name == "" || strings.HasPrefix(name, "#") {
			continue
		}
		values[name] = unquote(value)
	}
	return values
}

// unquote is a release file's value without the quotes around it.
func unquote(value string) string {
	if len(value) < len(`""`) {
		return value
	}
	first, last, inner := value[0], value[len(value)-1], value[1:len(value)-1]
	switch {
	case first == '\'' && last == '\'':
		return inner
	case first == '"' && last == '"':
		var b strings.Builder
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) && strings.IndexByte("$\"\\`", inner[i+1]) >= 0 {
				i++
			}
			b.WriteByte(inner[i])
		}
		return b.String()
	}
	return value
}

// joined is a release file's lines as one lowercased line.
func joined(text string) string {
	return strings.ToLower(strings.ReplaceAll(text, "\n", ""))
}

// firstLine is a release file's first line.
func firstLine(text string) string {
	line, _, _ := strings.Cut(text, "\n")
	return line
}

// redhatishVersion is the version a Red Hat style release file states, and
// rawhide for Fedora's development branch.
func redhatishVersion(text string) string {
	line := joined(text)
	if strings.Contains(line, "rawhide") {
		return "rawhide"
	}
	if match := redhatishRelease.FindStringSubmatch(line); match != nil {
		return match[1]
	}
	return ""
}

// osReleasePlatform is the distribution an os-release names. A host of the
// RHEL family is named by its NAME, read as its release line is, since NAME
// begins with the same words and its ID is not always the platform name
// (rhel, ol, amzn) nor tells CentOS Stream from CentOS Linux. Any other host,
// or one stating no NAME, is named by its ID.
func osReleasePlatform(release map[string]string) string {
	if name := release["NAME"]; name != "" && LinuxFamily(release["ID"]) == FamilyRHEL {
		return redhatishPlatform(name)
	}
	return release["ID"]
}

// redhatishPlatform is the distribution a Red Hat style release file names:
// Red Hat by its name anywhere in it, CentOS Stream by its two words, since
// CentOS Linux's first word is the same and its data is not, and any other
// by its first word.
func redhatishPlatform(text string) string {
	line := joined(text)
	switch {
	case strings.Contains(line, "red hat"):
		return "redhat"
	case strings.HasPrefix(line, "centos stream"):
		return "centos-stream"
	}
	word, _, _ := strings.Cut(line, " ")
	return word
}

// suseVersionOf is the version /etc/SuSE-release states, with its patch
// level.
func suseVersionOf(text string) string {
	version := ""
	for line := range strings.Lines(text) {
		if match := suseVersion.FindStringSubmatch(line); match != nil {
			version = match[1]
		} else if match := susePatchLevel.FindStringSubmatch(line); match != nil {
			version += "." + match[1]
		}
	}
	return version
}

// susePlatform is openSUSE or SUSE, as /etc/SuSE-release names it.
func susePlatform(text string) string {
	if strings.Contains(joined(text), "opensuse") {
		return "opensuse"
	}
	return "suse"
}
