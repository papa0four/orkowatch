// internal/security/checker/ssh.go

package checker

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
	"github.com/papa0four/orkowatch/internal/sockets"
)

type (
	// SSHChecker is the SSH configuration check as the audit sees it. Each
	// platform supplies NewSSHChecker under its own build constraint.
	SSHChecker interface {
		Name() string
		Description() string
		Check(ctx context.Context) finding.AuditResult
	}

	// sshConfig is the server configuration as sshd assembles it from the
	// main file and every file it includes. global holds the first value of
	// each keyword outside any Match block, which is the one sshd uses;
	// blocks hold the keywords a Match block sets for the connections it
	// matches. Keywords are lower case, because sshd matches them without
	// regard to case.
	//
	// ports holds every Port, all of which apply, and listenPorts the port of
	// each ListenAddress, empty for one that names none and so takes every
	// Port. kept counts the settings in global and blocks.
	sshConfig struct {
		global      map[string]sshSetting
		blocks      []sshMatchBlock
		ports       []string
		listenPorts []string
		kept        int
	}

	// sshMatchBlock is one Match block: its criteria as written, after those
	// of the block its file was included from, and the first value of each
	// keyword set inside it. always is set for one every connection matches.
	sshMatchBlock struct {
		criteria string
		always   bool
		settings map[string]sshSetting
	}

	// sshSetting is one directive as the configuration states it. found
	// distinguishes an explicit setting from an absent one, which warrant
	// different conclusions because sshd applies its own default to what the
	// configuration does not say. rejected states why sshd refuses the line,
	// in which case the server does not start with this configuration. order
	// is how many settings were kept before it, which decides between blocks.
	sshSetting struct {
		value    string
		found    bool
		rejected string
		order    int
	}

	// sshdQuoting is how a release of sshd splits a line into words. The zero
	// value is a release that is not known, under which a line both readings
	// split alike is read and any other is refused.
	sshdQuoting int

	// sshdLoops is what a release of sshd does with a directory it lists for
	// an Include whose links lead back to one another. The zero value is a
	// release that is not known, under which the configuration is not read
	// past one.
	sshdLoops int

	// sshdReading is how a release of sshd reads a configuration, in what
	// releases were seen to differ in. The zero value is a release that is
	// not known.
	sshdReading struct {
		quoting sshdQuoting
		loops   sshdLoops
	}

	// sshdParser reads a configuration the way sshd does. dir is where a
	// relative Include is resolved, release how its release reads, and
	// reading the files being read, each once for each block it is included
	// from: the first value in a block is the one used, so a second reading
	// sets nothing. matched is the block of each Match line read. root is the
	// volume the configuration is on, and files its files, each known by the
	// file itself. leads is where a path leads on this host where it names
	// one by another name the host has for it. away is each path off that
	// volume an Include names, which leads to itself. sessioned is each path
	// the server reads by its own logon session as another than the audit's
	// does. emptyDirectory is the platform's.
	sshdParser struct {
		dir       string
		root      string
		files     *fspath.Files
		leads     func(path string) string
		away      []placedPath
		sessioned []string
		release   sshdReading
		config    sshConfig
		reading   includeChain[int]
		matched   map[sshdMatch]int

		emptyDirectory bool
	}

	// sshdLine is where a line of a configuration is: its file, its number
	// there, and the block the file was included from, which is an index of
	// the Match blocks or outsideMatch.
	sshdLine struct {
		file     string
		number   int
		included int
	}

	// sshdMatch is a Match line and whether its file was included from a
	// block that some connections do not match. Its block is the same
	// however often the file is included in either way.
	sshdMatch struct {
		file        string
		number      int
		conditional bool
	}

	// sshRule pairs a directive with the rules it decides. absentKey is empty
	// on platforms with no rule defined for the directive being unset.
	sshRule struct {
		name      string
		unsafe    func(value string) bool
		unsafeKey registry.FindingKey
		absentKey registry.FindingKey
	}

	// sshdPlatform is what a platform's sshd brings to the check beyond the
	// configuration read. rootLoginUnset and passwordAuthUnset are the rules
	// it defines for a directive left unset, and emptyPasswords the one for
	// empty passwords, each empty where it defines none. defaults holds, by
	// keyword, the default of each directive whose default its sshd's manual
	// states: an unset directive with one is judged by it, where one without
	// is reported as unset. keyboardPasswords is set where its sshd was seen
	// to accept a password through keyboard-interactive authentication that
	// PAM answers. emptyDirectory is set where its sshd takes a directory an
	// Include matches for an empty file, which rests on the system refusing
	// to read one: sshd was seen to end on one on Windows, and on NetBSD to
	// read the directory's own bytes and refuse them. The zero value is a
	// platform that defines only the rules every platform has.
	sshdPlatform struct {
		rootLoginUnset    registry.FindingKey
		passwordAuthUnset registry.FindingKey
		emptyPasswords    registry.FindingKey
		paths             pathRules
		defaults          map[string]string
		keyboardPasswords bool
		emptyDirectory    bool
	}

	// sshdHost is what the check asks of the host's sshd: its release, which
	// decides how a line is split, and whether it accepts the configuration
	// at a path.
	sshdHost struct {
		release func(context.Context) (programRelease, error)
		accepts func(ctx context.Context, config string) sshdVerdict
	}

	// sshdVerdict is what sshd -t says of a configuration. The zero value is
	// one it accepts. refused holds what it printed of a configuration it
	// does not start with, and undetermined why its answer was not had.
	sshdVerdict struct {
		refused      string
		undetermined string
	}

	// sshJudge concludes the directive rules of one configuration. reach,
	// where sshd listens, is recorded once on each finding raised, whichever
	// directive raises it first.
	sshJudge struct {
		r        *report
		config   sshConfig
		readErr  error
		platform sshdPlatform
		reach    finding.Evidence
		reached  map[registry.FindingKey]bool
	}
)

// The rules the configuration decides. The first three are judged on every
// platform; a platform names the others in the sshdPlatform it is described
// by, where it defines them.
const (
	ruleSSHDNoConfig      registry.FindingKey = "ssh.config_not_found"
	ruleSSHPathControlled registry.FindingKey = "ssh.config_path_controlled"
	ruleSSHRootLogin      registry.FindingKey = "ssh.root_login_permitted"
	ruleSSHPassword       registry.FindingKey = "ssh.password_auth_enabled"
	ruleSSHRootLoginUnset registry.FindingKey = "ssh.permit_root_login_not_set"
	ruleSSHPasswordUnset  registry.FindingKey = "ssh.password_auth_not_set"
	ruleSSHEmptyPasswords registry.FindingKey = "ssh.empty_passwords_permitted" // #nosec G101 -- a rule key, not a credential
)

// The two ways sshd splits a line. OpenSSH 8.7 changed it: "both the client
// and server are now using a stricter configuration file parser. The new
// parser uses more shell-like rules for quotes, space and escape characters"
// (OpenSSH 8.7 release notes). quotingDouble is the reading before it, as
// sshd -T on 8.0 and 8.2 read each line, and quotingShell the one from it, as
// 8.9, 9.2, 9.6, and 9.9 did.
const (
	quotingUnknown sshdQuoting = iota
	quotingDouble
	quotingShell
)

// What sshd does with a directory it has to list for an Include and cannot,
// since its links lead back to one another. Up to 10.6 sshd passes over it, as
// glob(3) does for a caller that asks for no errors, and 9.5, 9.9, 10.0, and
// 10.6 were seen to. OpenSSH 10.7 gives glob(3) a function that ends it on
// any error but of a name that is not there or is no directory
// (include_glob_error in misc.c), and was seen to refuse the configuration.
const (
	loopsUnknown sshdLoops = iota
	loopsPassed
	loopsRefused
)

// The releases sshd's reading of a configuration changed in.
var (
	sshdShellQuoting = programRelease{major: 8, minor: 7}
	sshdRefusesLoops = programRelease{major: 10, minor: 7}
)

// sshdSpace is what sshd takes as white space around a keyword and at the
// ends of a line, and sshdLineEnd what it drops from the end besides.
const (
	sshdSpace   = " \t\r\n"
	sshdLineEnd = sshdSpace + "\f"
)

// sshdReleasePrefix begins the release in what sshd -V prints, as in
// OpenSSH_9.2p1, and sshdWindowsBuild follows it in Microsoft's build, as in
// OpenSSH_for_Windows_9.5p2.
const (
	sshdReleasePrefix = "OpenSSH_"
	sshdWindowsBuild  = "for_Windows_"
)

// What sshd -t printed on a configuration it accepted and then ended on,
// having found no host key the account may read: the first on OpenSSH 8.0 to
// 10.6 on Linux, Windows, and OpenBSD, the second on FreeBSD 15.1.
var sshdHostKeyComplaints = []string{"no hostkeys available", "No host key files found"}

// sshdRefusals begin the messages in which sshd refuses a configuration and
// names no line as namesConfigLine reads one: includes deeper than it
// follows, a ListenAddress whose host it cannot resolve, and a Match on an
// address whose mask is longer than the address, which 8.2 accepted. The
// others in servconf.c are for more than two billion entries, and for a lack
// of memory.
var sshdRefusals = []string{
	"Too many recursive configuration includes",
	"bad addr or host: ",
	"Invalid Match address argument ",
	"Invalid Match localaddress argument ",
}

// What sshd -t prints with a file and line for a keyword it still accepts.
const sshdDeprecated = "Deprecated option"

// matchAll is the Match criterion every connection meets. sshd reads it
// without regard to case and refuses it beside any other criterion.
const matchAll = "all"

// outsideMatch is the block of a line in no Match block.
const outsideMatch = -1

// sshdIncludeLimit is how many includes deep sshd follows (servconf.c,
// SERVCONF_MAX_DEPTH). It refuses a configuration that goes deeper, in a Match
// block no connection meets as well. No manual states it.
const sshdIncludeLimit = 16

// The keywords the parser acts on, in the lower case it compares them in.
// keywordChallengeResponse is the deprecated alias of keywordKeyboard and is
// read as it.
const (
	keywordInclude           = "include"
	keywordMatch             = "match"
	keywordRootLogin         = "permitrootlogin"
	keywordPasswordAuth      = "passwordauthentication"
	keywordKeyboard          = "kbdinteractiveauthentication"
	keywordChallengeResponse = "challengeresponseauthentication"
	keywordUsePAM            = "usepam"
	keywordEmptyPasswords    = "permitemptypasswords"
	keywordPort              = "port"
	keywordListenAddress     = "listenaddress"
)

// The directives as sshd_config(5) writes them, for the evidence and the
// reasons that name one.
const (
	directiveRootLogin      = "PermitRootLogin"
	directivePasswordAuth   = "PasswordAuthentication"
	directiveKeyboard       = "KbdInteractiveAuthentication"
	directiveUsePAM         = "UsePAM"
	directiveEmptyPasswords = "PermitEmptyPasswords"
)

// sshdDefaultState is the state recorded with a value that is the platform's
// documented default and is set nowhere in the configuration.
const sshdDefaultState = "not set, the default applies"

// sshdDefaultPort is the port sshd listens on when the configuration names
// none, as sshd -T reports it.
const sshdDefaultPort = "22"

// sshdSubject names the OpenSSH server in the evidence of where it listens.
const sshdSubject = "sshd"

// sshdValues lists, for each directive the audit judges, the values sshd
// accepts for it, as sshd -T reports them accepted. sshd reads values without
// regard to case and refuses to start on any other value.
var sshdValues = map[string][]string{
	keywordRootLogin:      {"yes", "prohibit-password", "without-password", "forced-commands-only", "no"},
	keywordPasswordAuth:   {"yes", "no"},
	keywordKeyboard:       {"yes", "no"},
	keywordUsePAM:         {"yes", "no"},
	keywordEmptyPasswords: {"yes", "no"},
}

// sshdPlatformFor describes the sshd of the platform osCtx names. Linux
// defines a rule for each of the two directives being unset, because what its
// sshd then does varies by distribution and release. FreeBSD's
// sshd_config(5) states the default of every directive judged, "The default
// is no" for PermitRootLogin, PasswordAuthentication and
// PermitEmptyPasswords and "The default is yes" for
// KbdInteractiveAuthentication and UsePAM, and sshd -T on FreeBSD 15.1
// reported those for the file as shipped, which sets none of them; with them
// sshd there admitted an account by its password through
// keyboard-interactive authentication. A directory an Include matches was
// seen to set nothing on Linux and FreeBSD.
func sshdPlatformFor(osCtx registry.OSContext) sshdPlatform {
	switch {
	case osCtx.Platform == registry.PlatformLinux:
		return sshdPlatform{rootLoginUnset: ruleSSHRootLoginUnset, passwordAuthUnset: ruleSSHPasswordUnset,
			paths: sshPathRules, emptyDirectory: true}
	case osCtx.Platform == registry.PlatformUnix && slices.Contains(osCtx.Families, registry.DistroFreeBSD):
		return sshdPlatform{
			emptyPasswords: ruleSSHEmptyPasswords,
			paths:          sshPathRules,
			defaults: map[string]string{
				keywordRootLogin:      "no",
				keywordPasswordAuth:   "no",
				keywordKeyboard:       "yes",
				keywordUsePAM:         "yes",
				keywordEmptyPasswords: "no",
			},
			keyboardPasswords: true,
			emptyDirectory:    true,
		}
	case osCtx.Platform == registry.PlatformWindows:
		return sshdPlatform{paths: sshPathRules}
	default:
		return sshdPlatform{}
	}
}

// sshPathRules are the rules on the paths sshd reads its configuration
// through.
var sshPathRules = pathRules{controlled: ruleSSHPathControlled, network: "ssh.config_path_on_network"}

// directives are the rules p's platform decides by a directive, the empty
// key where it defines none.
func (p sshdPlatform) directives() []registry.FindingKey {
	return []registry.FindingKey{
		ruleSSHRootLogin, ruleSSHPassword,
		p.rootLoginUnset, p.passwordAuthUnset, p.emptyPasswords,
	}
}

// openSSHDConfig finds the configuration at path and reads it whole, through
// the file system every file it includes is read through: the path is walked
// once, and the file read is the one the walk met. A relative Include is
// resolved against dir, as sshd resolves it.
func openSSHDConfig(ctx context.Context, path, dir string) (*sshdParser, []byte, error) {
	p := &sshdParser{
		dir:     dir,
		config:  sshConfig{global: map[string]sshSetting{}},
		reading: includeChain[int]{limit: sshdIncludeLimit},
		matched: map[sshdMatch]int{},
	}
	p.leads = p.sessionLeads(hostSession(ctx), hostLeads(ctx))
	root, name, err := fspath.Rooted(path)
	if err != nil {
		return p, nil, err
	}
	p.root, p.files = root, fspath.In(fspath.HostLeading(ctx, root, p.leads))
	found, err := p.files.Find(name)
	if err != nil {
		return p, nil, err
	}
	p.reading.enter(found.File, outsideMatch)
	main, err := p.files.Read(found)
	return p, main, err
}

// sessionLeads is where a path leads: as session reads it, which is kept
// where it is not as written, and then as local does.
func (p *sshdParser) sessionLeads(session, local func(path string) string) func(path string) string {
	return func(path string) string {
		seen := session(path)
		if seen != path {
			p.sessioned = append(p.sessioned, path)
		}
		return local(seen)
	}
}

// parse reads main, the configuration at path, and every file it includes,
// as release says its sshd reads. It follows sshd's rules: a keyword is
// matched without regard to case and may be joined to its value by an equals
// sign, a value may be quoted, the first value of a keyword is the one used,
// an included file is read in place with a glob expanded in lexical order, an
// Include that matches nothing is ignored, and a Match block, including one
// begun inside an included file, ends at the next Match line or at the end of
// the file it began in. A file included from a Match block sets nothing for a
// connection the block does not match. Port and ListenAddress are refused in
// a Match block other than Match all, where sshd -T on OpenSSH 8.0 and 9.2
// took them. On a read error what was read is returned with it.
func (p *sshdParser) parse(ctx context.Context, main []byte, path string, release sshdReading) (sshConfig, error) {
	p.release = release
	err := p.read(ctx, bytes.NewReader(main), path, outsideMatch)
	return p.config, err
}

// read parses one file's lines into the block the file was included from.
func (p *sshdParser) read(ctx context.Context, file io.Reader, path string, included int) error {
	scanner := bufio.NewScanner(file)
	block := included
	for at := (sshdLine{file: path, number: 1, included: included}); scanner.Scan(); at.number++ {
		keyword, args, err := splitSSHDLine(scanner.Text(), p.release.quoting)
		if err == nil {
			block, err = p.apply(ctx, at, canonicalKeyword(keyword), args, block)
		}
		if err != nil {
			return fmt.Errorf("%s line %d: %w", at.file, at.number, err)
		}
	}
	return scanner.Err()
}

// apply acts on the line at, read in block, and returns the block the next
// line is in, which a Match line changes.
func (p *sshdParser) apply(ctx context.Context, at sshdLine, keyword string, args []string, block int) (int, error) {
	switch keyword {
	case "":
	case keywordMatch:
		return p.match(at, args)
	case keywordInclude:
		return block, p.include(ctx, args, block)
	case keywordPort, keywordListenAddress:
		if block != outsideMatch && !p.config.blocks[block].always {
			return block, fmt.Errorf("%s is not allowed within a Match block", keyword)
		}
		return block, p.listen(ctx, keyword, args)
	default:
		if _, judged := sshdValues[keyword]; judged {
			p.set(block, keyword, directiveSetting(keyword, args))
		}
	}
	return block, nil
}

// match begins the block the criteria of the Match line at name and returns
// its index. In a file included from a block a connection has to match both,
// so Match all there is that block still. A line read again begins no other
// block: what it sets is set, under the first criteria it was met with.
func (p *sshdParser) match(at sshdLine, args []string) (int, error) {
	always := slices.ContainsFunc(args, func(arg string) bool { return strings.EqualFold(arg, matchAll) })
	switch {
	case len(args) == 0:
		return 0, errors.New("a Match line names no criteria")
	case always && len(args) > 1:
		return 0, errors.New("a Match line names all beside another criterion")
	}
	criteria := strings.Join(args, " ")
	line := sshdMatch{file: at.file, number: at.number}
	if at.included != outsideMatch {
		if from := p.config.blocks[at.included]; !from.always {
			if always {
				return at.included, nil
			}
			criteria = from.criteria + " and " + criteria
			line.conditional = true
		}
	}
	if block, read := p.matched[line]; read {
		return block, nil
	}
	p.matched[line] = len(p.config.blocks)
	p.config.blocks = append(p.config.blocks, sshMatchBlock{criteria: criteria, always: always, settings: map[string]sshSetting{}})
	return len(p.config.blocks) - 1, nil
}

// canonicalKeyword returns the keyword a deprecated alias stands for, and
// any other keyword as it is, so a directive is kept under one name however
// the configuration writes it.
func canonicalKeyword(keyword string) string {
	if keyword == keywordChallengeResponse {
		return keywordKeyboard
	}
	return keyword
}

// set records a keyword's setting unless the section already has one: sshd
// uses the first value it obtains.
func (p *sshdParser) set(block int, keyword string, setting sshSetting) {
	settings := p.config.global
	if block != outsideMatch {
		settings = p.config.blocks[block].settings
	}
	if _, ok := settings[keyword]; !ok {
		setting.order = p.config.kept
		settings[keyword] = setting
		p.config.kept++
	}
}

// listen records a Port or a ListenAddress. Every one applies, unlike the
// directives the audit judges. A port may be a number or a service name, as
// sshd accepts either, and a service name is looked up under ctx; a
// ListenAddress may be followed by a routing domain.
func (p *sshdParser) listen(ctx context.Context, keyword string, args []string) error {
	const rdomainArgs = 3
	switch {
	case keyword == keywordPort && len(args) != 1:
		return errors.New("port takes exactly one value")
	case keyword == keywordPort:
		port, err := net.DefaultResolver.LookupPort(ctx, "tcp", args[0])
		if err != nil {
			return fmt.Errorf("port %q is not a port: %w", args[0], err)
		}
		p.config.ports = append(p.config.ports, strconv.Itoa(port))
	case len(args) == 1 || len(args) == rdomainArgs && strings.EqualFold(args[1], "rdomain"):
		p.config.listenPorts = append(p.config.listenPorts, addressPort(args[0]))
	default:
		return errors.New("listen address takes an address and an optional routing domain")
	}
	return nil
}

// addressPort returns the port a ListenAddress names, or empty when it names
// only an address: a bracketed IPv6 address or a host with one colon carries a
// port, and a bare IPv6 address does not.
func addressPort(address string) string {
	if !strings.HasPrefix(address, "[") && strings.Count(address, ":") != 1 {
		return ""
	}
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return ""
	}
	return port
}

// inEffect returns keyword's setting for a connection no conditional Match
// block sets it for, the criteria of the block it is from, empty for one
// outside any, and the blocks that set it for the connections they match.
// sshd takes a keyword from the first line it reads in a block the connection
// matches, and from outside the blocks only when none sets it, so a Match all
// replaces the global value and hides what is set after it. That is not every
// block that begins below it: one begun in an included file sets its own
// before the block around it goes on.
func (c sshConfig) inEffect(keyword string) (setting sshSetting, criteria string, conditional []sshMatchBlock) {
	setting, before := c.global[keyword], c.kept
	for _, block := range c.blocks {
		if set, ok := block.settings[keyword]; ok && block.always && set.order < before {
			setting, criteria, before = set, block.criteria, set.order
		}
	}
	for _, block := range c.blocks {
		if set, ok := block.settings[keyword]; ok && set.order < before {
			conditional = append(conditional, block)
		}
	}
	return setting, criteria, conditional
}

// listeningPorts returns the ports sshd listens on: those its ListenAddress
// entries name, every Port for an entry that names none, and every Port, or
// the default, when there is no ListenAddress.
func (c sshConfig) listeningPorts() []string {
	ports := c.ports
	if len(ports) == 0 {
		ports = []string{sshdDefaultPort}
	}
	if len(c.listenPorts) == 0 {
		return ports
	}
	var out []string
	for _, port := range c.listenPorts {
		if port == "" {
			out = append(out, ports...)
		} else {
			out = append(out, port)
		}
	}
	return out
}

// include reads every file an Include names, in place. A pattern is expanded
// as sshd expands it, a name that begins with a period matched only by a
// pattern that names the period, and its matches read in lexical order; one
// that matches nothing is skipped, as sshd skips it. A file that is matched
// but cannot be read is an error, because what it sets is unknown, and so is
// a directory that could not be searched: sshd, as root, may find a file
// there. One whose links lead back to one another holds nothing to any
// release that passes over it.
func (p *sshdParser) include(ctx context.Context, patterns []string, block int) error {
	if len(patterns) == 0 {
		return errors.New("no file follows the Include keyword")
	}
	for _, pattern := range patterns {
		within, err := p.within(pattern)
		if err != nil {
			return fmt.Errorf("included pattern %s: %w", pattern, err)
		}
		matches, err := p.files.Glob(within, p.release.loops.passed()...)
		if err != nil {
			return fmt.Errorf("included pattern %s: %w", pattern, p.release.loops.explain(err))
		}
		slices.Sort(matches)
		for _, match := range matches {
			if err := p.includeFile(ctx, match, block); err != nil {
				return err
			}
		}
	}
	return nil
}

// within is the pattern of an Include on the parser's volume. One on another
// volume is an error, kept for leaves, and so is one that begins with a
// tilde, which sshd was seen to take from its working directory and not from
// a home directory.
func (p *sshdParser) within(pattern string) (string, error) {
	if strings.HasPrefix(pattern, "~") {
		return "", errors.New("sshd looks for it under the directory it was started in, which is not known")
	}
	written := includePath(p.dir, pattern)
	whole := p.leads(written)
	root, within, err := fspath.Rooted(whole)
	if err == nil && !strings.EqualFold(root, p.root) {
		p.away = append(p.away, placedPath{path: whole, reading: written})
		err = fmt.Errorf("it is not on %s, where the configuration is", p.root)
	}
	return within, err
}

// leaves are the paths off the parser's volume that sshd would open for the
// configuration, each with the path that leads to it: those an Include
// names, and those a link in the path of a file it reads leads to. None of
// them is opened here.
func (p *sshdParser) leaves() []placedPath {
	away := slices.Clone(p.away)
	if p.files == nil {
		return away
	}
	for walked := range p.files.Walks() {
		var link fspath.Outside
		if errors.As(walked.Err, &link) {
			away = append(away, placedPath{path: link.Text, reading: fspath.HostPath(p.root, walked.Name)})
		}
	}
	return away
}

// accepted asks sshd whether it accepts the configuration at path. sshd opens
// every file the configuration includes to answer, as the account the audit
// runs as. So it is not asked where walkIncludes met one off the
// configuration's volume, which a share on another machine is, or read a
// path as the server's logon session alone has it.
func (p *sshdParser) accepted(ctx context.Context, host sshdHost, path string) sshdVerdict {
	var away []string
	for _, leaf := range p.leaves() {
		away = append(away, leaf.path)
	}
	if len(away) > 0 {
		return sshdVerdict{undetermined: fmt.Sprintf("sshd was not asked, since it would open %s, which is not on %s",
			strings.Join(distinct(away), ", "), p.root)}
	}
	if len(p.sessioned) > 0 {
		return sshdVerdict{undetermined: fmt.Sprintf("sshd was not asked, since the server reads %s by its own logon session, which is not the audit's",
			strings.Join(distinct(p.sessioned), ", "))}
	}
	return host.accepts(ctx, path)
}

// walkIncludes walks what the Include lines of main name, and those of each
// file they lead to, before sshd is asked anything and whether or not parse
// reads to the end. It is what accepted and judgePaths go by: who controls a
// file does not turn on whether sshd accepts what is in it now, and an
// account that writes one could otherwise keep itself from being named with
// a line sshd refuses. It takes no setting, goes on past what it
// cannot read, which the rule on the paths does not pass on, and asks for each
// pattern and reads each file once.
func (p *sshdParser) walkIncludes(main []byte, release sshdReading) {
	met, asked := map[string]bool{p.reading.open[0].file: true}, map[string]bool{}
	var pending []string
	ask := func(data []byte) {
		for pattern := range release.includes(data) {
			if !asked[pattern] {
				asked[pattern] = true
				pending = append(pending, pattern)
			}
		}
	}
	for ask(main); len(pending) > 0; {
		pattern := pending[0]
		pending = pending[1:]
		for _, found := range p.included(pattern) {
			if met[found.File] {
				continue
			}
			met[found.File] = true
			if data, err := p.files.Read(found); err == nil {
				ask(data)
			}
		}
	}
}

// includes yields each pattern the Include lines of data name, past a line
// the release does not split.
func (r sshdReading) includes(data []byte) iter.Seq[string] {
	return func(yield func(string) bool) {
		for line := range bytes.Lines(data) {
			keyword, patterns, err := splitSSHDLine(string(line), r.quoting)
			if err != nil || keyword != keywordInclude {
				continue
			}
			for _, pattern := range patterns {
				if !yield(pattern) {
					return
				}
			}
		}
	}
}

// included are the files a pattern of an Include leads to, without those that
// could not be found.
func (p *sshdParser) included(pattern string) []fspath.Found {
	within, err := p.within(pattern)
	if err != nil {
		return nil
	}
	matches, _ := p.files.Glob(within) //nolint:errcheck // see walkIncludes: the files keep what was not walked
	var files []fspath.Found
	for _, match := range matches {
		if found, err := p.files.Find(match); err == nil {
			files = append(files, found)
		}
	}
	return files
}

// judgePaths records each of rules the platform defines by the components of
// every path the parser walked. Nothing was walked where the configuration
// was on no volume that could be read.
func (p *sshdParser) judgePaths(ctx context.Context, r *report, rules pathRules) {
	if len(rules.keys()) == 0 {
		return
	}
	controlled := newControlledPaths(hostPathControl(ctx), hostNetwork(ctx))
	if p.files != nil {
		controlled.addWalked(p.files, p.root)
	}
	for _, leaf := range p.leaves() {
		controlled.place(leaf.path, leaf.reading)
	}
	for _, judged := range controlled.judgments(rules) {
		judged.conclude(r, judged.rule)
	}
}

// includeFile reads the file name leads to on the parser's volume as one
// included file, whose settings are at the file that holds them. A file
// already being read would be read again without end, which sshd also
// refuses. A directory sets nothing where the platform's sshd takes one for
// an empty file, and is not read anywhere else.
func (p *sshdParser) includeFile(ctx context.Context, name string, block int) error {
	onHost := func(name string) string { return fspath.HostPath(p.root, name) }
	found, err := p.files.Find(name)
	if err != nil {
		return fmt.Errorf("cannot read included %s: %w", onHost(name), fspath.Cause(err))
	}
	if p.emptyDirectory && found.Trail.ToDirectory() {
		return nil
	}
	leave, step := p.reading.enter(found.File, block)
	switch {
	case step == includeLoop:
		return fmt.Errorf("including %s leads back to a file already being read", onHost(name))
	case p.reading.past:
		return fmt.Errorf("including %s goes more than %d includes deep, and sshd refuses that", onHost(name), sshdIncludeLimit)
	case step == includeRead:
		return nil
	}
	defer leave(true)

	data, err := p.files.Read(found)
	if err != nil {
		return fmt.Errorf("cannot read included %s: %w", onHost(name), fspath.Cause(err))
	}
	return p.read(ctx, bytes.NewReader(data), onHost(found.File), block)
}

// includePath resolves an Include pattern as sshd does: a pattern beginning
// with a slash is absolute, and any other is relative to dir, the directory
// holding the main configuration. Nothing of it is reduced, for the walk to
// read two periods as the system does.
//
// Windows sshd follows the same rule, so a pattern beginning with a drive
// letter is relative to dir and matches nothing. After the slash it was seen
// to take a drive with a path from its root, and two slashes as the start of
// a network path; any other names a path on dir's drive.
func includePath(dir, pattern string) string {
	if !strings.HasPrefix(pattern, "/") {
		return dir + string(filepath.Separator) + filepath.FromSlash(pattern)
	}
	absolute := filepath.FromSlash(pattern)
	switch onDrive := absolute[1:]; {
	case filepath.VolumeName(absolute) != "":
		return absolute
	case filepath.VolumeName(onDrive) != "" && filepath.IsAbs(onDrive):
		return onDrive
	}
	return filepath.VolumeName(dir) + absolute
}

// directiveSetting is the setting a judged directive's arguments make, or the
// reason sshd refuses them.
func directiveSetting(keyword string, args []string) sshSetting {
	switch {
	case len(args) == 0 || args[0] == "":
		return sshSetting{found: true, rejected: "no value is given"}
	case len(args) > 1:
		return sshSetting{value: strings.Join(args, " "), found: true, rejected: "more than one value is given"}
	case !slices.Contains(sshdValues[keyword], strings.ToLower(args[0])):
		return sshSetting{value: args[0], found: true, rejected: "the value is not one sshd accepts"}
	default:
		return sshSetting{value: args[0], found: true}
	}
}

// splitSSHDLine splits one configuration line as a release of sshd does. The
// keyword, in lower case, ends at white space, an equals sign, or a double
// quote, and one equals sign may sit between it and the arguments; a blank
// line or comment has no keyword. How the arguments are split is the
// release's. With the release not known, a line both readings split alike is
// read, and one they split differently is an error.
func splitSSHDLine(line string, quoting sshdQuoting) (keyword string, args []string, err error) {
	if quoting == quotingUnknown {
		keyword, args, err = splitSSHDLine(line, quotingDouble)
		shellKeyword, shellArgs, shellErr := splitSSHDLine(line, quotingShell)
		if keyword != shellKeyword || !slices.Equal(args, shellArgs) || (err == nil) != (shellErr == nil) {
			return "", nil, errors.New("OpenSSH before 8.7 and from it read this line differently, and the release of sshd is not known")
		}
		return keyword, args, err
	}

	line = strings.TrimRight(strings.TrimLeft(line, sshdSpace), sshdLineEnd)
	if line == "" || line[0] == '#' {
		return "", nil, nil
	}
	if quoting == quotingDouble {
		line, _, _ = strings.Cut(line, "#")
	}
	keyword, rest, closed := sshdWord(line)
	keyword = strings.ToLower(keyword)
	switch {
	case !closed:
		return "", nil, errors.New("a quoted keyword is not closed")
	case quoting == quotingDouble:
		return keyword, doubleQuotedArgs(rest), nil
	case strings.HasPrefix(rest, "="):
		return keyword, nil, errors.New("more than one equals sign follows the keyword")
	}
	args, err = shellArgs(rest)
	return keyword, args, err
}

// sshdWord takes the first word of s as sshd takes a keyword on every
// release, and every argument before 8.7: it ends at white space or an equals
// sign, and a double quote in it is dropped and ends it at the next. One
// equals sign after the white space that ends it is skipped. closed is false
// for a quote with none to end it.
func sshdWord(s string) (word, rest string, closed bool) {
	end := strings.IndexAny(s, sshdSpace+"\"=")
	switch {
	case end < 0:
		return s, "", true
	case s[end] == '"':
		quoted, after, ok := strings.Cut(s[end+1:], "\"")
		return s[:end] + quoted, strings.TrimLeft(after, sshdSpace), ok
	}
	rest = strings.TrimLeft(s[end+1:], sshdSpace)
	if s[end] != '=' {
		rest = strings.TrimLeft(strings.TrimPrefix(rest, "="), sshdSpace)
	}
	return s[:end], rest, true
}

// doubleQuotedArgs splits arguments as sshd before 8.7 does: word by word,
// to the first that is empty or whose quote is not closed, where it stops
// reading the line. An empty first word is kept, as the value it refuses.
func doubleQuotedArgs(rest string) []string {
	var args []string
	for rest != "" {
		word, after, closed := sshdWord(rest)
		if !closed || word == "" && len(args) > 0 {
			break
		}
		args, rest = append(args, word), after
		if word == "" {
			break
		}
	}
	return args
}

// shellArgs splits arguments as sshd from 8.7 does: at spaces and tabs
// outside quotes, with single and double quotes dropped wherever they sit in
// a word, a backslash taken as itself except before a quote, a backslash, or
// a space outside quotes, and a word beginning with # ending the line. A
// quote left open is an error.
func shellArgs(rest string) ([]string, error) {
	var args []string
	for rest = strings.TrimLeft(rest, " \t"); rest != "" && rest[0] != '#'; rest = strings.TrimLeft(rest, " \t") {
		word, after, closed := shellWord(rest)
		if !closed {
			return nil, errors.New("a quoted value is not closed")
		}
		args, rest = append(args, word), after
	}
	return args, nil
}

// shellWord takes the first word of s by the rules shellArgs states. closed
// is false for a quote with none to end it.
func shellWord(s string) (word, rest string, closed bool) {
	var out []byte
	var quote byte
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && i+1 < len(s) && (strings.IndexByte(`'"\`, s[i+1]) >= 0 || quote == 0 && s[i+1] == ' '):
			i++
			out = append(out, s[i])
		case quote == 0 && (c == ' ' || c == '\t'):
			return string(out), s[i:], true
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case quote != 0 && c == quote:
			quote = 0
		default:
			out = append(out, c)
		}
	}
	return string(out), "", quote == 0
}

// checkSSHDConfig reads the OpenSSH server configuration at path, with every
// file it includes, and concludes the rules its directives decide. The path
// is walked once and the file read is the one the walk met, so nothing can
// be put in its place between the two, and one error distinguishes absent
// from unreadable. An absent file fails its own rule and leaves the directive
// rules unchecked; an unreadable one is an error on all of them. Where the
// platform defines the rule, each path component of the configuration and of
// every file it includes is judged for who controls it; the Include lines
// are followed for that before anything else, and a configuration not read
// to the end, or one sshd refuses, may include files that were not seen, so
// the rule does not pass on it. sshd is not asked whether it accepts a
// configuration that includes a path off its own volume. A configuration not read to the end is an
// error on every directive rule that did not fail: what was not read may set
// a directive, in a Match block as well as outside one, so no rule holds on
// the part that was read. Each directive finding carries where sshd listens,
// which decides how far it can be exploited from. platform says which rules
// the host's platform defines beyond those every platform has, and what its
// sshd does with a directive the configuration leaves unset. A configuration
// the host's sshd refuses is not judged: the server does not start with it,
// so every directive rule is unknown with what sshd said. Where sshd gave no
// answer the narration says why, for its release and for its acceptance each,
// and the configuration is judged as read.
func checkSSHDConfig(ctx context.Context, r *report, path string, platform sshdPlatform, host sshdHost, listeners Listeners) {
	directives := platform.directives()
	all := append(platform.directives(), platform.paths.keys()...)
	p, main, err := openSSHDConfig(ctx, path, filepath.Dir(path))
	defer func() { p.judgePaths(ctx, r, platform.paths) }()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		r.observed(ruleSSHDNoConfig, evidence(finding.KindFile, path))
		r.inconclusive(finding.ResultNotChecked, "OpenSSH configuration file not found: "+path, directives...)
		return
	case err != nil:
		r.inconclusive(finding.ResultError, fmt.Sprintf("cannot read OpenSSH configuration %s: %v", path, fspath.Cause(err)),
			append(all, ruleSSHDNoConfig)...)
		return
	}

	r.pass(ruleSSHDNoConfig)
	r.note(finding.SymbolInfo, "Configuration file: %s", path)

	release, releaseErr := host.release(ctx)
	reading := readingOf(release, releaseErr)
	p.walkIncludes(main, reading)
	verdict := p.accepted(ctx, host, path)
	if verdict.refused != "" {
		r.inconclusive(finding.ResultUnknown,
			"sshd refuses this configuration, so the server does not start with it: "+verdict.refused, all...)
		return
	}
	if releaseErr != nil {
		r.note(finding.SymbolWarning, "The sshd release could not be read: %v", releaseErr)
	}
	if verdict.undetermined != "" {
		r.note(finding.SymbolWarning, "Whether sshd accepts the configuration was not determined: %s", verdict.undetermined)
	}
	p.emptyDirectory = platform.emptyDirectory
	config, readErr := p.parse(ctx, main, path, reading)
	j := &sshJudge{
		r:        r,
		config:   config,
		readErr:  readErr,
		platform: platform,
		reach:    sshdListening(r, config, readErr, listeners),
		reached:  map[registry.FindingKey]bool{},
	}
	enabled := func(value string) bool { return strings.EqualFold(value, "yes") }

	j.directive(keywordRootLogin, sshRule{
		name:      directiveRootLogin,
		unsafe:    func(value string) bool { return !strings.EqualFold(value, "no") },
		unsafeKey: ruleSSHRootLogin,
		absentKey: platform.rootLoginUnset,
	})
	j.directive(keywordPasswordAuth, sshRule{
		name:      directivePasswordAuth,
		unsafe:    enabled,
		unsafeKey: ruleSSHPassword,
		absentKey: platform.passwordAuthUnset,
	})
	if platform.keyboardPasswords {
		j.keyboardPasswords()
	}
	if platform.emptyPasswords != "" {
		j.directive(keywordEmptyPasswords, sshRule{name: directiveEmptyPasswords, unsafe: enabled, unsafeKey: platform.emptyPasswords})
	}
	if readErr != nil {
		r.note(finding.SymbolWarning, "%s", j.unread())
		r.inconclusive(finding.ResultError, j.unread(), all...)
	}
}

// unread states that the configuration was not read to the end, and why.
func (j *sshJudge) unread() string {
	return fmt.Sprintf("OpenSSH configuration could not be read in full: %v", j.readErr)
}

// readingOf is how the sshd of release reads a configuration, or the zero
// value when the release could not be read.
func readingOf(release programRelease, err error) sshdReading {
	if err != nil {
		return sshdReading{}
	}
	reading := sshdReading{quoting: quotingDouble, loops: loopsPassed}
	if release.notBefore(sshdShellQuoting) {
		reading.quoting = quotingShell
	}
	if release.notBefore(sshdRefusesLoops) {
		reading.loops = loopsRefused
	}
	return reading
}

// passed are the errors of a directory sshd goes on past as one that holds
// nothing.
func (l sshdLoops) passed() []error {
	if l == loopsPassed {
		return []error{fspath.ErrLoop}
	}
	return nil
}

// explain says before err, which ended the expansion of an Include, what sshd
// does there where it is of a directory whose links lead back to one another.
func (l sshdLoops) explain(err error) error {
	switch {
	case !errors.Is(err, fspath.ErrLoop):
		return err
	case l == loopsRefused:
		return fmt.Errorf("sshd from OpenSSH 10.7 does not start where an Include lists a directory it cannot read: %w", err)
	default:
		return fmt.Errorf("sshd before OpenSSH 10.7 passes over a directory it cannot read, from 10.7 it does not start, and its release is not known: %w", err)
	}
}

// sshdAt is the sshd at path, run with the variables env states, or one that
// gives no answer when err says the program was not found.
func sshdAt(path string, env []string, err error) sshdHost {
	if err != nil {
		return sshdHost{
			release: func(context.Context) (programRelease, error) { return programRelease{}, err },
			accepts: func(context.Context, string) sshdVerdict { return sshdVerdict{undetermined: err.Error()} },
		}
	}
	return sshdHost{
		release: func(ctx context.Context) (programRelease, error) { return sshdRelease(ctx, env, path) },
		accepts: func(ctx context.Context, config string) sshdVerdict {
			_, stderr, err := hostcmd.RunWith(ctx, env, path, "-t", "-f", config)
			return sshdVerdictOf(string(stderr), err)
		},
	}
}

// sshdVerdictOf reads what sshd -t printed to stderr and how it ended.
// Neither its exit status nor a message naming a file and line tells a
// refusal alone: FreeBSD's sshd ends an accepted file it has no host key for
// on the status of a fault, and a deprecated keyword is named with its line
// in a file sshd accepts. So a refusal is a failed run that names a line for
// something other than a deprecation or says one of sshdRefusals, an accepted
// file a run that succeeded or ended on the host keys, and anything else is
// no answer.
func sshdVerdictOf(stderr string, failed error) sshdVerdict {
	if failed == nil {
		return sshdVerdict{}
	}
	var faults []string
	last := ""
	for _, line := range strings.Split(stderr, "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		last = line
		if refusesConfig(line) {
			faults = append(faults, line)
		}
	}
	switch {
	case len(faults) > 0:
		return sshdVerdict{refused: strings.Join(faults, "; ")}
	case slices.ContainsFunc(sshdHostKeyComplaints, func(complaint string) bool { return strings.Contains(last, complaint) }):
		return sshdVerdict{}
	case last == "":
		return sshdVerdict{undetermined: failed.Error()}
	default:
		return sshdVerdict{undetermined: fmt.Sprintf("%v: %s", failed, last)}
	}
}

// refusesConfig reports whether a message of a failed run says what of the
// configuration sshd refused.
func refusesConfig(message string) bool {
	if namesConfigLine(message) {
		return !strings.Contains(message, sshdDeprecated)
	}
	return slices.ContainsFunc(sshdRefusals, func(refusal string) bool { return strings.HasPrefix(message, refusal) })
}

// namesConfigLine reports whether a message of sshd names a line of a
// configuration file, as "/etc/ssh/sshd_config line 3: ..." and
// "/etc/ssh/sshd_config: line 2: ..." do.
func namesConfigLine(message string) bool {
	_, after, ok := strings.Cut(message, " line ")
	digits := len(after) - len(strings.TrimLeft(after, "0123456789"))
	return ok && digits > 0 && strings.HasPrefix(after[digits:], ":")
}

// sshdRelease asks the sshd at path, run with the variables env states, for
// its release. Every release prints it for -V: from 9.2 as the answer, and
// before it, where the option is not known, above the usage it then exits on.
func sshdRelease(ctx context.Context, env []string, path string) (programRelease, error) {
	stdout, stderr, err := hostcmd.RunWith(ctx, env, path, "-V")
	release, ok := parseSSHDRelease(string(stdout) + string(stderr))
	switch {
	case ok:
		return release, nil
	case err != nil:
		return programRelease{}, fmt.Errorf("%s -V: %w", path, err)
	default:
		return programRelease{}, fmt.Errorf("%s -V printed no release", path)
	}
}

// parseSSHDRelease reads the release in what sshd -V prints, such as
// "OpenSSH_8.0p1, OpenSSL 1.1.1k" and "OpenSSH_for_Windows_9.5p2, LibreSSL
// 3.8.2".
func parseSSHDRelease(output string) (programRelease, bool) {
	_, text, ok := strings.Cut(output, sshdReleasePrefix)
	if !ok {
		return programRelease{}, false
	}
	text = strings.TrimPrefix(text, sshdWindowsBuild)
	return parseRelease(text[:len(text)-len(strings.TrimLeft(text, "0123456789."))])
}

// sshdListening records where sshd listens: the TCP sockets listening on the
// ports its configuration names, whichever process holds them, because a
// socket-activated sshd is listened for by the service manager. A
// configuration not read to the end may name ports that were not read, so
// where sshd listens is then undetermined.
func sshdListening(r *report, config sshConfig, readErr error, listeners Listeners) finding.Evidence {
	if readErr != nil {
		return undeterminedListening(r, sshdSubject, "the OpenSSH configuration was not read in full, so the ports it names are not known")
	}
	ports := config.listeningPorts()
	return listeningEvidence(r, sshdSubject, listeners, func(s sockets.Socket) bool {
		port, ok := s.Port()
		return ok && (s.Protocol == sockets.TCP || s.Protocol == sockets.TCP6) && slices.Contains(ports, port)
	})
}

// observe records that key's condition was seen on subjects, with where sshd
// listens the first time the key is raised.
func (j *sshJudge) observe(key registry.FindingKey, subjects ...finding.Evidence) {
	if !j.reached[key] {
		j.reached[key] = true
		subjects = append(subjects, j.reach)
	}
	j.r.observed(key, subjects...)
}

// directive concludes the rules one directive decides, from its setting in
// effect and from each Match block that sets it for the connections it
// matches. An absent directive is a
// third condition rather than a variant of either value where the platform
// states no default for it, because sshd applies its own default to what the
// configuration does not say, and that default is then not visible in the
// configuration being audited. Where the platform states the default, an
// absent directive is judged by it and the evidence says the value is the
// default. A directive not found in a configuration that could not be read to
// the end is not an absence: the part that was not read may have set it, which
// checkSSHDConfig states on every rule. A value sshd refuses is not judged,
// because the server does not start with it. A Match block that sets an unsafe value fails the rule
// for the connections it matches, whatever the global setting, and its
// criteria are recorded with the value.
func (j *sshJudge) directive(keyword string, rule sshRule) {
	global, criteria, blocks := j.config.inEffect(keyword)
	byDefault, stated := j.platform.defaults[keyword]
	switch {
	case !global.found && j.readErr != nil:
	case !global.found && stated && rule.unsafe(byDefault):
		j.observe(rule.unsafeKey, defaultEvidence(rule.name, byDefault))
	case !global.found && stated:
		j.r.pass(rule.unsafeKey)
		j.r.note(finding.SymbolInfo, "%s is not set; its default on this platform is %s", rule.name, byDefault)
	case !global.found:
		j.r.inconclusive(finding.ResultNotChecked,
			rule.name+" is not set; the sshd default applies and is not read", rule.unsafeKey)
		if rule.absentKey != "" {
			j.observe(rule.absentKey, evidence(finding.KindDirective, rule.name, fact(finding.FactState, "not set")))
		}
	case global.rejected != "":
		j.r.inconclusive(finding.ResultUnknown, rejectedReason(rule.name, global), rule.unsafeKey)
		j.r.pass(rule.absentKey)
	case rule.unsafe(global.value):
		j.observe(rule.unsafeKey, directiveEvidence(rule.name, global.value, criteria))
		j.r.pass(rule.absentKey)
	default:
		j.r.pass(rule.unsafeKey, rule.absentKey)
	}

	for _, block := range blocks {
		setting := block.settings[keyword]
		switch {
		case setting.rejected != "":
			j.r.inconclusive(finding.ResultUnknown, rejectedReason(rule.name, setting)+" (Match "+block.criteria+")", rule.unsafeKey)
		case rule.unsafe(setting.value):
			j.observe(rule.unsafeKey, directiveEvidence(rule.name, setting.value, block.criteria))
		}
	}
}

// directiveEvidence is the evidence of a directive the configuration sets,
// with the criteria of the Match block that sets it, empty outside one.
func directiveEvidence(name, value, criteria string) finding.Evidence {
	facts := []finding.Fact{fact(finding.FactValue, value)}
	if criteria != "" {
		facts = append(facts, fact(finding.FactMatch, criteria))
	}
	return evidence(finding.KindDirective, name, facts...)
}

// defaultEvidence is the evidence of a directive the configuration does not
// set, with the default the platform states for it.
func defaultEvidence(name, byDefault string) finding.Evidence {
	return evidence(finding.KindDirective, name, fact(finding.FactValue, byDefault), fact(finding.FactState, sshdDefaultState))
}

// inForce returns the value of a directive in effect: the one the
// configuration sets, or the platform's stated default, with its evidence. When there is none to judge, unjudged is the result that says so
// and reason why: sshd refuses the value, the configuration was not read to
// the end, or nothing states the default.
func (j *sshJudge) inForce(keyword, name string) (value string, subject finding.Evidence, unjudged finding.Result, reason string) {
	global, criteria, _ := j.config.inEffect(keyword)
	byDefault, stated := j.platform.defaults[keyword]
	switch {
	case global.found && global.rejected != "":
		return "", subject, finding.ResultUnknown, rejectedReason(name, global)
	case global.found:
		return global.value, directiveEvidence(name, global.value, criteria), "", ""
	case j.readErr != nil:
		return "", subject, finding.ResultError, j.unread()
	case stated:
		return byDefault, defaultEvidence(name, byDefault), "", ""
	default:
		return "", subject, finding.ResultNotChecked, name + " is not set; the sshd default applies and is not read"
	}
}

// keyboardPasswords fails the password rule where sshd accepts a password
// through keyboard-interactive authentication: KbdInteractiveAuthentication
// and UsePAM both in force as yes, set or by default. sshd_config(5), under
// UsePAM: "Because PAM keyboard-interactive authentication usually serves an
// equivalent role to password authentication, you should disable either
// PasswordAuthentication or KbdInteractiveAuthentication." With UsePAM no,
// sshd was seen to offer the method and refuse the password, so nothing is
// judged then. A Match block that turns the method on for the connections it
// matches fails the rule with its criteria; UsePAM is set in none but Match
// all. The
// rule's pass is left to the directive that judges PasswordAuthentication,
// so this only ever adds a way in or says why it could not tell.
func (j *sshJudge) keyboardPasswords() {
	enabled := func(value string) bool { return strings.EqualFold(value, "yes") }

	pam, pamSubject, unjudged, reason := j.inForce(keywordUsePAM, directiveUsePAM)
	switch {
	case unjudged != "":
		j.r.inconclusive(unjudged, reason, ruleSSHPassword)
		return
	case !enabled(pam):
		return
	}

	// UsePAM is recorded once, beside the first setting that makes it matter.
	var pamShown bool
	keyboard, keyboardSubject, unjudged, reason := j.inForce(keywordKeyboard, directiveKeyboard)
	switch {
	case unjudged != "":
		j.r.inconclusive(unjudged, reason, ruleSSHPassword)
	case enabled(keyboard):
		j.observe(ruleSSHPassword, keyboardSubject, pamSubject)
		pamShown = true
	}

	_, _, blocks := j.config.inEffect(keywordKeyboard)
	for _, block := range blocks {
		setting := block.settings[keywordKeyboard]
		switch {
		case setting.rejected != "":
			j.r.inconclusive(finding.ResultUnknown, rejectedReason(directiveKeyboard, setting)+" (Match "+block.criteria+")", ruleSSHPassword)
		case enabled(setting.value):
			subjects := []finding.Evidence{directiveEvidence(directiveKeyboard, setting.value, block.criteria)}
			if !pamShown {
				subjects, pamShown = append(subjects, pamSubject), true
			}
			j.observe(ruleSSHPassword, subjects...)
		}
	}
}

// rejectedReason states that sshd refuses a directive's setting and why.
func rejectedReason(name string, setting sshSetting) string {
	return fmt.Sprintf("sshd refuses %s %q: %s, so the server does not start with this configuration", name, setting.value, setting.rejected)
}
