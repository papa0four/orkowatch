// internal/wildcard/wildcard.go

// Package wildcard matches names with the patterns in a host's configuration,
// each as the program that reads it does. path.Match is Go's own form of them,
// in which [!a] is an exclamation mark or an a: every program named here takes
// it for any character but a, as glob(7) and POSIX do.
//
// A pattern is matched byte by byte, as sshd was seen to match it. The names
// the others match are in ASCII.
package wildcard

import (
	"slices"
	"strings"
)

// Dialect is how a program reads what is between brackets, which is where
// they differ. In all of them an exclamation mark that comes first leaves the
// characters out, a backslash makes the next character stand for itself, and
// a bracket that is not closed stands for itself.
type Dialect int

const (
	// caret is a circumflex that leaves out as an exclamation mark does.
	// POSIX leaves its meaning open.
	caret Dialect = 1 << iota

	// classes is a class named between colons, as [:alpha:] is.
	classes

	// OpenSSH is how sshd reads Include. It has a glob of its own on every
	// platform (openbsd-compat/glob.c), whatever the C library's does.
	OpenSSH = classes

	// Glibc is glob(3) and fnmatch(3) of the GNU C library.
	Glibc = caret | classes

	// FreeBSDKernel is fnmatch(9), by which ipfw matches an interface.
	FreeBSDKernel = caret
)

type (
	// Pattern is one element of a pattern of paths: what is between two
	// slashes.
	Pattern struct{ parts []part }

	// part is what matches one character, or with any set, however many
	// there are.
	part struct {
		one *set
		any bool

		// char is the character of a part that has no other, and plain says
		// that it is one.
		char  byte
		plain bool
	}

	// set is the characters a part takes, a bit for each.
	set [256 / wordBits]uint64

	// token is a character of a pattern. A quoted one stands for itself.
	token struct {
		char   byte
		quoted bool
	}
)

var (
	opening = token{char: '['}
	closing = token{char: ']'}
	colon   = token{char: ':'}
	hyphen  = token{char: '-'}
)

// classNames are the classes POSIX names, as the C locale has them.
var classNames = map[string]func(c byte) bool{
	"alnum":  func(c byte) bool { return letter(c) || digit(c) },
	"alpha":  letter,
	"blank":  func(c byte) bool { return c == ' ' || c == '\t' },
	"cntrl":  func(c byte) bool { return c < ' ' || c == del },
	"digit":  digit,
	"graph":  graphic,
	"lower":  lower,
	"print":  func(c byte) bool { return graphic(c) || c == ' ' },
	"punct":  func(c byte) bool { return graphic(c) && !letter(c) && !digit(c) },
	"space":  func(c byte) bool { return c == ' ' || '\t' <= c && c <= '\r' },
	"upper":  upper,
	"xdigit": func(c byte) bool { return digit(c) || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F' },
}

// wordBits is how many characters each word of a set holds.
const wordBits = 64

// del is the last character of ASCII, which controls and is not seen.
const del = 0x7f

func lower(c byte) bool   { return 'a' <= c && c <= 'z' }
func upper(c byte) bool   { return 'A' <= c && c <= 'Z' }
func letter(c byte) bool  { return lower(c) || upper(c) }
func digit(c byte) bool   { return '0' <= c && c <= '9' }
func graphic(c byte) bool { return ' ' < c && c < del }

// Path reads a pattern of paths into its elements. An empty one is left out,
// and a pattern that ends in a slash ends in a period, since it asks for a
// directory, as does one that has no element. It reports false for a pattern
// that matches nothing whatever is there: one that names a class there is
// none of, or has a slash between its brackets.
func (d Dialect) Path(pattern string) ([]Pattern, bool) {
	var elements []Pattern
	var parts []part
	text := tokens(pattern)
	last := len(text) - 1
	for last >= 0 && text[last] != closing {
		last--
	}
	for i := 0; i < len(text); i++ {
		switch t := text[i]; {
		case t.char == '/':
			if len(parts) > 0 {
				elements, parts = append(elements, Pattern{parts}), nil
			}
		case t == opening:
			one, length, closed := d.bracket(text[i+1:], last-(i+1))
			switch {
			case !closed:
				parts = append(parts, plain(t.char))
			case *one == set{}:
				return nil, false
			default:
				parts = append(parts, part{one: one})
				i += length
			}
		case t == token{char: '?'}:
			parts = append(parts, part{one: new(set).complement()})
		case t == token{char: '*'}:
			parts = append(parts, part{any: true})
		default:
			parts = append(parts, plain(t.char))
		}
	}
	if len(parts) == 0 {
		parts = []part{plain('.')}
	}
	return append(elements, Pattern{parts}), true
}

// Match reports whether pattern takes in name, element by element: a slash is
// matched by a slash alone.
func (d Dialect) Match(pattern, name string) bool {
	elements, possible := d.Path(pattern)
	names := strings.Split(name, "/")
	return possible && slices.EqualFunc(elements, names, Pattern.Match)
}

// Literal is the one name p matches, where it has no wildcard.
func (p Pattern) Literal() (name string, ok bool) {
	literal := make([]byte, 0, len(p.parts))
	for _, each := range p.parts {
		if !each.plain {
			return "", false
		}
		literal = append(literal, each.char)
	}
	return string(literal), true
}

// Dotted reports whether p begins with a period, which a shell's pattern has
// to for a name that begins with one.
func (p Pattern) Dotted() bool { return len(p.parts) > 0 && p.parts[0] == plain('.') }

// Match reports whether p matches the whole of name. An asterisk is taken as
// far as the one after it, or the end, needs, and no earlier one is tried
// again, so the time is at most the product of the two lengths.
func (p Pattern) Match(name string) bool {
	at, in := 0, 0
	after, from := -1, 0
	for in < len(name) || at < len(p.parts) {
		switch {
		case at < len(p.parts) && p.parts[at].any:
			at++
			after, from = at, in
		case at < len(p.parts) && in < len(name) && p.parts[at].takes(name[in]):
			at++
			in++
		case after >= 0 && from < len(name):
			from++
			at, in = after, from
		default:
			return false
		}
	}
	return true
}

func plain(c byte) part { return part{char: c, plain: true} }

func (p part) takes(c byte) bool {
	if p.plain {
		return c == p.char
	}
	return p.one.has(c)
}

func (s *set) has(c byte) bool { return s[c/wordBits]&(1<<(c%wordBits)) != 0 }

func (s *set) add(first, last byte) {
	for c := int(first); c <= int(last); c++ {
		s[c/wordBits] |= 1 << (c % wordBits)
	}
}

func (s *set) addClass(is func(c byte) bool) {
	for c := range len(s) * wordBits {
		if is(byte(c)) {
			s.add(byte(c), byte(c))
		}
	}
}

func (s *set) complement() *set {
	var others set
	for i := range s {
		others[i] = ^s[i]
	}
	return &others
}

// tokens reads the backslashes of a pattern. One at its end stands for
// itself.
func tokens(pattern string) []token {
	read := make([]token, 0, len(pattern))
	for i := 0; i < len(pattern); i++ {
		quoted := pattern[i] == '\\'
		if quoted && i+1 < len(pattern) {
			i++
		}
		read = append(read, token{char: pattern[i], quoted: quoted})
	}
	return read
}

// bracket reads what follows an opening bracket: the characters it takes and
// how much of text it is, with the bracket that closes it. The first
// character is one of them even where it is a closing bracket. The set is
// empty for one that nothing matches. last is where in text the last closing
// bracket is, below 0 for none: a pattern of many opening ones would be
// searched for it to the end for each.
func (d Dialect) bracket(text []token, last int) (taken *set, length int, closed bool) {
	at := 0
	negated := len(text) > 0 && (text[0] == token{char: '!'} || d&caret != 0 && text[0] == token{char: '^'})
	if negated {
		at++
	}
	if last <= at {
		return nil, 0, false
	}
	taken = new(set)
	for first := true; first || text[at] != closing; first = false {
		class, after := d.class(text[at:])
		switch {
		case after > 0:
			is, known := classNames[class]
			// A bracket that nothing closes after a class ends sshd before
			// it reads the file, up to OpenSSH 10.6.
			if !known || last < at+after {
				return new(set), 0, true
			}
			taken.addClass(is)
			at += after
		case text[at+1] == hyphen && text[at+2] != closing:
			taken.add(text[at].char, text[at+2].char)
			at += len("a-b")
		default:
			taken.add(text[at].char, text[at].char)
			at++
		}
	}
	length = at + 1
	if slices.ContainsFunc(text[:length], func(t token) bool { return t.char == '/' }) {
		return new(set), length, true
	}
	if negated {
		taken = taken.complement()
	}
	return taken, length, true
}

// class reads the class text begins with, as [:alpha:] is one, and how much
// of text it is, which is nothing where there is none.
func (d Dialect) class(text []token) (name string, length int) {
	if d&classes == 0 || len(text) < len("[:") || text[0] != opening || text[1] != colon {
		return "", 0
	}
	var letters []byte
	for i, t := range text[len("[:"):] {
		if t == colon {
			if end := i + len("[::]"); end <= len(text) && text[end-1] == closing {
				return string(letters), end
			}
			break
		}
		letters = append(letters, t.char)
	}
	return "", 0
}
