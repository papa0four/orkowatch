// internal/wildcard/wildcard_test.go

package wildcard

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// The names each pattern is matched against, in the order they are listed.
var names = strings.Fields("! - 1 A [ ] ^ a b c x [!a a[ a] b] bx .x a.b \\ é")

// Each answer was the program's own: the files OpenSSH 10.0 read for an
// Include of the pattern, and the names fnmatch(3) of glibc 2.41 and fnmatch(9)
// of FreeBSD 15.1 took.
func TestMatchesAsTheProgramsWereSeenTo(t *testing.T) {
	cases := []struct{ pattern, openSSH, glibc, kernel string }{
		{"[!a]", "! - 1 A [ ] ^ b c x \\", "=", "="},
		{"[^a]", "^ a", "! - 1 A [ ] ^ b c x \\", "! - 1 A [ ] ^ b c x \\"},
		{"[!^a]", "! - 1 A [ ] b c x \\", "=", "="},
		{"[^!a]", "! ^ a", "- 1 A [ ] ^ b c x \\", "- 1 A [ ] ^ b c x \\"},
		{"[]a]", "] a", "=", "="},
		{"[!]a]", "! - 1 A [ ^ b c x \\", "=", "="},
		{"[a-c]", "a b c", "=", "="},
		{"[!a-c]", "! - 1 A [ ] ^ x \\", "=", "="},
		{"[a-]", "- a", "=", "="},
		{"[-a]", "- a", "=", "="},
		{"[a-c-1]", "- 1 a b c", "=", "="},
		{"[A-c]", "A [ ] ^ a b c \\", "=", "="},
		{"[c-a]", "", "=", "="},
		{"[!c-a]", "! - 1 A [ ] ^ a b c x \\", "=", "="},
		{"[!a", "[!a", "=", "="},
		{"[", "[", "=", "="},
		{"[]", "", "=", "="},
		{"[!]", "", "=", "="},
		{"[^]", "^", "", ""},
		{"a[", "a[", "=", "="},
		{"*[", "[ a[", "=", "="},
		{"[a]]", "a]", "=", "="},
		{"[[a]", "[ a", "=", "="},
		{"[!!a]", "- 1 A [ ] ^ b c x \\", "=", "="},
		{"[[:alpha:]]", "A a b c x", "=", "a]"},
		{"[[:digit:]]", "1", "=", ""},
		{"[![:alpha:]]", "! - 1 [ ] ^ \\", "=", "b]"},
		{"[[:alpha:]1-]", "- 1 A a b c x", "=", ""},
		{"[[:digit:][:upper:]]", "1 A", "=", ""},
		{"[[:bogus:]]", "", "=", "b]"},
		{"[[:alpha]", "[ a", "=", "="},
		{"[\\]a]", "] a", "=", "="},
		{"[\\!a]", "! a", "=", "="},
		{"[a\\]b]", "] a b", "=", "="},
		{"[a\\-c]", "- a c", "=", "="},
		{"[a-\\c]", "a b c", "=", "="},
		{"[\\\\]", "\\", "=", "="},
		{"\\a", "a", "=", "="},
		{"\\*", "", "=", "="},
		{"a\\", "", "=", "="},
		{"[*]", "", "=", "="},
		{"[!a]x", "bx .x", "=", "="},
		{"*[!b]*", "! - 1 A [ ] ^ a c x [!a a[ a] b] bx .x a.b \\ é", "=", "="},
		{"?", "! - 1 A [ ] ^ a b c x \\", "=", "="},
		{"??", "a[ a] b] bx .x é", "=", "="},
		{"*x", "x bx .x", "=", "="},
		{"*a*", "a [!a a[ a] a.b", "=", "="},
		{"**.*", ".x a.b", "=", "="},
	}
	for _, c := range cases {
		for _, asked := range []struct {
			program string
			dialect Dialect
			want    string
		}{{"sshd", OpenSSH, c.openSSH}, {"glibc", Glibc, c.glibc}, {"ipfw", FreeBSDKernel, c.kernel}} {
			want := asked.want
			if want == "=" {
				want = c.openSSH
			}
			var got []string
			for _, name := range names {
				if asked.dialect.Match(c.pattern, name) {
					got = append(got, name)
				}
			}
			if !slices.Equal(got, strings.Fields(want)) {
				t.Errorf("%s: %q matched %q, want %q", asked.program, c.pattern, got, want)
			}
		}
	}
}

// Each class takes the characters of ASCII that POSIX gives it in the C
// locale, and none above.
func TestClasses(t *testing.T) {
	visible := "!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"
	const lowers, uppers, digits = "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"
	control := "\x7f"
	for c := range byte(' ') {
		control += string(rune(c))
	}
	members := map[string]string{
		"alnum": lowers + uppers + digits, "alpha": lowers + uppers, "blank": " \t", "cntrl": control, "digit": digits, "graph": visible,
		"lower": lowers, "print": visible + " ", "punct": "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", "space": " \t\n\v\f\r", "upper": uppers, "xdigit": digits + "abcdefABCDEF",
	}
	if len(members) != len(classNames) {
		t.Errorf("%d classes, want %d", len(classNames), len(members))
	}
	for class, takes := range members {
		elements, _ := OpenSSH.Path("[[:" + class + ":]]")
		for c := range 256 {
			if got, want := elements[0].Match(string([]byte{byte(c)})), strings.IndexByte(takes, byte(c)) >= 0; got != want {
				t.Errorf("%s takes %q: %t, want %t", class, byte(c), got, want)
			}
		}
	}
}

// A pattern of paths is split at its slashes, quoted ones as well, and one
// whose bracket holds a slash matches nothing, as sshd was seen to read no file
// for [a/b].
func TestPath(t *testing.T) {
	cases := map[string]struct {
		literals []string
		possible bool
	}{
		"etc/ssh/a.conf":  {[]string{"etc", "ssh", "a.conf"}, true},
		"/etc//ssh\\/a":   {[]string{"etc", "ssh", "a"}, true},
		"d/":              {[]string{"d", "."}, true},
		"/":               {[]string{"."}, true},
		"":                {[]string{"."}, true},
		"d/\\*\\[x":       {[]string{"d", "*[x"}, true},
		"d/[x/y":          {[]string{"d", "[x", "y"}, true},
		"d/*/x":           {[]string{"d", "?", "x"}, true},
		"d/[a/b]":         {nil, false},
		"d/[/]":           {nil, false},
		"*/x[[:bogus:]]y": {nil, false},
		"[[:alpha:]":      {nil, false},
	}
	for pattern, want := range cases {
		elements, possible := OpenSSH.Path(pattern)
		var got []string
		for _, element := range elements {
			name, literal := element.Literal()
			if !literal {
				name = "?"
			}
			got = append(got, name)
		}
		if possible != want.possible || !slices.Equal(got, want.literals) {
			t.Errorf("%q = %q, %t, want %q, %t", pattern, got, possible, want.literals, want.possible)
		}
	}
}

// An asterisk stays within one element.
func TestMatchIsByElement(t *testing.T) {
	for pattern, want := range map[string]bool{"net/*/conf": true, "net/ip[!x]4/conf": true, "net/*": false, "*": false, "net/ipv4/conf/x": false} {
		if got := Glibc.Match(pattern, "net/ipv4/conf"); got != want {
			t.Errorf("%q: %t, want %t", pattern, got, want)
		}
	}
}

// Only a period written as one, quoted or not, begins a pattern for a name
// that begins with one.
func TestDotted(t *testing.T) {
	for pattern, want := range map[string]bool{".*": true, "\\.*": true, "[.]x": false, "*": false, "?x": false} {
		elements, _ := OpenSSH.Path(pattern)
		if got := elements[0].Dotted(); got != want {
			t.Errorf("%q: %t, want %t", pattern, got, want)
		}
	}
}

// Brackets that nothing closes take time in their number, and not in its
// square: a file of the host may hold a line of any length.
func TestOpenBracketsAreReadOnce(t *testing.T) {
	const many = 1_000_000
	brackets := strings.Repeat("[", many)
	began := time.Now()
	elements, _ := Glibc.Path(brackets)
	if name, literal := elements[0].Literal(); !literal || name != brackets {
		t.Error("brackets that are not closed do not stand for themselves")
	}
	if took := time.Since(began); took > 10*time.Second {
		t.Errorf("took %v", took)
	}
}

// Many asterisks take no more time than their number and the name's length
// make: with every one tried again, this would not end.
func TestAsterisksAreNotTriedAgain(t *testing.T) {
	const many, long = 200, 20_000
	if OpenSSH.Match(strings.Repeat("a*", many)+"b", strings.Repeat("a", long)) {
		t.Error("matched a name with no b")
	}
}
