// internal/render/evidence_test.go

package render

import (
	"strconv"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/security/finding"
)

// An evidence entry occupies one line whatever it holds. A saved report is a
// file, so its fact names are as untrusted as the subjects and values a host
// supplies, and none of the three may carry a control character to the
// terminal.
func TestEvidenceTextEscapesEveryPart(t *testing.T) {
	plain := finding.Evidence{Kind: finding.KindFile, Subject: `C:\Users\a b`, Facts: []finding.Fact{
		{Name: finding.FactMode, Value: "-rw-r--r--"},
	}}
	if got, want := EvidenceText(plain), `- C:\Users\a b  mode=-rw-r--r--`; got != want {
		t.Errorf("printable text: %q, want %q", got, want)
	}

	const escape = "\x1b[2J"
	for part, entry := range map[string]finding.Evidence{
		"subject": {Subject: "a" + escape},
		"name":    {Subject: "a", Facts: []finding.Fact{{Name: finding.FactName("mode" + escape), Value: "x"}}},
		"value":   {Subject: "a", Facts: []finding.Fact{{Name: finding.FactMode, Value: "x\n" + escape}}},
	} {
		got := EvidenceText(entry)
		if strings.ContainsAny(got, "\x1b\n") {
			t.Errorf("a control character in the %s reached the line: %q", part, got)
		}
	}
}

// HostLines quotes each line that is not printable and leaves every other as
// it is, a line that opens with a quote among them, so text it has already
// given, or HostText has, comes back unchanged. A carriage return ending a
// line is dropped.
func TestHostLines(t *testing.T) {
	for text, want := range map[string]string{
		"":                            "",
		"one\ntwo":                    "one\ntwo",
		"one\r\ntwo":                  "one\ntwo",
		"one\n\x1b[2Jtwo\nthree":      "one\n\"\\x1b[2Jtwo\"\nthree",
		"a\ttab":                      `"a\ttab"`,
		`"north wall" of the shelf`:   `"north wall" of the shelf`,
		"bad \xff byte":               `"bad \xff byte"`,
		`C:\Users\a b` + "\n" + `"q"`: `C:\Users\a b` + "\n" + `"q"`,
	} {
		got := HostLines(text)
		if got != want {
			t.Errorf("%q is given as %q, want %q", text, got, want)
		}
		if again := HostLines(got); again != got {
			t.Errorf("%q, given again, is %q", got, again)
		}
		if strings.ContainsFunc(strings.ReplaceAll(got, "\n", ""), func(r rune) bool { return !strconv.IsPrint(r) }) {
			t.Errorf("%q still holds a character that is not printable: %q", text, got)
		}
	}
	if got := HostLines(HostText("a\x1b")); got != `"a\x1b"` {
		t.Errorf("text HostText quoted is given as %q", got)
	}
}
