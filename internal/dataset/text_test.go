// internal/dataset/text_test.go

package dataset

import (
	"fmt"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// Text kept from a source is refused when it is empty, longer than MaxText,
// or holds a character a terminal would act on, and is kept otherwise.
func TestCheckText(t *testing.T) {
	if err := CheckText("a name", "curl"); err != nil {
		t.Errorf("a plain name was refused: %v", err)
	}
	if err := CheckText("a name", strings.Repeat("a", MaxText)); err != nil {
		t.Errorf("a name of the most a text may hold was refused: %v", err)
	}
	for value, want := range map[string]string{
		"":                             "a name is empty",
		strings.Repeat("a", MaxText+1): "a name is longer than 1024 bytes",
		"cu\x1b[2Jrl":                  "a name holds a control character",
		"line\nbreak":                  "a name holds a control character",
	} {
		if err := CheckText("a name", value); err == nil || err.Error() != want {
			t.Errorf("%q gave %v, want %q", value, err, want)
		}
	}
}

// Text a refusal quotes from a source is shown with each control character
// as a question mark and cut at MaxText, so a refusal cannot act on the
// terminal that shows it or run on without end.
func TestPrintable(t *testing.T) {
	if got := Printable("cu\x1b[2Jrl\n"); got != "cu?[2Jrl?" {
		t.Errorf("control characters shown as %q", got)
	}
	if got := Printable(strings.Repeat("a", MaxText+5)); got != strings.Repeat("a", MaxText)+"..." {
		t.Errorf("a long text shown as %d bytes", len(got))
	}
	if got := Printable("curl"); got != "curl" {
		t.Errorf("plain text shown as %q", got)
	}
	if got := Printable(strings.Repeat("a", MaxText-1) + "\u00e9b"); got != strings.Repeat("a", MaxText-1)+"..." {
		t.Errorf("a text whose character straddles the limit ends %q", got[MaxText-4:])
	}
}

// A source's prose is kept with each run of white space as one space, and
// whole when it fits; a longer one is ended at the last word that fits, or at
// the last character where it has no word that does, and is said to be cut.
func TestAbridged(t *testing.T) {
	words := strings.Repeat("word ", MaxText/5)
	for name, c := range map[string]struct {
		text, want string
		cut        bool
	}{
		"white space folded":         {"  a heap\n\toverflow \r\n in  it ", "a heap overflow in it", false},
		"nothing":                    {" \n ", "", false},
		"the most a text may hold":   {strings.Repeat("a", MaxText), strings.Repeat("a", MaxText), false},
		"the most, after folding":    {strings.Repeat("a", MaxText-2) + " \n b ", strings.Repeat("a", MaxText-2) + " b", false},
		"cut inside a word":          {words + "overflowing", strings.TrimSuffix(words, " "), true},
		"cut where a word ends":      {"b " + strings.Repeat("a", MaxText-2) + " more", "b " + strings.Repeat("a", MaxText-2), true},
		"cut before the space":       {strings.Repeat("a", MaxText-1) + " more", strings.Repeat("a", MaxText-1), true},
		"no word that fits":          {strings.Repeat("a", MaxText+5), strings.Repeat("a", MaxText), true},
		"a character over the limit": {strings.Repeat("a", MaxText-1) + "\u00e9b", strings.Repeat("a", MaxText-1), true},
	} {
		got, cut := abridged(c.text)
		if got != c.want || cut != c.cut {
			t.Errorf("%s: kept %d bytes ending %q, cut %v; want %d bytes ending %q, cut %v", name, len(got), tail(got), cut, len(c.want), tail(c.want), c.cut)
		}
		if err := CheckText("a description", got); got != "" && err != nil {
			t.Errorf("%s: what was kept is refused: %v", name, err)
		}
	}
}

// tail is the end of text, as a failure quotes it.
func tail(text string) string {
	return text[max(0, len(text)-12):]
}

// Prose a dataset kept is refused when it holds what CheckText refuses, or
// is said to be cut and holds nothing; prose that holds nothing and is not
// cut is none, and is not refused.
func TestCheckAbridged(t *testing.T) {
	for name, c := range map[string]struct {
		kept string
		cut  bool
		want string
	}{
		"prose":               {"a heap overflow", false, ""},
		"prose that was cut":  {strings.Repeat("a", MaxText), true, ""},
		"none":                {"", false, ""},
		"cut to nothing":      {"", true, "a description is said to be cut and holds no text"},
		"several lines":       {"a heap\noverflow", false, "a description holds a control character"},
		"longer than is kept": {strings.Repeat("a", MaxText+1), true, "a description is longer than 1024 bytes"},
	} {
		err := CheckAbridged("a description", c.kept, c.cut)
		if got := fmt.Sprint(err); c.want == "" && err != nil || c.want != "" && got != c.want {
			t.Errorf("%s: gave %v, want %q", name, err, c.want)
		}
	}
}

// A description kept by a dataset whose records state it on their own page is
// refused where CheckAbridged refuses it, and where it is said to be read at
// an address of its own.
func TestCheckOwnPage(t *testing.T) {
	for name, c := range map[string]struct {
		kept vulnrecord.Text
		want string
	}{
		"a description":      {vulnrecord.Text{Text: "a heap overflow", Cut: true}, ""},
		"none":               {vulnrecord.Text{}, ""},
		"cut to nothing":     {vulnrecord.Text{Cut: true}, "a description is said to be cut and holds no text"},
		"several lines":      {vulnrecord.Text{Text: "a heap\noverflow"}, "a description holds a control character"},
		"an address":         {vulnrecord.Text{Text: "a heap overflow", Address: "https://pages.example/1"}, "a description is said to be read somewhere but its record's page"},
		"an address of none": {vulnrecord.Text{Address: "https://pages.example/1"}, "a description is said to be read somewhere but its record's page"},
	} {
		err := CheckOwnPage("a description", c.kept)
		if got := fmt.Sprint(err); c.want == "" && err != nil || c.want != "" && got != c.want {
			t.Errorf("%s: gave %v, want %q", name, err, c.want)
		}
	}
}

// A description kept by a dataset whose records are described on a page of
// their own is refused where CheckAbridged refuses it, where it is read at
// an address that is none of its pages or at none, and where it holds
// nothing and is said to be read somewhere.
func TestCheckReadAt(t *testing.T) {
	const first, second = "https://pages.example/1", "https://other.example/1"
	for name, c := range map[string]struct {
		kept vulnrecord.Text
		want string
	}{
		"at its first page":    {vulnrecord.Text{Text: "a heap overflow", Cut: true, Address: first}, ""},
		"at its second page":   {vulnrecord.Text{Text: "a heap overflow", Address: second}, ""},
		"none":                 {vulnrecord.Text{}, ""},
		"cut to nothing":       {vulnrecord.Text{Cut: true}, "a description is said to be cut and holds no text"},
		"several lines":        {vulnrecord.Text{Text: "a heap\noverflow", Address: first}, "a description holds a control character"},
		"at another page":      {vulnrecord.Text{Text: "a heap overflow", Address: "https://pages.example/2"}, `a description is said to be read at "https://pages.example/2", which is not its page`},
		"at no page":           {vulnrecord.Text{Text: "a heap overflow"}, `a description is said to be read at "", which is not its page`},
		"a page of no text":    {vulnrecord.Text{Address: first}, `a description holds no text and is said to be read at "https://pages.example/1"`},
		"an address that acts": {vulnrecord.Text{Text: "a heap overflow", Address: "https://pages.example/\x1b[2J"}, `a description is said to be read at "https://pages.example/?[2J", which is not its page`},
	} {
		err := CheckReadAt("a description", c.kept, first, second)
		if got := fmt.Sprint(err); c.want == "" && err != nil || c.want != "" && got != c.want {
			t.Errorf("%s: gave %v, want %q", name, err, c.want)
		}
	}
}

// Prose is kept abridged, and prose that holds a character a terminal would
// act on once it is abridged is not kept and is counted, where prose a source
// did not state, and prose whose such character is past where it is cut, are
// not; the note says how many were counted, and nothing of none.
func TestUndescribed(t *testing.T) {
	var left Undescribed
	words := strings.Repeat("word ", MaxText/5)
	for name, c := range map[string]struct {
		text, want string
		cut        bool
		counted    Undescribed
	}{
		"prose":                       {" a heap\n overflow ", "a heap overflow", false, 0},
		"none":                        {" \n", "", false, 0},
		"an escape past where it cut": {words + "over\x1b[2Jflowing", strings.TrimSuffix(words, " "), true, 0},
		"an escape":                   {"a heap\x1b[2J overflow", "", false, 1},
		"an escape in prose cut":      {"a\x7f " + words + "overflowing", "", false, 1},
	} {
		before := left
		if got, cut := left.Keep(c.text); got != c.want || cut != c.cut || left-before != c.counted {
			t.Errorf("%s: kept %q, cut %v, counted %d; want %q, cut %v, counted %d", name, tail(got), cut, left-before, tail(c.want), c.cut, c.counted)
		}
	}
	for count, want := range map[Undescribed]string{
		0: "",
		1: "1 record is kept without its description, which holds a character a terminal would act on",
		2: "2 records are kept without their descriptions, each of which holds a character a terminal would act on",
	} {
		if got := count.Note(); got != want {
			t.Errorf("%d counted are noted %q, want %q", count, got, want)
		}
	}
	if left != 2 {
		t.Errorf("%d were counted, want 2", left)
	}
}

// CheckScores takes the vectors a dataset keeps, each of the type it opens
// as and a v2.0 one that opens as none, and refuses one of no CVSS type,
// one typed as another version than it opens as, one kept twice, and one
// that is no text to keep.
func TestCheckScores(t *testing.T) {
	v3 := vulnrecord.Score{Type: vulnrecord.ScoreCVSS3, Score: "CVSS:3.1/AV:N"}
	v4 := vulnrecord.Score{Type: vulnrecord.ScoreCVSS4, Score: "CVSS:4.0/AV:N"}
	v2 := vulnrecord.Score{Type: vulnrecord.ScoreCVSS2, Score: "AV:N/AC:L/Au:N/C:P/I:P/A:P"}
	if err := CheckScores([]vulnrecord.Score{v3, {Type: vulnrecord.ScoreCVSS3, Score: "CVSS:3.0/AV:N"}, v4, v2}); err != nil {
		t.Errorf("what is kept is refused: %v", err)
	}
	if err := CheckScores(nil); err != nil {
		t.Errorf("no vector is refused: %v", err)
	}
	for name, tt := range map[string]struct {
		kept []vulnrecord.Score
		says string
	}{
		"another type":        {[]vulnrecord.Score{{Type: "Ubuntu", Score: "medium"}}, `of the type "Ubuntu", which is no version of CVSS`},
		"no type":             {[]vulnrecord.Score{{Score: "CVSS:3.1/AV:N"}}, "which is no version of CVSS"},
		"v3 kept as v4":       {[]vulnrecord.Score{{Type: vulnrecord.ScoreCVSS4, Score: "CVSS:3.1/AV:N"}}, "is not of the type CVSS_V4 it is kept as"},
		"v4 kept as v3":       {[]vulnrecord.Score{{Type: vulnrecord.ScoreCVSS3, Score: "CVSS:4.0/AV:N"}}, "is not of the type CVSS_V3 it is kept as"},
		"v3 kept as v2":       {[]vulnrecord.Score{{Type: vulnrecord.ScoreCVSS2, Score: "CVSS:3.1/AV:N"}}, "is not of the type CVSS_V2 it is kept as"},
		"v2 kept as v3":       {[]vulnrecord.Score{{Type: vulnrecord.ScoreCVSS3, Score: v2.Score}}, "is not of the type CVSS_V3 it is kept as"},
		"kept twice":          {[]vulnrecord.Score{v3, v2, v3}, `"CVSS:3.1/AV:N" is kept twice`},
		"empty":               {[]vulnrecord.Score{{Type: vulnrecord.ScoreCVSS2}}, "its vector is empty"},
		"a control character": {[]vulnrecord.Score{v4, {Type: vulnrecord.ScoreCVSS3, Score: "CVSS:3.1/\x1b[2J"}}, "its vector holds a control character"},
	} {
		if err := CheckScores(tt.kept); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: %v, want a refusal saying %q", name, err, tt.says)
		}
	}
}
