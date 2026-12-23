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
	words := strings.Repeat("word ", MaxProse/5)
	for name, c := range map[string]struct {
		text, want string
		cut        bool
	}{
		"white space folded":         {"  a  heap \t overflow ", "a heap overflow", false},
		"lines kept":                 {"1. Stop  it\r\n2. Edit it\r3. Start it\n", "1. Stop it\n2. Edit it\n3. Start it", false},
		"empty lines":                {"\n \none\n\n \t\n\ntwo\n\n", "one\n\ntwo", false},
		"indentation kept":           {"  if x:\n\treturn  y\n  else:\n      pass", "if x:\n  return y\nelse:\n    pass", false},
		"a first line set in":        {"    a:\n  b\n    c", "a:\nb\n  c", false},
		"cut at a line's end":        {strings.Repeat("a", MaxProse-1) + "\nmore", strings.Repeat("a", MaxProse-1), true},
		"cut at an empty line":       {"a\n    b\n\n" + strings.Repeat("c", MaxProse) + "\nd", "a\n    b", true},
		"nothing":                    {" \n ", "", false},
		"the most a text may hold":   {strings.Repeat("a", MaxProse), strings.Repeat("a", MaxProse), false},
		"the most, after folding":    {strings.Repeat("a", MaxProse-2) + " \t b ", strings.Repeat("a", MaxProse-2) + " b", false},
		"cut inside a word":          {words + "overflowing", strings.TrimSuffix(words, " "), true},
		"cut where a word ends":      {"b " + strings.Repeat("a", MaxProse-2) + " more", "b " + strings.Repeat("a", MaxProse-2), true},
		"cut before the space":       {strings.Repeat("a", MaxProse-1) + " more", strings.Repeat("a", MaxProse-1), true},
		"no word that fits":          {strings.Repeat("a", MaxProse+5), strings.Repeat("a", MaxProse), true},
		"a character over the limit": {strings.Repeat("a", MaxProse-1) + "\u00e9b", strings.Repeat("a", MaxProse-1), true},
	} {
		got, cut := abridged(c.text)
		if got != c.want || cut != c.cut {
			t.Errorf("%s: kept %d bytes ending %q, cut %v; want %d bytes ending %q, cut %v", name, len(got), tail(got), cut, len(c.want), tail(c.want), c.cut)
		}
		if err := CheckAbridged("a description", got, cut); err != nil {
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
		"prose that was cut":  {strings.Repeat("a", MaxProse), true, ""},
		"none":                {"", false, ""},
		"cut to nothing":      {"", true, "a description is said to be cut and holds no text"},
		"several lines":       {"a heap\n\n  overflow", false, ""},
		"a tab":               {"a heap\toverflow", false, "a description holds a control character"},
		"a carriage return":   {"a heap\r\noverflow", false, "a description holds a control character"},
		"an escape":           {"a heap\x1b[2J", false, "a description holds a control character"},
		"spaces not folded":   {"a heap  overflow", false, "a description is not laid out as prose is kept"},
		"a space at its end":  {"a heap overflow ", false, "a description is not laid out as prose is kept"},
		"a first line set in": {"  a heap\noverflow", false, "a description is not laid out as prose is kept"},
		"empty lines not one": {"a heap\n\n\noverflow", false, "a description is not laid out as prose is kept"},
		"longer than is kept": {strings.Repeat("a", MaxProse+1), true, "a description is longer than 16384 bytes"},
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
		"several lines":      {vulnrecord.Text{Text: "a heap\noverflow"}, ""},
		"a tab":              {vulnrecord.Text{Text: "a heap\toverflow"}, "a description holds a control character"},
		"an address":         {vulnrecord.Text{Text: "a heap overflow", Address: "https://pages.example/1"}, "a description is said to be read somewhere but its record's page"},
		"an address of none": {vulnrecord.Text{Address: "https://pages.example/1"}, "a description is said to be read somewhere but its record's page"},
		"who states it":      {vulnrecord.Text{Text: "a heap overflow", By: "Red\x1b[2J Hat"}, `a description is kept with who states it, "Red?[2J Hat", which no dataset keeps`},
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
		"several lines":        {vulnrecord.Text{Text: "a heap\noverflow", Address: first}, ""},
		"a tab":                {vulnrecord.Text{Text: "a heap\toverflow", Address: first}, "a description holds a control character"},
		"at another page":      {vulnrecord.Text{Text: "a heap overflow", Address: "https://pages.example/2"}, `a description is said to be read at "https://pages.example/2", which is not its page`},
		"at no page":           {vulnrecord.Text{Text: "a heap overflow"}, `a description is said to be read at "", which is not its page`},
		"a page of no text":    {vulnrecord.Text{Address: first}, `a description holds no text and is said to be read at "https://pages.example/1"`},
		"who states it":        {vulnrecord.Text{Text: "a heap overflow", By: "Red Hat", Address: first}, `a description is kept with who states it, "Red Hat", which no dataset keeps`},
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
	words := strings.Repeat("word ", MaxProse/5)
	for name, c := range map[string]struct {
		text, want string
		cut        bool
		counted    Undescribed
	}{
		"prose":                       {" a heap\n overflow ", "a heap\noverflow", false, 0},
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
		1: "1 record is kept without text its source states of it, which holds a character a terminal would act on",
		2: "2 records are kept without text their source states of them, each of which holds a character a terminal would act on",
	} {
		if got := count.Note(); got != want {
			t.Errorf("%d counted are noted %q, want %q", count, got, want)
		}
	}
	if left != 2 {
		t.Errorf("%d were counted, want 2", left)
	}
}

// NoMitigation gives a text past the sentence Red Hat states no mitigation
// by, where the text opens with it: to the sentence's first period, or the
// whole text where it has none, whatever white space its words are a part
// by. A text that holds the words anywhere else, or other words, is given
// as it is.
func TestNoMitigation(t *testing.T) {
	const none = "Mitigation for this issue is either not available or the currently available options"
	for name, tt := range map[string]struct {
		text, rest string
		opens      bool
	}{
		"the sentence alone":     {none + " do not meet the Red Hat Product Security criteria comprising ease of use and deployment, applicability to widespread installation base or stability.", "", true},
		"another spelling":       {none + " don't meet the criteria", "", true},
		"no more than its words": {none, "", true},
		"broken over lines":      {"\n  Mitigation for\tthis issue\r\nis either  not available or the currently available\noptions do not\nmeet the criteria.\n", "\n", true},
		"twice over":             {none + " do not meet the criteria. " + none + " don't meet them. Disable Bluetooth.", " Disable Bluetooth.", true},
		"more after it":          {none + " do not meet the criteria. Disable Bluetooth. Then restart.", " Disable Bluetooth. Then restart.", true},
		"guidance after it":      {none + " do not meet the criteria.\n\n--- CME Mitigation Guidance ---\nBind to localhost.", "\n\n--- CME Mitigation Guidance ---\nBind to localhost.", true},
		"after other words":      {"Apply updates. " + none + " do not meet the criteria.", "Apply updates. " + none + " do not meet the criteria.", false},
		"other words":            {"Mitigation is either unavailable or does not meet Red Hat Product Security standards.", "Mitigation is either unavailable or does not meet Red Hat Product Security standards.", false},
		"another case":           {strings.ToLower(none) + ".", strings.ToLower(none) + ".", false},
		"no text":                {"", "", false},
	} {
		if rest, opens := NoMitigation(tt.text); rest != tt.rest || opens != tt.opens {
			t.Errorf("%s: gave %q, %v, want %q, %v", name, rest, opens, tt.rest, tt.opens)
		}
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

// A weakness and an attack pattern are valid as MITRE numbers them, and in
// no other form.
func TestValidCWEAndCAPEC(t *testing.T) {
	for id, want := range map[string]bool{"CWE-79": true, "CWE-1329": true, "CWE-": false, "CWE-79: XSS": false, "cwe-79": false, " CWE-79": false,
		"CWE-1234567890": false, "CAPEC-1": false, "NVD-CWE-noinfo": false, "": false} {
		if got := ValidCWE(id); got != want {
			t.Errorf("ValidCWE(%q) is %t", id, got)
		}
	}
	for id, want := range map[string]bool{"CAPEC-1": true, "CAPEC-540": true, "CAPEC-": false, "CWE-79": false, "CAPEC-1 ": false, "xCAPEC-1": false, "": false} {
		if got := ValidCAPEC(id); got != want {
			t.Errorf("ValidCAPEC(%q) is %t", id, got)
		}
	}
}

// Detail is kept as its dataset keeps it: every entry text with no space at
// either end, a weakness and an attack pattern as MITRE numbers them, every
// text prose that holds something, nothing twice, and each text read at one
// of the dataset's pages where it keeps them with one and at none where it
// does not.
func TestCheckDetail(t *testing.T) {
	const page = "https://pages.example/CVE-2026-1"
	long := strings.Repeat("a", MaxProse+1)
	whole := vulnrecord.Detail{Files: []string{"a.c"}, Components: []string{"Windows Kernel"}, Routines: []string{"read"}, CWE: []string{"CWE-79", "CWE-80"},
		CAPEC: []string{"CAPEC-1"}, Mitigations: []vulnrecord.Text{{Text: "Off by default."}}, Workarounds: []vulnrecord.Text{{Text: "Stop it.", Cut: true}},
		Solutions: []vulnrecord.Text{{Text: "Update."}}}
	if err := CheckDetail(whole); err != nil {
		t.Errorf("detail read on its record's page: %v", err)
	}
	if err := CheckDetail(vulnrecord.Detail{}); err != nil {
		t.Errorf("detail that states nothing: %v", err)
	}
	paged := vulnrecord.Detail{Mitigations: []vulnrecord.Text{{Text: "Off by default.", Address: page}}, Workarounds: []vulnrecord.Text{{Text: "Stop it.", Address: "https://other.example/1"}}}
	if err := CheckDetail(paged, page, "https://other.example/1"); err != nil {
		t.Errorf("detail read at its dataset's pages: %v", err)
	}
	text := func(t vulnrecord.Text) []vulnrecord.Text { return []vulnrecord.Text{t} }
	for name, tt := range map[string]struct {
		d     vulnrecord.Detail
		pages []string
		want  string
	}{
		"an empty file":             {vulnrecord.Detail{Files: []string{""}}, nil, `its file "" is not one Keep keeps`},
		"a file with a space":       {vulnrecord.Detail{Files: []string{"a.c "}}, nil, `its file "a.c " is not one Keep keeps`},
		"a component too long":      {vulnrecord.Detail{Components: []string{long}}, nil, "is not one Keep keeps"},
		"a routine with a control":  {vulnrecord.Detail{Routines: []string{"a\x07b"}}, nil, `its routine "a?b" is not one Keep keeps`},
		"a weakness named":          {vulnrecord.Detail{CWE: []string{"CWE-79: XSS"}}, nil, `its weakness "CWE-79: XSS" is not one Keep keeps`},
		"an attack pattern unlike":  {vulnrecord.Detail{CAPEC: []string{"CWE-79"}}, nil, `its attack pattern "CWE-79" is not one Keep keeps`},
		"a file twice":              {vulnrecord.Detail{Files: []string{"a.c", "b.c", "a.c"}}, nil, `its file "a.c" is kept twice`},
		"a weakness twice":          {vulnrecord.Detail{CWE: []string{"CWE-79", "CWE-79"}}, nil, `its weakness "CWE-79" is kept twice`},
		"a mitigation with none":    {vulnrecord.Detail{Mitigations: text(vulnrecord.Text{})}, nil, "its mitigation holds no text"},
		"a mitigation cut to none":  {vulnrecord.Detail{Mitigations: text(vulnrecord.Text{Cut: true})}, nil, "its mitigation is said to be cut and holds no text"},
		"a mitigation too long":     {vulnrecord.Detail{Mitigations: text(vulnrecord.Text{Text: long})}, nil, "its mitigation is longer than 16384 bytes"},
		"a mitigation twice":        {vulnrecord.Detail{Mitigations: []vulnrecord.Text{{Text: "Off."}, {Text: "Off."}}}, nil, "its mitigation is kept twice"},
		"a configuration's control": {vulnrecord.Detail{Configurations: text(vulnrecord.Text{Text: "a\x1bb"})}, nil, "its configuration holds a control character"},
		"an exploit twice":          {vulnrecord.Detail{Exploits: []vulnrecord.Text{{Text: "Seen."}, {Text: "Seen."}}}, nil, "its exploit is kept twice"},
		"a workaround's control":    {vulnrecord.Detail{Workarounds: text(vulnrecord.Text{Text: "a\x1bb"})}, nil, "its workaround holds a control character"},
		"a solution twice":          {vulnrecord.Detail{Solutions: []vulnrecord.Text{{Text: "Update."}, {Text: "Update."}}}, nil, "its solution is kept twice"},
		"an address with no pages":  {vulnrecord.Detail{Mitigations: text(vulnrecord.Text{Text: "Off.", Address: page})}, nil, "its mitigation is said to be read somewhere but its record's page"},
		"no address with pages":     {vulnrecord.Detail{Mitigations: text(vulnrecord.Text{Text: "Off."})}, []string{page}, `its mitigation is said to be read at "", which is not its page`},
		"another address":           {vulnrecord.Detail{Workarounds: text(vulnrecord.Text{Text: "Stop.", Address: "https://evil.example"})}, []string{page}, `its workaround is said to be read at "https://evil.example", which is not its page`},
		"a paged solution too long": {vulnrecord.Detail{Solutions: text(vulnrecord.Text{Text: long, Address: page})}, []string{page}, "its solution is longer than 16384 bytes"},
	} {
		if err := CheckDetail(tt.d, tt.pages...); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}
}

// The prose of markup is its text: elements dropped, entities read, white
// space folded, words either side of a block apart and those either side of
// an inline element as written, a link's address after its text where the
// text is not the address and the address is of the web, and no script or
// style sheet; markup that ends early or is no markup gives what it holds.
func TestProseOf(t *testing.T) {
	for name, tt := range map[string]struct{ markup, want string }{
		"nothing":                  {"", ""},
		"plain text":               {"Disable  the\n service.", "Disable the service."},
		"paragraphs":               {"<p>First.</p><p>Second.</p>", "First.\nSecond."},
		"a paragraph's newline":    {"<p>First.</p>\n<p>Second.</p>\n", "First.\nSecond."},
		"a line break in text":     {"<p>First\r\nsentence.</p>", "First sentence."},
		"a break":                  {"one<br>two<br/>three", "one\ntwo\nthree"},
		"a list":                   {"<p>Steps:</p><ul><li>Stop it</li><li>Disable it</li></ul>", "Steps:\n- Stop it\n- Disable it"},
		"a list of paragraphs":     {"<ol><li><p>Stop it</p></li><li> <p>Disable it</p></li><li></li></ol>", "- Stop it\n- Disable it"},
		"a nested list":            {"<ul><li>a<ul><li>b</li><li>c</li></ul></li><li>d</li></ul>", "- a\n- b\n- c\n- d"},
		"a heading and a table":    {"<h3>Impact</h3><table><tr><td>one</td><td>two</td></tr><tr><td>three</td></tr></table>", "Impact\none two\nthree"},
		"preformatted text":        {"<p>Run:</p><pre>if x:\n    stop  it\n</pre>", "Run:\nif x:\n    stop it"},
		"preformatted, not closed": {"<pre>  a\n\n    b\n  c", "a\n\n  b\nc"},
		"inline elements":          {"<p><strong>Impact of workaround:</strong> none, for <em>most</em>.</p>", "Impact of workaround: none, for most."},
		"an inline in a word":      {"un<strong>believ</strong>able", "unbelievable"},
		"a command":                {"<p>Run <code>Stop-Service -Name Spooler -Force</code></p>", "Run Stop-Service -Name Spooler -Force"},
		"entities":                 {"<p>A &amp; B &lt;tag&gt; &quot;q&quot; it&#39;s &nbsp;here</p>", "A & B <tag> \"q\" it's here"},
		"an entity that is a tag":  {"&lt;script&gt;alert(1)&lt;/script&gt;", "<script>alert(1)</script>"},
		"a link":                   {`<p>See <a href="https://support.example/help/1">this article</a>.</p>`, "See this article (https://support.example/help/1)."},
		"a link that is its text":  {`<a href="https://support.example/help/1">https://support.example/help/1</a>`, "https://support.example/help/1"},
		"a link's spaces":          {`<a href=" https://a.example/1 "> the  page </a> here`, "the page (https://a.example/1) here"},
		"a link's text, spaced":    {`<a href="https://a.example/1"> https://a.example/1  </a>`, "https://a.example/1"},
		"a link of spaces alone":   {`See <a href="https://a.example/1"> </a>now`, "See https://a.example/1now"},
		"a link closed in itself":  {`<a href="https://a.example/1"/>the page</a>`, "the page (https://a.example/1)"},
		"a link with no text":      {`See <a href="https://a.example/1"></a> now`, "See https://a.example/1 now"},
		"a link with an element":   {`<a href="https://a.example/1"><strong>Read</strong> this</a>`, "Read this (https://a.example/1)"},
		"an http link":             {`<a href="http://a.example/1">old</a>`, "old (http://a.example/1)"},
		"a link of no web":         {`<a href="javascript:alert(1)">click</a> <a href="/help/1">here</a> <a href="mailto:a@b.example">mail</a> <a href="https://">x</a>`, "click here mail x"},
		"a link with no address":   {`<a name="top">Top</a> <a>bare</a>`, "Top bare"},
		"a link's other attribute": {`<a target="_blank" HREF="https://a.example/1" rel="x">page</a>`, "page (https://a.example/1)"},
		"two links":                {`<a href="https://a.example/1">one</a> and <a href="https://a.example/2">two</a>`, "one (https://a.example/1) and two (https://a.example/2)"},
		"a link not closed":        {`see <a href="https://a.example/1">the page`, "see the page (https://a.example/1)"},
		"a link in a link":         {`<a href="https://a.example/1">one <a href="https://a.example/2">two</a>`, "one (https://a.example/1)two (https://a.example/2)"},
		"a script":                 {"before<script>alert('x < y')</script>after", "beforeafter"},
		"a style sheet":            {"<style>p { color: red }</style><p>text</p>", "text"},
		"a comment":                {"one<!-- hidden -->two", "onetwo"},
		"upper case":               {"<P>One</P><LI>Two</LI>", "One\n- Two"},
		"a tag not closed":         {"<p>One<p>Two", "One\nTwo"},
		"markup cut short":         {"<p>One</p><p>Tw", "One\nTw"},
		"a tag cut short":          {"<p>One</p><a href=\"https://a.exam", "One"},
		"a lone less-than":         {"a < b and c > d", "a < b and c > d"},
		"a control character":      {"<p>a\x07b</p>", "a\x07b"},
		"an unknown element":       {"<custom-thing>kept</custom-thing>", "kept"},
	} {
		if got := ProseOf(tt.markup); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
	for _, block := range []string{"p", "br", "div", "li", "ul", "ol", "dl", "dt", "dd", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "blockquote", "hr", "table", "tr"} {
		want := "one\ntwo"
		if block == "li" {
			want = "one\n- two"
		}
		if got := ProseOf("one<" + block + ">two"); got != want {
			t.Errorf("words either side of a %s read %q", block, got)
		}
		if got := ProseOf("one</" + block + ">two"); got != "one\ntwo" {
			t.Errorf("words either side of the end of a %s read %q", block, got)
		}
	}
	for _, inline := range []string{"strong", "em", "b", "i", "code", "span", "a", "u"} {
		if got := ProseOf("one<" + inline + ">two</" + inline + ">three"); got != "onetwothree" {
			t.Errorf("words either side of a %s read %q", inline, got)
		}
	}
}

// What ProseOf gives of markup is kept as any prose is: cut at the last
// word that fits, and not kept where it holds a character a terminal would
// act on.
func TestProseOfIsKeptAsProse(t *testing.T) {
	var left Undescribed
	long := "<p>" + strings.Repeat("word ", MaxProse/5+2) + "</p>"
	if kept, cut := left.Keep(ProseOf(long)); !cut || len(kept) > MaxProse || !strings.HasSuffix(kept, "word") || left != 0 {
		t.Errorf("long markup is kept as %d bytes, cut %t, counted %d", len(kept), cut, left)
	}
	if kept, cut := left.Keep(ProseOf("<p>a&#27;[31mb</p>")); kept != "" || cut || left != 1 {
		t.Errorf("markup with an escape is kept as %q, cut %t, counted %d", kept, cut, left)
	}
}
