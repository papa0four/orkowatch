// internal/dataset/text.go

package dataset

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// MaxText bounds a string a dataset keeps from its source: an identifier, a
// package name, a version, a score, or an address.
const MaxText = 1 << 10

// MaxProse bounds the prose a dataset keeps from its source: a description,
// a mitigation, a workaround, or a solution. On 2026-12-14 the longest text
// any source stated of those kept was a workaround of Microsoft's, 11,783
// bytes.
const MaxProse = 16 << 10

// indentStop is how many spaces a tab that opens a line is kept as.
const indentStop = 4

// CheckText refuses text kept from a source that is empty, too long, or holds
// a character a terminal would act on, naming it as what. Every dataset that
// keeps its source's text judges it by CheckText, as it judges CVEs by
// ValidCVE, so the same text is kept or refused alike whatever its source.
func CheckText(what, value string) error {
	switch {
	case value == "":
		return fmt.Errorf("%s is empty", what)
	case len(value) > MaxText:
		return fmt.Errorf("%s is longer than %d bytes", what, MaxText)
	case strings.IndexFunc(value, unicode.IsControl) >= 0:
		return fmt.Errorf("%s holds a control character", what)
	}
	return nil
}

// Printable is text a refusal quotes from a source, each control character
// shown as a question mark and the text cut at the last character within
// MaxText, so a refusal of untrusted data cannot act on the terminal that
// shows it.
func Printable(text string) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, text)
	if kept, long := cutText(text, MaxText); long {
		return kept + "..."
	}
	return text
}

// Undescribed counts the records a dataset keeps without prose their source
// states of them, as it keeps a source's records: a record's description,
// or any other text of it, where a source counts a record once for all of
// them. Prose decides nothing of a match, so prose that cannot be kept costs
// a record that text and never a release its records, and the dataset's
// note says how many were kept without some.
type Undescribed int

// Keep is a source's prose as a dataset keeps it: its lines as the source
// breaks them, each with the white space that opens it as spaces and each
// run of white space after that one space, the empty lines at either end
// and the indentation every line shares left off, a run of empty lines one,
// and
// a text longer than MaxProse ended at the last word that fits, which cut
// reports, so prose is never left out for its length. Prose that then holds
// a character a terminal would act on is not kept, and is counted.
func (u *Undescribed) Keep(text string) (kept string, cut bool) {
	kept, cut = abridged(text)
	if CheckAbridged("prose", kept, cut) != nil {
		*u++
		return "", false
	}
	return kept, cut
}

// Note is what a dataset's note says of the records u counts, or nothing
// when it counts none.
func (u Undescribed) Note() string {
	switch u {
	case 0:
		return ""
	case 1:
		return "1 record is kept without text its source states of it, which holds a character a terminal would act on"
	}
	return fmt.Sprintf("%d records are kept without text their source states of them, each of which holds a character a terminal would act on", int(u))
}

// noMitigation is the sentence Red Hat opens a statement of a mitigation
// with where it gives none: its opening words, however their white space
// is written, to the first period after them or the text's end.
var noMitigation = regexp.MustCompile(`^\s*Mitigation\s+for\s+this\s+issue\s+is\s+either\s+not\s+available\s+or\s+the\s+currently\s+available\s+options[^.]*(\.|$)`)

// NoMitigation is text past the sentence Red Hat opens a statement of a
// mitigation with where it gives none, however many times over it opens
// with it, and whether text opens with it, so what is kept never opens with
// the sentence a check of what was kept refuses. The
// sentence states no mitigation and Red Hat sets it before thousands of
// CVEs, in its own files and in the records it gives the CVE list, so every
// dataset that keeps Red Hat's statements leaves it out by NoMitigation and
// keeps what follows, which may be advice of Red Hat's own. On 2026-12-13
// it opened 8,981 statements in 212 spellings, and 199 said more after it.
func NoMitigation(text string) (rest string, opens bool) {
	for rest = text; ; opens = true {
		end := noMitigation.FindStringIndex(rest)
		if end == nil {
			return rest, opens
		}
		rest = rest[end[1]:]
	}
}

// blocks are the elements that end a line, so the words either side of one
// are never read as one word nor on one line, and cells those that end a
// run of words on a line, as the cells of a table's row do.
var (
	blocks = map[atom.Atom]bool{
		atom.P: true, atom.Br: true, atom.Div: true, atom.Li: true, atom.Ul: true, atom.Ol: true, atom.Dl: true, atom.Dt: true, atom.Dd: true,
		atom.H1: true, atom.H2: true, atom.H3: true, atom.H4: true, atom.H5: true, atom.H6: true, atom.Pre: true, atom.Blockquote: true, atom.Hr: true,
		atom.Table: true, atom.Tr: true,
	}
	cells = map[atom.Atom]bool{atom.Td: true, atom.Th: true}
)

// listMark opens each item of a list, which markup marks by its element.
const listMark = "- "

// unbroken reads the line breaks of markup's text as the spaces they are
// outside preformatted text.
var unbroken = strings.NewReplacer("\r", " ", "\n", " ")

// unread are the elements whose contents are no text of the page.
var unread = map[atom.Atom]bool{atom.Script: true, atom.Style: true}

// ProseOf is the text of markup, a fragment of HTML a source writes prose
// in, as Microsoft writes a mitigation: its elements dropped, its entities
// read, a line ended where a block begins or ends and nowhere else but in
// preformatted text, each item of a list that holds text opened by a mark,
// and the whole laid out as Keep lays prose out.
// A link is its text and then its address in parentheses, where its text is
// not that address and the address is one of the web, so prose that says
// where to read more still says where; a script's and a style sheet's
// contents are left out. Markup that ends early gives what was read. What
// it gives is still its source's text, for Undescribed.Keep to judge.
func ProseOf(markup string) string {
	var p prose
	for z := html.NewTokenizer(strings.NewReader(markup)); ; {
		switch kind := z.Next(); kind {
		case html.ErrorToken:
			p.endLink()
			return laidOut(proseLines(p.text.String(), p.preformatted))
		case html.TextToken:
			p.words(string(z.Text()))
		case html.StartTagToken, html.EndTagToken, html.SelfClosingTagToken:
			p.element(z, kind)
		}
	}
}

// prose is the text of markup as ProseOf reads it: the text so far, the
// address of the link being read and where its text began, whether what is
// read is no text of the page, the mark the next words open with, and the
// spans of preformatted text, the last ended at -1 while it is being read.
type prose struct {
	text         strings.Builder
	link         string
	linked       int
	skipping     bool
	mark         string
	preformatted [][2]int
}

// inPre reports whether what is read is preformatted.
func (p *prose) inPre() bool {
	return len(p.preformatted) > 0 && p.preformatted[len(p.preformatted)-1][1] < 0
}

// endLink ends the link being read, writing its address after its text
// where its text is not that address.
func (p *prose) endLink() {
	text := strings.Join(strings.Fields(p.text.String()[p.linked:]), " ")
	switch {
	case p.link == "" || text == p.link:
	case text == "":
		p.text.WriteString(p.link)
	default:
		p.text.WriteString(" (" + p.link + ")")
	}
	p.link = ""
}

// words reads text, the words between two elements.
func (p *prose) words(text string) {
	if p.skipping {
		return
	}
	if p.mark != "" && strings.TrimSpace(text) != "" {
		p.text.WriteString(p.mark)
		p.mark = ""
	}
	if !p.inPre() {
		text = unbroken.Replace(text)
	}
	p.text.WriteString(text)
}

// element reads the tag of the given kind that z has just read.
func (p *prose) element(z *html.Tokenizer, kind html.TokenType) {
	name, attributes := z.TagName()
	element := atom.Lookup(name)
	switch {
	case unread[element]:
		p.skipping = kind == html.StartTagToken
	case blocks[element]:
		p.block(element, kind)
	case cells[element]:
		p.text.WriteByte(' ')
	case element == atom.A:
		p.endLink()
		if kind != html.EndTagToken {
			p.link, p.linked = webAddress(z, attributes), p.text.Len()
		}
	}
}

// block ends a line at the tag of element, a block, and notes the item of
// a list or the preformatted text it opens or closes.
func (p *prose) block(element atom.Atom, kind html.TokenType) {
	p.text.WriteByte('\n')
	switch {
	case element == atom.Li && kind != html.EndTagToken:
		p.mark = listMark
	case element == atom.Pre && kind == html.StartTagToken && !p.inPre():
		p.preformatted = append(p.preformatted, [2]int{p.text.Len(), -1})
	case element == atom.Pre && kind == html.EndTagToken && p.inPre():
		p.preformatted[len(p.preformatted)-1][1] = p.text.Len()
	}
}

// proseLines is text, the words of markup with a line ended at each block,
// as its lines: those of the spans preformatted names as they are written,
// to wherever one that does not close ends, and each other one that holds
// words as those words a space apart, since markup's own indentation and
// its empty lines say nothing of its text.
func proseLines(text string, preformatted [][2]int) string {
	var lines []string
	flow := func(span string) {
		for _, line := range strings.Split(span, "\n") {
			if words := strings.Fields(line); len(words) > 0 {
				lines = append(lines, strings.Join(words, " "))
			}
		}
	}
	at := 0
	for _, span := range preformatted {
		end := span[1]
		if end < 0 {
			end = len(text)
		}
		flow(text[at:span[0]])
		lines = append(lines, strings.Split(lineBreaks.Replace(text[span[0]:end]), "\n")...)
		at = end
	}
	flow(text[at:])
	return strings.Join(lines, "\n")
}

// webAddress is the address the link z has just read the name of leads to,
// or none where it has none or it is no address of the web.
func webAddress(z *html.Tokenizer, attributes bool) string {
	for attributes {
		var key, value []byte
		key, value, attributes = z.TagAttr()
		if string(key) != "href" {
			continue
		}
		address := strings.TrimSpace(string(value))
		if u, err := url.Parse(address); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
			return address
		}
		return ""
	}
	return ""
}

// abridged is text laid out as Keep keeps prose, ended at the last word that
// fits where it is longer than MaxProse, which cut reports, and laid out
// again, since it may end at an empty line.
func abridged(text string) (kept string, cut bool) {
	laid := laidOut(text)
	kept, long := cutText(laid, MaxProse)
	if !long {
		return laid, false
	}
	if next := laid[len(kept)]; next != ' ' && next != '\n' {
		if end := strings.LastIndexAny(kept, " \n"); end > 0 {
			kept = kept[:end]
		}
	}
	return laidOut(kept), true
}

// indentOf is how many spaces the white space that opens line is kept as.
func indentOf(line string) int {
	indent := 0
	for _, r := range line {
		switch {
		case !unicode.IsSpace(r):
			return indent
		case r == '\t':
			indent += indentStop
		default:
			indent++
		}
	}
	return indent
}

// lineBreaks reads each way a source ends a line as one.
var lineBreaks = strings.NewReplacer("\r\n", "\n", "\r", "\n")

// laidOut is text with its lines as its source breaks them: each with the
// white space that opens it as spaces, a tab as indentStop of them, and
// each run of white space after that one space; the empty lines at either
// end and the indentation every line shares left off, the first line set in
// no further than the least of those after it; and a run of empty lines
// one. A line's own indentation is kept since a command or a configuration
// a source sets out may not mean the same without it, and the first line's
// beyond the others' is not since a source that opens a text with white
// space means nothing by it.
func laidOut(text string) string {
	var lines []string
	var indents []int
	after := -1
	for _, line := range strings.Split(lineBreaks.Replace(text), "\n") {
		words := strings.Fields(line)
		if len(words) == 0 {
			if len(lines) > 0 && lines[len(lines)-1] != "" {
				lines, indents = append(lines, ""), append(indents, 0)
			}
			continue
		}
		indent := indentOf(line)
		if len(lines) > 0 && (after < 0 || indent < after) {
			after = indent
		}
		lines, indents = append(lines, strings.Join(words, " ")), append(indents, indent)
	}
	if len(lines) == 0 {
		return ""
	}
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if after < 0 || indents[0] < after {
		after = indents[0]
	}
	indents[0] = after
	for i, line := range lines {
		if line != "" {
			lines[i] = strings.Repeat(" ", indents[i]-after) + line
		}
	}
	return strings.Join(lines, "\n")
}

// CheckAbridged refuses prose a dataset kept, named as what, that is longer
// than MaxProse, holds a character a terminal would act on, is not laid out
// as Keep lays prose out, or is said to be cut and holds nothing. Prose that
// holds nothing and is not cut is a source that stated none, and is not
// refused. Every dataset that keeps what Undescribed.Keep returns judges it
// by CheckAbridged when it reads it back, where it is the dataset's own
// writing and a text Keep would not have kept means the data was changed.
func CheckAbridged(what, kept string, cut bool) error {
	switch {
	case kept == "" && cut:
		return fmt.Errorf("%s is said to be cut and holds no text", what)
	case len(kept) > MaxProse:
		return fmt.Errorf("%s is longer than %d bytes", what, MaxProse)
	case strings.ContainsFunc(kept, func(r rune) bool { return r != '\n' && unicode.IsControl(r) }):
		return fmt.Errorf("%s holds a control character", what)
	case laidOut(kept) != kept:
		return fmt.Errorf("%s is not laid out as prose is kept", what)
	}
	return nil
}

// CheckScores refuses the CVSS vectors a dataset kept of one vulnerability
// when one is of no type vulnrecord names, is a text CheckText refuses, is
// typed as another version than it opens as, or is kept twice. Every dataset
// that keeps a source's vectors judges them by CheckScores when it reads
// them back.
func CheckScores(kept []vulnrecord.Score) error {
	for i, s := range kept {
		if err := CheckText("its vector", s.Score); err != nil {
			return err
		}
		typed, stated := vulnrecord.CVSS(s.Score)
		switch {
		case s.Type != vulnrecord.ScoreCVSS2 && s.Type != vulnrecord.ScoreCVSS3 && s.Type != vulnrecord.ScoreCVSS4:
			return fmt.Errorf("its vector is of the type %q, which is no version of CVSS", Printable(s.Type))
		case stated != (s.Type != vulnrecord.ScoreCVSS2) || stated && typed.Type != s.Type:
			return fmt.Errorf("its vector %q is not of the type %s it is kept as", Printable(s.Score), s.Type)
		case slices.Contains(kept[:i], s):
			return fmt.Errorf("its vector %q is kept twice", Printable(s.Score))
		}
	}
	return nil
}

// CheckOwnPage refuses a description a dataset kept, named as what, that
// CheckAbridged refuses, that is said to be read at an address of its own,
// or that names who states it, which a dataset sets as it reads a text and
// never keeps. A dataset whose records state what they state on their own
// page keeps no such address, and judges each description it reads back by
// CheckOwnPage.
func CheckOwnPage(what string, kept vulnrecord.Text) error {
	switch {
	case kept.Address != "":
		return fmt.Errorf("%s is said to be read somewhere but its record's page", what)
	case kept.By != "":
		return fmt.Errorf("%s is kept with who states it, %q, which no dataset keeps", what, Printable(kept.By))
	}
	return CheckAbridged(what, kept.Text, kept.Cut)
}

// CheckReadAt refuses a description a dataset kept, named as what, that
// CheckOwnPage refuses for more than its address, or that is not said to be
// read at one of pages. A
// dataset whose records are described on a page that is not their advisory
// keeps that page's address, and judges each description it reads back by
// CheckReadAt. One that holds nothing is read nowhere.
func CheckReadAt(what string, kept vulnrecord.Text, pages ...string) error {
	if err := CheckOwnPage(what, vulnrecord.Text{Text: kept.Text, Cut: kept.Cut, By: kept.By}); err != nil {
		return err
	}
	switch {
	case kept.Text == "" && kept.Address != "":
		return fmt.Errorf("%s holds no text and is said to be read at %q", what, Printable(kept.Address))
	case kept.Text != "" && !slices.Contains(pages, kept.Address):
		return fmt.Errorf("%s is said to be read at %q, which is not its page", what, Printable(kept.Address))
	}
	return nil
}

// cwePattern and capecPattern are a weakness and an attack pattern as MITRE
// numbers them.
var (
	cwePattern   = regexp.MustCompile(`^CWE-[0-9]{1,9}$`)
	capecPattern = regexp.MustCompile(`^CAPEC-[0-9]{1,9}$`)
)

// ValidCWE reports whether id is written as MITRE numbers a weakness.
func ValidCWE(id string) bool { return cwePattern.MatchString(id) }

// ValidCAPEC reports whether id is written as MITRE numbers an attack
// pattern.
func ValidCAPEC(id string) bool { return capecPattern.MatchString(id) }

// KeepsEntry reports whether entry is one a list of a vulnerability's detail
// keeps: text CheckText allows, with no space at either end.
func KeepsEntry(entry string) bool {
	return CheckText("entry", entry) == nil && entry == strings.TrimSpace(entry)
}

// CheckDetail refuses detail a dataset kept of a vulnerability that holds an
// entry KeepsEntry does not keep, a weakness or an attack pattern not
// written as MITRE numbers one, a text CheckAbridged refuses or that holds
// nothing, or anything twice. A text is judged by CheckReadAt where the
// dataset keeps it with one of pages, and by CheckOwnPage where it names
// none. Every dataset that keeps detail judges it by CheckDetail when it
// reads it back.
func CheckDetail(d vulnrecord.Detail, pages ...string) error {
	for _, list := range []struct {
		what    string
		entries []string
		valid   func(string) bool
	}{
		{"file", d.Files, nil}, {"component", d.Components, nil}, {"routine", d.Routines, nil},
		{"weakness", d.CWE, ValidCWE}, {"attack pattern", d.CAPEC, ValidCAPEC},
	} {
		for i, entry := range list.entries {
			switch {
			case !KeepsEntry(entry) || list.valid != nil && !list.valid(entry):
				return fmt.Errorf("its %s %q is not one Keep keeps", list.what, Printable(entry))
			case slices.Contains(list.entries[:i], entry):
				return fmt.Errorf("its %s %q is kept twice", list.what, entry)
			}
		}
	}
	for _, list := range []struct {
		what  string
		texts []vulnrecord.Text
	}{
		{"configuration", d.Configurations}, {"exploit", d.Exploits},
		{"mitigation", d.Mitigations}, {"workaround", d.Workarounds}, {"solution", d.Solutions},
	} {
		for i, text := range list.texts {
			err := CheckOwnPage("its "+list.what, text)
			if len(pages) > 0 {
				err = CheckReadAt("its "+list.what, text, pages...)
			}
			switch {
			case err != nil:
				return err
			case text.Text == "":
				return fmt.Errorf("its %s holds no text", list.what)
			case slices.Contains(list.texts[:i], text):
				return fmt.Errorf("its %s is kept twice", list.what)
			}
		}
	}
	return nil
}

// cutText is text held to limit bytes, ended at a character's boundary, and
// whether any of it was left off.
func cutText(text string, limit int) (string, bool) {
	if len(text) <= limit {
		return text, false
	}
	end := limit
	for end > 0 && !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end], true
}
