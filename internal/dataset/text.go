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
	if kept, long := cutText(text); long {
		return kept + "..."
	}
	return text
}

// Undescribed counts the records a dataset keeps without the prose their
// source states of them, as it keeps a source's records. Prose decides
// nothing of a match, so prose that cannot be kept costs a record its
// description and never a release its records, and the dataset's note says
// how many were kept without one.
type Undescribed int

// Keep is a source's prose as a dataset keeps it: each run of white space one
// space, none at either end, and a text longer than MaxText ended at the last
// word that fits, which cut reports, so prose is never left out for its
// length. Prose that then holds a character a terminal would act on is not
// kept, and is counted.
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
		return "1 record is kept without its description, which holds a character a terminal would act on"
	}
	return fmt.Sprintf("%d records are kept without their descriptions, each of which holds a character a terminal would act on", int(u))
}

// blocks are the elements that end a run of words, so the words either side
// of one are never read as one word.
var blocks = map[atom.Atom]bool{
	atom.P: true, atom.Br: true, atom.Div: true, atom.Li: true, atom.Ul: true, atom.Ol: true, atom.Dl: true, atom.Dt: true, atom.Dd: true,
	atom.H1: true, atom.H2: true, atom.H3: true, atom.H4: true, atom.H5: true, atom.H6: true, atom.Pre: true, atom.Blockquote: true, atom.Hr: true,
	atom.Table: true, atom.Tr: true, atom.Td: true, atom.Th: true,
}

// unread are the elements whose contents are no text of the page.
var unread = map[atom.Atom]bool{atom.Script: true, atom.Style: true}

// ProseOf is the text of markup, a fragment of HTML a source writes prose
// in, as Microsoft writes a mitigation: its elements dropped, its entities
// read, each run of white space one space, and a space where a block ends.
// A link is its text and then its address in parentheses, where its text is
// not that address and the address is one of the web, so prose that says
// where to read more still says where; a script's and a style sheet's
// contents are left out. Markup that ends early gives what was read. What
// it gives is still its source's text, for Undescribed.Keep to judge.
func ProseOf(markup string) string {
	var prose strings.Builder
	link, linked, skipping := "", 0, false
	endLink := func() {
		text := strings.Join(strings.Fields(prose.String()[linked:]), " ")
		switch {
		case link == "" || text == link:
		case text == "":
			prose.WriteString(link)
		default:
			prose.WriteString(" (" + link + ")")
		}
		link = ""
	}
	for z := html.NewTokenizer(strings.NewReader(markup)); ; {
		kind := z.Next()
		if kind == html.ErrorToken {
			endLink()
			return strings.Join(strings.Fields(prose.String()), " ")
		}
		if kind == html.TextToken {
			if !skipping {
				prose.Write(z.Text())
			}
			continue
		}
		if kind != html.StartTagToken && kind != html.EndTagToken && kind != html.SelfClosingTagToken {
			continue
		}
		name, attributes := z.TagName()
		element := atom.Lookup(name)
		switch {
		case unread[element]:
			skipping = kind == html.StartTagToken
		case blocks[element]:
			prose.WriteByte(' ')
		case element == atom.A:
			endLink()
			if kind != html.EndTagToken {
				link, linked = webAddress(z, attributes), prose.Len()
			}
		}
	}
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

// abridged is text with each run of white space one space and none at either
// end, ended at the last word that fits where it is longer than MaxText,
// which cut reports.
func abridged(text string) (kept string, cut bool) {
	folded := strings.Join(strings.Fields(text), " ")
	kept, long := cutText(folded)
	if !long {
		return folded, false
	}
	if folded[len(kept)] != ' ' {
		if end := strings.LastIndexByte(kept, ' '); end > 0 {
			kept = kept[:end]
		}
	}
	return kept, true
}

// CheckAbridged refuses prose a dataset kept, named as what, that CheckText
// refuses or that is said to be cut and holds nothing. Prose that holds
// nothing and is not cut is a source that stated none, and is not refused.
// Every dataset that keeps what Undescribed.Keep returns judges it by
// CheckAbridged when it reads it back, where it is the dataset's own writing
// and a text Keep would not have kept means the data was changed.
func CheckAbridged(what, kept string, cut bool) error {
	switch {
	case kept != "":
		return CheckText(what, kept)
	case cut:
		return fmt.Errorf("%s is said to be cut and holds no text", what)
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
// CheckAbridged refuses or that is said to be read at an address of its own.
// A dataset whose records state what they state on their own page keeps no
// such address, and judges each description it reads back by CheckOwnPage.
func CheckOwnPage(what string, kept vulnrecord.Text) error {
	if kept.Address != "" {
		return fmt.Errorf("%s is said to be read somewhere but its record's page", what)
	}
	return CheckAbridged(what, kept.Text, kept.Cut)
}

// CheckReadAt refuses a description a dataset kept, named as what, that
// CheckAbridged refuses, or that is not said to be read at one of pages. A
// dataset whose records are described on a page that is not their advisory
// keeps that page's address, and judges each description it reads back by
// CheckReadAt. One that holds nothing is read nowhere.
func CheckReadAt(what string, kept vulnrecord.Text, pages ...string) error {
	if err := CheckAbridged(what, kept.Text, kept.Cut); err != nil {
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
	}{{"mitigation", d.Mitigations}, {"workaround", d.Workarounds}, {"solution", d.Solutions}} {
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

// cutText is text held to MaxText bytes, ended at a character's boundary, and
// whether any of it was left off.
func cutText(text string) (string, bool) {
	if len(text) <= MaxText {
		return text, false
	}
	end := MaxText
	for end > 0 && !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end], true
}
