// internal/dataset/msrc/statement.go

package msrc

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// publisher is who states what the guide's records state, as a report names
// whose statement it is.
const publisher = "Microsoft"

// The types of a vulnerability record's articles that are kept. The guide
// names the sentence of what a vulnerability is by a number alone: on
// 2026-12-12 every article of that type read as "Use after free in Windows
// OLE allows an unauthorized attacker to execute code over a network.", one
// for each component the record names. Any other type, as the questions and
// answers, is not read.
const (
	articleSummary    = "100000000"
	articleMitigation = "Mitigation"
	articleWorkaround = "Workaround"
)

// exploitedYes is how the guide writes that a vulnerability is exploited.
const exploitedYes = "Yes"

// statedWeakness is a weakness as the guide writes one: its identifier, alone
// or before its name, set off by a colon or by a space, as CWE-416: Use After
// Free and CWE-1329 - Reliance on Component That is Not Updateable.
var statedWeakness = regexp.MustCompile(`^(CWE-[0-9]{1,9})(?:[: ].*)?$`)

type (
	// statement is what the guide's record of a vulnerability states of it,
	// as both of the guide's datasets keep it: its title, each sentence of
	// what it is, once, the component it is in, its weaknesses, mitigations,
	// and workarounds as its detail, and whether it is exploited. A
	// vulnerability kept from a place that states less holds less.
	statement struct {
		Description vulnrecord.Text   `json:"description,omitzero"`
		Summaries   []vulnrecord.Text `json:"summaries,omitempty"`
		Detail      vulnrecord.Detail `json:"detail,omitzero"`
		Exploited   bool              `json:"exploited,omitempty"`
	}

	// left counts what was left out of the statements kept: the
	// vulnerabilities kept without their descriptions, the components and
	// weaknesses that are not as one is kept, and the sentences,
	// mitigations, and workarounds that cannot be kept.
	left struct {
		Undescribed dataset.Undescribed `json:"undescribed,omitempty"`
		LeftEntries int                 `json:"left_entries,omitempty"`
		LeftTexts   int                 `json:"left_texts,omitempty"`
	}
)

// statement is what t states as it is kept, each text read at at, the
// vulnerability's page, and counts in out what cannot be kept, which costs
// the vulnerability that and nothing else. A component or a weakness stated
// as nothing is passed over, as is an article with no text, a sentence that
// is the title, and anything stated twice.
func (t titled) statement(at string, out *left) statement {
	s := statement{Description: describedAt(t.Title, at, &out.Undescribed), Exploited: t.Exploited == exploitedYes}
	switch tag := strings.TrimSpace(t.Tag); {
	case tag == "":
	case !dataset.KeepsEntry(tag):
		out.LeftEntries++
	default:
		s.Detail.Components = []string{tag}
	}
	for _, stated := range t.CWEs {
		stated = strings.TrimSpace(stated)
		id := statedWeakness.FindStringSubmatch(stated)
		switch {
		case stated == "":
		case id == nil:
			out.LeftEntries++
		case !slices.Contains(s.Detail.CWE, id[1]):
			s.Detail.CWE = append(s.Detail.CWE, id[1])
		}
	}
	for _, a := range t.Articles {
		var into *[]vulnrecord.Text
		switch a.Type {
		case articleSummary:
			into = &s.Summaries
		case articleMitigation:
			into = &s.Detail.Mitigations
		case articleWorkaround:
			into = &s.Detail.Workarounds
		default:
			continue
		}
		var lost dataset.Undescribed
		text, cut := lost.Keep(dataset.ProseOf(a.Description))
		out.LeftTexts += int(lost)
		kept := vulnrecord.Text{Text: text, Cut: cut, Address: at}
		if text == "" || slices.Contains(*into, kept) || a.Type == articleSummary && kept == s.Description {
			continue
		}
		*into = append(*into, kept)
	}
	return s
}

// valid refuses a statement that is not as statement keeps one: a
// description or a sentence that is not prose read at one of pages, a
// sentence that holds nothing, is the description, or is kept twice, detail
// CheckDetail refuses, more than one component, or detail of a kind the
// guide states none of.
func (s statement) valid(pages ...string) error {
	if err := dataset.CheckReadAt("its description", s.Description, pages...); err != nil {
		return err
	}
	for i, sentence := range s.Summaries {
		if err := dataset.CheckReadAt("its summary", sentence, pages...); err != nil {
			return err
		}
		switch {
		case sentence.Text == "":
			return fmt.Errorf("its summary holds no text")
		case sentence == s.Description:
			return fmt.Errorf("its summary is its description")
		case slices.Contains(s.Summaries[:i], sentence):
			return fmt.Errorf("its summary is kept twice")
		}
	}
	d := s.Detail
	switch {
	case len(d.Components) > 1:
		return fmt.Errorf("it is kept in %d components, where the guide states one", len(d.Components))
	case len(d.Files)+len(d.Routines)+len(d.CAPEC)+len(d.Configurations)+len(d.Exploits)+len(d.Solutions) > 0:
		return fmt.Errorf("it is kept with detail of a kind the guide states none of")
	}
	return dataset.CheckDetail(d, pages...)
}

// state gives rec, a record of the vulnerability id, what s states of it:
// its description, with each sentence after it as texts of that
// vulnerability where it has any, its detail, and that its publisher states
// it is exploited where it does.
func (s statement) state(rec *vulnrecord.Record, id string) {
	rec.Description, rec.Detail = s.Description, s.Detail
	if len(s.Summaries) > 0 {
		texts := s.Summaries
		if s.Description.Text != "" {
			texts = append([]vulnrecord.Text{s.Description}, s.Summaries...)
		}
		rec.Described = map[string][]vulnrecord.Text{id: texts}
	}
	if s.Exploited {
		rec.ExploitedPer = publisher
	}
}

// leftValid reports whether l counts nothing below none.
func (l left) leftValid() bool {
	return l.Undescribed >= 0 && l.LeftEntries >= 0 && l.LeftTexts >= 0
}

// note is what a dataset's note says of what l counts, each part led by a
// semicolon, or nothing where it counts nothing.
func (l left) note() string {
	note := ""
	if undescribed := l.Undescribed.Note(); undescribed != "" {
		note += "; " + undescribed
	}
	if l.LeftEntries > 0 {
		note += fmt.Sprintf("; %d components and weaknesses left out, not written as one is kept", l.LeftEntries)
	}
	if l.LeftTexts > 0 {
		note += fmt.Sprintf("; %d summaries, mitigations, and workarounds left out, each holding a character a terminal would act on", l.LeftTexts)
	}
	return note
}

// mergeSeverity takes into held, the severity of a vulnerability, the one
// another row or entry of it states, theirs: a severity only one of the two
// gives is the vulnerability's. It gives the severity the fixes of that row
// or entry state as their own: theirs where it is not the vulnerability's,
// and none where it is or none is stated.
func mergeSeverity(held *string, theirs string) (own string) {
	if *held == "" {
		*held = theirs
	}
	if theirs == *held {
		return ""
	}
	return theirs
}
