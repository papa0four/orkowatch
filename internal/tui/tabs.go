// internal/tui/tabs.go

package tui

import (
	"fmt"
	"slices"
	"strings"

	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/tone"
)

// Tab identifiers. A tab's identifier fixes the key that jumps to it, so a
// source has the same letter in every run.
const (
	TabFindings        = "findings"
	TabSystem          = "system"
	TabSoftware        = "software"
	TabVulnerabilities = "vulnerabilities"
	TabSockets         = "sockets"
	TabAttack          = "attack"
	TabDatasets        = "datasets"

	// The headings of the source table in the left pane, and the gap between
	// its two columns.
	keyHeading    = "key"
	sourceHeading = "source"
	sourceGap     = "  "

	// tabBarLines is the line the tab bar takes when there is more than one
	// tab to choose between.
	tabBarLines = 1

	// ruleChar draws every rule in the browser, and ruleLead is the stretch
	// of a band's rule ahead of the band's name.
	ruleChar = "─"
	ruleLead = ruleChar + ruleChar
)

type (
	// Tab is one source's view in the browser: a list of records with a
	// detail pane, in that source's own terms. A tab with no records shows
	// Note instead, which is how a module that was skipped or failed says so.
	// A tab has the one or the other, never both, so nothing it is given goes
	// unshown.
	Tab struct {
		ID   string
		Name string

		// Noun is what the tab's records are called in its status line, in
		// lower case. Empty, the lower-cased Name is used, which would write
		// a trademarked name in lower case.
		Noun    string
		Note    string
		Records []Record

		// Filters are the groups the left pane narrows the records by, each
		// record falling under one or more options of each.
		Filters []Filter

		// Switch, when it names a key, is a key that moves one of the
		// filters between two of its options from the list.
		Switch Switch

		// Alert names the band whose heading and records are drawn whole in
		// the known-exploited tone, so the records of confirmed exploitation
		// stand apart from the rest.
		Alert string

		// Attention marks a tab holding what the operator must act on, so its
		// name stands out as a notice wherever the sources are listed,
		// whichever tab is open.
		Attention bool
	}

	// Switch is a key that moves the filter named Filter between its
	// options A and B: to B from A, and to A from any other. Its key hint
	// names the option the key moves to, found as the move finds it, so the
	// hint cannot say other than what the key does.
	Switch struct {
		Key    string
		Filter string
		A, B   string
	}

	// Filter is a group of options the left pane narrows a tab's records
	// by: its name, its options in the order shown, and the option the tab
	// opens on. An option named All admits every record. Spares names a band
	// whose records the filter does not narrow, so they stay listed
	// whichever option is chosen. Tones gives the options that carry a
	// meaning, such as a severity, the tone the option's first word is drawn
	// in.
	Filter struct {
		Name    string
		Options []string
		Start   string
		Spares  string
		Tones   map[string]tone.Tone
	}

	// Record is one row of a tab. Its fields are shown in the detail pane in
	// the order given. Row, when it has any, is the record's line of the
	// list in place of its title and subtitle, and Heading a line the detail
	// draws above the title, its toned runs in bold. A record with no title
	// has no title line. Filters is the options of each of the tab's filters
	// the record falls under, in the tab's order. Band is the part of the
	// list the record is in, which the list heads with the band's name where
	// it changes, so a tab gives the records of one band together; a tab
	// whose records have none has no headings. Key names the record within
	// its tab for the references that lead to it, and is empty for a record
	// none does. References are the records of other tabs this one leads to,
	// shown after the fields.
	Record struct {
		Title      string
		Subtitle   Line
		Row        Line
		Heading    Line
		Fields     []SummaryLine
		Filters    [][]string
		Band       string
		Key        string
		References []ReferenceGroup
	}

	// ReferenceGroup is references under one label, shown as a field is: the
	// label, then each reference on a line of its own.
	ReferenceGroup struct {
		Label      string
		References []Reference
	}

	// Reference leads from a record to the record of Tab whose key is Key.
	// Text is the line it is shown as. It names its target by identifier
	// alone, so any tab's records lead to any other's.
	Reference struct {
		Text string
		Tab  string
		Key  string
	}

	// referenceSpan is a reference of the detail shown and the lines it is
	// drawn on, from first up to end.
	referenceSpan struct {
		Reference
		first, end int
	}

	// Line is text in runs, each drawn in its tone, so only the words that
	// carry a meaning are colored and the rest keeps the terminal's own
	// color.
	Line []Span

	// Span is a run of a Line's text and the tone it is drawn in.
	Span struct {
		Text string
		Tone tone.Tone
	}

	// listLine is one line of a record tab's list: the heading of a band with
	// how many of the visible records are in it, or the visible record at
	// row.
	listLine struct {
		heading string
		count   int
		row     int
	}

	// tabDef is a tab as the tab bar knows it.
	tabDef struct {
		id        string
		name      string
		letter    string
		attention bool
	}

	// recordPane is the list and detail of one record tab. Its state is
	// reached through a pointer, so it survives the value copies the Bubble
	// Tea model goes through. groups are the tab's filters as the left pane
	// walks them. lines are the visible records with the headings of their
	// bands, and lineOf the line of each visible record; listTop counts
	// lines, and cursor visible records. keys is the record each key names.
	// shown is the record the detail holds, drawn at width as drawn, and
	// spans where its references are in it, so the detail is drawn again only
	// for another record or another width. reference is the span the detail's
	// cursor is on, or -1; keyed is whether the detail has the keyboard, which
	// is when the cursor is shown; and marked the span drawn as the cursor's,
	// or -1. lower is each record's fields of many lines in lower case, for
	// the search to narrow them by, needle the search the visible records
	// were kept by, fold how the shown record's fields of many lines are
	// drawn, and folded where the fields x opens and closes are.
	recordPane struct {
		tab       Tab
		index     []string
		lower     [][][]string
		needle    string
		fold      folding
		folded    folded
		keys      map[string]int
		groups    []*filterGroup
		visible   []int
		lines     []listLine
		lineOf    []int
		cursor    int
		listTop   int
		shown     int
		width     int
		drawn     []string
		spans     []referenceSpan
		reference int
		keyed     bool
		marked    int
		detail    viewport.Model
	}

	// folding is how a record's fields of many lines and its texts that
	// fold are drawn: kept is, for each field, the lines a search leaves of
	// it, nil for a field with all of its own, needle what the search is
	// kept for, in lower case, and whole whether the lines past the preview
	// are shown.
	folding struct {
		kept   [][]string
		needle string
		whole  bool
	}

	// folded is where the detail's fields that fold are: the line the
	// heading of the first is on, -1 when the detail has none, and the
	// label of each, in the order drawn.
	folded struct {
		top    int
		labels []string
	}

	// filterGroup is a group of filter options as the left pane draws and
	// walks it: its name, its options and the label each is shown with,
	// which is chosen, how many records of the whole tab fall under each
	// option, or none where the tab does not count them, and the band whose
	// records it does not narrow.
	filterGroup struct {
		name    string
		options []string
		labels  []string
		chosen  int
		counts  []int
		spares  string
		tones   map[string]tone.Tone
	}
)

// All is the option of a filter that admits every record. A filter need not
// offer it; Findings' show filter does not, and every record falls under an
// option of such a filter.
const All = "all"

// option is the option chosen in g, or the empty string for one that admits
// everything.
func (g *filterGroup) option() string {
	if g.options[g.chosen] == All {
		return ""
	}
	return g.options[g.chosen]
}

var (
	// tabLetters is the single key that jumps to each tab.
	tabLetters = map[string]string{
		TabFindings:        "f",
		TabSystem:          "o",
		TabSoftware:        "s",
		TabVulnerabilities: "v",
		TabSockets:         "l",
		TabAttack:          "m",
		TabDatasets:        "d",
	}

	// detailKeys is the viewport's key map. Its defaults bind j, k, h, l, f,
	// b, u, d and space, which would scroll a pane when a tab letter or a
	// search character was meant; only arrows and page keys scroll here.
	detailKeys = viewport.KeyMap{
		PageDown: key.NewBinding(key.WithKeys("pgdown")),
		PageUp:   key.NewBinding(key.WithKeys("pgup")),
		Down:     key.NewBinding(key.WithKeys("down")),
		Up:       key.NewBinding(key.WithKeys("up")),
		Left:     key.NewBinding(key.WithKeys("left")),
		Right:    key.NewBinding(key.WithKeys("right")),
	}
)

// buildTabs lists the tabs a report offers, in its order.
func buildTabs(report Report) []tabDef {
	tabs := make([]tabDef, 0, len(report.Tabs))
	for _, t := range report.Tabs {
		tabs = append(tabs, tabDef{id: t.ID, name: t.Name, letter: tabLetters[t.ID], attention: t.Attention})
	}
	return tabs
}

// nameStyle is how the source list and the tab bar draw t's name where the
// keyboard is not on it: as a notice when the operator has something to do
// there, in plain otherwise.
func (t tabDef) nameStyle(plain lipgloss.Style) lipgloss.Style {
	if t.attention {
		return styleNotice
	}
	return plain
}

// buildPanes returns one pane per tab of report, in its order.
func buildPanes(report Report) []*recordPane {
	panes := make([]*recordPane, len(report.Tabs))
	for i, t := range report.Tabs {
		panes[i] = newRecordPane(t)
	}
	return panes
}

func newRecordPane(tab Tab) *recordPane {
	p := &recordPane{tab: tab, shown: -1, reference: -1, marked: -1, folded: folded{top: -1}, detail: viewport.New()}
	p.detail.KeyMap = detailKeys
	p.detail.SetHorizontalStep(sideScroll)
	p.index = make([]string, len(tab.Records))
	p.lower = make([][][]string, len(tab.Records))
	p.keys = make(map[string]int)
	for i, r := range tab.Records {
		p.index[i] = r.searched()
		p.lower[i] = r.lowered()
		if r.Key != "" {
			p.keys[r.Key] = i
		}
	}
	for at, f := range tab.Filters {
		g := &filterGroup{name: f.Name, options: f.Options, labels: f.Options, counts: make([]int, len(f.Options)), spares: f.Spares, tones: f.Tones}
		g.chosen = max(slices.Index(f.Options, f.Start), 0)
		for i, option := range f.Options {
			for _, r := range tab.Records {
				if option == All || (at < len(r.Filters) && slices.Contains(r.Filters[at], option)) {
					g.counts[i]++
				}
			}
		}
		p.groups = append(p.groups, g)
	}
	return p
}

// searched is the text a search looks in for the record, in lower case: its
// heading, its title, its subtitle, its fields with every line of those of
// many lines, and its references under their labels.
func (r Record) searched() string {
	var text strings.Builder
	text.WriteString(r.Heading.String() + "\n" + r.Title + "\n" + r.Subtitle.String())
	for _, f := range r.Fields {
		text.WriteString("\n" + f.Label + " " + f.Value)
		for _, line := range f.Lines {
			text.WriteString("\n" + line)
		}
	}
	for _, g := range r.References {
		text.WriteString("\n" + g.Label)
		for _, ref := range g.References {
			text.WriteString("\n" + ref.Text)
		}
	}
	return strings.ToLower(text.String())
}

// lowered is the record's fields of many lines in lower case, each parallel
// to the field's lines and nil for any other field, or nil when the record
// has no such field. They are lower-cased once, when the browser opens, so a
// keystroke of a search costs a substring test of each line.
func (r Record) lowered() [][]string {
	var lower [][]string
	for at, f := range r.Fields {
		if len(f.Lines) == 0 {
			continue
		}
		if lower == nil {
			lower = make([][]string, len(r.Fields))
		}
		lower[at] = make([]string, len(f.Lines))
		for i, line := range f.Lines {
			lower[at][i] = strings.ToLower(line)
		}
	}
	return lower
}

// kept is, for each field of record index, the lines the pane's search leaves
// of it: nil for a field that is not of many lines, and for every field when
// nothing is searched for, which keeps all.
func (p *recordPane) kept(index int) [][]string {
	if p.needle == "" || p.lower[index] == nil {
		return nil
	}
	fields := p.tab.Records[index].Fields
	kept := make([][]string, len(fields))
	for at, lower := range p.lower[index] {
		if lower == nil {
			continue
		}
		kept[at] = []string{}
		for i, line := range lower {
			if strings.Contains(line, p.needle) {
				kept[at] = append(kept[at], fields[at].Lines[i])
			}
		}
	}
	return kept
}

// admits reports whether record i falls under the option chosen in each of
// the pane's filters that narrows its band.
func (p *recordPane) admits(i int) bool {
	record := p.tab.Records[i]
	for at, g := range p.groups {
		if g.spares != "" && record.Band == g.spares {
			continue
		}
		if option := g.option(); option != "" && (at >= len(record.Filters) || !slices.Contains(record.Filters[at], option)) {
			return false
		}
	}
	return true
}

// listless reports whether the pane has nothing to choose between: a note, or
// a single record, which is shown whole with no list above it.
func (p *recordPane) listless() bool {
	return len(p.tab.Records) <= 1
}

// refilter keeps the records the chosen filters admit that contain needle,
// already lower-case, heads each band among them where it changes, and
// selects the first.
func (p *recordPane) refilter(needle string) {
	p.needle = needle
	p.visible = p.visible[:0]
	for i, text := range p.index {
		if p.admits(i) && (needle == "" || strings.Contains(text, needle)) {
			p.visible = append(p.visible, i)
		}
	}
	p.lines, p.lineOf = p.lines[:0], p.lineOf[:0]
	band, heading := "", -1
	for row, i := range p.visible {
		if b := p.tab.Records[i].Band; b != "" && b != band {
			heading = len(p.lines)
			p.lines = append(p.lines, listLine{heading: b, row: -1})
		}
		band = p.tab.Records[i].Band
		if band != "" && heading >= 0 {
			p.lines[heading].count++
		}
		p.lineOf = append(p.lineOf, len(p.lines))
		p.lines = append(p.lines, listLine{row: row})
	}
	p.cursor = 0
	p.listTop = 0
	p.shown = -1
}

// show keeps the selection inside the list's rows, with the heading of its
// band when it is the band's first, and loads it into the detail pane, which
// keeps its place when the same record is drawn at another width and is left
// as it is when nothing of it changed.
func (p *recordPane) show(rows, width int) {
	if len(p.visible) > 0 {
		line := p.lineOf[p.cursor]
		switch {
		case line < p.listTop:
			p.listTop = line
			if line > 0 && p.lines[line-1].row < 0 {
				p.listTop--
			}
		case line >= p.listTop+rows:
			p.listTop = line - rows + 1
		}
	}

	if len(p.visible) == 0 {
		p.shown, p.drawn, p.spans, p.reference, p.marked, p.folded = -1, nil, nil, -1, -1, folded{top: -1}
		message := "nothing matches the current filters"
		switch {
		case len(p.tab.Records) == 0:
			message = p.tab.Note
		case p.needle != "":
			message = "nothing matches the search"
		}
		p.detail.SetContent(styleMuted.Render(detailWrap(width).Render(message)))
		return
	}
	index := p.visible[p.cursor]
	if index == p.shown && width == p.width {
		return
	}
	var offset int
	if index == p.shown {
		offset = p.detail.YOffset()
	} else {
		p.reference = -1
		p.fold = folding{kept: p.kept(index), needle: p.needle}
	}
	p.draw(index, width)
	p.detail.SetYOffset(offset)
}

// draw loads record index into the detail pane at width, as the pane's fold
// has its fields of many lines.
func (p *recordPane) draw(index, width int) {
	p.drawn, p.spans, p.folded = recordLines(p.tab.Records[index], width, p.fold)
	p.detail.SetContentLines(slices.Clone(p.drawn))
	p.shown, p.width, p.marked = index, width, -1
}

// toggleFold shows whole every field of the shown record that folds, or each
// by its preview again, with the detail at the first one's heading, where
// what changed is said. It reports whether key is the fold's and there is
// such a field.
func (p *recordPane) toggleFold(key string) bool {
	if key != foldKey || p.shown < 0 || p.folded.top < 0 {
		return false
	}
	p.fold.whole = !p.fold.whole
	p.draw(p.shown, p.width)
	p.detail.SetYOffset(p.folded.top)
	return true
}

// toggles are the hints of the keys that are the tab's own: its switch, and
// the fold, naming every field of the shown record it opens or closes, when
// the record has one.
func (p *recordPane) toggles() []hint {
	var hints []hint
	if g, to := p.switchTarget(); g != nil {
		hints = append(hints, keyHint("show "+to, p.tab.Switch.Key))
	}
	switch fields := render.List(p.folded.labels); {
	case p.shown < 0 || p.folded.top < 0:
	case p.fold.whole:
		hints = append(hints, keyHint("less "+fields, foldKey))
	default:
		hints = append(hints, keyHint("all "+fields, foldKey))
	}
	return hints
}

// switchFilter moves the filter the tab's switch names to the option
// switchTarget gives, and reports whether key is the switch's.
func (p *recordPane) switchFilter(key string) bool {
	sw := p.tab.Switch
	if sw.Key == "" || key != sw.Key {
		return false
	}
	if g, to := p.switchTarget(); g != nil {
		g.chosen = max(slices.Index(g.options, to), 0)
	}
	return true
}

// switchTarget is the filter the tab's switch moves and the option it moves
// it to from the one chosen: B from A, and A from any other. The filter is
// nil for a tab with no switch, or no filter of the name it gives.
func (p *recordPane) switchTarget() (*filterGroup, string) {
	sw := p.tab.Switch
	if sw.Key == "" {
		return nil, ""
	}
	for _, g := range p.groups {
		if g.name != sw.Filter {
			continue
		}
		if g.options[g.chosen] == sw.A {
			return g, sw.B
		}
		return g, sw.A
	}
	return nil, ""
}

// onListKey moves the selection through the visible records.
func (p *recordPane) onListKey(key string, rows int) bool {
	page := max(rows-1, 1)
	switch key {
	case "up":
		p.cursor--
	case "down":
		p.cursor++
	case "pgup":
		p.cursor -= page
	case "pgdown":
		p.cursor += page
	case "home":
		p.cursor = 0
	case "end":
		p.cursor = len(p.visible) - 1
	case "enter":
		return true
	default:
		return false
	}
	p.cursor = min(max(p.cursor, 0), max(len(p.visible)-1, 0))
	return false
}

// listView renders the lines of the list that fall inside its window.
func (p *recordPane) listView(rows, width int, selected bool) string {
	lines := make([]string, 0, rows)
	for _, at := range p.lines[min(p.listTop, len(p.lines)):min(p.listTop+rows, len(p.lines))] {
		band := at.heading
		if at.row >= 0 {
			band = p.tab.Records[p.visible[at.row]].Band
		}
		style := p.bandStyle(band)
		if at.row < 0 {
			lines = append(lines, style.Bold(true).Render(bandRule(at.heading, at.count, width)))
			continue
		}
		row := at.row
		record := p.tab.Records[p.visible[row]]
		text, toned := record.Title, style.Render(record.Title)
		switch {
		case len(record.Row) > 0:
			text, toned = record.Row.String(), record.Row.render(style)
		case len(record.Subtitle) > 0:
			text += "  " + record.Subtitle.String()
			toned += style.Render("  ") + record.Subtitle.render(style)
		}
		if row == p.cursor && selected {
			lines = append(lines, styleSelected.Render(fmt.Sprintf("%-*s", width, truncate(text, width))))
			continue
		}
		lines = append(lines, truncate(toned, width))
	}
	for len(lines) < rows {
		lines = append(lines, "")
	}
	return strings.Join(lines, "\n")
}

// bandStyle is how the list draws the words of a line of band that carry no
// tone of their own: in the known-exploited tone when it is the tab's alert
// band, and in the terminal's own color otherwise. A word that carries a tone,
// such as a severity, keeps it in every band.
func (p *recordPane) bandStyle(band string) lipgloss.Style {
	if band != "" && band == p.tab.Alert {
		return tone.KnownExploited.Style()
	}
	return lipgloss.NewStyle()
}

// Plain is text as a Line in no tone, or no Line for no text.
func Plain(text string) Line {
	if text == "" {
		return nil
	}
	return Line{{Text: text}}
}

// String is the Line's text without its tones.
func (l Line) String() string {
	var b strings.Builder
	for _, s := range l {
		b.WriteString(s.Text)
	}
	return b.String()
}

// render draws the Line: each run in its tone, and a run in no tone in plain.
func (l Line) render(plain lipgloss.Style) string {
	var b strings.Builder
	for _, s := range l {
		if s.Tone == tone.Plain {
			b.WriteString(plain.Render(s.Text))
		} else {
			b.WriteString(s.Tone.Render(s.Text))
		}
	}
	return b.String()
}

// bandRule is the heading of a band as a rule across the list: the band's
// name and how many records are in it, between lines drawn to width.
func bandRule(name string, count, width int) string {
	label := truncate(fmt.Sprintf("%s %s (%d) ", ruleLead, name, count), width)
	return label + strings.Repeat(ruleChar, max(width-lipgloss.Width(label), 0))
}

// detailWrap wraps text to a detail pane width columns wide: one column
// narrower than the pane, and never narrower than minWidth, so no line of a
// detail is cut off at the pane's edge.
func detailWrap(width int) lipgloss.Style {
	return lipgloss.NewStyle().Width(max(width-1, minWidth))
}

// heading renders a record's heading: each part with a meaning bold in its
// tone, and the rest muted.
func (l Line) heading() string {
	var heading strings.Builder
	for _, s := range l {
		if s.Tone == tone.Plain {
			heading.WriteString(styleMuted.Render(s.Text))
		} else {
			heading.WriteString(s.Tone.Style().Bold(true).Render(s.Text))
		}
	}
	return heading.String()
}

// listed renders a field of many lines: its label with how many lines it
// has, or how many of them the search kept, then kept, not wrapped. Past the
// preview it lists only the first of them unless whole is asked for, under a
// line saying which and what the fold key shows instead. It reports whether
// the field folds, which is whether it is past the preview, so the fold is
// judged here alone.
func (f SummaryLine) listed(kept []string, whole bool) (lines []string, folds bool) {
	label := fmt.Sprintf("%s (%d)", f.Label, len(f.Lines))
	if len(kept) != len(f.Lines) {
		label = fmt.Sprintf("%s (%d of %d match the search)", f.Label, len(kept), len(f.Lines))
	}
	lines = []string{styleMuted.Render(label)}
	switch {
	case len(kept) <= linesPreview:
		return append(lines, kept...), false
	case whole:
		lines = append(lines, styleNotice.Render(fmt.Sprintf("showing all %d; press %s to show the first %d", len(kept), foldKey, linesPreview)))
	default:
		lines = append(lines, styleNotice.Render(fmt.Sprintf("showing the first %d; press %s to show all %d", linesPreview, foldKey, len(kept))))
		kept = kept[:linesPreview]
	}
	return append(lines, kept...), true
}

// text renders a field of one value from drawn, the lines it wraps to: its
// label and those lines. A text that folds and is drawn on more than the
// preview shows the first of them over a line saying how many more there are
// and what the fold key shows, unless fold asks for the whole or its search
// is kept for something the text holds, which is then never folded away;
// shown whole at the key's asking it says so under its label. It reports
// whether the text folds, so the fold is judged here alone and a text a
// search shows whole is not one the fold key acts on.
func (f SummaryLine) text(drawn []string, fold folding) (lines []string, folds bool) {
	lines = []string{styleMuted.Render(f.Label)}
	found := fold.needle != "" && strings.Contains(strings.ToLower(f.Value), fold.needle)
	switch {
	case !f.Folds || len(drawn) <= textPreview || found:
		return append(lines, drawn...), false
	case fold.whole:
		lines = append(lines, styleNotice.Render(fmt.Sprintf("showing all %d lines; press %s to show the first %d", len(drawn), foldKey, textPreview)))
	default:
		more := styleNotice.Render(fmt.Sprintf("+%d lines; press %s to show all", len(drawn)-textPreview, foldKey))
		return append(append(lines, drawn[:textPreview]...), more), true
	}
	return append(lines, drawn...), true
}

// recordLines renders one record for the detail pane as its lines: its
// heading, its title, its subtitle, each field under its label, and each
// group of references under its label, a reference to a line or as many as it
// wraps to. A field of many lines is drawn as fold has it: the lines the
// search left, counted beside its label, not wrapped, and past the preview
// only the first of them unless the whole is asked for, with a line saying
// which and what the fold key shows instead, and a text that folds as text
// has it. spans says which lines each reference is drawn on, and at where
// the fields that fold are.
func recordLines(r Record, width int, fold folding) (lines []string, spans []referenceSpan, at folded) {
	at.top = -1
	wrap := detailWrap(width)
	add := func(text string) { lines = append(lines, strings.Split(text, "\n")...) }
	// field adds a field's lines, and its label to at when it folds.
	field := func(label string, drawn []string, folds bool) {
		if folds {
			if at.top < 0 {
				at.top = len(lines)
			}
			at.labels = append(at.labels, label)
		}
		lines = append(lines, drawn...)
	}
	if len(r.Heading) > 0 {
		add(wrap.Render(r.Heading.heading()))
	}
	if r.Title != "" {
		add(styleText.Bold(true).Render(wrap.Render(r.Title)))
	}
	if len(r.Subtitle) > 0 {
		add(wrap.Render(r.Subtitle.render(styleMuted)))
	}
	for i, f := range r.Fields {
		lines = append(lines, "")
		if len(f.Lines) == 0 {
			drawn, folds := f.text(strings.Split(wrap.Render(f.Tone.Render(f.Value)), "\n"), fold)
			field(f.Label, drawn, folds)
			continue
		}
		kept := f.Lines
		if i < len(fold.kept) && fold.kept[i] != nil {
			kept = fold.kept[i]
		}
		drawn, folds := f.listed(kept, fold.whole)
		field(f.Label, drawn, folds)
	}
	for _, g := range r.References {
		lines = append(lines, "")
		add(styleMuted.Render(g.Label))
		for _, ref := range g.References {
			first := len(lines)
			add(wrap.Render(ref.Text))
			spans = append(spans, referenceSpan{Reference: ref, first: first, end: len(lines)})
		}
	}
	// The line under the last keeps the detail's end clear of the pane's.
	return append(lines, ""), spans, at
}

// layout sizes the pane's detail to the browser's main pane: the whole body
// when there is no list above it, the part below the list otherwise.
func (p *recordPane) layout(b browser) {
	height := b.bodyHeight()
	if !p.listless() {
		height = max(height-b.listHeight()-searchLines-ruleLines, 1)
	}
	p.detail.SetWidth(b.mainWidth())
	p.detail.SetHeight(height)
}

// isFindings reports whether the findings tab is showing, which is where the
// run's summary is.
func (b browser) isFindings() bool {
	return b.tabs[b.active].id == TabFindings
}

// activePane returns the record pane of the active tab. A checked report
// holds a tab, so there always is one.
func (b browser) activePane() *recordPane {
	return b.panes[b.active]
}

// tabBarHeight is the lines the tab bar takes: one when the window is too
// narrow for the left pane, which otherwise lists the sources, and there is
// more than one to choose between.
func (b browser) tabBarHeight() int {
	if len(b.tabs) > 1 && !b.sidebarShown() {
		return tabBarLines
	}
	return 0
}

// tabBar renders the tabs with the key that selects each, the active one lit.
// It stands in for the left pane's source list in a window too narrow for it.
func (b browser) tabBar() string {
	parts := make([]string, 0, len(b.tabs))
	for i, t := range b.tabs {
		label := t.name
		if t.letter != "" {
			label = t.letter + " " + t.name
		}
		style := t.nameStyle(styleMuted)
		if i == b.active {
			style = styleSelected
		}
		parts = append(parts, style.Render(" "+label+" "))
	}
	return fitPane(strings.Join(parts, " "), b.width, tabBarLines)
}

// tabForKey returns the tab a key selects: a tab's letter, a digit counting
// from one, or -1. The brackets step through the tabs and are handled by the
// caller.
func (b browser) tabForKey(k string) int {
	for i, t := range b.tabs {
		if t.letter != "" && t.letter == k {
			return i
		}
	}
	if len(k) == 1 && k[0] >= '1' && k[0] <= '9' {
		if i := int(k[0] - '1'); i < len(b.tabs) {
			return i
		}
	}
	return -1
}

// tabOf is the index of the tab whose identifier is id, or -1. A checked
// report holds each identifier once, so the tab is the only one it names.
func (b browser) tabOf(id string) int {
	return slices.IndexFunc(b.tabs, func(t tabDef) bool { return t.id == id })
}

// selectTab makes tab i the active one. Each tab keeps its own search. The
// keyboard stays in the left pane when the source was chosen there, so the
// next source is one key away, and goes to the list otherwise.
func (b *browser) selectTab(i int) {
	if i == b.active || i < 0 || i >= len(b.tabs) {
		return
	}
	b.queries[b.active] = b.query
	b.active = i
	b.query = b.queries[i]
	b.searching = false
	if b.focus != focusFilters {
		b.focus = focusList
	}
	b.filterCursor = i
	b.layout()
	b.showSelected()
}

// recordBody draws the active record tab: the search line, list and detail
// when there are records to choose between, the detail alone otherwise.
func (b browser) recordBody(p *recordPane) string {
	if p.listless() {
		return fitPane(p.detail.View(), b.mainWidth(), b.bodyHeight())
	}
	noun := p.tab.Noun
	if noun == "" {
		noun = strings.ToLower(p.tab.Name)
	}
	status := fmt.Sprintf("%s: %d of %d", noun, len(p.visible), len(p.tab.Records))
	main := lipgloss.JoinVertical(lipgloss.Left,
		b.queryLine(status),
		p.listView(b.listHeight(), b.mainWidth(), true),
		styleMuted.Render(strings.Repeat(ruleChar, b.mainWidth())),
		p.detail.View(),
	)
	return fitPane(main, b.mainWidth(), b.bodyHeight())
}

// onRecordKey drives a record tab: the tab's own toggles from any pane, then
// the left pane, the list, or the detail pane when it has the keyboard or
// there is no list.
func (b browser) onRecordKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	p := b.activePane()
	k := msg.String()
	if p.switchFilter(k) {
		b.refilter()
		return b, nil
	}
	if p.toggleFold(k) {
		return b, nil
	}
	if b.focus == focusFilters {
		b.onFilterKey(k)
		return b, nil
	}
	if p.listless() || b.focus == focusDetail {
		switch ref, selected := p.selected(); {
		case k == "esc":
			b.focus = focusList
			return b, nil
		case k == "enter" && selected:
			b.follow(ref)
			return b, nil
		}
		return b, p.onDetailKey(msg)
	}
	if p.onListKey(k, b.listHeight()) {
		b.focus = focusDetail
		return b, nil
	}
	p.show(b.listHeight(), b.mainWidth())
	return b, nil
}
