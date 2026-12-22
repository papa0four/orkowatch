// internal/tui/references.go

package tui

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

// backKey is the key that returns to the place a reference was followed
// from.
const backKey = "backspace"

// place is where a reference was followed from: the tab, the record its
// detail showed and whether its fields that fold were shown whole, the
// reference the cursor was on, and the line the detail was scrolled to.
type place struct {
	tab       int
	record    int
	whole     bool
	reference int
	offset    int
}

// Check refuses a report the browser cannot show whole: one with no tab, one
// with a tab of no records and no note to say why, or of both, whose note no
// view would show, or one whose references cannot all be followed: two tabs
// have the same identifier, two records of a tab have the same key, a
// reference names a tab the report does not hold or a key no record of that
// tab has, or a record with a key falls under no option of a filter of its
// tab, so that no reference could open on it. It is asked before a report is
// shown, so a reference on screen always leads somewhere.
func (r Report) Check() error {
	if len(r.Tabs) == 0 {
		return errors.New("the report holds no tab")
	}
	held := make(map[string]map[string]bool, len(r.Tabs))
	for _, t := range r.Tabs {
		if _, twice := held[t.ID]; twice {
			return fmt.Errorf("the report holds two tabs with the identifier %q", t.ID)
		}
		keys, err := t.keys()
		if err != nil {
			return err
		}
		held[t.ID] = keys
	}
	for _, t := range r.Tabs {
		for _, record := range t.Records {
			if err := record.leads(held); err != nil {
				return fmt.Errorf("%q of the %s tab: %w", record.Title, t.Name, err)
			}
			if name, hidden := t.hides(record); hidden && record.Key != "" {
				return fmt.Errorf("%q of the %s tab has a key and falls under no option of the filter %q, so no reference could open on it", record.Title, t.Name, name)
			}
		}
	}
	return nil
}

// keys is the key of each record of the tab that has one. It refuses a tab
// with neither records nor a note, or with both, and two records of one key.
func (t Tab) keys() (map[string]bool, error) {
	switch noted := t.Note != ""; {
	case len(t.Records) == 0 && !noted:
		return nil, fmt.Errorf("the %s tab holds no record and no note that says why", t.Name)
	case len(t.Records) > 0 && noted:
		return nil, fmt.Errorf("the %s tab holds records and a note, which is shown only by a tab with none", t.Name)
	}
	keys := make(map[string]bool)
	for _, record := range t.Records {
		switch {
		case record.Key == "":
		case keys[record.Key]:
			return nil, fmt.Errorf("the %s tab holds two records with the key %q", t.Name, record.Key)
		default:
			keys[record.Key] = true
		}
	}
	return keys, nil
}

// hides names a filter of the tab that shows the record under none of its
// options: one that neither spares the record's band nor has the option that
// admits every record nor an option the record falls under.
func (t Tab) hides(record Record) (string, bool) {
	for at, f := range t.Filters {
		spared := f.Spares != "" && record.Band == f.Spares
		if spared || slices.Contains(f.Options, All) {
			continue
		}
		if at >= len(record.Filters) || !slices.ContainsFunc(record.Filters[at], func(o string) bool { return slices.Contains(f.Options, o) }) {
			return f.Name, true
		}
	}
	return "", false
}

// leads reports the first of the record's references that names a tab held
// does not have, or a key that tab does not hold.
func (r Record) leads(held map[string]map[string]bool) error {
	for _, g := range r.References {
		for _, ref := range g.References {
			keys, ok := held[ref.Tab]
			switch {
			case !ok:
				return fmt.Errorf("the reference %q leads to the tab %q, which the report does not hold", ref.Text, ref.Tab)
			case !keys[ref.Key]:
				return fmt.Errorf("the reference %q leads to the record %q of the tab %q, which holds none with that key", ref.Text, ref.Key, ref.Tab)
			}
		}
	}
	return nil
}

// keyReferences shows the active tab's reference cursor when its detail has
// the keyboard: when the keyboard is in the detail pane, or anywhere but the
// left pane on a tab that is its detail alone. The search is typed with the
// keyboard in the list, so it needs no word here.
func (b browser) keyReferences() {
	p := b.activePane()
	p.key(!b.showText && (b.focus == focusDetail || (p.listless() && b.focus != focusFilters)))
}

// key gives the detail the keyboard or takes it away, and draws the cursor's
// reference accordingly.
func (p *recordPane) key(keyed bool) {
	p.keyed = keyed
	if keyed {
		p.settle()
	}
	p.mark()
}

// selected is the reference the cursor is on.
func (p *recordPane) selected() (Reference, bool) {
	if p.reference < 0 {
		return Reference{}, false
	}
	return p.spans[p.reference].Reference, true
}

// settle keeps the cursor on a reference in view: where it is when that one
// is, and otherwise on the nearest that is, or on none. So enter never
// follows a reference that is not on screen.
func (p *recordPane) settle() {
	top, end := p.detail.YOffset(), p.detail.YOffset()+p.detail.Height()
	inView := func(s referenceSpan) bool { return s.first < end && s.end > top }
	first := slices.IndexFunc(p.spans, inView)
	if first < 0 {
		p.reference = -1
		return
	}
	last := first
	for last+1 < len(p.spans) && inView(p.spans[last+1]) {
		last++
	}
	p.reference = min(max(p.reference, first), last)
}

// mark draws the cursor's reference reversed on every line it takes while
// the detail has the keyboard, and as the rest otherwise, keeping the detail
// where it is scrolled to.
func (p *recordPane) mark() {
	want := -1
	if p.keyed {
		want = p.reference
	}
	if want == p.marked {
		return
	}
	lines := slices.Clone(p.drawn)
	if want >= 0 {
		for i := p.spans[want].first; i < p.spans[want].end; i++ {
			lines[i] = styleSelected.Render(ansi.Strip(lines[i]))
		}
	}
	offset := p.detail.YOffset()
	p.detail.SetContentLines(lines)
	p.detail.SetYOffset(offset)
	p.marked = want
}

// onDetailKey moves through the detail. Up and down go to the next reference
// when a step reaches it and scroll a line otherwise, so the lines between
// references come into view on the way; every other key scrolls. Where that
// leaves the cursor is settled once the key is taken, as it is after every
// message.
func (p *recordPane) onDetailKey(msg tea.KeyPressMsg) tea.Cmd {
	if k := msg.String(); (k == "up" && p.step(-1)) || (k == "down" && p.step(1)) {
		return nil
	}
	return scroll(&p.detail, msg)
}

// step moves the cursor to the reference by away, one before or after, when
// there is one and a step reaches it, bringing all of it into view, and
// reports whether it did. A reference taller than the pane is entered by its
// nearer end and left only once its further end is in view, so its lines
// come into view as any others do.
func (p *recordPane) step(by int) bool {
	to := p.reference + by
	if p.reference < 0 || to < 0 || to >= len(p.spans) {
		return false
	}
	// A step leaves the cursor's reference by its last line going down and
	// its first going up, and enters the next by the nearer of its lines.
	from, next := p.spans[p.reference].end-1, p.spans[to].first
	if by < 0 {
		from, next = p.spans[p.reference].first, p.spans[to].end-1
	}
	top, height := p.detail.YOffset(), p.detail.Height()
	if from < top || from >= top+height || !stepReaches(from, next, by, top, top+height) {
		return false
	}
	p.reference = to
	switch span := p.spans[to]; {
	case span.first < top:
		p.detail.SetYOffset(max(span.first, span.end-height))
	case span.end > top+height:
		p.detail.SetYOffset(min(span.first, span.end-height))
	}
	return true
}

// admit sets each of the pane's filters that hides record to the option that
// admits every record, or where it has none to the first of its options the
// record falls under.
func (p *recordPane) admit(record int) {
	r := p.tab.Records[record]
	for at, g := range p.groups {
		spared := g.spares != "" && r.Band == g.spares
		option := g.option()
		if spared || option == "" || (at < len(r.Filters) && slices.Contains(r.Filters[at], option)) {
			continue
		}
		to := slices.Index(g.options, All)
		for i := 0; to < 0 && at < len(r.Filters) && i < len(r.Filters[at]); i++ {
			to = slices.Index(g.options, r.Filters[at][i])
		}
		if to >= 0 {
			g.chosen = to
		}
	}
}

// open shows tab with record selected in its list and its detail shown.
// Each filter that hides the record is set to admit it and a kept search
// that hides it is cleared, since the operator asked for this record; a
// filter and a search that show it are left as they are.
func (b *browser) open(tab, record int) {
	b.selectTab(tab)
	p := b.panes[tab]
	if needle := b.needle(); needle != "" && !strings.Contains(p.index[record], needle) {
		b.query = ""
	}
	p.admit(record)
	p.refilter(b.needle())
	p.cursor = max(slices.Index(p.visible, record), 0)
	p.show(b.listHeight(), b.mainWidth())
}

// follow opens the record ref leads to, selected in its tab's list as if it
// had been reached there, with the keyboard in its detail, so the next key
// reads the record asked for rather than moving to another; esc goes to the
// list. It keeps the place it was followed from. The report was checked when
// it was shown, so the tab and the record are held.
func (b *browser) follow(ref Reference) {
	from := b.activePane()
	tab := b.tabOf(ref.Tab)
	if tab < 0 || b.panes[tab] == nil {
		return
	}
	record, held := b.panes[tab].keys[ref.Key]
	if !held {
		return
	}
	b.trail = append(b.trail, place{tab: b.active, record: from.shown, whole: from.fold.whole, reference: from.reference, offset: from.detail.YOffset()})
	b.open(tab, record)
	b.focus = focusDetail
}

// back returns to the place the last reference was followed from: its
// record, with its fields that fold as they were shown, and the keyboard in
// the detail, on the reference and at the line they were left at.
func (b *browser) back() {
	if len(b.trail) == 0 {
		return
	}
	last := b.trail[len(b.trail)-1]
	b.trail = b.trail[:len(b.trail)-1]
	b.open(last.tab, last.record)
	b.focus = focusDetail
	p := b.panes[last.tab]
	if last.whole {
		p.fold.whole = true
		p.draw(p.shown, p.width)
	}
	p.detail.SetYOffset(last.offset)
	p.reference = last.reference
}
