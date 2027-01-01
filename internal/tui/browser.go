// internal/tui/browser.go

package tui

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/papa0four/orkowatch/internal/tone"
)

const (
	// Pane geometry. A report's notice takes at most noticeLines. The filter pane has a fixed width and is left out of a
	// window too narrow to also give the main pane minWidth columns. The
	// list takes a share of the height that remains and the detail pane the
	// rest.
	filterWidth   = 26
	paneRule      = 1
	headerLines   = 2
	footerLines   = 1
	noticeLines   = 3
	noticeMark    = "! "
	defaultHeight = 24
	minListHeight = 4
	listShareNum  = 2
	listShareDen  = 5

	// optionLead is the columns the left pane draws before an option, its
	// marker when chosen, and countGap the least space between an option's
	// label and its count.
	optionLead = 2
	countGap   = 1

	// sidebarMarkers is the rows the left pane's two markers of more above
	// and more below can take. They are drawn only in a taller pane, so they
	// never take its only lines.
	sidebarMarkers = 2

	// The banner: the brand on its right, the separator between the run, the
	// host and the time on its left, the least room kept between the two
	// sides, and the form the time is written in.
	projectName     = "Project Orko"
	productName     = "Orko Watch"
	toolCommand     = "owatch"
	bannerSeparator = " · "
	bannerGap       = "  "
	bannerTime      = "2006-01-02 15:04:05 UTC"

	// searchLines and ruleLines are what the main pane spends above and
	// between its list and detail: the search line, and the rule that
	// separates the two.
	searchLines = 1
	ruleLines   = 1

	// summaryLabelWidth is the column the summary's figures line up at.
	summaryLabelWidth = 14

	// linesPreview is how many lines of a field of many lines the detail
	// pane loads until the operator asks for the rest with foldKey. A
	// whole-filesystem scan can attach tens of thousands of evidence lines to
	// one finding, and loading them all on every cursor move makes the list
	// lag.
	linesPreview = 500
	foldKey      = "x"

	// textPreview is how many lines of a text that folds the detail pane
	// draws until the operator asks for the rest with foldKey, so one
	// source's steps of a hundred lines do not stand between a record's
	// fields.
	textPreview = 6

	// sideScroll is how many columns one left or right key press moves a
	// pane whose lines are wider than it is.
	sideScroll = 8
)

// FoldHelp is what the help of each command that opens the results browser
// on findings or vulnerabilities says of foldKey, so they say it alike. It
// names the two kinds of field that fold by example, since the browser's
// hint names the fields of the record shown, and takes its key and previews
// from the constants the browser folds by.
var FoldHelp = fmt.Sprintf(`In the results browser, %s shows whole every field of the selected record that
is shown in part, and the part again: a field of many lines, as a finding's
evidence, past its first %d lines, and a text, as a vulnerability's description
or workaround, past its first %d. A text that holds what a search is kept for
is already shown whole.`, foldKey, linesPreview, textPreview)

// focus is what the keyboard is driving, in the order tab goes through it. The
// left pane is two of them: its sources, where the cursor is always on the
// open one, and the open source's filters.
type focus uint8

const (
	focusSources focus = iota
	focusFilters
	focusList
	focusDetail
	focusCount
)

type (
	// Report is a finished run as the browser shows it. Text is the complete
	// plain report, which the browser can page through in full.
	Report struct {
		Title string
		Host  string

		// When is when the run began, in RFC 3339, which the banner shows as
		// a date and a time in UTC; other text is shown as it is.
		When string

		// Notice is what the operator must know of the whole report, drawn
		// under the banner on every tab and over the full report.
		Notice  string
		Summary []SummaryLine

		// Tabs are the sources' views, in the order they are offered, each
		// identifier at most once. The summary is shown beside the tab whose
		// identifier is TabFindings.
		Tabs []Tab

		// Start is the identifier of the tab the browser opens on. Empty, or
		// naming a tab the report does not offer, it opens on the first.
		Start string
		Text  string

		// Refresh fetches the datasets the report was matched against and
		// matches it again, on r. A report with none offers no r.
		Refresh Refresher
	}

	// SummaryLine is one labeled figure in the browser's summary, or one
	// field of a record's detail. Tone colors the whole value, for a field
	// whose value is one meaning, such as a severity. Lines, when it has
	// any, is the field's value in place of Value: many lines shown as they
	// are, not wrapped, the first linesPreview of them until foldKey asks
	// for the rest, and only those a search matches while one is kept. Its
	// label is followed by how many there are. Folds says Value is prose
	// that may run long: drawn on more than textPreview lines, it is shown
	// by the first of them until foldKey asks for the rest, and whole while
	// it holds what a search is kept for.
	SummaryLine struct {
		Label string
		Value string
		Tone  tone.Tone
		Lines []string
		Folds bool
	}

	// browser is the results browser's state.
	browser struct {
		report Report

		width  int
		height int
		focus  focus

		// filterCursor is the left pane's row: a source, or past them a
		// filter option. It is kept while the keyboard is elsewhere, for
		// esc to come back to.
		filterCursor int
		sideTop      int

		// query is the search text. It is a plain string edited here rather
		// than a text input component, which would bring clipboard access
		// into the binary for the sake of one line of typing.
		query     string
		searching bool

		text     viewport.Model
		showText bool

		// tabs lists the views on offer and active is the one showing. panes
		// is parallel to tabs; queries holds each tab's
		// search while another tab is showing. trail is the places references
		// were followed from, the last followed last.
		tabs    []tabDef
		active  int
		panes   []*recordPane
		queries []string
		trail   []place

		// refreshing is the refresh r asked for, and leave the text a
		// refresh that cannot be made here closed the browser with.
		refreshing refreshState
		leave      *Leave
	}
)

// Browse opens the results browser on report and returns when the operator
// leaves it. A report with a reference that leads nowhere is not opened. A
// refresh that cannot be made here closes it with a Leave, whose text is for
// the caller to print.
func Browse(report Report) error {
	if err := report.Check(); err != nil {
		return err
	}
	final, err := tea.NewProgram(newBrowser(report)).Run()
	if errors.Is(err, tea.ErrInterrupted) {
		return nil
	}
	if b, ok := final.(browser); ok && err == nil && b.leave != nil {
		return *b.leave
	}
	return err
}

func newBrowser(report Report) browser {
	report = report.safe()
	b := browser{
		report: report,
		width:  defaultWidth,
		height: defaultHeight,
		focus:  focusList,
		text:   viewport.New(),
	}
	b.tabs = buildTabs(report)
	b.panes = buildPanes(report)
	b.queries = make([]string, len(b.tabs))
	b.text.KeyMap = detailKeys
	b.text.SetHorizontalStep(sideScroll)
	b.text.SetContent(report.Text)

	b.layout()
	for _, p := range b.panes {
		p.refilter("")
	}
	b.showSelected()
	b.selectTab(b.tabOf(report.Start))
	return b
}

func (b browser) Init() tea.Cmd {
	return nil
}

// Update takes a message and then, in this one place, shows the active
// tab's reference cursor or not by where the keyboard now is, so no way of
// moving the keyboard leaves it shown in a pane that has lost it.
func (b browser) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	m, cmd := b.update(msg)
	if next, ok := m.(browser); ok {
		next.keyReferences()
	}
	return m, cmd
}

func (b browser) update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m, cmd, ok := b.onRefreshMsg(msg); ok {
		return m, cmd
	}
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		b.width, b.height = msg.Width, msg.Height
		b.layout()
		b.showSelected()
		return b, nil

	case tea.KeyPressMsg:
		return b.onKey(msg)
	}
	return b, nil
}

// onKey routes a key press, in this order: to a refresh under way, to the
// screen of one that failed, which it only leaves, to the search box while it
// is open, to quit, to the full report while it is shown, to the keys that act
// from any pane, and otherwise to the focused pane. Esc on the list or the left
// pane clears a kept search, on whichever tab shows it; the detail pane keeps
// esc for going back to the list.
func (b browser) onKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	if m, cmd, ok := b.onRefreshKey(key); ok {
		return m, cmd
	}
	// Why the last refresh failed is shown in place of the results, so the
	// next key only returns to them: what it would act on is not on screen.
	// The notice of one canceled is beside them and holds no key back.
	failed := b.refreshing.failed != ""
	b.refreshing.failed, b.refreshing.notice = "", ""
	if failed {
		return b, nil
	}
	switch {
	case b.searching:
		b.onSearchKey(msg)
		if key == "ctrl+c" {
			return b, tea.Quit
		}
		return b, nil
	case key == "q" || key == "ctrl+c":
		return b, tea.Quit
	case b.showText:
		return b.onTextKey(msg)
	case key == "esc" && b.clearsSearch():
		b.query = ""
		b.refilter()
		return b, nil
	case key == "esc" && b.escToLeftPane():
		b.focus = focusSources
		if b.filterCursor >= len(b.tabs) {
			b.focus = focusFilters
		}
		b.keepCursorVisible()
		return b, nil
	case key == backKey:
		b.back()
		return b, nil
	}

	if next, ok := b.onTabKey(key); ok {
		return next, nil
	}

	switch key {
	case "t":
		b.showText = true
		return b, nil
	case "r":
		if b.report.Refresh != nil {
			return b, b.startRefresh()
		}
		return b, nil
	case "/":
		if !b.activePane().listless() {
			b.searching = true
			b.focus = focusList
		}
		return b, nil
	case "tab":
		b.cycleFocus(1)
		return b, nil
	case "shift+tab":
		b.cycleFocus(focusCount - 1)
		return b, nil
	}

	return b.onRecordKey(msg)
}

// clearsSearch reports whether esc clears the search: one is kept, and the
// keyboard is on the list or the left pane.
func (b browser) clearsSearch() bool {
	return b.query != "" && b.focus != focusDetail
}

// inLeftPane reports whether the keyboard is on the sources or the filters.
func (b browser) inLeftPane() bool {
	return b.focus == focusSources || b.focus == focusFilters
}

// escToLeftPane reports whether esc takes the keyboard from the list back to
// the left pane: no search is kept for esc to clear first, and the left pane
// is shown.
func (b browser) escToLeftPane() bool {
	return b.focus == focusList && !b.clearsSearch() && b.sidebarShown()
}

// onTabKey switches tabs on a tab's letter, a digit, or a bracket, reporting
// whether the key was one. With a single tab there is nothing to switch to.
func (b browser) onTabKey(k string) (browser, bool) {
	if len(b.tabs) < 2 {
		return b, false
	}
	switch k {
	case "]":
		b.selectTab((b.active + 1) % len(b.tabs))
		return b, true
	case "[":
		b.selectTab((b.active + len(b.tabs) - 1) % len(b.tabs))
		return b, true
	}
	if i := b.tabForKey(k); i >= 0 {
		b.selectTab(i)
		return b, true
	}
	return b, false
}

// scroll moves a scrolling pane. The viewport binds no keys for its two
// ends, so those are handled here with the same keys the list uses.
func scroll(pane *viewport.Model, msg tea.KeyPressMsg) tea.Cmd {
	switch msg.String() {
	case "home":
		pane.GotoTop()
		return nil
	case "end":
		pane.GotoBottom()
		return nil
	}
	var cmd tea.Cmd
	*pane, cmd = pane.Update(msg)
	return cmd
}

// onSearchKey edits the search text. Every key that types something goes
// into it, letters the browser otherwise binds included.
func (b *browser) onSearchKey(msg tea.KeyPressMsg) {
	switch msg.String() {
	case "enter":
		b.searching = false
	case "esc":
		b.searching = false
		b.query = ""
		b.refilter()
	case "backspace":
		if runes := []rune(b.query); len(runes) > 0 {
			b.query = string(runes[:len(runes)-1])
			b.refilter()
		}
	default:
		// Text is empty for keys that type nothing, such as arrows.
		if msg.Text != "" {
			b.query += msg.Text
			b.refilter()
		}
	}
}

// onTextKey drives the full report, which t or esc closes.
func (b browser) onTextKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "t", "esc":
		b.showText = false
		return b, nil
	}
	return b, scroll(&b.text, msg)
}

// cycleFocus moves the keyboard step stops on, passing over the left pane
// while the window is too narrow to show it and over the filters of a source
// that has none. It comes to the filters on the option last under the cursor,
// or else on the one chosen in the first of them.
func (b *browser) cycleFocus(step focus) {
	b.focus = (b.focus + step) % focusCount
	for (b.inLeftPane() && !b.sidebarShown()) || (b.focus == focusFilters && len(b.filterGroups()) == 0) {
		b.focus = (b.focus + step) % focusCount
	}
	switch {
	case b.focus == focusSources:
		b.filterCursor = b.active
	case b.focus == focusFilters && b.filterCursor < len(b.tabs):
		b.filterCursor = len(b.tabs) + b.filterGroups()[0].chosen
	}
	b.keepCursorVisible()
}

// filterGroups are the filters of the active tab, as the left pane walks
// them.
func (b browser) filterGroups() []*filterGroup {
	return b.activePane().groups
}

// onSidebarKey moves through the left pane's sources, opening each the cursor
// comes to, or through the options of the active tab's filters, whichever has
// the keyboard. Enter or space sets the filter under the cursor, and hands the
// keyboard to what the source shows; esc or shift+tab comes back.
func (b *browser) onSidebarKey(key string) {
	page := max(b.bodyHeight()-1, 1)
	switch key {
	case "up":
		b.moveSidebar(-1)
	case "down":
		b.moveSidebar(1)
	case "pgup":
		b.moveSidebar(-page)
	case "pgdown":
		b.moveSidebar(page)
	case "home", "end":
		// The pane has more lines than options, so its length reaches either
		// end of both.
		lines, _ := b.sidebarLines()
		if key == "home" {
			b.moveSidebar(-len(lines))
		} else {
			b.moveSidebar(len(lines))
		}
	case "enter", "space":
		b.focus = focusList
		option := b.filterCursor - len(b.tabs)
		if option < 0 {
			return
		}
		for _, g := range b.filterGroups() {
			if option < len(g.options) {
				g.chosen = option
				b.refilter()
				return
			}
			option -= len(g.options)
		}
	}
}

// sidebarRows are the first and the last of the left pane's rows the cursor
// moves through: the filter options while they have the keyboard, and the
// sources otherwise.
func (b browser) sidebarRows() (first, last int) {
	last = len(b.tabs) - 1
	if b.focus != focusFilters {
		return first, last
	}
	first = len(b.tabs)
	for _, g := range b.filterGroups() {
		last += len(g.options)
	}
	return first, last
}

// moveSidebar moves the left pane's cursor by rows, among the sources or among
// the filter options, and opens the source it comes to. The cursor stops on no
// heading and no line of the summary, so a step of one goes to a row only when
// stepReaches says it does; otherwise, and with no row left to go to, the pane
// scrolls by a line instead, and every line comes into view on the way. A
// longer move goes where it is sent.
func (b *browser) moveSidebar(by int) {
	firstRow, lastRow := b.sidebarRows()
	lines, from := b.sidebarLines()
	if to := min(max(b.filterCursor+by, firstRow), lastRow); to != b.filterCursor {
		moved := *b
		moved.filterCursor = to
		_, line := moved.sidebarLines()
		first, end := b.sidebarSpan(b.sideTop, len(lines))
		if by < -1 || by > 1 || stepReaches(from, line, by, first, end) {
			if b.focus == focusSources {
				b.selectTab(to)
				return
			}
			b.filterCursor = to
			b.keepCursorVisible()
			return
		}
	}
	b.sideTop = min(max(b.sideTop+by, 0), max(len(lines)-b.bodyHeight(), 0))
}

// stepReaches reports whether a step of by, one line up or down, takes a
// cursor on line from to its next stop on line to, in a pane showing lines
// first up to end: the stop is on the very next line, in view, or the next
// line to come into view. A stop further off has lines before it the cursor
// cannot stop on, which a step shows by scrolling to them instead.
func stepReaches(from, to, by, first, end int) bool {
	return to == from+by || (to >= first-1 && to <= end)
}

// refilter recomputes what the search leaves visible on the active tab, and
// resets the selection to the first of it.
func (b *browser) refilter() {
	p := b.activePane()
	p.refilter(b.needle())
	p.show(b.listHeight(), b.mainWidth())
}

// needle is the search text as it is matched: trimmed and lower-case.
func (b browser) needle() string {
	return strings.ToLower(strings.TrimSpace(b.query))
}

// showSelected loads the selection of the active tab into its detail pane.
func (b *browser) showSelected() {
	b.activePane().show(b.listHeight(), b.mainWidth())
}

// layout sizes the panes to the window. A left pane that has the keyboard and
// no longer fits hands it to the list.
func (b *browser) layout() {
	if b.inLeftPane() && !b.sidebarShown() {
		b.focus = focusList
	}
	b.keepCursorVisible()
	b.text.SetWidth(max(b.width, 1))
	b.text.SetHeight(b.bodyHeight())
	for _, p := range b.panes {
		p.layout(*b)
	}
}

func (b browser) bodyHeight() int {
	return max(b.height-headerLines-len(b.notice())-footerLines-b.tabBarHeight(), 1)
}

// sidebarShown reports whether the window is wide enough for the left pane
// beside a main pane of at least minWidth columns. The pane stays on every
// tab, so that findings from the other sources can take their place in it
// without the layout changing under the operator.
func (b browser) sidebarShown() bool {
	return b.width >= filterWidth+paneRule+minWidth
}

func (b browser) mainWidth() int {
	if !b.sidebarShown() {
		return max(b.width, 1)
	}
	return b.width - filterWidth - paneRule
}

// listHeight is how many item rows the list shows: its share of the body,
// never fewer than minListHeight, and never so many that the detail pane
// loses its last line.
func (b browser) listHeight() int {
	rows := max(b.bodyHeight()*listShareNum/listShareDen, minListHeight)
	return max(min(rows, b.bodyHeight()-searchLines-ruleLines-1), 1)
}

func (b browser) View() tea.View {
	view := tea.NewView(b.render())
	view.AltScreen = true
	return view
}

// render draws the whole frame. Every line is held to the window's width and
// the frame to its height, because a line the terminal wraps or a frame
// taller than the window scrolls the alternate screen and tears the display.
func (b browser) render() string {
	header := strings.Join(append([]string{b.banner()}, b.notice()...), "\n")
	footer := b.helpView()

	top := header + "\n" + b.headerRule()
	if b.tabBarHeight() > 0 {
		top += "\n" + b.tabBar()
	}

	if b.showText {
		return top + "\n" + b.text.View() + "\n" + footer
	}

	body := b.recordBody(b.activePane())
	if b.sidebarShown() {
		body = lipgloss.JoinHorizontal(lipgloss.Top,
			fitPane(b.filterView(), filterWidth, b.bodyHeight()),
			b.divider(),
			body,
		)
	}
	if replaced, ok := b.refreshBody(body); ok {
		body = replaced
	}
	if replaced, ok := b.refreshFooter(); ok {
		footer = replaced
	}
	return top + "\n" + body + "\n" + footer
}

// banner is the top line: the run, the host and when it ran on the left, and
// the brand on the right. The tool's name is in the brand, so the run is shown
// without it. A window too narrow for both drops the brand first, because the
// left side is what identifies the report.
func (b browser) banner() string {
	run := strings.TrimPrefix(b.report.Title, toolCommand+" ")
	var details []string
	for _, part := range []string{b.report.Host, readableTime(b.report.When)} {
		if part != "" {
			details = append(details, part)
		}
	}

	width := max(b.width, 1)
	plain := strings.Join(append([]string{run}, details...), bannerSeparator)
	if lipgloss.Width(plain) > width {
		return styleTitle.Render(truncate(plain, width))
	}
	left := styleTitle.Render(run)
	for _, part := range details {
		left += styleMuted.Render(bannerSeparator + part)
	}

	brand := styleProject.Render(projectName+":") + " " + styleProduct.Render(productName) + " " + styleCommand.Render("("+toolCommand+")")
	room := width - lipgloss.Width(left) - lipgloss.Width(brand)
	if room < len(bannerGap) {
		return left
	}
	return left + strings.Repeat(" ", room) + brand
}

// notice is the lines under the banner that state the report's notice,
// wrapped to the window and cut at noticeLines. A window too short to keep the
// list and one line of detail beneath it has none, since the full report
// states it too.
func (b browser) notice() []string {
	if b.report.Notice == "" {
		return nil
	}
	width := max(b.width-len(noticeMark), 1)
	lines := strings.Split(ansi.Wrap(b.report.Notice, width, ""), "\n")
	if len(lines) > noticeLines {
		lines = append(lines[:noticeLines-1], truncate(strings.Join(lines[noticeLines-1:], " "), width))
	}
	rest := b.height - headerLines - footerLines - b.tabBarHeight() - len(lines)
	if rest < searchLines+minListHeight+ruleLines+1 {
		return nil
	}
	mark := noticeMark
	for i, line := range lines {
		lines[i] = styleNotice.Render(truncate(mark+strings.TrimSpace(line), max(b.width, 1)))
		mark = strings.Repeat(" ", len(noticeMark))
	}
	return lines
}

// readableTime writes a report's RFC 3339 timestamp as a date and a time in
// UTC, and returns any other text as it is.
func readableTime(stamp string) string {
	t, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return stamp
	}
	return t.UTC().Format(bannerTime)
}

// sourcesRule closes the left pane's table of sources, so the part of the
// pane that switches sources is set apart from the filters and summary below.
func sourcesRule() string { return styleMuted.Render(strings.Repeat(ruleChar, filterWidth)) }

// divider is the rule between the left pane and the main one, joined to the
// sources rule where that is on screen.
func (b browser) divider() string {
	window, _ := b.sidebarWindow()
	rule := sourcesRule()
	rows := make([]string, b.bodyHeight())
	for i := range rows {
		rows[i] = "│"
		if i < len(window) && window[i] == rule {
			rows[i] = "┤"
		}
	}
	return styleMuted.Render(strings.Join(rows, "\n"))
}

// headerRule is the line under the banner. It separates the banner, which
// names the run, from the panes below it, and where the left pane is shown it
// joins the rule between that pane and the main one.
func (b browser) headerRule() string {
	width := max(b.width, 1)
	if b.showText || !b.sidebarShown() {
		return styleMuted.Render(strings.Repeat(ruleChar, width))
	}
	return styleMuted.Render(strings.Repeat(ruleChar, filterWidth) + "┬" + strings.Repeat(ruleChar, max(width-filterWidth-paneRule, 0)))
}

// fitPane pads or clips text to exactly width columns and height lines.
func fitPane(text string, width, height int) string {
	return lipgloss.NewStyle().Width(width).Height(height).MaxWidth(width).MaxHeight(height).Render(text)
}

// hint is one key binding in the footer: the keys that do it, each shown in
// parentheses, and what it does. The word "or" between keys is not a key and
// is left bare.
type hint struct {
	keys   []string
	action string
}

func keyHint(action string, keys ...string) hint { return hint{keys: keys, action: action} }

// label is a hint with no keys: a word naming the mode the footer is for.
func label(text string) hint { return hint{action: text} }

// width is the columns the hint takes when drawn.
func (h hint) width() int { return lipgloss.Width(h.render()) }

// render draws the keys in parentheses, in the text color so they stand out
// from the muted action beside them.
func (h hint) render() string {
	parts := make([]string, 0, len(h.keys))
	for _, k := range h.keys {
		if k == "or" {
			parts = append(parts, styleMuted.Render(k))
			continue
		}
		parts = append(parts, styleText.Bold(true).Render("("+k+")"))
	}
	if len(parts) == 0 {
		return styleMuted.Render(h.action)
	}
	return strings.Join(parts, " ") + styleMuted.Render(" "+h.action)
}

// helpView draws the footer: the keys that do something in the focused pane,
// each in parentheses so it reads apart from the words describing it. When the
// window is too narrow for all of them the ones before the last are dropped
// from the end backward, in the order help lists them, and the first after
// those, so the way out, the last, always stays.
func (b browser) helpView() string {
	hints := b.help()
	const gap = 3
	total := func() int {
		n := gap * (len(hints) - 1)
		for _, h := range hints {
			n += h.width()
		}
		return n
	}
	for len(hints) > 1 && total() > b.width {
		hints = append(hints[:len(hints)-2], hints[len(hints)-1])
	}
	rendered := make([]string, len(hints))
	for i, h := range hints {
		rendered[i] = h.render()
	}
	return lipgloss.NewStyle().MaxWidth(max(b.width, 1)).Render(strings.Join(rendered, strings.Repeat(" ", gap)))
}

// motion is the hints of the keys that move pane, each where its text is
// larger than it: scroll where there is more above or below, and pan where
// there is more to a side.
func motion(pane viewport.Model) []hint {
	var hints []hint
	if !pane.AtTop() || !pane.AtBottom() {
		hints = append(hints, keyHint("scroll", "up/down", "pgup/pgdn"))
	}
	if pane.XOffset() > 0 || pane.HorizontalScrollPercent() < 1 {
		hints = append(hints, keyHint("pan", "left/right"))
	}
	return hints
}

// sidebarMoves reports whether the left pane has more than one row for its
// cursor, or more lines than it shows.
func (b browser) sidebarMoves() bool {
	first, last := b.sidebarRows()
	lines, _ := b.sidebarLines()
	return last > first || len(lines) > b.bodyHeight()
}

// sourceHints are the hints of the keys that move from the sources: to another
// source, into the open one, and to its filters where it has any, which named
// reports. The filters are named before the keys that act from any pane, so a
// narrow window keeps the way to them.
func (b browser) sourceHints() (hints []hint, named bool) {
	switch {
	case len(b.tabs) > 1:
		hints = append(hints, keyHint("source", "up/down"))
	case b.sidebarMoves():
		hints = append(hints, keyHint("move", "up/down"))
	}
	if b.activePane().listless() {
		hints = append(hints, keyHint("detail", "enter"))
	} else {
		hints = append(hints, keyHint("list", "enter"))
	}
	if len(b.filterGroups()) == 0 {
		return hints, false
	}
	return append(hints, keyHint("filters", "tab")), true
}

// help lists the key bindings that do something in the focused pane as it
// stands, or, while a refresh asks, the one that fetches and that any other
// cancels.
func (b browser) help() []hint {
	quit := keyHint("quit", "q")
	report := keyHint("full report", "t")
	pane := []hint{keyHint("switch pane", "tab")}
	var tabs []hint
	if len(b.tabs) > 1 {
		tabs = []hint{keyHint("prev/next source", "[ ]")}
	}
	var refresh []hint
	if b.report.Refresh != nil {
		refresh = []hint{keyHint("refresh", "r")}
	}
	// A reference followed leaves a place to go back to.
	var back []hint
	if len(b.trail) > 0 {
		back = []hint{keyHint("back", backKey)}
	}
	// common lists a pane's hints in the order they are kept when the window
	// is narrow, the last dropped first: movement, kept longest, then going
	// back, clearing a kept search, the tab's own toggles, the full report,
	// refresh, the sources, the panes, and search, with quit always kept. The
	// toggles act on the record shown and outlast the keys that act on the
	// whole report or the layout, so x is offered where a text folds most, in
	// a narrow window.
	pn := b.activePane()
	toggles := pn.toggles()
	// A pane shown whole has no list to search.
	var search []hint
	if !pn.listless() {
		search = []hint{keyHint("search", "/")}
	}
	common := func(before []hint) []hint {
		out := append(before, back...)
		if b.clearsSearch() {
			out = append(out, keyHint("clear search", "esc"))
		}
		out = append(out, toggles...)
		out = append(out, report)
		out = append(out, refresh...)
		out = append(out, tabs...)
		out = append(out, pane...)
		out = append(out, search...)
		return append(out, quit)
	}

	// From the list, esc goes back to the left pane once no search is kept.
	var left []hint
	if b.escToLeftPane() {
		left = []hint{keyHint("left pane", "esc")}
	}
	// In a detail that shows every line, up and down still move between its
	// references. With the cursor on one, enter opens what it leads to.
	detail := motion(pn.detail)
	if pn.detail.AtTop() && pn.detail.AtBottom() && len(pn.spans) > 1 {
		detail = append([]hint{keyHint("move", "up/down")}, detail...)
	}
	if _, selected := pn.selected(); selected {
		detail = append(detail, keyHint("open", "enter"))
	}
	var list, sidebar []hint
	if len(pn.visible) > 1 {
		list = []hint{keyHint("move", "up/down", "pgup/pgdn")}
	}
	if b.sidebarMoves() {
		sidebar = []hint{keyHint("move", "up/down")}
	}
	switch {
	case b.refreshing.phase == refreshAsking:
		return []hint{keyHint("fetch", "y"), label("any other key cancels")}
	case b.showText:
		return append(motion(b.text), keyHint("back", "t", "or", "esc"), quit)
	case b.searching:
		return []hint{label("type to search"), keyHint("keep", "enter"), keyHint("clear", "esc")}
	case b.focus == focusSources:
		sources, named := b.sourceHints()
		if named {
			pane = nil
		}
		return common(sources)
	case b.focus == focusFilters:
		return common(append(sidebar, keyHint("apply", "enter")))
	case pn.listless():
		return slices.Concat(detail, back, toggles, tabs, []hint{report}, refresh, []hint{quit})
	case b.focus == focusDetail:
		return common(append(detail, keyHint("list", "esc")))
	default:
		return common(append(append(list, keyHint("detail", "enter")), left...))
	}
}

// queryLine renders the line above a list: the search text when there is any,
// then the status the tab gives of what the list holds. With no search in it,
// it is the list's heading, lit while the list has the keyboard as the left
// pane's headings are.
func (b browser) queryLine(status string) string {
	var query string
	switch {
	case b.searching:
		query = "/ " + b.query + "_  "
	case b.query != "":
		query = "/ " + b.query + "  "
	default:
		status += "   / to search"
	}
	line := truncate(query+status, b.mainWidth())
	if query == "" {
		return b.paneTitle(line, focusList)
	}
	return styleText.Render(line)
}

// filterView renders the left pane's window onto its lines.
func (b browser) filterView() string {
	window, _ := b.sidebarWindow()
	return strings.Join(window, "\n")
}

// sidebarWindow returns the lines of the left pane that fit the body and the
// index of the first of them, marking where more lies above or below. A pane
// scrolled past the cursor shows the cursor's line in the row at that edge,
// where a second row leaves room for the lines scrolled to, so what enter
// applies is always on screen.
func (b browser) sidebarWindow() (window []string, top int) {
	lines, cursorLine := b.sidebarLines()
	height := b.bodyHeight()
	top = min(b.sideTop, max(len(lines)-height, 0))
	window = slices.Clone(lines[top:min(top+height, len(lines))])
	first, end := b.sidebarSpan(top, len(lines))
	last := len(window) - 1
	switch {
	case cursorLine <= top && last > 0:
		window[0] = lines[cursorLine]
	case first > top:
		window[0] = styleMuted.Render("  more above")
	}
	switch {
	case cursorLine >= top+last && last > 0:
		window[last] = lines[cursorLine]
	case end <= top+last:
		window[last] = styleMuted.Render("  more below")
	}
	return window, top
}

// sidebarSpan returns the lines, from first up to end, that a left pane of
// total lines scrolled to top shows as they are: all that fit the body but
// the row a marker takes at each edge with more beyond it.
func (b browser) sidebarSpan(top, total int) (first, end int) {
	height := b.bodyHeight()
	first, end = top, min(top+height, total)
	if height <= sidebarMarkers {
		return first, end
	}
	if top > 0 {
		first++
	}
	if end < total {
		end--
	}
	return first, end
}

// keepCursorVisible scrolls the left pane just far enough that the line under
// the cursor is inside it and under no marker. It runs wherever the cursor or
// the pane's height changes, so the render itself holds no state.
func (b *browser) keepCursorVisible() {
	lines, cursorLine := b.sidebarLines()
	height := b.bodyHeight()
	limit := max(len(lines)-height, 0)
	b.sideTop = min(max(b.sideTop, 0), limit)
	// A marker is drawn wherever the pane is scrolled from an edge, so a
	// cursor brought in from beyond an edge rests one row inside it.
	margin := 0
	if height > sidebarMarkers {
		margin = 1
	}
	switch first, end := b.sidebarSpan(b.sideTop, len(lines)); {
	case cursorLine < first:
		b.sideTop = cursorLine - margin
	case cursorLine >= end:
		b.sideTop = cursorLine - height + 1 + margin
	}
	b.sideTop = min(max(b.sideTop, 0), limit)
}

// sidebarLines lays out the left pane: the sources with the key that opens
// each, then the active tab's filters and, beside the findings, the run's
// summary. A source with neither says they do not apply to it rather than
// leaving the space empty, so the layout is the same on every source. It
// returns the line the cursor is on as well, which is what scrolling follows.
func (b browser) sidebarLines() (lines []string, cursorLine int) {
	option := func(index int, label string, t tone.Tone, selected bool) {
		if b.filterCursor == index {
			cursorLine = len(lines)
		}
		lines = append(lines, b.optionLine(index, label, t, selected))
	}

	// The sources are a table: the key that opens each, then its name, under
	// headings, with the key column as wide as the longest key or its heading so
	// the rows line up however many sources there are.
	keyWidth := len(keyHeading)
	for _, t := range b.tabs {
		keyWidth = max(keyWidth, len(t.letter))
	}
	lines = append(lines, b.paneTitle(fmt.Sprintf("  %-*s%s%s", keyWidth, keyHeading, sourceGap, sourceHeading), focusSources))
	for i, t := range b.tabs {
		option(i, fmt.Sprintf("%-*s%s%s", keyWidth, t.letter, sourceGap, t.name), tone.Plain, b.active == i)
	}

	notApplicable := styleMuted.Render("  n/a")
	if groups := b.filterGroups(); len(groups) > 0 {
		b.groupLines(groups, func(line string) { lines = append(lines, line) }, option)
	} else {
		lines = append(lines, sourcesRule(), styleMuted.Render("severity"), notApplicable)
		lines = append(lines, "", styleMuted.Render("check"), notApplicable)
	}

	lines = append(lines, "", styleMuted.Render("summary"))
	if !b.isFindings() || len(b.report.Summary) == 0 {
		return append(lines, notApplicable), cursorLine
	}
	for _, line := range b.report.Summary {
		label := summaryLabel(line.Label)
		value := truncate(line.Value, max(filterWidth-1-lipgloss.Width(label), 1))
		lines = append(lines, styleMuted.Render(label)+value)
	}
	return lines, cursorLine
}

// optionLine draws one option of the left pane at index: marked when it is
// selected, muted when it is not, a source in its name's style, the option
// the keyboard is on reversed, and the first word of an option with a tone in
// that tone.
func (b browser) optionLine(index int, label string, t tone.Tone, selected bool) string {
	lead := "  "
	style := styleMuted
	if selected {
		lead, style = "> ", styleText
	}
	if index < len(b.tabs) {
		style = b.tabs[index].nameStyle(style)
	}
	line := fmt.Sprintf("%-*s", filterWidth-1, lead+label)
	if b.inLeftPane() && b.filterCursor == index {
		return styleSelected.Render(line)
	}
	if t == tone.Plain {
		return style.Render(line)
	}
	word, rest, _ := strings.Cut(line[len(lead):], " ")
	return style.Render(lead) + t.Render(word) + style.Render(" "+rest)
}

// groupLines lays out the active tab's filters in the left pane, after the
// sources: each group under its heading, each option through option, which
// knows where the cursor is, with its count where the tab counts them and in
// its tone where it carries a meaning. Headings and spacing go through
// heading.
func (b browser) groupLines(groups []*filterGroup, heading func(string), option func(index int, label string, t tone.Tone, selected bool)) {
	index := len(b.tabs)
	for at, g := range groups {
		if at == 0 {
			heading(sourcesRule())
		} else {
			heading("")
		}
		heading(b.paneTitle(g.name, focusFilters))
		widest := 0
		if len(g.counts) > 0 {
			widest = len(strconv.Itoa(slices.Max(g.counts)))
		}
		for i, label := range g.labels {
			if g.counts != nil {
				label = countedLabel(label, g.counts[i], widest)
			}
			option(index, label, g.tones[g.options[i]], g.chosen == i)
			index++
		}
	}
}

// summaryLabel is a summary figure's label in its column, cut short where it
// would otherwise run into the figure, so a space always parts the two.
func summaryLabel(label string) string {
	return fmt.Sprintf("%-*s", summaryLabelWidth, truncate(label, summaryLabelWidth-1))
}

// countedLabel is a filter option with how many records fall under it: the
// count at the pane's right edge, right-aligned in a column widest digits
// wide so a group's counts line up however large they are, and the label cut
// short where it would otherwise run into the count.
func countedLabel(label string, count, widest int) string {
	room := filterWidth - 1 - optionLead - widest - countGap
	label = truncate(label, room)
	return label + strings.Repeat(" ", room-lipgloss.Width(label)+countGap) + fmt.Sprintf("%*d", widest, count)
}

// paneTitle renders a heading, lit when its pane has the keyboard.
func (b browser) paneTitle(title string, pane focus) string {
	if b.focus == pane {
		return styleTitle.Render(title)
	}
	return styleMuted.Render(title)
}
