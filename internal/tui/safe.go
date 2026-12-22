// internal/tui/safe.go

package tui

import (
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/tone"
)

// Text reaches the terminal through this package from the host, a saved
// report, and fetched datasets. The safe methods return what a caller gave
// with every string as render gives host text, so none can act on the
// terminal, and they are applied where the package takes it: a caller hands
// over text as it holds it. Text of several lines keeps them in a field's
// value, a tab's note, the full report, a task's reason, and why a refresh
// failed, and is one line everywhere else. Names that are
// matched against each other pass through the same function, so they still
// match.

func (r Report) safe() Report {
	r.Title, r.Host, r.When = render.HostText(r.Title), render.HostText(r.Host), render.HostText(r.When)
	r.Start, r.Text = render.HostText(r.Start), render.HostLines(r.Text)
	r.Summary = safeFields(r.Summary)
	tabs := make([]Tab, len(r.Tabs))
	for i, t := range r.Tabs {
		tabs[i] = t.safe()
	}
	r.Tabs = tabs
	return r
}

func (t Tab) safe() Tab {
	t.ID, t.Name, t.Noun = render.HostText(t.ID), render.HostText(t.Name), render.HostText(t.Noun)
	t.Note, t.Alert = render.HostLines(t.Note), render.HostText(t.Alert)
	t.Switch = Switch{
		Key:    render.HostText(t.Switch.Key),
		Filter: render.HostText(t.Switch.Filter),
		A:      render.HostText(t.Switch.A),
		B:      render.HostText(t.Switch.B),
		Hint:   render.HostText(t.Switch.Hint),
	}
	if t.Records != nil {
		records := make([]Record, len(t.Records))
		for i, record := range t.Records {
			records[i] = record.safe()
		}
		t.Records = records
	}
	if t.Filters != nil {
		filters := make([]Filter, len(t.Filters))
		for i, f := range t.Filters {
			filters[i] = f.safe()
		}
		t.Filters = filters
	}
	return t
}

func (f Filter) safe() Filter {
	f.Name, f.Start, f.Spares = render.HostText(f.Name), render.HostText(f.Start), render.HostText(f.Spares)
	f.Options = safeNames(f.Options)
	if f.Tones != nil {
		tones := make(map[string]tone.Tone, len(f.Tones))
		for option, toned := range f.Tones {
			tones[render.HostText(option)] = toned
		}
		f.Tones = tones
	}
	return f
}

func (r Record) safe() Record {
	r.Title, r.Band, r.Key = render.HostText(r.Title), render.HostText(r.Band), render.HostText(r.Key)
	r.Subtitle, r.Row, r.Heading = r.Subtitle.safe(), r.Row.safe(), r.Heading.safe()
	r.Fields = safeFields(r.Fields)
	if r.Filters != nil {
		filters := make([][]string, len(r.Filters))
		for i, under := range r.Filters {
			filters[i] = safeNames(under)
		}
		r.Filters = filters
	}
	if r.References != nil {
		groups := make([]ReferenceGroup, len(r.References))
		for i, g := range r.References {
			groups[i] = ReferenceGroup{Label: render.HostText(g.Label)}
			if g.References != nil {
				groups[i].References = make([]Reference, len(g.References))
			}
			for j, ref := range g.References {
				groups[i].References[j] = Reference{Text: render.HostText(ref.Text), Tab: render.HostText(ref.Tab), Key: render.HostText(ref.Key)}
			}
		}
		r.References = groups
	}
	return r
}

func (l Line) safe() Line {
	if l == nil {
		return nil
	}
	spans := make(Line, len(l))
	for i, span := range l {
		spans[i] = Span{Text: render.HostText(span.Text), Tone: span.Tone}
	}
	return spans
}

func (l SummaryLine) safe() SummaryLine {
	l.Label, l.Value, l.Lines = render.HostText(l.Label), render.HostLines(l.Value), safeNames(l.Lines)
	return l
}

// A task's ID is left as it is: it names the task a report is of and is never
// drawn.
func (o Options) safe() Options {
	o.Title = render.HostText(o.Title)
	tasks := make([]Task, len(o.Tasks))
	for i, task := range o.Tasks {
		tasks[i] = Task{ID: task.ID, Label: render.HostText(task.Label), Skipped: task.Skipped}
	}
	o.Tasks = tasks
	return o
}

func (o Outcome) safe() Outcome {
	o.Result, o.Reason = finding.Result(render.HostText(string(o.Result))), render.HostLines(o.Reason)
	if o.Findings != nil {
		findings := make([]Finding, len(o.Findings))
		for i, found := range o.Findings {
			findings[i] = Finding{Severity: render.HostText(found.Severity), Title: render.HostText(found.Title)}
		}
		o.Findings = findings
	}
	return o
}

// safeFields is fields, each made safe.
func safeFields(fields []SummaryLine) []SummaryLine {
	if fields == nil {
		return nil
	}
	safe := make([]SummaryLine, len(fields))
	for i, field := range fields {
		safe[i] = field.safe()
	}
	return safe
}

// safeNames is names, each as render gives host text.
func safeNames(names []string) []string {
	if names == nil {
		return nil
	}
	safe := make([]string, len(names))
	for i, name := range names {
		safe[i] = render.HostText(name)
	}
	return safe
}
