// internal/dataset/view.go

package dataset

import (
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/papa0four/orkowatch/internal/radix"
	"github.com/papa0four/orkowatch/internal/render"
)

// The states of a dataset that is not held and current, out of sync, or
// stale.
const (
	// StateNotHeld is a dataset that applies to the host and is not in the
	// store.
	StateNotHeld State = "not held"

	// StateUnusable is a dataset in the store that failed a check, and so
	// is not read.
	StateUnusable State = "unusable"

	// StateNotApplicable is a dataset in the store that no longer applies
	// to the host, such as one for a release the host was upgraded from.
	StateNotApplicable State = "no longer applies"

	// StateUnknown is a directory in the store that this version of owatch
	// does not know as a dataset.
	StateUnknown State = "unknown to this version"
)

// View is the serializable projection of a store: where it is and what it
// holds, one row per dataset.
type View struct {
	Store    string `json:"store" yaml:"store"`
	Datasets []Row  `json:"datasets" yaml:"datasets"`
}

// Operator is what an elevated run did with the datasets of the operator
// behind it when it opened its store. Store is the operator's store, and is
// empty when no one is behind the run, as with a direct root login; Advice
// then says how datasets reach this host. Installed names the datasets
// installed from Store, and Refused those left alone, each with the reason.
// A run opens its store once, so a report states this once, for the run.
type Operator struct {
	Store     string    `json:"store,omitempty" yaml:"store,omitempty"`
	Installed []string  `json:"installed,omitempty" yaml:"installed,omitempty"`
	Refused   []Refusal `json:"refused,omitempty" yaml:"refused,omitempty"`
	Advice    string    `json:"advice,omitempty" yaml:"advice,omitempty"`
}

// Refusal is a dataset in the operator's store that was not installed.
type Refusal struct {
	ID     string `json:"id" yaml:"id"`
	Reason string `json:"reason" yaml:"reason"`
}

// Lines are what a report says of the operator's datasets, one sentence a
// line: what was installed, what was refused and why, and the advice. They
// are the same in the text report and the results browser.
func (o Operator) Lines() []string {
	var lines []string
	if len(o.Installed) > 0 {
		lines = append(lines, fmt.Sprintf("Installed from %s: %s", o.Store, render.List(o.Installed)))
	}
	for _, r := range o.Refused {
		lines = append(lines, fmt.Sprintf("Not installed from %s: %s: %s", o.Store, r.ID, r.Reason))
	}
	if o.Advice != "" {
		lines = append(lines, o.Advice)
	}
	return lines
}

// NeedsAction reports whether the operator has something to do: a dataset
// was left alone, or no one is behind the run. Advice is given for exactly
// those.
func (o Operator) NeedsAction() bool { return o.Advice != "" }

// WriteOperatorText writes what a run did with the operator's datasets, one
// sentence a line and a blank line after, at the head of a report; it writes
// nothing when o is nil. Every report that states it writes it here.
func WriteOperatorText(w io.Writer, o *Operator) error {
	if o == nil {
		return nil
	}
	ew := render.NewErrWriter(w)
	for _, line := range o.Lines() {
		ew.Printf("%s\n", render.HostText(line))
	}
	ew.Printf("\n")
	return ew.Err()
}

// Provenance is what a dataset read was: the dataset and its state then and,
// for one that was held, what its manifest and its data say, the date of its
// data and, for one release's records, when the newest was first published,
// each as time.DateOnly writes it, the version its source gives the data,
// what its check notes of the data, its fetch time as time.RFC3339 writes it,
// and the terms its data comes under.
// The store's status and every result read from a dataset state it in this
// one form, so a report names its data as status does.
type Provenance struct {
	ID              string `json:"id,omitempty" yaml:"id,omitempty"`
	State           State  `json:"state,omitempty" yaml:"state,omitempty"`
	Source          string `json:"source,omitempty" yaml:"source,omitempty"`
	Standing        string `json:"standing,omitempty" yaml:"standing,omitempty"`
	DataDate        string `json:"data_date,omitempty" yaml:"data_date,omitempty"`
	NewestPublished string `json:"newest_published,omitempty" yaml:"newest_published,omitempty"`
	Version         string `json:"version,omitempty" yaml:"version,omitempty"`
	Note            string `json:"note,omitempty" yaml:"note,omitempty"`
	Fetched         string `json:"fetched,omitempty" yaml:"fetched,omitempty"`
	License         string `json:"license,omitempty" yaml:"license,omitempty"`
	Attribution     string `json:"attribution,omitempty" yaml:"attribution,omitempty"`
}

// DataDated is the date of the data, named as its newest change where the
// newest record's publication is stated beside it, since the two differ once
// a source regenerates records it no longer adds to.
func (p Provenance) DataDated() string {
	if p.NewestPublished == "" {
		return p.DataDate
	}
	return p.DataDate + " (newest change)"
}

// dated is the dates of the data as a report's line and status's state them.
func (p Provenance) dated() string {
	if p.NewestPublished == "" {
		return "data of " + p.DataDated()
	}
	return "data of " + p.DataDated() + ", newest record published " + p.NewestPublished
}

// About names the data on one line as every report names the data a result
// was read from: the dataset, the version of its data, the dates of its data,
// its state, and the standing of the place it was fetched from, when that
// place has one, and what its check notes of the data, when it notes
// anything.
func (p Provenance) About() string {
	about := fmt.Sprintf("%s, %s, %s, %s", p.ID, p.Version, p.dated(), p.State)
	if p.Standing != "" {
		about += "; " + p.Standing
	}
	if p.Note != "" {
		about += "; " + p.Note
	}
	return about
}

// ProvenanceOf is the provenance of the dataset id held under m, whose data
// its check gave facts of, read at now. Data that states no date of its own,
// as a tracker's empty set does, is dated by when it was fetched; data that
// states no publication states none.
func ProvenanceOf(id string, m Manifest, facts Facts, now time.Time) Provenance {
	if facts.Date.IsZero() {
		facts.Date = m.Fetched
	}
	var published string
	if !facts.NewestPublished.IsZero() {
		published = facts.NewestPublished.UTC().Format(time.DateOnly)
	}
	return Provenance{
		ID:              id,
		State:           StateAt(m.Fetched, now),
		Source:          m.Source,
		Standing:        m.Standing,
		DataDate:        facts.Date.UTC().Format(time.DateOnly),
		NewestPublished: published,
		Version:         facts.Version,
		Note:            facts.Note,
		Fetched:         m.Fetched.UTC().Format(time.RFC3339),
		License:         m.License,
		Attribution:     m.Attribution,
	}
}

// Use is what a result was read from, or why it read nothing: the dataset
// named, its provenance when it was read, and otherwise the reason and what
// to run. A use with NotDone has nothing of a reading but the dataset's name,
// and that only when one was chosen.
type Use struct {
	Provenance `yaml:",inline"`

	NotDone string `json:"not_done,omitempty" yaml:"not_done,omitempty"`
}

// Lines are what a report says of the data a result was read from: the data
// named on one line, then the attribution its source asks for, when it asks
// for one; or that it was not read, and why.
func (u Use) Lines() []string {
	if u.NotDone != "" {
		return []string{"not read: " + u.NotDone}
	}
	lines := []string{u.About()}
	if u.Attribution != "" {
		lines = append(lines, u.Attribution)
	}
	return lines
}

// Row is one dataset as status shows it: its provenance and, for one that is
// not read, the reason or its size.
type Row struct {
	Provenance `yaml:",inline"`

	Reason string `json:"reason,omitempty" yaml:"reason,omitempty"`
	Size   int64  `json:"size,omitempty" yaml:"size,omitempty"`

	// Attention is what about a dataset that applies to the host the
	// operator must deal with, held or not: an import or a refresh of it
	// that failed, with the reason, or an install of it that did not
	// finish. A row of a directory that is not read has none.
	Attention string `json:"attention,omitempty" yaml:"attention,omitempty"`
}

const (
	// unitBytes is the step between the units sizes are written in.
	unitBytes = 1 << 10

	// floatBits is the width of the float a size is written from.
	floatBits = 64
)

// WriteText writes v as status prints it: the store, then one line per
// dataset with its state and what bears on it, and under it, for a held
// dataset, the source, license, and attribution, and what needs attention.
// This is the one text renderer of a store, used by status and by a saved
// status report alike.
func WriteText(w io.Writer, v View) error {
	ew := render.NewErrWriter(w)
	ew.Printf("Store: %s\n\n", render.HostText(v.Store))
	if len(v.Datasets) == 0 {
		ew.Printf("No dataset applies to this host, and the store holds none.\n")
		return ew.Err()
	}

	width := 0
	for _, r := range v.Datasets {
		width = max(width, len(render.HostText(r.ID)))
	}
	for _, r := range v.Datasets {
		ew.Printf("%-*s  %s\n", width, render.HostText(r.ID), rowDetail(r))
		if r.Source != "" {
			ew.Printf("%-*s  source %s\n", width, "", render.HostText(r.Source))
		}
		if r.Standing != "" {
			ew.Printf("%-*s  standing %s\n", width, "", render.HostText(r.Standing))
		}
		if r.Note != "" {
			ew.Printf("%-*s  note %s\n", width, "", render.HostText(r.Note))
		}
		terms := r.License
		if terms != "" && r.Attribution != "" {
			terms += "; "
		}
		if terms += r.Attribution; terms != "" {
			ew.Printf("%-*s  license %s\n", width, "", render.HostText(terms))
		}
		if r.Attention != "" {
			ew.Printf("%-*s  needs attention: %s\n", width, "", render.HostText(r.Attention))
		}
	}
	return ew.Err()
}

// rowDetail is what follows a dataset's name on its line. A row comes from
// the store, or from a saved report when one is shown, so what it says goes
// through render.HostText before it reaches a terminal.
func rowDetail(r Row) string {
	var detail string
	switch r.State {
	case StateCurrent, StateOutOfSync, StateStale:
		detail = fmt.Sprintf("%s: %s, version %s, fetched %s, %s", r.State, r.dated(), r.Version, r.Fetched, Size(r.Size))
	case StateUnusable:
		detail = fmt.Sprintf("%s: %s", r.State, r.Reason)
	case StateNotApplicable, StateUnknown:
		detail = fmt.Sprintf("%s, %s", r.State, Size(r.Size))
		if r.Reason != "" {
			detail = fmt.Sprintf("%s, its size could not be read: %s", r.State, r.Reason)
		}
	default:
		detail = string(r.State)
	}
	return render.HostText(detail)
}

// Size writes a size in bytes in the largest unit that keeps it at least 1.
func Size(n int64) string {
	if n < unitBytes {
		return strconv.FormatInt(n, radix.Decimal) + " B"
	}
	value, unit := float64(n), 0
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	for value >= unitBytes && unit < len(units)-1 {
		value /= unitBytes
		unit++
	}
	return strconv.FormatFloat(value, 'f', 1, floatBits) + " " + units[unit]
}
