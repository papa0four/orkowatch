// internal/dataset/view_test.go

package dataset

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// A row's provenance is written among its own fields in JSON and YAML alike,
// as the keys status has always had.
func TestRowEncoding(t *testing.T) {
	row := Row{Provenance: Provenance{ID: "kev", State: StateCurrent, Version: "2026.11.20"}, Size: 1}
	asJSON, err := json.Marshal(row)
	if err != nil || string(asJSON) != `{"id":"kev","state":"current","version":"2026.11.20","size":1}` {
		t.Errorf("JSON %s, %v", asJSON, err)
	}
	asYAML, err := yaml.Marshal(row)
	if err != nil || string(asYAML) != "id: kev\nstate: current\nversion: 2026.11.20\nsize: 1\n" {
		t.Errorf("YAML %q, %v", asYAML, err)
	}
}

// A report names the data it read on one line, with the standing of the
// place it was fetched from when that place has one, and the provenance
// carries the standing in JSON beside the source, from its manifest.
func TestAboutStatesTheStanding(t *testing.T) {
	p := Provenance{ID: "fedora-updates", State: StateCurrent, Source: "https://archive.example/f42", DataDate: "2026-05-27", Version: "Fedora 42"}
	if got := p.About(); got != "fedora-updates, Fedora 42, data of 2026-05-27, current" {
		t.Errorf("with no standing: %q", got)
	}
	p.Standing = "fetched from Fedora's archive"
	if got := (Use{Provenance: p}).Lines(); len(got) != 1 || got[0] != "fedora-updates, Fedora 42, data of 2026-05-27, current; fetched from Fedora's archive" {
		t.Errorf("with a standing: %q", got)
	}
	asJSON, err := json.Marshal(p)
	if err != nil || !strings.Contains(string(asJSON), `"source":"https://archive.example/f42","standing":"fetched from Fedora's archive"`) {
		t.Errorf("JSON %s, %v", asJSON, err)
	}
	m := Manifest{Source: p.Source, Standing: p.Standing}
	if got := ProvenanceOf("fedora-updates", m, Facts{}, now); got.Standing != p.Standing {
		t.Errorf("the provenance of a manifest with a standing has %q", got.Standing)
	}
}

// What a check notes of its data is carried from its facts, named after the
// standing on the line a report names the data on, written in JSON, and
// given its own line in status; a check that notes nothing adds nothing.
func TestTheNote(t *testing.T) {
	note := "Windows 11 Version 26H2 for x64-based Systems; 1 row left out, its id not a CVE or advisory"
	p := ProvenanceOf("msrc-windows", Manifest{Standing: "a standing", Fetched: now}, Facts{Date: now, Version: "10.0.26300 x64 client", Note: note}, now)
	if p.Note != note {
		t.Fatalf("the provenance's note is %q", p.Note)
	}
	if got := p.About(); got != "msrc-windows, 10.0.26300 x64 client, data of "+now.UTC().Format(time.DateOnly)+", current; a standing; "+note {
		t.Errorf("about %q", got)
	}
	if asJSON, err := json.Marshal(p); err != nil || !strings.Contains(string(asJSON), `"note":"`+note+`"`) {
		t.Errorf("JSON %s, %v", asJSON, err)
	}
	var b strings.Builder
	if err := WriteText(&b, View{Store: "/store", Datasets: []Row{{Provenance: p}}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "\n              note "+note+"\n") {
		t.Errorf("status wrote\n%s", b.String())
	}
}

// Each row is written with what bears on its state, a held dataset with its
// source, the standing of the place it was fetched from when it has one, and
// its license under it, and an empty store says so. A name holding a
// terminal escape is written quoted and escaped.
func TestWriteText(t *testing.T) {
	var b strings.Builder
	err := WriteText(&b, View{Store: "/store", Datasets: []Row{
		{Provenance: Provenance{ID: "kev", State: StateCurrent, Source: "https://data.example/kev", DataDate: "2026-11-20", Version: "2026.11.20",
			Fetched: "2026-11-22T11:00:00Z", License: "CC0 1.0", Attribution: "CISA"}, Size: 3 << 20},
		{Provenance: Provenance{ID: "epss", State: StateNotHeld}},
		{Provenance: Provenance{ID: "fedora", State: StateCurrent, Source: "https://archive.example/f42", Standing: "fetched from Fedora's archive",
			DataDate: "2026-05-27", Version: "Fedora 42", Fetched: "2026-11-22T11:00:00Z", License: "CC BY-SA 4.0", Attribution: "Fedora"}, Size: 1 << 20},
		{Provenance: Provenance{ID: "bad", State: StateUnusable}, Reason: "checksum", Attention: "the import failed"},
		{Provenance: Provenance{ID: "old", State: StateNotApplicable}, Size: 512},
		{Provenance: Provenance{ID: "x\x1b[2J", State: StateUnknown}, Size: 1},
		{Provenance: Provenance{ID: "odd", State: StateUnknown}, Reason: "access is denied"},
		{Provenance: Provenance{ID: "terms", State: StateCurrent, Source: "https://data.example/terms", DataDate: "2026-11-20", Version: "1",
			Fetched: "2026-11-22T11:00:00Z", Attribution: "Its source"}, Size: 1},
		{Provenance: Provenance{ID: "wanted", State: StateNotHeld}, Attention: "the refresh failed"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	want := `Store: /store

kev         current: data of 2026-11-20, version 2026.11.20, fetched 2026-11-22T11:00:00Z, 3.0 MiB
            source https://data.example/kev
            license CC0 1.0; CISA
epss        not held
fedora      current: data of 2026-05-27, version Fedora 42, fetched 2026-11-22T11:00:00Z, 1.0 MiB
            source https://archive.example/f42
            standing fetched from Fedora's archive
            license CC BY-SA 4.0; Fedora
bad         unusable: checksum
            needs attention: the import failed
old         no longer applies, 512 B
"x\x1b[2J"  unknown to this version, 1 B
odd         unknown to this version, its size could not be read: access is denied
terms       current: data of 2026-11-20, version 1, fetched 2026-11-22T11:00:00Z, 1 B
            source https://data.example/terms
            license Its source
wanted      not held
            needs attention: the refresh failed
`
	if b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}

	b.Reset()
	if err := WriteText(&b, View{Store: "/store"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "the store holds none") {
		t.Errorf("an empty store gave %q", b.String())
	}
}

// An elevated run's report says what it installed from the operator's store,
// what it left alone there and why, and the advice, with a blank line after;
// a run with no one behind it is given the advice alone, and one that did
// nothing is given nothing. Only advice asks the operator to act.
func TestWriteOperatorText(t *testing.T) {
	for name, tt := range map[string]struct {
		operator *Operator
		want     string
		act      bool
	}{
		"installed": {&Operator{Store: "/home/a/store", Installed: []string{"epss", "kev"}},
			"Installed from /home/a/store: epss and kev\n\n", false},
		"refused": {&Operator{Store: "/home/a/store", Refused: []Refusal{{ID: "kev", Reason: "it is a link"}}, Advice: "run import"},
			"Not installed from /home/a/store: kev: it is a link\nrun import\n\n", true},
		"no operator":  {&Operator{Advice: "fetch elsewhere"}, "fetch elsewhere\n\n", true},
		"not elevated": {nil, "", false},
	} {
		var b strings.Builder
		if err := WriteOperatorText(&b, tt.operator); err != nil {
			t.Fatal(err)
		}
		if b.String() != tt.want {
			t.Errorf("%s: got\n%s\nwant\n%s", name, b.String(), tt.want)
		}
		if tt.operator != nil && tt.operator.NeedsAction() != tt.act {
			t.Errorf("%s: needs action %v, want %v", name, !tt.act, tt.act)
		}
	}

	var b strings.Builder
	if err := WriteText(&b, View{Store: "/store", Datasets: []Row{{Provenance: Provenance{ID: "kev", State: StateNotHeld}}}}); err != nil || b.String() != "Store: /store\n\nkev  not held\n" {
		t.Errorf("the store's text is %q, %v", b.String(), err)
	}
}

func TestSize(t *testing.T) {
	for n, want := range map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 1536: "1.5 KiB", 5 << 30: "5.0 GiB"} {
		if got := Size(n); got != want {
			t.Errorf("Size(%d) = %q, want %q", n, got, want)
		}
	}
}

// Data that states no date of its own is dated by when it was fetched, and
// data that states one keeps it.
func TestProvenanceOfUndatedData(t *testing.T) {
	m := Manifest{Fetched: time.Date(2026, 11, 27, 20, 0, 0, 0, time.UTC)}
	if got := ProvenanceOf("fedora-tracking-bugs", m, Facts{Version: "Fedora 42"}, m.Fetched); got.DataDate != "2026-11-27" {
		t.Errorf("undated data is dated %q", got.DataDate)
	}
	dated := Facts{Date: time.Date(2026, 5, 27, 0, 0, 0, 0, time.UTC)}
	if got := ProvenanceOf("fedora-updates", m, dated, m.Fetched); got.DataDate != "2026-05-27" {
		t.Errorf("dated data is dated %q", got.DataDate)
	}
}

// Data that states when its newest record was first published carries that
// date beside its own, which a report's line, status, and the JSON and YAML
// name as the newest change; data that states none reads as it did.
func TestNewestPublished(t *testing.T) {
	facts := Facts{Date: time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC), Version: "Debian:11",
		NewestPublished: time.Date(2026, 8, 31, 22, 0, 0, 0, time.UTC)}
	p := ProvenanceOf("osv-debian", Manifest{Fetched: now}, facts, now)
	if p.NewestPublished != "2026-08-31" || p.DataDate != "2026-11-20" {
		t.Fatalf("the provenance dates its data %q and its newest record %q", p.DataDate, p.NewestPublished)
	}
	dated := "data of 2026-11-20 (newest change), newest record published 2026-08-31"
	if got := p.About(); got != "osv-debian, Debian:11, "+dated+", current" {
		t.Errorf("about %q", got)
	}
	var b strings.Builder
	if err := WriteText(&b, View{Store: "/store", Datasets: []Row{{Provenance: p}}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "osv-debian  current: "+dated+", version Debian:11, ") {
		t.Errorf("status wrote\n%s", b.String())
	}
	if asJSON, err := json.Marshal(p); err != nil || !strings.Contains(string(asJSON), `"data_date":"2026-11-20","newest_published":"2026-08-31"`) {
		t.Errorf("JSON %s, %v", asJSON, err)
	}
	if asYAML, err := yaml.Marshal(p); err != nil || !strings.Contains(string(asYAML), "data_date: \"2026-11-20\"\nnewest_published: \"2026-08-31\"\n") {
		t.Errorf("YAML %q, %v", asYAML, err)
	}

	facts.NewestPublished = time.Time{}
	p = ProvenanceOf("osv-debian", Manifest{Fetched: now}, facts, now)
	if got := p.About(); p.NewestPublished != "" || p.DataDated() != "2026-11-20" || got != "osv-debian, Debian:11, data of 2026-11-20, current" {
		t.Errorf("data stating no publication: %q, %q, %q", p.NewestPublished, p.DataDated(), got)
	}
}
