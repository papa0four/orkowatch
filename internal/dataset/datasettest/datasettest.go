// internal/dataset/datasettest/datasettest.go

// Package datasettest holds a dataset made for tests and writes it, a catalog
// of known-exploited vulnerabilities, an EPSS scores file, the CVE list, or
// Red Hat's statements, in the store's layout, so the store's tests and the
// commands' tests judge one dataset by one set of files. Nothing outside a
// test imports it.
package datasettest

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/cvelist"
	"github.com/papa0four/orkowatch/internal/dataset/epss"
	"github.com/papa0four/orkowatch/internal/dataset/kev"
	"github.com/papa0four/orkowatch/internal/dataset/redhat"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

const (
	// Header opens every file of the test dataset; the line after it is
	// the date of its data.
	Header = "owatch-test-dataset\n"

	// Content is a sound file of the test dataset, with data of 2026-11-20.
	Content = Header + "2026-11-20\nentries\n"

	// PartContent is Content as a store reads in part: it opens with the
	// kind of a lead and ends with the place an index begins, as data kept
	// in blocks does, and the test dataset lies between the two, where
	// Part reads it.
	PartContent = "l" + Content + "an index\n" + "\x00\x00\x00\x00\x00\x00\x00" + string(rune(len("l"+Content)))

	// MaxBytes is the most a file of the test dataset may hold.
	MaxBytes = 1 << 10

	// Version is the version every sound file of the test dataset reports.
	Version = "test-1"
)

// Dataset is a dataset made for tests: a header line, the date of its data,
// and anything after. Applies says whether it applies to every host or to
// none, and From is where a test serves it. For, when set, is the only
// platform its data is for, as a dataset kept for one release is.
type Dataset struct {
	Name    string
	Applies bool
	From    dataset.Origin
	For     string
}

// ID names the dataset.
func (d Dataset) ID() string { return d.Name }

// AppliesTo reports Applies whatever the host.
func (d Dataset) AppliesTo(*osfingerprint.OSInfo) bool { return d.Applies }

// Gives names what the dataset gives by its name, so each test dataset gives
// something of its own.
func (d Dataset) Gives() string { return "what " + d.Name + " gives" }

// Origin is From.
func (d Dataset) Origin(*osfingerprint.OSInfo) dataset.Origin { return d.From }

// MaxBytes is MaxBytes.
func (Dataset) MaxBytes() int64 { return MaxBytes }

// Check refuses data that does not open with Header and a date, and, when For
// is set, data read for a host of another platform.
func (d Dataset) Check(data io.Reader, host *osfingerprint.OSInfo) (dataset.Facts, error) {
	if d.For != "" && (host == nil || host.Platform != d.For) {
		return dataset.Facts{}, errors.New("the data is for " + d.For + ", not this host")
	}
	r := bufio.NewReader(data)
	header, err := r.ReadString('\n')
	if err != nil || header != Header {
		return dataset.Facts{}, errors.New("not the test dataset")
	}
	line, err := r.ReadString('\n')
	if err != nil {
		return dataset.Facts{}, errors.New("no date")
	}
	date, err := time.Parse(time.DateOnly, strings.TrimSpace(line))
	if err != nil {
		return dataset.Facts{}, errors.New("no date")
	}
	return dataset.Facts{Date: date, Version: Version}, nil
}

// Part is the test dataset in data a store read in part, PartContent, whose
// index begins at at.
func Part(data io.ReaderAt, at int64) io.Reader { return io.NewSectionReader(data, 1, at-1) }

// Whole is the test dataset in PartContent read from its start, as a check
// of the whole file reads it: what follows the kind of a lead.
func Whole(data io.Reader) (io.Reader, error) {
	_, err := io.CopyN(io.Discard, data, 1)
	return data, err
}

// DataName is the name the store gives the file holding data.
func DataName(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:]) + ".data"
}

// PutCatalog writes a catalog of known-exploited vulnerabilities of version
// 2026.11.21 in the directory root, fetched at fetched, with the manifest its
// source states. Each entry is one catalog entry written out whole.
func PutCatalog(t *testing.T, root string, fetched time.Time, entries ...string) {
	t.Helper()
	catalog := kev.Catalog{}
	data := fmt.Sprintf(`{"catalogVersion": "2026.11.21", "dateReleased": "2026-11-21T12:00:00Z", "count": %d, "vulnerabilities": [%s]}`,
		len(entries), strings.Join(entries, ", "))
	Put(t, root, catalog, data, fetched, func(m *dataset.Manifest) {
		o := catalog.Origin(nil)
		m.Source, m.License, m.Attribution = o.URL, o.License, o.Attribution
	})
}

// PutScores writes an EPSS scores file of model v2026.06.15, scored
// 2026-11-23, in the directory root, fetched at fetched, with the manifest its
// source states. Each row is one row of the file, a CVE, a score, and a
// percentile.
func PutScores(t *testing.T, root string, fetched time.Time, rows ...string) {
	t.Helper()
	scores := epss.Scores{}
	var data bytes.Buffer
	z := gzip.NewWriter(&data)
	if _, err := fmt.Fprintf(z, "#model_version:v2026.06.15,score_date:2026-11-23T12:00:23Z\ncve,epss,percentile\n%s\n", strings.Join(rows, "\n")); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	Put(t, root, scores, data.String(), fetched, func(m *dataset.Manifest) {
		o := scores.Origin(nil)
		m.Source, m.License, m.Attribution = o.URL, o.License, o.Attribution
	})
}

// PutList writes the CVE list as it is kept, read whole from the release
// cve_2026-11-21_0600Z, in the directory root, fetched at fetched, with the
// manifest its source states. Each line is one CVE as the list keeps it, with
// nothing left out of it.
func PutList(t *testing.T, root string, fetched time.Time, lines ...string) {
	t.Helper()
	list := cvelist.List{}
	var data bytes.Buffer
	z := gzip.NewWriter(&data)
	const release = "cve_2026-11-21_0600Z"
	if _, err := fmt.Fprintf(z, `{"format":3,"release":%q,"whole":{"release":%q,"why":"none"}}`+"\n", release, release); err != nil {
		t.Fatal(err)
	}
	for _, line := range lines {
		if _, err := fmt.Fprintln(z, line); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := fmt.Fprintf(z, `{"end":{"records":%d,"left_entries":0,"left_texts":0,"no_mitigation":0}}`+"\n", len(lines)); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	Put(t, root, list, data.String(), fetched, func(m *dataset.Manifest) {
		o := list.Origin(nil)
		m.Source, m.License, m.Attribution = o.URL, o.License, o.Attribution
	})
}

// PutStatements writes Red Hat's statements of mitigations as they are
// kept, from the archive csaf_vex_2026-12-13.tar.zst, in the directory root,
// fetched at fetched, with the manifest their source states. Each line is
// one CVE as the statements keep it, of a file of its own, with nothing left
// out.
func PutStatements(t *testing.T, root string, fetched time.Time, lines ...string) {
	t.Helper()
	stated := redhat.Statements{}
	var data bytes.Buffer
	z := gzip.NewWriter(&data)
	if _, err := fmt.Fprintf(z, `{"format":1,"archive":"csaf_vex_2026-12-13.tar.zst","sha256":%q}`+"\n", strings.Repeat("0", sha256.Size*2)); err != nil {
		t.Fatal(err)
	}
	for _, line := range lines {
		if _, err := fmt.Fprintln(z, line); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := fmt.Fprintf(z, `{"end":{"records":%d,"files":%d,"no_mitigation":0,"other_products":0,"left_texts":0}}`+"\n", len(lines), len(lines)); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	Put(t, root, stated, data.String(), fetched, func(m *dataset.Manifest) {
		o := stated.Origin(nil)
		m.Source, m.License, m.Attribution = o.URL, o.License, o.Attribution
	})
}

// Put writes data as the dataset d in the directory root, which is in the
// store's layout, with the manifest that describes it, changed by edit when
// edit is not nil.
func Put(t *testing.T, root string, d dataset.Dataset, data string, fetched time.Time, edit func(*dataset.Manifest)) {
	t.Helper()
	sum := sha256.Sum256([]byte(data))
	m := dataset.Manifest{
		Format:      dataset.ManifestFormat,
		ID:          d.ID(),
		Source:      "https://data.example/" + d.ID(),
		Fetched:     fetched,
		SHA256:      hex.EncodeToString(sum[:]),
		Size:        int64(len(data)),
		License:     "CC0 1.0",
		Attribution: "Made for the tests",
	}
	if edit != nil {
		edit(&m)
	}
	dir := filepath.Join(root, d.ID())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, DataName(data)), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "manifest.json")) // #nosec G304 -- a test's own directory
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Encode(f); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// Buffer is a dataset.Sink held in memory, which Restart empties.
type Buffer struct {
	bytes.Buffer
	parts dataset.Partition
}

// Part starts a part fetched from address at what the buffer holds.
func (b *Buffer) Part(address string) (io.Writer, error) {
	return b.parts.Start(address, int64(b.Len()), &b.Buffer), nil
}

// Parts are the parts the buffer was written in.
func (b *Buffer) Parts() []dataset.Part { return b.parts.Parts(int64(b.Len())) }

// Restart empties the buffer and forgets its parts.
func (b *Buffer) Restart() error {
	b.Reset()
	b.parts.Reset()
	return nil
}

// Write writes data to w as one part fetched from address, as a fetch of one
// file does.
func Write(w dataset.Sink, address, data string) error {
	part, err := w.Part(address)
	if err != nil {
		return err
	}
	_, err = io.WriteString(part, data)
	return err
}

// Fetched is data fetched from from in one part, as Keep is given a file
// fetched whole.
func Fetched(data []byte, from dataset.Place) dataset.Fetched {
	size := int64(len(data))
	return dataset.Fetched{Data: bytes.NewReader(data), Size: size, From: from, Parts: []dataset.Part{{URL: from.URL, Size: size}}}
}
