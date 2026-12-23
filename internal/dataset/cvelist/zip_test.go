// internal/dataset/cvelist/zip_test.go

package cvelist

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
	"slices"
	"strings"
	"testing"
)

// entry is a file of a zip a test writes: its name and data, the method it
// is compressed by, what its header holds after its name, and what a test
// makes wrong of it: its sizes written
// after its data, text after its data within its stored size, and a
// checksum or an expanded size that is not its own.
type entry struct {
	name, data string
	method     uint16
	described  bool
	trailing   string
	extra      []byte
	sum        *uint32
	expanded   *uint32
}

// zipOf is a zip of entries, each with its sizes in its own header unless
// it is described, as the list's zip of records is written.
func zipOf(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, e := range entries {
		stored, create := []byte(e.data), z.CreateHeader
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if !e.described {
			stored, create = e.stored(t), z.CreateRaw
			h = e.header(stored)
		}
		w, err := create(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(stored); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// stored is the data of e as its zip holds it: compressed by its method,
// then what a test puts after it.
func (e entry) stored(t *testing.T) []byte {
	t.Helper()
	if e.method != zip.Deflate {
		return append([]byte(e.data), e.trailing...)
	}
	var c bytes.Buffer
	f, err := flate.NewWriter(&c, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte(e.data)); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return append(c.Bytes(), e.trailing...)
}

// header is the header of e over stored, with the sizes and checksum of
// its data unless a test states others.
func (e entry) header(stored []byte) *zip.FileHeader {
	h := &zip.FileHeader{Name: e.name, Method: e.method, CRC32: crc32.ChecksumIEEE([]byte(e.data)),
		CompressedSize64: uint64(len(stored)), UncompressedSize64: uint64(len(e.data)), Extra: e.extra}
	if e.sum != nil {
		h.CRC32 = *e.sum
	}
	if e.expanded != nil {
		h.UncompressedSize64 = uint64(*e.expanded)
	}
	return h
}

// wholeZip is the zip of the whole list: one file, the zip of entries.
func wholeZip(t *testing.T, entries ...entry) []byte {
	t.Helper()
	return zipOf(t, entry{name: wholeEntry, data: string(zipOf(t, entries...)), method: zip.Deflate})
}

// read is the records a reader of a zip gives of data, in order.
func read(reader func(*bytes.Reader, int64, func([]byte) error) error, data []byte) ([]string, error) {
	var records []string
	err := reader(bytes.NewReader(data), int64(len(data)), func(raw []byte) error {
		records = append(records, string(raw))
		return nil
	})
	return records, err
}

// readWhole and readChanged are the two readers as read takes them.
func readWhole(r *bytes.Reader, size int64, each func([]byte) error) error {
	return wholeRecords(r, size, each)
}

func readChanged(r *bytes.Reader, size int64, each func([]byte) error) error {
	return changedRecords(r, size, each)
}

// The whole list's zip gives each record of the zip it holds, stored or
// deflated, in order, each ended where its header states whatever follows
// its data there, and passes over directories and files that are no record,
// however they are written.
func TestWholeRecords(t *testing.T) {
	big := strings.Repeat(`{"more":"of the same"}`, 1<<12)
	data := wholeZip(t,
		entry{name: "cves/"},
		entry{name: "cves/delta.json", data: `{"not":"a record"}`, method: zip.Deflate},
		entry{name: "cves/2024/"},
		entry{name: "cves/2024/3xxx/CVE-2024-3094.json", data: "one", method: zip.Deflate},
		entry{name: "cves/2024/3xxx/CVE-2024-3095.json", data: "two", extra: []byte{0x55, 0x54, 5, 0, 1, 0, 0, 0, 0}},
		entry{name: "cves/deltaLog.json", data: big, method: 99},
		entry{name: "cves/2024/3xxx/CVE-2024-3096.json", data: big, method: zip.Deflate},
		entry{name: "cves/2024/3xxx/CVE-2024-3097.json", data: "", method: zip.Deflate},
		entry{name: "cves/2024/3xxx/CVE-2024-3098.txt", data: "no record"},
		entry{name: "cves/2024/3xxx/CVE-2024-3099.json", data: "padded", method: zip.Deflate, trailing: strings.Repeat("x", 1<<13)},
		entry{name: "cves/2024/3xxx/CVE-2024-3100.json", data: "last", method: zip.Deflate, trailing: "x"},
	)
	got, err := read(readWhole, data)
	if want := []string{"one", "two", big, "", "padded", "last"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("read %d records, %v, want %d: %.80q", len(got), err, len(want), got)
	}
	stop := func([]byte) error { return errStop }
	if err := wholeRecords(bytes.NewReader(data), int64(len(data)), stop); err == nil || !strings.Contains(err.Error(), errStop.Error()) {
		t.Errorf("a record that is refused gave %v", err)
	}
}

// errStop is what a test's reader of records refuses one with.
var errStop = errorString("the record is refused")

type errorString string

func (e errorString) Error() string { return string(e) }

// The whole list's zip is refused when it is not one, holds anything but
// the zip of records, or that zip is not as the list writes it.
func TestWholeRecordsRefuses(t *testing.T) {
	record := "cves/2024/3xxx/CVE-2024-3094.json"
	wrong, large, short, long := uint32(7), uint32(maxRecord+1), uint32(2), uint32(4)
	inner := zipOf(t, entry{name: record, data: "one", method: zip.Deflate})
	noDirectory := zipOf(t, entry{name: wholeEntry, data: string(inner[:bytes.Index(inner, []byte{'P', 'K', 1, 2})])})
	garbled := slices.Clone(inner)
	binary.LittleEndian.PutUint32(garbled[bytes.Index(garbled, []byte{'P', 'K', 1, 2}):], 0x06054b50)
	inName := zipOf(t, entry{name: wholeEntry, data: string(inner[:localHeaderSize+4])})
	inData := zipOf(t, entry{name: wholeEntry, data: string(inner[:localHeaderSize+len(record)+1])})
	encryptedEntry := slices.Clone(inner)
	encryptedEntry[flagsAt] |= encrypted
	zip64 := slices.Clone(inner)
	binary.LittleEndian.PutUint32(zip64[expandedAt:], inZip64)
	for name, tt := range map[string]struct {
		data []byte
		what string
	}{
		"no zip":                  {[]byte("not a zip"), "not the zip of the CVE list"},
		"two files":               {zipOf(t, entry{name: wholeEntry, data: string(inner)}, entry{name: "more", data: "x"}), "does not hold cves.zip alone"},
		"another file":            {zipOf(t, entry{name: "records.zip", data: string(inner)}), "does not hold cves.zip alone"},
		"no file":                 {zipOf(t), "does not hold cves.zip alone"},
		"damaged":                 {zipOf(t, entry{name: wholeEntry, data: string(inner), sum: &wrong}), "damaged or cut short"},
		"a list of no file":       {wholeZip(t), "it ends before its directory"},
		"no directory":            {noDirectory, "it ends before its directory"},
		"neither file nor index":  {zipOf(t, entry{name: wholeEntry, data: string(garbled)}), "what follows a file is neither a file nor the directory"},
		"ended in a name":         {inName, "it ends within a file's name"},
		"ended in a record":       {inData, "the record " + record + ": it holds less than the 3 bytes its header states"},
		"sizes after the data":    {wholeZip(t, entry{name: record, data: "one", described: true}), "the header of " + record + " does not state its sizes"},
		"sizes stated elsewhere":  {zipOf(t, entry{name: wholeEntry, data: string(zip64)}), "the header of " + record + " does not state its sizes"},
		"encrypted":               {zipOf(t, entry{name: wholeEntry, data: string(encryptedEntry)}), record + " is encrypted"},
		"another method":          {wholeZip(t, entry{name: record, data: "one", method: 12}), record + " is compressed by method 12, which is neither stored nor deflate"},
		"a record too large":      {wholeZip(t, entry{name: record, data: "one", expanded: &large}), "the record " + record + " expands past 16777216 bytes"},
		"another checksum":        {wholeZip(t, entry{name: record, data: "one", method: zip.Deflate, sum: &wrong}), "the record " + record + " is not what its CRC-32 states"},
		"more than stated":        {wholeZip(t, entry{name: record, data: "one", method: zip.Deflate, expanded: &short}), "it holds more than the 2 bytes its header states"},
		"less than stated":        {wholeZip(t, entry{name: record, data: "one", method: zip.Deflate, expanded: &long}), "it holds less than the 4 bytes its header states"},
		"stored more than stated": {wholeZip(t, entry{name: record, data: "one", expanded: &short}), "it holds more than the 2 bytes its header states"},
	} {
		if got, err := read(readWhole, tt.data); err == nil || !strings.Contains(err.Error(), tt.what) {
			t.Errorf("%s read %q, %v, want it refused: %s", name, got, err, tt.what)
		}
	}
}

// A zip of what changed gives each record it holds, in order, passes over
// what is no record, and refuses what is no zip, a record that is too
// large, and one that is not what its checksum states.
func TestChangedRecords(t *testing.T) {
	data := zipOf(t,
		entry{name: "deltaCves/"},
		entry{name: "deltaCves/CVE-2024-3094.json", data: "one", method: zip.Deflate},
		entry{name: "deltaCves/notes.txt", data: "no record"},
		entry{name: "deltaCves/CVE-2024-3095.json", data: "two", described: true},
	)
	if got, err := read(readChanged, data); err != nil || !slices.Equal(got, []string{"one", "two"}) {
		t.Errorf("read %q, %v", got, err)
	}
	if got, err := read(readChanged, zipOf(t)); err != nil || len(got) != 0 {
		t.Errorf("a zip of no file read %q, %v", got, err)
	}
	if err := changedRecords(bytes.NewReader(data), int64(len(data)), func([]byte) error { return errStop }); err == nil || !strings.Contains(err.Error(), errStop.Error()) {
		t.Errorf("a record that is refused gave %v", err)
	}
	wrong, large := uint32(7), uint32(maxRecord+1)
	for name, tt := range map[string]struct {
		data []byte
		what string
	}{
		"no zip":             {[]byte("not a zip"), "not a zip of CVE records"},
		"a record too large": {zipOf(t, entry{name: "deltaCves/CVE-2024-3094.json", data: "one", expanded: &large}), "the record deltaCves/CVE-2024-3094.json expands past 16777216 bytes"},
		"another checksum":   {zipOf(t, entry{name: "deltaCves/CVE-2024-3094.json", data: "one", method: zip.Deflate, sum: &wrong}), "the record deltaCves/CVE-2024-3094.json"},
	} {
		if got, err := read(readChanged, tt.data); err == nil || !strings.Contains(err.Error(), tt.what) {
			t.Errorf("%s read %q, %v, want it refused: %s", name, got, err, tt.what)
		}
	}
}

// Records that expand past what a file's may are refused.
func TestSpent(t *testing.T) {
	var s spent
	if err := s.add(maxListExpanded); err != nil {
		t.Errorf("records that expand to what they may gave %v", err)
	}
	if err := s.add(1); err == nil || !strings.Contains(err.Error(), "its records expand past 17179869184 bytes") {
		t.Errorf("a byte more gave %v", err)
	}
}
