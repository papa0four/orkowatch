// internal/dataset/gzip_test.go

package dataset

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// gzipOf is text compressed as one gzip member.
func gzipOf(t *testing.T, text string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	if _, err := gz.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// A sound member is read whole and ends; one that expands past its limit, is
// cut short, has a byte changed, or is followed by bytes or a second member
// is refused, naming the data.
func TestGzipped(t *testing.T) {
	const text = "the data kept"
	member := gzipOf(t, text)
	changed := slices.Clone(member)
	changed[len(changed)-5] ^= 0xff

	for name, tt := range map[string]struct {
		data  []byte
		limit int64
		want  string
	}{
		"sound":              {member, int64(len(text)), ""},
		"past its limit":     {member, int64(len(text)) - 1, "the test data expands past 12 bytes"},
		"cut short":          {member[:len(member)-4], int64(len(text)), "the test data is damaged or cut short"},
		"a byte changed":     {changed, int64(len(text)), "the test data is damaged or cut short"},
		"bytes after it":     {append(slices.Clone(member), 'x'), int64(len(text)), "data follows the test data"},
		"a second member":    {append(slices.Clone(member), member...), int64(len(text)), "data follows the test data"},
		"read in part first": {member, int64(len(text)), ""},
	} {
		// The data is read as a file is, through a reader that does not
		// read a byte at a time, so gzip would read past the member's end
		// if nothing stopped it.
		g, err := OpenGzipped(struct{ io.Reader }{bytes.NewReader(tt.data)}, tt.limit, "the test data")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if name == "read in part first" {
			if _, err := io.ReadFull(g, make([]byte, 3)); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		err = g.End()
		switch {
		case tt.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
			t.Errorf("%s: gave %v, want %q", name, err, tt.want)
		}
	}

	if _, err := OpenGzipped(strings.NewReader("plain text"), 1, "the test data"); err == nil {
		t.Error("text that is not gzip was opened")
	}
}

// Err names a read that failed past the limit as that, and leaves any other
// error as it was.
func TestGzippedErr(t *testing.T) {
	g, err := OpenGzipped(bytes.NewReader(gzipOf(t, "0123456789")), 4, "the test data")
	if err != nil {
		t.Fatal(err)
	}
	other := io.ErrUnexpectedEOF
	if got := g.Err(other); got != other {
		t.Errorf("before the limit: %v", got)
	}
	if _, err := io.ReadAll(g); !errors.Is(err, ErrPast) {
		t.Fatalf("reading past the limit gave %v, want ErrPast", err)
	}
	if got := g.Err(other); got == nil || got.Error() != "the test data expands past 4 bytes" {
		t.Errorf("past the limit: %v", got)
	}
}

// What WriteKept writes is one gzip member that OpenGzipped reads back whole:
// the header, then each record, one JSON object a line, and nothing after.
func TestWriteKeptIsReadBack(t *testing.T) {
	type head struct {
		Release string `json:"release"`
		Records int    `json:"records"`
	}
	type record struct {
		ID string `json:"id"`
	}
	var b bytes.Buffer
	if err := WriteKept(&b, head{Release: "macOS", Records: 2}, []record{{ID: "CVE-2026-0001"}, {ID: "CVE-2026-0002"}}); err != nil {
		t.Fatal(err)
	}
	stored, err := OpenGzipped(&b, 1<<10, "the kept data")
	if err != nil {
		t.Fatal(err)
	}
	expanded, err := io.ReadAll(stored)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"release":"macOS","records":2}` + "\n" + `{"id":"CVE-2026-0001"}` + "\n" + `{"id":"CVE-2026-0002"}` + "\n"
	if string(expanded) != want {
		t.Errorf("expanded %q, want %q", expanded, want)
	}
	if err := stored.End(); err != nil {
		t.Errorf("the member was not whole: %v", err)
	}
}

// A line is read into what names its members, and one with a member that is
// not named, named in another case, or named twice, with a second value or
// more after its value, or that is no value is refused.
func TestDecodeLine(t *testing.T) {
	type record struct {
		ID string `json:"id"`
	}
	var got record
	if err := DecodeLine([]byte(`{"id":"CVE-2026-0001"}`), &got); err != nil || got.ID != "CVE-2026-0001" {
		t.Errorf("read %+v, %v", got, err)
	}
	for line, what := range map[string]string{
		`{"id":"CVE-2026-0001","more":1}`:              `json: unknown field "more"`,
		`{"ID":"CVE-2026-0001"}`:                       `json: unknown field "ID"`,
		`{"id":"CVE-2026-0001","id":"CVE-2026-0002"}`:  "duplicate",
		`{"id":"CVE-2026-0001"}{"id":"CVE-2026-0002"}`: "it holds more than one value",
		`{"id":"CVE-2026-0001"} more`:                  "it holds more than one value",
		`{"id":`:                                       "unexpected EOF",
		``:                                             "EOF",
	} {
		if err := DecodeLine([]byte(line), &record{}); err == nil || !strings.Contains(err.Error(), what) {
			t.Errorf("%q gave %v, want it refused: %s", line, err, what)
		}
	}
}

// The line that opens a member is read as any line is, with or without the
// lines after it, and one that is not what the header names is refused.
func TestFirstLine(t *testing.T) {
	type head struct {
		Format int `json:"format"`
	}
	for text, want := range map[string]int{"{\"format\":3}\n{\"format\":9}\n": 3, "{\"format\":4}": 4} {
		var h head
		in := bufio.NewReader(strings.NewReader(text))
		if err := FirstLine(in, &h); err != nil || h.Format != want {
			t.Errorf("FirstLine(%q) = %d, %v, want %d", text, h.Format, err, want)
		}
		if rest, err := io.ReadAll(in); err != nil || strings.Contains(string(rest), "format\":"+strconv.Itoa(want)) {
			t.Errorf("FirstLine(%q) left its own line unread: %q, %v", text, rest, err)
		}
	}
	for _, text := range []string{"", "\n{\"format\":3}\n", "{\"format\":3,\"other\":1}\n", "{\"format\":3}{\"format\":4}\n"} {
		var h head
		if err := FirstLine(bufio.NewReader(strings.NewReader(text)), &h); err == nil {
			t.Errorf("FirstLine(%q) read a header", text)
		}
	}
}
