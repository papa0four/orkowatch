// internal/dataset/sink_test.go

package dataset

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"testing"
)

// A partition sizes each part up to the next and the last up to what was
// written, and a part's writer is spent once another part starts or the
// partition is reset, so no part's bytes are written into another.
func TestAPartitionSpendsEachPartsWriter(t *testing.T) {
	var p Partition
	var held bytes.Buffer
	first := p.Start("https://a.example/1", 0, &held)
	if _, err := io.WriteString(first, "one "); err != nil {
		t.Fatal(err)
	}
	second := p.Start("https://a.example/2", int64(held.Len()), &held)
	if _, err := io.WriteString(first, "late"); !errors.Is(err, ErrSpentPart) {
		t.Errorf("the first part's writer after the second started gave %v", err)
	}
	if _, err := io.WriteString(second, "two"); err != nil {
		t.Fatal(err)
	}
	want := []Part{{URL: "https://a.example/1", Size: 4}, {URL: "https://a.example/2", Offset: 4, Size: 3}}
	if got := p.Parts(int64(held.Len())); held.String() != "one two" || !slices.Equal(got, want) {
		t.Errorf("held %q in %+v, want %q in %+v", held.String(), got, "one two", want)
	}

	p.Reset()
	if _, err := io.WriteString(second, "after"); !errors.Is(err, ErrSpentPart) {
		t.Errorf("a part's writer after a reset gave %v", err)
	}
	if got := p.Parts(0); len(got) != 0 {
		t.Errorf("a reset partition holds %+v", got)
	}
}
