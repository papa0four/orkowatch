// internal/dataset/counted.go

package dataset

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// CountedPages is a source whose pages, each a P in JSON, state on every page
// the count of all the entries, each an E, its pages hold: the source, whose
// an answer is, and what an entry of it is called, as a refusal names them,
// and how to read a page's count, its entries, and the identifier the source
// knows an entry by. A source that answers a set number of entries a request,
// and states how many there are on each, is read alike whatever it is.
type CountedPages[P, E any] struct {
	Source, Whose, Entry string
	Total                func(P) *int
	Entries              func(P) []E
	ID                   func(E) string
}

// Read reads the pages as they were fetched, one after another, and gives
// each entry to add. Every page must state the one count the entries add up
// to, and no entry may be on two pages, so pages of entries that changed
// while they were fetched are refused.
func (of CountedPages[P, E]) Read(fetched io.ReaderAt, size int64, add func(E) error) error {
	dec := json.NewDecoder(io.NewSectionReader(fetched, 0, size))
	count, read, seen := -1, 0, map[string]bool{}
	for {
		var pg P
		err := dec.Decode(&pg)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("a page is not %s answer: %w", of.Whose, err)
		}
		total := of.Total(pg)
		if total == nil || (count >= 0 && *total != count) {
			return fmt.Errorf("the pages do not state one count of %ss; the %ss changed while they were fetched", of.Entry, of.Entry)
		}
		count = *total
		for _, e := range of.Entries(pg) {
			if seen[of.ID(e)] {
				return fmt.Errorf("%s %s is on two pages; the %ss changed while they were fetched", of.Entry, Printable(of.ID(e)), of.Entry)
			}
			seen[of.ID(e)] = true
			if err := add(e); err != nil {
				return err
			}
		}
		read += len(of.Entries(pg))
	}
	if count < 0 {
		return fmt.Errorf("no page of %s was read", of.Source)
	}
	if count == 0 || read != count {
		return fmt.Errorf("the pages hold %d %ss of the %d %s counts", read, of.Entry, count, of.Source)
	}
	return nil
}
