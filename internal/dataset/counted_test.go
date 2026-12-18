// internal/dataset/counted_test.go

package dataset

import (
	"slices"
	"strings"
	"testing"
)

// countedPage is a test page of a counted source.
type countedPage struct {
	Total *int `json:"total"`
	Items []struct {
		ID string `json:"id"`
	} `json:"items"`
}

// counted is a test source whose pages are countedPages.
var counted = CountedPages[countedPage, string]{Source: "the source", Whose: "the source's", Entry: "item",
	Total: func(pg countedPage) *int { return pg.Total },
	Entries: func(pg countedPage) []string {
		var ids []string
		for _, it := range pg.Items {
			ids = append(ids, it.ID)
		}
		return ids
	},
	ID: func(id string) string { return id }}

// readItems reads fetched as counted's pages and gives the entries read.
func readItems(fetched string) ([]string, error) {
	var got []string
	err := counted.Read(strings.NewReader(fetched), int64(len(fetched)), func(id string) error {
		got = append(got, id)
		return nil
	})
	return got, err
}

// Pages that each state the one count their entries add up to are read in
// order; pages whose count changes, an entry on two pages, entries short of
// the count, a count of none, and an answer that is not the source's are
// each refused, naming what they are.
func TestCountedPages(t *testing.T) {
	got, err := readItems(`{"total":3,"items":[{"id":"a"},{"id":"b"}]}` + "\n" + `{"total":3,"items":[{"id":"c"}]}`)
	if err != nil || !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Fatalf("read %q, %v", got, err)
	}
	for name, tt := range map[string]struct{ fetched, says string }{
		"a count that changes": {`{"total":2,"items":[{"id":"a"}]}{"total":3,"items":[{"id":"b"}]}`, "do not state one count of items; the items changed while they were fetched"},
		"no count":             {`{"items":[{"id":"a"}]}`, "do not state one count of items"},
		"an entry twice":       {`{"total":2,"items":[{"id":"a"}]}{"total":2,"items":[{"id":"a"}]}`, "item a is on two pages"},
		"short of the count":   {`{"total":3,"items":[{"id":"a"}]}`, "the pages hold 1 items of the 3 the source counts"},
		"a count of none":      {`{"total":0,"items":[]}`, "the pages hold 0 items of the 0 the source counts"},
		"nothing":              {``, "the pages hold 0 items of the -1 the source counts"},
		"not the source's":     {`<html>`, "a page is not the source's answer"},
	} {
		if _, err := readItems(tt.fetched); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: gave %v, want a refusal saying %q", name, err, tt.says)
		}
	}
}
