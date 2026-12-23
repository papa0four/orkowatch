// internal/dataset/marking_test.go

package dataset

import "testing"

// A marking keeps the words it names and no other; its note names who marked
// and the page that says so, then each word present in order, with the
// meaning the source states where it states one and alone where it states
// none; a dataset with no marking keeps nothing and notes nothing.
func TestMarking(t *testing.T) {
	m := &Marking{By: "a tracker", Page: "https://tracker.example/words", Meanings: map[string]string{"unimportant": "it does not matter", "end-of-life": ""}}
	for word, want := range map[string]bool{"unimportant": true, "end-of-life": true, "low": false, "": false} {
		if got := m.Kept(word); got != want {
			t.Errorf("Kept(%q) = %v", word, got)
		}
	}
	want := "marked by a tracker, https://tracker.example/words: end-of-life; unimportant, it does not matter"
	if got := m.Note([]string{"unimportant", "end-of-life"}); got != want {
		t.Errorf("the note is %q, want %q", got, want)
	}
	if got := m.Note(nil); got != "" {
		t.Errorf("with no word present, the note is %q", got)
	}
	var none *Marking
	if none.Kept("unimportant") || none.Note([]string{"unimportant"}) != "" {
		t.Error("no marking kept or noted a word")
	}
}
