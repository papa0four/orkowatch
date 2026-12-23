// internal/dataset/marking.go

package dataset

import (
	"slices"
	"strings"
)

// Marking is how a source marks a package of a release with a word of its
// own, as Debian's security tracker marks one unimportant: who marks, the
// page that says so, and each word kept with what the source states it
// means, or nothing where it states no meaning. Every dataset that keeps a
// source's words keeps and explains them here, so two sources that use the
// same words are told apart by who marked, and neither is given the other's
// meaning.
type Marking struct {
	By       string
	Page     string
	Meanings map[string]string
}

// Kept reports whether word is one m keeps. A dataset that keeps no words
// has no marking, and keeps none.
func (m *Marking) Kept(word string) bool {
	if m == nil {
		return false
	}
	_, kept := m.Meanings[word]
	return kept
}

// Note is what a dataset's note says of the words its records are marked
// with: who marked them, its page, and each word in order, with what the
// source states it means where it states it. It is empty when words holds
// none.
func (m *Marking) Note(words []string) string {
	if m == nil || len(words) == 0 {
		return ""
	}
	parts := make([]string, 0, len(words))
	for _, word := range slices.Sorted(slices.Values(words)) {
		if meaning := m.Meanings[word]; meaning != "" {
			word += ", " + meaning
		}
		parts = append(parts, word)
	}
	return "marked by " + m.By + ", " + m.Page + ": " + strings.Join(parts, "; ")
}
