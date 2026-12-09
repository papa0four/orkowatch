// internal/dataset/text.go

package dataset

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxText bounds a string a dataset keeps from its source: an identifier, a
// package name, a version, a score, or an address.
const MaxText = 1 << 10

// CheckText refuses text kept from a source that is empty, too long, or holds
// a character a terminal would act on, naming it as what. Every dataset that
// keeps its source's text judges it by CheckText, as it judges CVEs by
// ValidCVE, so the same text is kept or refused alike whatever its source.
func CheckText(what, value string) error {
	switch {
	case value == "":
		return fmt.Errorf("%s is empty", what)
	case len(value) > MaxText:
		return fmt.Errorf("%s is longer than %d bytes", what, MaxText)
	case strings.IndexFunc(value, unicode.IsControl) >= 0:
		return fmt.Errorf("%s holds a control character", what)
	}
	return nil
}

// Printable is text a refusal quotes from a source, each control character
// shown as a question mark and the text cut at the last character within
// MaxText, so a refusal of untrusted data cannot act on the terminal that
// shows it.
func Printable(text string) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, text)
	if kept, long := cutText(text); long {
		return kept + "..."
	}
	return text
}

// Abridged is a source's prose as a dataset keeps it: each run of white space
// one space, none at either end, and a text longer than MaxText ended at the
// last word that fits, which cut reports. Prose is never refused for its
// length, and what Abridged returns is still judged by CheckText.
func Abridged(text string) (kept string, cut bool) {
	folded := strings.Join(strings.Fields(text), " ")
	kept, long := cutText(folded)
	if !long {
		return folded, false
	}
	if folded[len(kept)] != ' ' {
		if end := strings.LastIndexByte(kept, ' '); end > 0 {
			kept = kept[:end]
		}
	}
	return kept, true
}

// CheckAbridged refuses prose a dataset kept, named as what, that CheckText
// refuses or that is said to be cut and holds nothing. Prose that holds
// nothing and is not cut is a source that stated none, and is not refused.
// Every dataset that keeps what Abridged returns judges it by CheckAbridged
// when it reads it back.
func CheckAbridged(what, kept string, cut bool) error {
	switch {
	case kept != "":
		return CheckText(what, kept)
	case cut:
		return fmt.Errorf("%s is said to be cut and holds no text", what)
	}
	return nil
}

// cutText is text held to MaxText bytes, ended at a character's boundary, and
// whether any of it was left off.
func cutText(text string) (string, bool) {
	if len(text) <= MaxText {
		return text, false
	}
	end := MaxText
	for end > 0 && !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end], true
}
