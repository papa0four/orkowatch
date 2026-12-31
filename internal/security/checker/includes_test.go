// internal/security/checker/includes_test.go

package checker

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// includedFiles are files by name, each with the files it includes in order.
type includedFiles map[string][]string

// follow reads file and what it includes through chain, and returns how many
// files were read and how many includes led back.
func (files includedFiles) follow(chain *includeChain[string], file, from string) (read, loops int) {
	leave, step := chain.enter(file, from)
	switch step {
	case includeLoop:
		return 0, 1
	case includeRead:
		return 0, 0
	}
	defer leave(true)
	read = 1
	for _, next := range files[file] {
		r, l := files.follow(chain, next, from)
		read, loops = read+r, loops+l
	}
	return read, loops
}

// includeLadder returns the contents of deep files, named by prefix and a
// number from 1, each holding line, which names the next with %s, times over,
// and the last of them holding last.
func includeLadder(prefix string, deep, times int, line, last string) map[string]string {
	files := map[string]string{prefix + strconv.Itoa(deep): last}
	for i := 1; i < deep; i++ {
		files[prefix+strconv.Itoa(i)] = strings.Repeat(fmt.Sprintf(line, strconv.Itoa(i+1)), times)
	}
	return files
}

// Each file is read once for each place it is included from, however many
// includes lead to it, and an include that leads back is told apart from one
// that leads to a file already read. How deep the includes go is known where
// the deepest of them were not followed again.
func TestIncludeChain(t *testing.T) {
	const deep, times = 40, 3
	ladder := includedFiles{}
	for i := range deep {
		for range times {
			ladder[strconv.Itoa(i)] = append(ladder[strconv.Itoa(i)], strconv.Itoa(i+1))
		}
	}
	for name, tc := range map[string]struct {
		files       includedFiles
		limit       int
		read, loops int
		past        bool
	}{
		"each includes the next again and again": {ladder, deep, deep + 1, 0, false},
		"one deeper than the limit":              {ladder, deep - 1, deep + 1, 0, true},
		"no limit":                               {ladder, 0, deep + 1, 0, false},
		"a file that includes itself":            {includedFiles{"0": {"0"}}, 0, 1, 1, false},
		"two that include each other":            {includedFiles{"0": {"a"}, "a": {"0"}}, 0, 2, 1, false},
		"a file read before, met again deeper":   {includedFiles{"0": {"a", "b"}, "b": {"c"}, "c": {"a"}, "a": {"d"}}, 3, 5, 0, true},
		"the same within the limit":              {includedFiles{"0": {"a", "b"}, "b": {"c"}, "c": {"a"}, "a": {"d"}}, 4, 5, 0, false},
		"the depth below one read before":        {includedFiles{"0": {"a", "b"}, "a": {"x"}, "x": {"y"}, "b": {"c"}, "c": {"x"}}, 3, 6, 0, true},
		"the depth below one that leads to one read": {
			includedFiles{"0": {"a", "b", "c"}, "a": {"x"}, "x": {"y"}, "b": {"x"}, "c": {"d"}, "d": {"b"}}, 4, 7, 0, true},
	} {
		chain := &includeChain[string]{limit: tc.limit}
		if read, loops := tc.files.follow(chain, "0", ""); read != tc.read || loops != tc.loops || chain.past != tc.past {
			t.Errorf("%s: read %d with %d loops, past the limit %t; want %d, %d, %t", name, read, loops, chain.past, tc.read, tc.loops, tc.past)
		}
		if len(chain.open) != 0 {
			t.Errorf("%s: %+v left open", name, chain.open)
		}
	}
}

// A file is read again from another place, and from the same one where it was
// not read to its end.
func TestIncludeChainReadsAgain(t *testing.T) {
	var chain includeChain[string]
	for _, tc := range []struct {
		from  string
		whole bool
		want  includeStep
	}{
		{"here", false, includeUnread},
		{"here", true, includeUnread},
		{"here", true, includeRead},
		{"there", true, includeUnread},
	} {
		leave, step := chain.enter("a", tc.from)
		if step != tc.want {
			t.Errorf("from %s, read to its end %t: step %d, want %d", tc.from, tc.whole, step, tc.want)
		}
		if leave != nil {
			leave(tc.whole)
		}
	}
}
