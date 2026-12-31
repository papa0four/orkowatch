// internal/security/checker/includes.go

package checker

import "slices"

type (
	// includeChain is how a configuration reader follows includes. Every
	// reader that does enters a file through it, so an include that leads
	// back to a file being read is refused, a file included again is not read
	// again, and how deep the includes go is known, each in one way. P is
	// where a file is included from, as far as that decides what reading it
	// sets: a file is read once for each. Without that, files that each
	// include the next one twice are read a number of times that doubles with
	// every file.
	includeChain[P comparable] struct {
		// limit is how many includes deep the program follows, and 0 where
		// it has no limit. past is set once an include went deeper.
		limit int
		past  bool

		open []openInclude[P]
		read map[include[P]]int
	}

	// include is a file and where it is included from.
	include[P comparable] struct {
		file string
		from P
	}

	// openInclude is a file being read. below is how many includes deep the
	// files under it were found to go.
	openInclude[P comparable] struct {
		include[P]
		below int
	}

	// includeStep is what a reader does with a file it enters.
	includeStep int
)

const (
	// includeUnread is a file to read.
	includeUnread includeStep = iota

	// includeRead is a file that was read from the same place, and would set
	// nothing it has not set.
	includeRead

	// includeLoop is a file that is being read.
	includeLoop
)

// enter begins file, included from from. Where it is to be read, leave ends
// it, and whole says whether it was read to its end: one that was not is
// read again where it is included again.
func (c *includeChain[P]) enter(file string, from P) (leave func(whole bool), step includeStep) {
	if slices.ContainsFunc(c.open, func(o openInclude[P]) bool { return o.file == file }) {
		return nil, includeLoop
	}
	entered := include[P]{file: file, from: from}
	below, read := c.read[entered]
	if c.limit > 0 && len(c.open)+below > c.limit {
		c.past = true
	}
	if read {
		c.reaches(below + 1)
		return nil, includeRead
	}
	c.open = append(c.open, openInclude[P]{include: entered})
	return func(whole bool) {
		last := len(c.open) - 1
		below := c.open[last].below
		c.open = c.open[:last]
		c.reaches(below + 1)
		if !whole {
			return
		}
		if c.read == nil {
			c.read = map[include[P]]int{}
		}
		c.read[entered] = below
	}, includeUnread
}

// reaches records that the file being read includes others depth deep.
func (c *includeChain[P]) reaches(depth int) {
	if last := len(c.open) - 1; last >= 0 {
		c.open[last].below = max(c.open[last].below, depth)
	}
}
