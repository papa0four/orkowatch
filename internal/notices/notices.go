// internal/notices/notices.go

// Package notices carries the third-party notices of owatch: the licenses of
// the data it bundles, of the code it ports, and of the Go standard library
// and modules compiled into it, and the terms of the datasets it reads and
// does not carry. Several of those licenses ask that a copy come with their
// text, so the notices are embedded in the binary: a bare copy of the binary
// carries them, and owatch notices prints them.
package notices

import _ "embed"

//go:embed THIRD_PARTY_NOTICES.md
var text string

// Text returns the third-party notices as published in the repository.
func Text() string {
	return text
}
