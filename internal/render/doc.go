// internal/render/doc.go

// Package render is what every command's output shares: ErrWriter, through
// which each text report is written and escaped; HostText and HostLines,
// which make text from the host or a saved report safe to show, and
// EvidenceText, which states evidence alike in the text report and the
// results browser; Count and List, which word a count and a list; Confirm,
// which asks the operator; and the terminal checks that choose between the
// live progress display, the results browser, and plain output.
//
// The package has no dependency on cobra or on the audit engine, and defines
// no serialization types: a package that owns domain data owns its projection
// and its text renderer together, and writes that text through ErrWriter.
package render
