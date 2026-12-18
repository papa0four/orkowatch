// internal/dataset/dataset.go

package dataset

import (
	"io"
	"regexp"
	"time"

	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

type (
	// Dataset is what a source states about one of its datasets.
	Dataset interface {
		// ID names the dataset. It is the name of the dataset's directory in
		// the store and must satisfy ValidID.
		ID() string

		// AppliesTo reports whether the dataset holds anything about host,
		// so that a host holds only what it can use.
		AppliesTo(host *osfingerprint.OSInfo) bool

		// Gives is what a run has from the dataset and lacks without it,
		// which a run names before it starts when the dataset is not held.
		Gives() string

		// Origin is where the dataset is fetched from for host and the
		// terms it comes under. A source that publishes one file for every
		// host gives the same origin whatever host is. Only a fetch reads
		// it; a dataset held is judged by its manifest and its content.
		Origin(host *osfingerprint.OSInfo) Origin

		// MaxBytes is the most the dataset's data may hold. A larger file is
		// refused before it is read.
		MaxBytes() int64

		// Check reads the data and refuses it when it is not what the source
		// publishes, or is not for host: data kept for one release of a
		// system is refused on another, wherever it was brought from. It
		// reads no further than it needs to decide, and the caller bounds
		// what it can read to MaxBytes.
		Check(data io.Reader, host *osfingerprint.OSInfo) (Facts, error)
	}

	// Facts is what Check learns from the data itself, which no manifest can
	// claim on the data's behalf.
	Facts struct {
		// Date is the date the source gave its data.
		Date time.Time

		// NewestPublished is when the newest record of the data was first
		// published, for data that is one release's records: Date is then
		// its newest change, which a source's bulk regeneration moves, and
		// only this shows where a release's data ends. It is zero for data
		// of any other kind.
		NewestPublished time.Time

		// Version is what the source calls this issue of its data, such as
		// a catalog's version or the model its scores came from. Every
		// dataset states one; a held dataset whose check gives none is
		// shown as unusable.
		Version string

		// Note is what the check found to say of the data beyond its date and
		// version: which product it is of, or what the source gave that the
		// dataset left out. It is empty when there is nothing to say.
		Note string
	}
)

// Later is the later of two times. Every check that dates its data by the
// newest of its records' times takes each by Later.
func Later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// maxIDLen bounds a dataset's name, which is also a directory's.
const maxIDLen = 64

// idPattern admits lower-case letters and digits in words joined by single
// hyphens: nothing that is a path separator, a relative step, or a name a
// filesystem treats specially.
var idPattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// ValidID reports whether id can name a dataset, and so a directory in the
// store, on every platform.
func ValidID(id string) bool {
	return len(id) <= maxIDLen && idPattern.MatchString(id)
}

// cvePattern is the pattern CISA's schema for its Known Exploited
// Vulnerabilities catalog gives a CVE identifier.
var cvePattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

// ValidCVE reports whether id is written as a CVE identifier is. Every
// dataset that names CVEs judges them by it, so one that matches a CVE in
// another dataset is judged the same in both.
func ValidCVE(id string) bool {
	return cvePattern.MatchString(id)
}
