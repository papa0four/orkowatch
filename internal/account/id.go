// internal/account/id.go

package account

import (
	"strconv"
	"strings"

	"github.com/papa0four/orkowatch/internal/radix"
)

const (
	// IDField is the colon-delimited field holding the identifier in passwd
	// and group alike.
	IDField = 2

	// idBitSize is the width of uid_t and gid_t, in which the databases write
	// an identifier.
	idBitSize = 32

	// signedLimit is how far below zero a signed number of that width reaches.
	signedLimit = 1 << (idBitSize - 1)
)

// ParseID reads a numeric identifier from an account database, reporting
// whether it was well formed. uid_t and gid_t are unsigned 32-bit on every
// supported platform, so a negative or oversized field is a malformed record
// rather than an account: accepting one would place it below the
// regular-user minimum, mark it a system account, and drop it from a report.
func ParseID(field string) (uint32, bool) {
	id, err := strconv.ParseUint(field, radix.Decimal, idBitSize)
	if err != nil {
		return 0, false
	}
	return uint32(id), true
}

// ParseSignedID reads an identifier a program printed as a signed number of
// the identifier's width, as macOS prints nobody's, 4294967294, as -2. The
// identifier is the unsigned number of the same bits.
func ParseSignedID(field string) (uint32, bool) {
	digits, negative := strings.CutPrefix(field, "-")
	id, ok := ParseID(digits)
	switch {
	case !ok:
		return 0, false
	case !negative:
		return id, true
	case id == 0 || id > signedLimit:
		return 0, false
	}
	return -id, true
}

// FormatID writes an identifier as the account databases do.
func FormatID(id uint32) string {
	return strconv.FormatUint(uint64(id), radix.Decimal)
}
