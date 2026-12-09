// internal/account/id_test.go

package account

import "testing"

// An identifier is unsigned and 32 bits wide; anything else is a malformed
// record, and an identifier is written back as it was read.
func TestParseID(t *testing.T) {
	for field, want := range map[string]bool{
		"0":          true,
		"1000":       true,
		"4294967295": true,
		"4294967296": false,
		"-1":         false,
		"":           false,
		"10a":        false,
		" 10":        false,
	} {
		id, ok := ParseID(field)
		if ok != want {
			t.Errorf("ParseID(%q) reports %v, want %v", field, ok, want)
		}
		if ok && FormatID(id) != field {
			t.Errorf("FormatID(ParseID(%q)) = %q", field, FormatID(id))
		}
	}
}

// A program that prints an identifier signed prints nobody's as -2: the
// identifier is the unsigned number of the same 32 bits, and a number no 32
// bits hold is none.
func TestParseSignedID(t *testing.T) {
	for field, want := range map[string]uint32{
		"0":           0,
		"501":         501,
		"4294967294":  4294967294,
		"-2":          4294967294,
		"-1":          4294967295,
		"-2147483648": 2147483648,
	} {
		if id, ok := ParseSignedID(field); !ok || id != want {
			t.Errorf("ParseSignedID(%q) = %d, %v, want %d", field, id, ok, want)
		}
	}
	for _, field := range []string{"", "-", "-0", "--2", "-2147483649", "4294967296", "- 2", "+2", "2a"} {
		if id, ok := ParseSignedID(field); ok {
			t.Errorf("ParseSignedID(%q) = %d, want no identifier", field, id)
		}
	}
}
