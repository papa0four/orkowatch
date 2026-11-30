// internal/radix/radix.go

// Package radix names the bases numbers are written in, so every package that
// parses or writes digits states its base by one name.
package radix

const (
	// Decimal is base 10, the base of identifiers, versions, sizes, and states
	// written for a reader.
	Decimal = 10

	// Hex is base 16, the base Linux's socket tables are written in.
	Hex = 16

	// Octal is base 8, the base of the escapes in Linux's mount table.
	Octal = 8
)
