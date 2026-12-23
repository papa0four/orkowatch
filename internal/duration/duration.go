// internal/duration/duration.go

// Package duration names the lengths of time the time package does not, so
// every span counted in days states its unit by one name.
package duration

import "time"

// Day is 24 hours, the unit a dataset's age and an account policy's ages are
// counted in. It is a fixed length, not a calendar day, which a change of
// daylight saving time lengthens or shortens.
const Day = 24 * time.Hour
