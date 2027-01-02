//go:build freebsd || openbsd || netbsd

// internal/mounttable/mounttable_bsd.go

// Package mounttable reads the mounts of the running host as its kernel lists
// them. No mounted filesystem is asked anything, so one whose server does not
// answer holds no reader of the table. What a mount is judged to be is its
// caller's to say.
package mounttable

import "fmt"

// whole returns every record a kernel's listing call gives. The call fills as
// much of the slice it is given as there are records, and with none given
// says how many there are. A slice it filled may have been too short for a
// mount made since the count, so it is asked again until there is room over.
func whole[T any](name string, list func(into []T) (int, error)) ([]T, error) {
	count, err := list(nil)
	for err == nil {
		records := make([]T, count+1)
		if count, err = list(records); err == nil && count < len(records) {
			return records[:count], nil
		}
	}
	return nil, fmt.Errorf("%s: %w", name, err)
}
