// internal/mounttable/mounttable_openbsd.go

package mounttable

import "golang.org/x/sys/unix"

// Entry is one mount.
type Entry struct {
	Point string
	Type  string
}

// Read reads the mounts of the host.
func Read() ([]Entry, error) {
	table, err := whole("getfsstat", func(into []unix.Statfs_t) (int, error) { return unix.Getfsstat(into, unix.MNT_NOWAIT) })
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, 0, len(table))
	for i := range table {
		entries = append(entries, Entry{
			Point: unix.ByteSliceToString(table[i].F_mntonname[:]),
			Type:  unix.ByteSliceToString(table[i].F_fstypename[:]),
		})
	}
	return entries, nil
}
