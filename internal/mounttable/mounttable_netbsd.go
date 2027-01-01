// internal/mounttable/mounttable_netbsd.go

package mounttable

import "golang.org/x/sys/unix"

// Entry is one mount.
type Entry struct {
	Point string
	Type  string
}

// Read reads the mounts of the host.
func Read() ([]Entry, error) {
	table, err := whole("getvfsstat", func(into []unix.Statvfs_t) (int, error) { return unix.Getvfsstat(into, unix.MNT_NOWAIT) })
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, 0, len(table))
	for i := range table {
		entries = append(entries, Entry{
			Point: unix.ByteSliceToString(table[i].Mntonname[:]),
			Type:  unix.ByteSliceToString(table[i].Fstypename[:]),
		})
	}
	return entries, nil
}
