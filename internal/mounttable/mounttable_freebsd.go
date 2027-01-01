// internal/mounttable/mounttable_freebsd.go

package mounttable

import "golang.org/x/sys/unix"

// fsidHalfBits is how wide each half of a filesystem identifier is.
const fsidHalfBits = 32

// Entry is one mount. FSID is the identifier of its filesystem, and Owner the
// account that mounted it.
type Entry struct {
	Point  string
	Type   string
	Source string
	FSID   uint64
	Owner  uint32
}

// Read reads the mounts this process is shown, in the order they were made.
// In a jail those can be its root alone.
func Read() ([]Entry, error) {
	table, err := whole("getfsstat", func(into []unix.Statfs_t) (int, error) { return unix.Getfsstat(into, unix.MNT_NOWAIT) })
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, 0, len(table))
	for i := range table {
		entries = append(entries, Entry{
			Point:  unix.ByteSliceToString(table[i].Mntonname[:]),
			Type:   unix.ByteSliceToString(table[i].Fstypename[:]),
			Source: unix.ByteSliceToString(table[i].Mntfromname[:]),
			FSID:   FSID(table[i].Fsid),
			Owner:  table[i].Owner,
		})
	}
	return entries, nil
}

// FSID joins the two halves of a filesystem identifier, which no two mounted
// filesystems share.
func FSID(id unix.Fsid) uint64 {
	return uint64(uint32(id.Val[0]))<<fsidHalfBits | uint64(uint32(id.Val[1])) // #nosec G115 -- the halves are bit patterns, not quantities
}
