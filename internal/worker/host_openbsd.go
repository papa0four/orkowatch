// internal/worker/host_openbsd.go

package worker

// host is what can hold a process here: neither a read of an NFS mount nor one
// of a FUSE mount takes a signal while it waits.
var host = risks{types: []string{"nfs", "fuse"}}
