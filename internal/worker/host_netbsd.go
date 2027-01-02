// internal/worker/host_netbsd.go

package worker

// host is what can hold a process here. A read of an NFS mount takes no signal
// while it waits, and autofs can make one after the table was read.
var host = risks{types: []string{"nfs", "autofs"}}
