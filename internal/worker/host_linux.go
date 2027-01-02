// internal/worker/host_linux.go

package worker

// host is what can hold a process here: a request a FUSE server has taken is
// waited for to its end, past SIGKILL (request_wait_answer, fs/fuse/dev.c).
// virtiofs makes its requests the same way, of the host of a virtual machine.
// The waits of NFS, SMB, 9p, and Ceph end with the process.
var host = risks{types: []string{"fuse", "fuseblk", "virtiofs"}}
