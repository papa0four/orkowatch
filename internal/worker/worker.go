// internal/worker/worker.go

// Package worker keeps owatch able to end on a host where a mounted
// filesystem can hold the process that reads it. Such a read waits in the
// kernel, no signal ends it, and a process does not exit while one of its
// threads is in it: owatch would complete its report and stay. So where the
// mount table names a filesystem of that kind, the process that was started
// reads nothing of the host. It starts owatch again as a worker on the same
// input and output, waits for the status the worker hands over once the
// report is written, and ends with it, whether or not the worker can.
package worker
