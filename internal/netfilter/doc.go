// internal/netfilter/doc.go

// Package netfilter says what the Linux kernel's packet filter does with a
// packet arriving at the host. It reads the rules from the kernel, those of
// nf_tables and those of the older tables of iptables, whichever tool wrote
// them, and runs a sample packet through them expression by expression as the
// kernel does. A step whose outcome cannot be known leaves the packet's fate
// unclear wherever that step decides it, so an answer is never a guess.
//
// What filters outside netfilter, as a program attached to an interface with
// XDP or tc does, is not read.
package netfilter
