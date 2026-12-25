//go:build openbsd

// internal/bsdfilter/host_openbsd.go

package bsdfilter

import "context"

// addKernel says that the pf is OpenBSD's, whose rules translate as well as
// filter, and which passes what none applies to.
func (h *PFHost) addKernel(context.Context) error {
	h.OpenBSD = true
	return nil
}
