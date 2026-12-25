//go:build linux

// internal/netfilter/modules_test.go

package netfilter

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// The modules kept are netfilter's, by the names the kernel lists them by, and
// a line with none is passed over.
func TestWithModule(t *testing.T) {
	var got []string
	for _, line := range []string{"nf_tables 385024 0 - Live 0x0", "ext4 1 0 - Live 0x0", "", "nft-ct", "ip_vs 1 0", "ip_set_hash_ip 1 0", "x_tables 1 0", "br_netfilter 1 0", "bridge 1 1"} {
		got = withModule(got, strings.Fields(line))
	}
	if want := []string{"nf_tables", "nft_ct", "ip_set_hash_ip", "x_tables", "br_netfilter"}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

// Every module listed as loaded is one the kernel of this host has loaded.
func TestModulesAreTheKernels(t *testing.T) {
	loaded, err := os.ReadFile("/proc/modules")
	if err != nil {
		t.Skip(err)
	}
	for _, name := range Modules().Loaded {
		if !strings.Contains("\n"+string(loaded), "\n"+name+" ") {
			t.Errorf("%s is not loaded", name)
		}
	}
}
