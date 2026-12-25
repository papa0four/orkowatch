//go:build linux

// internal/netfilter/modules.go

package netfilter

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// ModuleList is the modules of netfilter the kernel has: those loaded, and those
// built into it. NotRead is why one of the two was not read.
type ModuleList struct {
	Loaded, BuiltIn []string
	NotRead         string
}

// modulePrefixes are how the names of netfilter's modules begin.
var modulePrefixes = []string{"nf_", "nfnetlink", "nft_", "xt_", "x_tables", "ip_set", "ip_tables", "ip6_tables", "ipt_", "ip6t_", "iptable_", "ip6table_", "arp_tables", "arpt_", "arptable_", "ebt", "br_netfilter"}

// Modules lists netfilter's modules, which any account can read. Those that are
// loaded are the kernel's to state, and those built in are listed by the files
// it was installed with, which a container does not have.
func Modules() ModuleList {
	var list ModuleList
	loaded, err := os.ReadFile("/proc/modules")
	if err != nil {
		list.NotRead = err.Error()
	}
	for line := range strings.Lines(string(loaded)) {
		list.Loaded = withModule(list.Loaded, strings.Fields(line))
	}

	var name unix.Utsname
	if err := unix.Uname(&name); err != nil {
		list.NotRead = err.Error()
		return list
	}
	release := filepath.Base(unix.ByteSliceToString(name.Release[:]))
	builtIn, err := os.ReadFile(filepath.Join("/lib/modules", release, "modules.builtin")) // #nosec G304 -- a file of the running kernel's
	if err != nil {
		list.NotRead = err.Error()
	}
	for line := range strings.Lines(string(builtIn)) {
		list.BuiltIn = withModule(list.BuiltIn, []string{strings.TrimSuffix(path.Base(strings.TrimSpace(line)), ".ko")})
	}
	slices.Sort(list.Loaded)
	slices.Sort(list.BuiltIn)
	return list
}

// withModule is names and the module a line begins with, where it is one of
// netfilter's. A name is written with a hyphen in some places and an underscore
// in others.
func withModule(names, line []string) []string {
	if len(line) == 0 {
		return names
	}
	name := strings.ReplaceAll(line[0], "-", "_")
	if !slices.ContainsFunc(modulePrefixes, func(prefix string) bool { return strings.HasPrefix(name, prefix) }) {
		return names
	}
	return append(names, name)
}
