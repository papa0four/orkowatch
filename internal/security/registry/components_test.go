// internal/security/registry/components_test.go

package registry

import (
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/security/finding"
)

// The packet filter's paths are those measured, and the load balancer under
// them is not its code.
func TestNetfilterPaths(t *testing.T) {
	c, ok := components["netfilter"]
	if !ok {
		t.Fatal("no netfilter component")
	}
	for _, p := range []string{"net/netfilter/", "net/ipv4/netfilter/", "net/ipv6/netfilter/", "net/bridge/netfilter/"} {
		if !slices.Contains(c.SourcePaths, p) {
			t.Errorf("%s is not a source path of netfilter", p)
		}
	}
	if !slices.Contains(c.NotSourcePaths, "net/netfilter/ipvs/") {
		t.Error("net/netfilter/ipvs/ is not excluded from netfilter")
	}
}

// A file is a component's code when it is one of its source paths or under
// one that is a directory, and under none it excludes; a name is its own
// only as its vendor writes it.
func TestComponentHas(t *testing.T) {
	c, _ := ComponentOf("netfilter")
	for file, want := range map[string]bool{
		"net/netfilter/nf_tables_api.c":     true,
		"net/ipv6/netfilter.c":              true,
		"net/ipv6/netfilter/nf_reject.c":    true,
		"net/netfilter/ipvs/ip_vs_core.c":   false,
		"net/ipv6/netfilter.c.orig":         false,
		"net/netfilter":                     false,
		"drivers/net/netfilter/x.c":         false,
		"net/bridge/br_netfilter_hooks.c/x": false,
		"":                                  false,
	} {
		if got := c.HasFile(file); got != want {
			t.Errorf("HasFile(%q) = %t, want %t", file, got, want)
		}
	}
	lsa, ok := ComponentOf("windows-lsa")
	if !ok || !lsa.HasName("Microsoft Local Security Authority Server (lsasrv)") || lsa.HasName("microsoft local security authority server (lsasrv)") || lsa.HasName("Winlogon") || c.HasName("") {
		t.Errorf("windows-lsa, found %t, has names it should not or lacks its own", ok)
	}
	if _, ok := ComponentOf("no-such-component"); ok {
		t.Error("a component that is not bundled was found")
	}
}

// A components file that names no date, a component a rule could not rest
// on, a key it does not declare, one vendor name for two components, or a
// source path of one that is code of another, the same path, a path under a
// directory of the other's, or a directory over one of the other's, does not
// load. A directory the other excludes is no code of it, and loads.
func TestComponentsRefused(t *testing.T) {
	const head = "verified: \"2026-12-11\"\ncomponents:\n"
	for name, data := range map[string]string{
		"no date":                      "components:\n  a:\n    title: A\n",
		"no title":                     head + "  a:\n    source_paths: [\"x/\"]\n",
		"an absolute path":             head + "  a:\n    title: A\n    source_paths: [\"/x/\"]\n",
		"a path that climbs":           head + "  a:\n    title: A\n    source_paths: [\"x/../y/\"]\n",
		"an exclusion elsewhere":       head + "  a:\n    title: A\n    source_paths: [\"x/\"]\n    not_source_paths: [\"y/z/\"]\n",
		"an exclusion of a file":       head + "  a:\n    title: A\n    source_paths: [\"x/f.c\"]\n    not_source_paths: [\"x/f.c/g\"]\n",
		"an empty vendor name":         head + "  a:\n    title: A\n    vendor_names: [\" \"]\n",
		"an undeclared key":            head + "  a:\n    title: A\n    paths: [\"x/\"]\n",
		"one path for two":             head + "  a:\n    title: A\n    source_paths: [\"x/\"]\n  b:\n    title: B\n    source_paths: [\"x/\"]\n",
		"one vendor name for two":      head + "  a:\n    title: A\n    vendor_names: [N]\n  b:\n    title: B\n    vendor_names: [N]\n",
		"a file under a directory":     head + "  a:\n    title: A\n    source_paths: [\"x/\"]\n  b:\n    title: B\n    source_paths: [\"x/f.c\"]\n",
		"a directory under one":        head + "  a:\n    title: A\n    source_paths: [\"x/y/\"]\n  b:\n    title: B\n    source_paths: [\"x/\"]\n",
		"one advisory name for two":    head + "  a:\n    title: A\n    advisories: [N]\n  b:\n    title: B\n    advisories: [N]\n",
		"a vulnerability of nothing":   head + "  a:\n    title: A\nvulnerabilities:\n  - {id: CVE-1, component: b, weakens: true, says: x, source: \"https://x\"}\n",
		"one of which nothing is said": head + "  a:\n    title: A\nvulnerabilities:\n  - {id: CVE-1, component: a, says: x, source: \"https://x\"}\n",
		"one with no source":           head + "  a:\n    title: A\nvulnerabilities:\n  - {id: CVE-1, component: a, weakens: true, says: x}\n",
		"one with no words":            head + "  a:\n    title: A\nvulnerabilities:\n  - {id: CVE-1, component: a, weakens: true, source: \"https://x\"}\n",
		"one listed twice":             head + "  a:\n    title: A\nvulnerabilities:\n  - {id: CVE-1, component: a, weakens: true, says: x, source: \"https://x\"}\n  - {id: CVE-1, component: a, weakens: true, says: x, source: \"https://x\"}\n",
		"under what is not excluded":   head + "  a:\n    title: A\n    source_paths: [\"x/\"]\n    not_source_paths: [\"x/y/z/\"]\n  b:\n    title: B\n    source_paths: [\"x/y/\"]\n",
		"a module with no name":        head + "  a:\n    title: A\n    modules:\n      \" \": [f]\n",
		"a module with no files":       head + "  a:\n    title: A\n    modules:\n      m: []\n",
		"a module file with no name":   head + "  a:\n    title: A\n    modules:\n      m: [\"\"]\n",
		"a module file in a directory": head + "  a:\n    title: A\n    modules:\n      m: [x/f]\n",
		"a module file's extension":    head + "  a:\n    title: A\n    modules:\n      m: [f.c]\n",
		"a file of two modules":        head + "  a:\n    title: A\n    modules:\n      m: [f]\n      n: [g, f]\n",
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("the file loaded")
				}
			}()
			mustLoadComponents([]byte(data))
		})
	}
	got, _ := mustLoadComponents([]byte(head + "  a:\n    title: A\n    source_paths: [\"x/\", \"y/f.c\"]\n    not_source_paths: [\"x/z/\"]\n    modules:\n      m: [n, f]\n      n: [g]\n  b:\n    title: B\n    source_paths: [\"x/z/\", \"y/g.c\"]\n"))
	if len(got) != 2 || len(got["a"].SourcePaths) != 2 || len(got["b"].SourcePaths) != 2 || got["a"].Module("x/n.c") != "m" {
		t.Errorf("a well-formed file loaded as %+v", got)
	}
}

// A component that lists a path or a vendor name twice is refused for that,
// not as one that two components share.
func TestComponentListsEachOnce(t *testing.T) {
	for name, c := range map[string]Component{
		"vendor name":          {Title: "A", VendorNames: []string{"N", "M", "N"}},
		"source path":          {Title: "A", SourcePaths: []string{"x/", "y/f.c", "x/"}},
		"exclusion":            {Title: "A", SourcePaths: []string{"x/"}, NotSourcePaths: []string{"x/y/", "x/y/"}},
		"source path excluded": {Title: "A", SourcePaths: []string{"x/"}, NotSourcePaths: []string{"x/"}},
		"file of a module":     {Title: "A", Modules: map[string][]string{"m": {"f", "g", "f"}}},
		"file of two modules":  {Title: "A", Modules: map[string][]string{"m": {"f"}, "n": {"f"}}},
	} {
		if err := c.check(); err == nil || !strings.Contains(err.Error(), "listed twice") {
			t.Errorf("a %s listed twice is refused with %v, want it said to be listed twice", name, err)
		}
	}
}

// A definition says what its control rests on or why nothing, and not both,
// and names only bundled components; one that does neither does not load.
func TestDefinitionRests(t *testing.T) {
	linux := OSContext{Platform: PlatformLinux, Families: []Distro{DistroGeneric}}
	base, ok := Lookup(linux, "firewall.ufw_inactive")
	if !ok {
		t.Fatal("no definition for firewall.ufw_inactive")
	}
	for want, change := range map[string]func(*FindingDefinition){
		"neither rests_on nor rests_on_nothing": func(d *FindingDefinition) { d.RestsOn = nil },
		"both rests_on and rests_on_nothing":    func(d *FindingDefinition) { d.RestsOnNothing = "why" },
		"neither packages nor a component":      func(d *FindingDefinition) { d.RestsOn = &Rests{} },
		"is not a component":                    func(d *FindingDefinition) { d.RestsOn = &Rests{Components: []string{"no-such-filter"}} },
		"listed twice":                          func(d *FindingDefinition) { d.RestsOn = &Rests{Components: []string{"netfilter", "netfilter"}} },
	} {
		d := base
		change(&d)
		if _, err := d.validated(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want a refusal holding %q, got %v", want, err)
		}
	}
	nothing := base
	nothing.RestsOn, nothing.RestsOnNothing = nil, "The control is absent."
	if _, err := nothing.validated(); err != nil {
		t.Errorf("a definition that rests on nothing was refused: %v", err)
	}

	if err := base.CheckRest(finding.RestComponent, "netfilter"); err != nil {
		t.Errorf("the declared component: %v", err)
	}
	if err := base.CheckRest(finding.RestProgram, "/usr/sbin/ufw"); err != nil {
		t.Errorf("a program, with packages declared: %v", err)
	}
	if err := base.CheckRest(finding.RestComponent, "pf"); err == nil {
		t.Error("a component the definition does not declare was accepted")
	}
	if err := nothing.CheckRest(finding.RestComponent, "netfilter"); err == nil {
		t.Error("a definition that rests on nothing accepted a component")
	}
	only := base
	only.RestsOn = &Rests{Components: []string{"netfilter"}}
	if err := only.CheckRest(finding.RestProgram, "/usr/sbin/ufw"); err == nil {
		t.Error("a program was accepted with packages not declared")
	}
}

// What each rule rests on is as judged: a firewall manager's rule on its
// package and the filter, the host's rule on FreeBSD on any of its three
// filters, a Windows firewall rule on the Windows firewall, and a rule that
// judges data, or a control that is absent, on nothing.
func TestRulesRestAsJudged(t *testing.T) {
	linux := OSContext{Platform: PlatformLinux, Families: []Distro{DistroDebian, DistroGeneric}}
	freebsd := OSContext{Platform: PlatformUnix, Families: []Distro{DistroFreeBSD}}
	windows := OSContext{Platform: PlatformWindows}
	for _, c := range []struct {
		ctx        OSContext
		key        FindingKey
		packages   bool
		components []string
	}{
		{linux, "firewall.iptables_default_accept", true, []string{"netfilter"}},
		{linux, "firewall.no_active_manager", true, []string{"netfilter"}},
		{linux, "ssh.root_login_permitted", true, nil},
		{linux, "permissions.suid_sgid_binary", true, nil},
		{linux, "users.empty_password_hash", false, nil},
		{linux, "permissions.world_writable_file", false, nil},
		{freebsd, "firewall.no_active_manager", true, []string{"pf", "ipfw", "ipfilter"}},
		{windows, "firewall.all_profiles_disabled", false, []string{"windows-firewall"}},
		{windows, "ssh.root_login_permitted", false, []string{"openssh-for-windows"}},
		{windows, "permissions.admin_share_present", false, []string{"windows-smb-server"}},
		{windows, "users.lockout_threshold_disabled", false, []string{"windows-sam", "windows-lsa", "winlogon"}},
		{windows, "users.uac_disabled", false, nil},
	} {
		d, ok := Lookup(c.ctx, c.key)
		if !ok {
			t.Errorf("%s: no definition", c.key)
			continue
		}
		if !c.packages && c.components == nil {
			if d.RestsOn != nil || strings.TrimSpace(d.RestsOnNothing) == "" {
				t.Errorf("%s rests on %+v, want nothing and why", c.key, d.RestsOn)
			}
			continue
		}
		if d.RestsOn == nil || d.RestsOn.Packages != c.packages || !slices.Equal(d.RestsOn.Components, c.components) {
			t.Errorf("%s rests on %+v, want packages %t and components %v", c.key, d.RestsOn, c.packages, c.components)
		}
	}
}

// A source file is of the module of its own name, but for those built into
// another, and a header and a file of a component without modules are of none.
func TestModuleOfAFile(t *testing.T) {
	filter, _ := ComponentOf("netfilter")
	for file, want := range map[string]string{
		"net/netfilter/nf_tables_api.c":           "nf_tables",
		"net/netfilter/nft_set_pipapo_avx2.c":     "nf_tables",
		"net/netfilter/nft_ct.c":                  "nft_ct",
		"net/ipv6/netfilter/nf_conntrack_reasm.c": "nf_defrag_ipv6",
		"net/netfilter/core.c":                    KernelModule,
		"net/netfilter/nfnetlink.c":               "nfnetlink",
		"include/net/netfilter/nf_tables.h":       "",
	} {
		if got := filter.Module(file); got != want {
			t.Errorf("%s is of %q, want %q", file, got, want)
		}
	}
	if got := (Component{}).Module("a/b.c"); got != "" {
		t.Errorf("a file of a component with no modules is of %q", got)
	}
}

// What the registry says of a vulnerability is given for the component it is
// said of alone, and what FreeBSD's ipfw is asked about is what they need.
func TestKnownVulnerabilities(t *testing.T) {
	if k, ok := KnownOf("netfilter", "CVE-2024-1086"); !ok || !k.Names || k.Module != "nf_tables" {
		t.Errorf("%+v, %t", k, ok)
	}
	if k, ok := KnownOf("pf", "CVE-2024-1086"); ok {
		t.Errorf("said of pf: %+v", k)
	}
	if modules, rules := Asked("ipfw"); !slices.Equal(modules, []string{"alias_smedia"}) || !slices.Equal(rules, []string{"tcp-setmss"}) {
		t.Errorf("ipfw is asked about %q and %q", modules, rules)
	}
}
