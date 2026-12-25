// internal/association/association_test.go

package association

import (
	"reflect"
	"slices"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/security/audit"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// audited is an audit view of one check, firewall, with conditions.
func audited(conditions ...audit.ConditionView) audit.View {
	return audit.View{Results: []audit.CheckView{{Key: "firewall", Conditions: conditions}}}
}

// resting is a condition named key with result that rests on rests.
func resting(key string, result finding.Result, rests ...finding.RestsOn) audit.ConditionView {
	return audit.ConditionView{Key: key, Result: result, RestsOn: rests}
}

// in is a vulnerability whose records name files and components.
func in(id string, files, components []string) vulnmatch.Vulnerability {
	return vulnmatch.Vulnerability{ID: id, Status: vulnmatch.StatusUnfixed, Detail: &vulnrecord.Detail{Files: files, Components: components}}
}

// listedBy is the identifiers the first condition of a lists, each with the
// unit's version and the kinds of its ties.
func listedBy(a audit.View) []string {
	var got []string
	for _, v := range a.Results[0].Conditions[0].Vulnerabilities {
		line := v.ID + " " + v.Installed
		for _, tie := range v.Ties {
			line += " " + string(tie.Kind) + ":" + tie.On
		}
		got = append(got, line)
	}
	return got
}

// conditionsOf is the keys of the conditions the vulnerability id of the
// unit at installed lists.
func conditionsOf(m vulnmatch.View, installed, id string) []string {
	var keys []string
	for _, pkg := range m.Packages {
		for _, found := range pkg.Vulnerabilities {
			if pkg.Installed == installed && found.ID == id {
				for _, c := range found.Conditions {
					keys = append(keys, c.Key)
				}
			}
		}
	}
	return keys
}

var netfilter = finding.RestsOn{Kind: finding.RestComponent, Name: "netfilter"}

// A vulnerability in a package a condition rests on is tied to it by the
// package, once however many of its files the condition names, and one in a
// package of another manager, or in no package the condition names, is not.
func TestPackageTie(t *testing.T) {
	a := audited(resting("users.suid", finding.ResultFail,
		finding.RestsOn{Kind: finding.RestPackage, Name: "passwd", Manager: softwarelist.ManagerDpkg, File: "/usr/bin/passwd"},
		finding.RestsOn{Kind: finding.RestPackage, Name: "passwd", Manager: softwarelist.ManagerDpkg, File: "/usr/bin/chfn"},
		finding.RestsOn{Kind: finding.RestPackage, Name: "uidmap", Manager: softwarelist.ManagerDpkg, File: "/usr/bin/newuidmap"},
		finding.RestsOn{Kind: finding.RestProgram, Name: "/opt/tool"}))
	a.Results[0].Conditions[0].Finding = &audit.FindingView{Title: "SUID files", Severity: "HIGH"}
	m := vulnmatch.View{Order: softwarelist.ManagerDpkg, Packages: []vulnmatch.PackageMatches{
		{Package: "shadow", Installed: "1", Binaries: []string{"login", "passwd", "uidmap"}, Vulnerabilities: []vulnmatch.Vulnerability{in("CVE-1", nil, nil)}},
		{Package: "passwd", Installed: "2", Order: softwarelist.ManagerApplication, Binaries: []string{"passwd"}, Vulnerabilities: []vulnmatch.Vulnerability{in("CVE-2", nil, nil)}},
		{Package: "/opt/tool", Installed: "3", Binaries: []string{"/opt/tool"}, Vulnerabilities: []vulnmatch.Vulnerability{in("CVE-3", nil, nil)}},
		{Package: "passwd", Installed: "4", Vulnerabilities: []vulnmatch.Vulnerability{in("CVE-4", nil, nil)}},
	}}
	a, m = Associate(a, m)
	if got, want := listedBy(a), []string{"CVE-1 1 package:passwd package:uidmap"}; !slices.Equal(got, want) {
		t.Fatalf("the condition lists %q, want %q", got, want)
	}
	want := []vulnmatch.Condition{{Check: "firewall", Key: "users.suid", Result: finding.ResultFail, Title: "SUID files", Severity: "HIGH", Ties: []vulnmatch.ConditionTie{
		{Kind: vulnmatch.TiePackage, On: "passwd"}, {Kind: vulnmatch.TiePackage, On: "uidmap"},
	}}}
	if got := m.Packages[0].Vulnerabilities[0].Conditions; !reflect.DeepEqual(got, want) {
		t.Errorf("the vulnerability lists %+v, want %+v", got, want)
	}
}

// A package of the system itself, as FreeBSD's base is installed, is no unit
// of a match: the system is matched whole, and a vulnerability of it is not
// known to be in that package, so nothing is tied by its name.
func TestPackageOfTheSystemIsNotTied(t *testing.T) {
	a := audited(resting("ssh.root_login_permitted", finding.ResultPass,
		finding.RestsOn{Kind: finding.RestPackage, Name: "FreeBSD-ssh", Manager: softwarelist.ManagerPkg},
		finding.RestsOn{Kind: finding.RestPackage, Name: "FreeBSD", Manager: softwarelist.ManagerPkg},
		finding.RestsOn{Kind: finding.RestPackage, Name: "curl", Manager: softwarelist.ManagerPkg}))
	m := vulnmatch.View{Order: softwarelist.ManagerPkg, Packages: []vulnmatch.PackageMatches{
		{Package: "FreeBSD", Installed: "15.1", System: true, Vulnerabilities: []vulnmatch.Vulnerability{in("CVE-1", nil, nil)}},
		{Package: "FreeBSD-kernel", Installed: "15.1", System: true, Vulnerabilities: []vulnmatch.Vulnerability{in("CVE-2", nil, nil)}},
		{Package: "curl", Installed: "8.1", Binaries: []string{"curl"}, Vulnerabilities: []vulnmatch.Vulnerability{in("CVE-3", nil, nil)}},
	}}
	a, m = Associate(a, m)
	if got, want := listedBy(a), []string{"CVE-3 8.1 package:curl"}; !slices.Equal(got, want) {
		t.Errorf("the condition lists %q, want %q", got, want)
	}
	if got := m.Packages[2].Vulnerabilities[0].Conditions; len(got) != 1 || got[0].Result != finding.ResultPass || got[0].Title != "" {
		t.Errorf("a condition that passed is listed as %+v", got)
	}
}

// A kernel's unit names the packages it is built into, and a condition
// resting on one of them is tied to none of the kernel's vulnerabilities by
// its name: the match does not say which of the packages a vulnerability is
// in. One whose records name a file of a component the condition rests on is
// still tied by the file.
func TestKernelPackagesAreNotTied(t *testing.T) {
	a := audited(resting("firewall.iptables_default_accept", finding.ResultFail,
		finding.RestsOn{Kind: finding.RestPackage, Name: "linux-modules-7.0-generic", Manager: softwarelist.ManagerDpkg, File: "/lib/modules/7.0-generic/kernel/net/netfilter/nf_tables.ko"},
		netfilter))
	m := vulnmatch.View{
		Order:   softwarelist.ManagerDpkg,
		Systems: []vulnmatch.System{{Name: "linux", Installed: "7.0", Kernel: "7.0-generic", Running: true}},
		Packages: []vulnmatch.PackageMatches{{
			Package: "linux", Installed: "7.0", System: true,
			Binaries:        []string{"linux-image-7.0-generic", "linux-modules-7.0-generic"},
			Vulnerabilities: []vulnmatch.Vulnerability{in("CVE-1", nil, nil), in("CVE-2", []string{"net/netfilter/nf_tables_api.c"}, nil)},
		}},
	}
	a, _ = Associate(a, m)
	if got, want := listedBy(a), []string{"CVE-2 7.0 source path:netfilter"}; !slices.Equal(got, want) {
		t.Errorf("the condition lists %q, want %q", got, want)
	}
}

// A vulnerability of a unit of the system whose records name a file of the
// packet filter is tied to a condition resting on it, in every kernel
// installed, each stated as running or not. One naming only the load
// balancer under the filter's paths, a file elsewhere, or no file is not,
// and neither is one of an installed package naming the same file.
func TestSourcePathTie(t *testing.T) {
	filter := []string{"net/sched/act_ct.c", "net/netfilter/nf_tables_api.c", "net/ipv6/netfilter.c"}
	kernel := []vulnmatch.Vulnerability{
		in("CVE-1", filter, nil),
		in("CVE-2", []string{"net/netfilter/ipvs/ip_vs_core.c"}, nil),
		in("CVE-3", []string{"net/netfilter.c", "fs/netfilter/x.c"}, nil),
		{ID: "CVE-4"},
	}
	m := vulnmatch.View{
		Systems: []vulnmatch.System{
			{Name: "linux", Installed: "7.0", Kernel: "7.0-generic", Running: true},
			{Name: "linux", Installed: "6.8", Kernel: "6.8-generic"},
		},
		Packages: []vulnmatch.PackageMatches{
			{Package: "linux", Installed: "7.0", System: true, Vulnerabilities: slices.Clone(kernel)},
			{Package: "linux", Installed: "6.8", System: true, Vulnerabilities: slices.Clone(kernel)},
			{Package: "linux-tools", Installed: "7.0", Binaries: []string{"linux-tools"}, Vulnerabilities: slices.Clone(kernel)},
			{Package: "netfilter", Installed: "1", System: true, Vulnerabilities: []vulnmatch.Vulnerability{{ID: "CVE-5"}}},
		},
	}
	a, m := Associate(audited(resting("firewall.ufw_inactive", finding.ResultFail, netfilter)), m)
	if got, want := listedBy(a), []string{"CVE-1 7.0 source path:netfilter", "CVE-1 6.8 source path:netfilter"}; !slices.Equal(got, want) {
		t.Fatalf("the condition lists %q, want %q", got, want)
	}
	listed := a.Results[0].Conditions[0].Vulnerabilities
	if got, want := listed[0].Ties[0].By, filter[1:]; !slices.Equal(got, want) {
		t.Errorf("tied by %q, want %q", got, want)
	}
	if listed[0].Kernel != "running" || listed[1].Kernel != "installed, not running" || !listed[0].System {
		t.Errorf("the kernels are stated as %q and %q, of the system %t", listed[0].Kernel, listed[1].Kernel, listed[0].System)
	}
	for _, installed := range []string{"7.0", "6.8"} {
		if got := conditionsOf(m, installed, "CVE-1"); !slices.Equal(got, []string{"firewall.ufw_inactive"}) {
			t.Errorf("CVE-1 of %s lists %q", installed, got)
		}
	}
	if got := conditionsOf(m, "7.0", "CVE-2"); got != nil {
		t.Errorf("a vulnerability of the load balancer lists %q", got)
	}
}

// A vulnerability whose records name a component as its vendor names one a
// condition rests on is tied to it by that name, with what it states of a
// mitigation, a workaround, its status, fix, and severity.
func TestComponentNameTie(t *testing.T) {
	named := in("CVE-1", nil, []string{"Windows Graphics Kernel", "Windows Filtering Platform (WFP)"})
	named.Status, named.Fixed = vulnmatch.StatusFixAvailable, "10.0.2"
	named.Severity = vulnmatch.Severity{Level: vulnmatch.LevelHigh}
	named.Detail.Mitigations = []vulnrecord.Text{{Text: "block the port"}}
	named.Detail.Workarounds = []vulnrecord.Text{{Text: "stop the service"}}
	m := vulnmatch.View{Packages: []vulnmatch.PackageMatches{{Package: "Windows 11", Installed: "10.0.1", System: true, Vulnerabilities: []vulnmatch.Vulnerability{
		named, in("CVE-2", nil, []string{"Windows Graphics Kernel"}), in("CVE-3", nil, []string{"netfilter", "windows-firewall"}),
	}}}}
	a, _ := Associate(audited(resting("firewall.profile_disabled", finding.ResultFail,
		finding.RestsOn{Kind: finding.RestComponent, Name: "windows-firewall"}, finding.RestsOn{Kind: finding.RestComponent, Name: "no-such-component"})), m)
	want := []vulnmatch.Associated{{
		ID: "CVE-1", Package: "Windows 11", Installed: "10.0.1", System: true,
		Ties:   []vulnmatch.ConditionTie{{Kind: vulnmatch.TieComponentName, On: "windows-firewall", By: []string{"Windows Filtering Platform (WFP)"}}},
		Status: vulnmatch.StatusFixAvailable, Fixed: "10.0.2", Severity: named.Severity,
		Mitigations: named.Detail.Mitigations, Workarounds: named.Detail.Workarounds,
	}}
	if got := a.Results[0].Conditions[0].Vulnerabilities; !reflect.DeepEqual(got, want) {
		t.Errorf("the condition lists %+v, want %+v", got, want)
	}
}

// A vulnerability of FreeBSD's system is tied to the packet filter its advisory
// is named for, whatever its CVE record says: CVE-2026-49421, a fault of
// unlinkat, is recorded as one of libalias. One named for another filter, for
// something else, or by no advisory is not, nor is one of an installed package.
func TestAdvisoryTie(t *testing.T) {
	advised := func(id, advisory string, components ...string) vulnmatch.Vulnerability {
		v := vulnmatch.Vulnerability{ID: id, Advisories: []vulnmatch.Advisory{{ID: "an entry", References: []vulnrecord.Reference{{ID: advisory}}}}}
		if len(components) > 0 {
			v.Detail = &vulnrecord.Detail{Components: components}
		}
		return v
	}
	listed := []vulnmatch.Vulnerability{
		advised("CVE-2026-7164", "SA-26:14.pf", "pf"), advised("CVE-2025-14769", "SA-25:11.ipfw"), advised("CVE-2026-49420", "SA-26:41.libalias", "libalias"),
		advised("CVE-2026-49421", "SA-26:42.unlinkat", "libalias"), advised("CVE-2017-1081", "SA-17:04.ipfilter"), advised("CVE-1", "pf"), {ID: "CVE-2", Detail: &vulnrecord.Detail{Components: []string{"pf"}}},
	}
	for name, want := range map[string][]string{
		"pf":       {"CVE-2026-7164 15.1 advisory:pf"},
		"ipfw":     {"CVE-2025-14769 15.1 advisory:ipfw", "CVE-2026-49420 15.1 advisory:ipfw"},
		"ipfilter": {"CVE-2017-1081 15.1 advisory:ipfilter"},
	} {
		m := vulnmatch.View{Packages: []vulnmatch.PackageMatches{
			{Package: "FreeBSD-kernel", Installed: "15.1", System: true, Vulnerabilities: slices.Clone(listed)},
			{Package: "a-port", Installed: "1", Vulnerabilities: slices.Clone(listed)},
		}}
		a, _ := Associate(audited(resting("firewall.no_active_manager", finding.ResultPass, finding.RestsOn{Kind: finding.RestComponent, Name: name})), m)
		if got := listedBy(a); !slices.Equal(got, want) {
			t.Errorf("a condition resting on %s lists %q, want %q", name, got, want)
		}
	}
}

// A vulnerability a condition lists names the kernel module each of its files is
// built into, with whether the host has it in use, where it is exploited from,
// and what a source says of it. A module in neither list is not loaded now only
// where both were read, and a kernel that does not run has none in use.
func TestBearingOfAVulnerability(t *testing.T) {
	const bypass, exploited, setmss = "CVE-2026-139281", "CVE-2024-1086", "CVE-2025-14769"
	scored := func(v vulnmatch.Vulnerability, vector string) vulnmatch.Vulnerability {
		v.Scores = []vulnrecord.Score{{Type: "CVSS_V3", Score: vector}}
		return v
	}
	filter := func(use *finding.InUse) finding.RestsOn {
		return finding.RestsOn{Kind: finding.RestComponent, Name: "netfilter", InUse: use}
	}
	read := &finding.InUse{Loaded: []string{"nf_tables"}, BuiltIn: []string{"nf_defrag_ipv6"}}
	part := func(name, state string) vulnmatch.Part { return vulnmatch.Part{Name: name, State: state} }

	for name, tc := range map[string]struct {
		rest    finding.RestsOn
		found   vulnmatch.Vulnerability
		stopped bool
		tie     vulnmatch.ConditionTieKind
		parts   []vulnmatch.Part
		reached string
		weakens bool
		says    bool
	}{
		"loaded":                    {rest: filter(read), found: scored(in("CVE-1", []string{"net/netfilter/nft_set_pipapo.c", "net/netfilter/nf_tables_api.c"}, nil), "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), tie: vulnmatch.TieSourcePath, parts: []vulnmatch.Part{part("nf_tables", vulnmatch.PartLoaded)}, reached: "by a local user"},
		"built in, and weakens":     {rest: filter(read), found: scored(in(bypass, []string{"net/ipv6/netfilter/nf_conntrack_reasm.c"}, nil), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"), tie: vulnmatch.TieSourcePath, parts: []vulnmatch.Part{part("nf_defrag_ipv6", vulnmatch.PartBuiltIn)}, reached: "over the network", weakens: true, says: true},
		"not loaded":                {rest: filter(read), found: in("CVE-2", []string{"net/netfilter/xt_recent.c"}, nil), tie: vulnmatch.TieSourcePath, parts: []vulnmatch.Part{part("xt_recent", vulnmatch.PartNotLoaded)}},
		"in every kernel":           {rest: filter(read), found: in("CVE-3", []string{"net/netfilter/nf_queue.c"}, nil), tie: vulnmatch.TieSourcePath, parts: []vulnmatch.Part{part("kernel", vulnmatch.PartBuiltIn)}},
		"a header":                  {rest: filter(read), found: in("CVE-4", []string{"include/net/netfilter/nf_tables.h"}, nil), tie: vulnmatch.TieSourcePath},
		"lists not read":            {rest: filter(&finding.InUse{NotRead: "no such file"}), found: in("CVE-5", []string{"net/netfilter/xt_recent.c"}, nil), tie: vulnmatch.TieSourcePath, parts: []vulnmatch.Part{part("xt_recent", "")}},
		"nothing asked":             {rest: filter(nil), found: in("CVE-6", []string{"net/netfilter/xt_recent.c"}, nil), tie: vulnmatch.TieSourcePath, parts: []vulnmatch.Part{part("xt_recent", "")}},
		"a kernel not running":      {rest: filter(read), found: in("CVE-7", []string{"net/netfilter/nf_tables_api.c"}, nil), stopped: true, tie: vulnmatch.TieSourcePath},
		"not placed by its record":  {rest: filter(read), found: vulnmatch.Vulnerability{ID: "CVE-2026-46244"}},
		"placed by its record":      {rest: filter(read), found: vulnmatch.Vulnerability{ID: exploited}, tie: vulnmatch.TieRecord, parts: []vulnmatch.Part{part("nf_tables", vulnmatch.PartLoaded)}, says: true},
		"a rule it needs":           {rest: finding.RestsOn{Kind: finding.RestComponent, Name: "ipfw", InUse: &finding.InUse{Rules: []string{"tcp-setmss"}}}, found: vulnmatch.Vulnerability{ID: setmss, Advisories: []vulnmatch.Advisory{{References: []vulnrecord.Reference{{ID: "SA-25:11.ipfw"}}}}}, tie: vulnmatch.TieAdvisory, parts: []vulnmatch.Part{part("tcp-setmss", vulnmatch.PartInRules)}, says: true},
		"a rule it needs, not used": {rest: finding.RestsOn{Kind: finding.RestComponent, Name: "ipfw", InUse: &finding.InUse{}}, found: vulnmatch.Vulnerability{ID: setmss, Advisories: []vulnmatch.Advisory{{References: []vulnrecord.Reference{{ID: "SA-25:11.ipfw"}}}}}, tie: vulnmatch.TieAdvisory, parts: []vulnmatch.Part{part("tcp-setmss", vulnmatch.PartNoRule)}, says: true},
	} {
		m := vulnmatch.View{
			Systems:  []vulnmatch.System{{Name: "linux", Installed: "7.0", Kernel: "7.0-generic", Running: !tc.stopped}},
			Packages: []vulnmatch.PackageMatches{{Package: "linux", Installed: "7.0", System: true, Vulnerabilities: []vulnmatch.Vulnerability{tc.found}}},
		}
		a, _ := Associate(audited(resting("firewall.no_active_manager", finding.ResultPass, tc.rest)), m)
		listed := a.Results[0].Conditions[0].Vulnerabilities
		if tc.tie == "" && len(listed) == 0 {
			continue
		}
		if len(listed) != 1 {
			t.Errorf("%s: lists %+v, want one", name, listed)
			continue
		}
		got := listed[0]
		if got.Ties[0].Kind != tc.tie || !slices.Equal(got.Parts, tc.parts) || got.Reached != tc.reached || got.Weakens != tc.weakens || (got.Says != nil) != tc.says {
			t.Errorf("%s: tied by %s, parts %+v, exploited %q, weakens %t, says %+v", name, got.Ties[0].Kind, got.Parts, got.Reached, got.Weakens, got.Says)
		}
	}
}

// A view states the data it was associated with, or why no match was made,
// and then lists nothing. The views given are not changed, and a view
// associated before lists only what the later match holds.
func TestAssociateAgain(t *testing.T) {
	a := audited(resting("firewall.ufw_inactive", finding.ResultFail, netfilter), resting("firewall.other", finding.ResultPass))
	unit := func(ids ...string) vulnmatch.View {
		m := vulnmatch.View{Packages: []vulnmatch.PackageMatches{{Package: "linux", Installed: "7.0", System: true}}}
		m.ID = "debian-" + ids[0]
		for _, id := range ids {
			m.Packages[0].Vulnerabilities = append(m.Packages[0].Vulnerabilities, in(id, []string{"net/netfilter/core.c"}, nil))
		}
		return m
	}
	first := unit("CVE-1", "CVE-2")
	once, matched := Associate(a, first)
	if a.Associated != nil || a.Results[0].Conditions[0].Vulnerabilities != nil || first.Packages[0].Vulnerabilities[0].Conditions != nil {
		t.Fatal("the views given were changed")
	}
	if once.Associated == nil || once.Associated.ID != "debian-CVE-1" || len(listedBy(once)) != 2 || once.Results[0].Conditions[1].Vulnerabilities != nil {
		t.Fatalf("associated with %+v, listing %q", once.Associated, listedBy(once))
	}
	twice, again := Associate(once, matched)
	if got := listedBy(twice); len(got) != 2 {
		t.Errorf("associated twice, the condition lists %q", got)
	}
	if got := conditionsOf(again, "7.0", "CVE-1"); len(got) != 1 {
		t.Errorf("associated twice, the vulnerability lists %q", got)
	}
	later, _ := Associate(once, unit("CVE-9"))
	if got := listedBy(later); !slices.Equal(got, []string{"CVE-9 7.0 source path:netfilter"}) || later.Associated.ID != "debian-CVE-9" {
		t.Errorf("associated with a later match, the condition lists %q of %s", got, later.Associated.ID)
	}
	partial := unit("CVE-9")
	partial.Systems = []vulnmatch.System{{Name: "userland", Installed: "7.0", NotJudged: "no record names it"}}
	if left, _ := Associate(once, partial); len(left.Associated.Systems) != 1 || left.Associated.Systems[0].Name != "userland" {
		t.Errorf("associated with a match that left a unit out, the audit states %+v", left.Associated)
	}
	notDone := vulnmatch.View{Use: dataset.Use{NotDone: "no dataset is held"}, Packages: matched.Packages}
	none, cleared := Associate(once, notDone)
	if none.Associated.NotDone != "no dataset is held" || listedBy(none) != nil || conditionsOf(cleared, "7.0", "CVE-1") != nil {
		t.Errorf("with no match made: %+v, listing %q and %q", none.Associated, listedBy(none), conditionsOf(cleared, "7.0", "CVE-1"))
	}
}

// A condition that rests on a file inside a snap states the package inside
// the snap as the match names it, known or not, whether or not the host's
// own match was made, and a later match's answer replaces an earlier one's.
// A rest the match names nothing of is left as it was, as a saved report's
// is, and the views given are not changed.
func TestAssociateStatesThePackageInsideASnap(t *testing.T) {
	in := func(file string) finding.RestsOn {
		return finding.RestsOn{Kind: finding.RestPackage, Name: "core22", Manager: softwarelist.ManagerSnap, File: file}
	}
	saved := in("/snap/core22/3177/usr/bin/su")
	saved.Inside = &finding.Inside{Package: "util-linux", Version: "2.37.2", Release: "ubuntu 22.04"}
	a := audited(resting("permissions.suid", finding.ResultPass, in("/snap/core22/3177/usr/bin/sudo"), in("/snap/core22/3177/usr/bin/passwd"), saved,
		finding.RestsOn{Kind: finding.RestPackage, Name: "sudo", Manager: softwarelist.ManagerDpkg, File: "/snap/core22/3177/usr/bin/sudo"}))
	sudo := finding.Inside{Package: "sudo", Version: "1.9.9-1ubuntu2.5", Release: "ubuntu 22.04"}
	m := vulnmatch.View{Use: dataset.Use{NotDone: "no dataset covers this host"}, SnapFiles: []vulnmatch.SnapFile{
		{File: "/snap/core22/3177/usr/bin/sudo", Inside: sudo},
		{File: "/snap/core22/3177/usr/bin/passwd", Inside: finding.Inside{NotKnown: "the file list of ubuntu 22.04 is not held"}},
	}}

	once, _ := Associate(a, m)
	rests := once.Results[0].Conditions[0].RestsOn
	if rests[0].Inside == nil || *rests[0].Inside != sudo || rests[1].Inside == nil || rests[1].Inside.NotKnown != "the file list of ubuntu 22.04 is not held" {
		t.Errorf("the rests state %+v and %+v", rests[0].Inside, rests[1].Inside)
	}
	if rests[2].Inside != saved.Inside || rests[3].Inside != nil {
		t.Errorf("a rest the match names nothing of states %+v, and a package of dpkg %+v", rests[2].Inside, rests[3].Inside)
	}
	if given := a.Results[0].Conditions[0].RestsOn; given[0].Inside != nil || given[1].Inside != nil {
		t.Error("the view given was changed")
	}

	m.SnapFiles = []vulnmatch.SnapFile{{File: "/snap/core22/3177/usr/bin/passwd", Inside: finding.Inside{Package: "passwd", Version: "1:4.8.1", Release: "ubuntu 22.04"}}}
	later, _ := Associate(once, m)
	rests = later.Results[0].Conditions[0].RestsOn
	if rests[1].Inside == nil || rests[1].Inside.Package != "passwd" || rests[0].Inside == nil || *rests[0].Inside != sudo {
		t.Errorf("associated with a later match, the rests state %+v and %+v", rests[0].Inside, rests[1].Inside)
	}
	if once.Results[0].Conditions[0].RestsOn[1].Inside.Package != "" {
		t.Error("the view associated before was changed")
	}
}

// snapMatch is a match of a host whose own match found sudo and whose
// snaps' packages of two releases were matched: sudo of 22.04 in both
// revisions of core22 at one version and in the enabled one alone at
// another, passwd in the enabled one, and sudo of 20.04 in core20. It names
// the files of sudo and sudoedit in the enabled core22, one in the disabled
// one, one in core20, and one whose package is not known.
func snapMatch() vulnmatch.View {
	old, core := vulnmatch.Carrier{Snap: "core22", Revision: "3129", Disabled: true}, vulnmatch.Carrier{Snap: "core22", Revision: "3177"}
	unit := func(name, version, id string, by ...vulnmatch.Carrier) vulnmatch.PackageMatches {
		return vulnmatch.PackageMatches{Package: name, Installed: version, Binaries: []string{name}, CarriedBy: by, Vulnerabilities: []vulnmatch.Vulnerability{in(id, nil, nil), in(id+"b", nil, nil)}}
	}
	file := func(path, snap, revision, pkg, version, release string) vulnmatch.SnapFile {
		return vulnmatch.SnapFile{File: path, Inside: finding.Inside{Package: pkg, Version: version, Release: release}, Snap: snap, Revision: revision}
	}
	return vulnmatch.View{
		Order:    softwarelist.ManagerDpkg,
		Packages: []vulnmatch.PackageMatches{unit("sudo", "1.9.9", "CVE-HOST")},
		Carried: []vulnmatch.CarriedMatch{
			{Release: "ubuntu 20.04", View: vulnmatch.View{Order: softwarelist.ManagerDpkg, Packages: []vulnmatch.PackageMatches{unit("sudo", "1.8.31", "CVE-FOCAL", vulnmatch.Carrier{Snap: "core20", Revision: "2599"})}}},
			{Release: "ubuntu 22.04", View: vulnmatch.View{Order: softwarelist.ManagerDpkg, Packages: []vulnmatch.PackageMatches{
				unit("sudo", "1.9.8", "CVE-OLD", old),
				unit("sudo", "1.9.9", "CVE-SUDO", core),
				unit("passwd", "4.8.1", "CVE-PASSWD", old, core),
			}}},
		},
		SnapFiles: []vulnmatch.SnapFile{
			file("/snap/core22/3177/usr/bin/sudo", "core22", "3177", "sudo", "1.9.9", "ubuntu 22.04"),
			file("/snap/core22/3177/usr/bin/sudoedit", "core22", "3177", "sudo", "1.9.9", "ubuntu 22.04"),
			file("/snap/core22/3129/usr/bin/sudo", "core22", "3129", "sudo", "1.9.8", "ubuntu 22.04"),
			file("/snap/core20/2599/usr/bin/sudo", "core20", "2599", "sudo", "1.8.31", "ubuntu 20.04"),
			{File: "/snap/core22/3177/usr/bin/su", Inside: finding.Inside{NotKnown: "the snap lists none"}},
		},
	}
}

// inSnap is a rest on file, a file inside the snap name.
func inSnap(name, file string) finding.RestsOn {
	return finding.RestsOn{Kind: finding.RestPackage, Name: name, Manager: softwarelist.ManagerSnap, File: file}
}

// carriedConditions is the keys of the conditions the vulnerability id of
// m's packages inside snaps lists.
func carriedConditions(m vulnmatch.View, id string) []string {
	var keys []string
	for _, c := range m.Carried {
		for _, pkg := range c.Packages {
			for _, found := range pkg.Vulnerabilities {
				if found.ID == id {
					for _, listed := range found.Conditions {
						keys = append(keys, listed.Key+" "+listed.Tied())
					}
				}
			}
		}
	}
	return keys
}

// A condition that rests on files inside a snap lists every vulnerability
// of the package that installs them, of the match of its release and in the
// revision that holds them, tied by that package once however many of its
// files the condition names, and each lists the condition. It lists none of
// the host's own package of that name and version, of the package in
// another revision or another release, of another package of the snap, or
// for a file whose package is not known. It does so where the host's own
// match was not made, and a later match replaces what it listed.
func TestSnapRestListsItsPackagesVulnerabilities(t *testing.T) {
	a := audited(
		resting("permissions.suid", finding.ResultPass, inSnap("core22", "/snap/core22/3177/usr/bin/sudo"), inSnap("core22", "/snap/core22/3177/usr/bin/sudoedit"), inSnap("core22", "/snap/core22/3177/usr/bin/su")),
		resting("permissions.old", finding.ResultPass, inSnap("core22", "/snap/core22/3129/usr/bin/sudo"), inSnap("core20", "/snap/core20/2599/usr/bin/sudo")),
		resting("permissions.not_known", finding.ResultPass, inSnap("core22", "/snap/core22/3177/usr/bin/su")),
		resting("permissions.host", finding.ResultPass, finding.RestsOn{Kind: finding.RestPackage, Name: "sudo", Manager: softwarelist.ManagerDpkg, File: "/usr/bin/sudo"}))
	m := snapMatch()

	once, matched := Associate(a, m)
	units := func(v audit.View, at int) []string {
		var got []string
		for _, listed := range v.Results[0].Conditions[at].Vulnerabilities {
			got = append(got, listed.ID+" in "+listed.Unit()+"; "+listed.Ties[0].String())
		}
		return got
	}
	if got, want := units(once, 0), []string{"CVE-SUDO in sudo 1.9.9, of ubuntu 22.04; in core22 3177; package sudo", "CVE-SUDOb in sudo 1.9.9, of ubuntu 22.04; in core22 3177; package sudo"}; !slices.Equal(got, want) {
		t.Errorf("the condition lists\n%q\nwant\n%q", got, want)
	}
	if listed := once.Results[0].Conditions[0].Vulnerabilities; len(listed) == 2 && len(listed[0].Ties) != 1 {
		t.Errorf("a package two files name is tied %d times", len(listed[0].Ties))
	}
	if got, want := units(once, 1), []string{
		"CVE-FOCAL in sudo 1.8.31, of ubuntu 20.04; in core20 2599; package sudo", "CVE-FOCALb in sudo 1.8.31, of ubuntu 20.04; in core20 2599; package sudo",
		"CVE-OLD in sudo 1.9.8, of ubuntu 22.04; in core22 3129 (disabled); package sudo", "CVE-OLDb in sudo 1.9.8, of ubuntu 22.04; in core22 3129 (disabled); package sudo",
	}; !slices.Equal(got, want) {
		t.Errorf("the condition of the other revisions lists\n%q\nwant\n%q", got, want)
	}
	if got := units(once, 2); got != nil {
		t.Errorf("a file whose package is not known lists %q", got)
	}
	if got, want := units(once, 3), []string{"CVE-HOST in sudo 1.9.9; package sudo", "CVE-HOSTb in sudo 1.9.9; package sudo"}; !slices.Equal(got, want) {
		t.Errorf("the host's own package lists %q, want %q", got, want)
	}
	if got := carriedConditions(matched, "CVE-SUDO"); !slices.Equal(got, []string{"permissions.suid package sudo"}) {
		t.Errorf("the vulnerability lists %q", got)
	}
	if got := carriedConditions(matched, "CVE-PASSWD"); got != nil {
		t.Errorf("a vulnerability of another package of the snap lists %q", got)
	}
	if carriedConditions(m, "CVE-SUDO") != nil || a.Results[0].Conditions[0].Vulnerabilities != nil {
		t.Error("the views given were changed")
	}

	twice, again := Associate(once, matched)
	if got := carriedConditions(again, "CVE-SUDO"); len(got) != 1 || len(units(twice, 0)) != 2 {
		t.Errorf("associated twice, the vulnerability lists %q and the condition %q", got, units(twice, 0))
	}

	m.NotDone, m.Packages = "no dataset covers this host", nil
	alone, _ := Associate(once, m)
	if len(units(alone, 0)) != 2 || len(units(alone, 1)) != 4 || units(alone, 3) != nil {
		t.Errorf("with the host's own match not made, the conditions list %q, %q, and %q", units(alone, 0), units(alone, 1), units(alone, 3))
	}
	m.Carried = nil
	if none, _ := Associate(alone, m); units(none, 0) != nil || units(none, 1) != nil {
		t.Errorf("with no match of the snaps' packages, the conditions list %q and %q", units(none, 0), units(none, 1))
	}
}
