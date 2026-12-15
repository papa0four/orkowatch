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
