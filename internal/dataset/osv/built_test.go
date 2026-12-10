// internal/dataset/osv/built_test.go

package osv

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// The records below are written for the tests in OSV's form; none is a copy
// of Ubuntu's data.

// asRead is data read as a file is, not as a bytes.Reader, which gzip would
// read a byte at a time and so never read past its member.
func asRead(data []byte) io.Reader { return struct{ io.Reader }{bytes.NewReader(data)} }

// kernelEntry is one package a record names in eco: source, with fixed its
// fix, none when empty, the versions the record lists of it, and the kernel
// images of the flavours it lists as built from it.
func kernelEntry(source, eco, fixed string, versions []string, flavours ...string) map[string]any {
	events := []map[string]string{{"introduced": "0"}}
	if fixed != "" {
		events = append(events, map[string]string{"fixed": fixed})
	}
	var binaries []map[string]string
	for _, f := range flavours {
		binaries = append(binaries, map[string]string{"binary_name": "linux-image-7.0.0-45-" + f, "binary_version": "7.0.0-45.45"},
			map[string]string{"binary_name": "linux-modules-7.0.0-45-" + f, "binary_version": "7.0.0-45.45"})
	}
	specific := map[string]any{"binaries": binaries}
	if strings.Contains(eco, ":Pro:") {
		specific["availability"] = "Available with Ubuntu Pro: https://ubuntu.com/pro"
	}
	return map[string]any{
		"package":            map[string]string{"name": source, "ecosystem": eco},
		"ranges":             []map[string]any{{"type": "ECOSYSTEM", "events": events}},
		"versions":           versions,
		"ecosystem_specific": specific,
	}
}

// kernelRecord is a record named id of cve that names entries.
func kernelRecord(id, cve string, entries ...map[string]any) [2][]byte {
	data, err := json.Marshal(map[string]any{"id": id, "modified": "2026-12-01T10:00:00Z", "published": "2026-11-01T10:00:00Z",
		"upstream": []string{cve}, "affected": entries})
	if err != nil {
		panic(err)
	}
	return entry(id+".json", data)
}

// Versions of three kernel sources: Ubuntu 26.04's linux, its linux-aws,
// which shares a version with linux-azure, and Ubuntu 24.04's linux.
var (
	linux2604 = []string{"7.0.0-10.10", "7.0.0-43.43", "7.0.0-44.44"}
	aws2604   = []string{"7.0.0-1003.3", "7.0.0-1004.4"}
	azure2604 = []string{"7.0.0-1004.4", "7.0.0-1005.5"}
	linux2404 = []string{"6.8.0-137.137", "6.8.0-138.138"}
)

// kernelDump is a dump whose records name those sources, with a record
// fixed above 7.0.0-44.44, one fixed at it, one unfixed, one of Ubuntu Pro's,
// one of another package beside the kernel's, a Livepatch notice, and a
// withdrawn record that would name the kernel twice.
func kernelDump(t *testing.T) []byte {
	t.Helper()
	withdrawn := map[string]any{"id": "UBUNTU-CVE-2026-0099", "modified": "2026-12-01T10:00:00Z", "withdrawn": "2026-12-02T10:00:00Z",
		"affected": []map[string]any{kernelEntry("linux-other", "Ubuntu:26.04:LTS", "", linux2604, "generic")}}
	gone, err := json.Marshal(withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	return zipped(t,
		kernelRecord("UBUNTU-CVE-2026-0001", "CVE-2026-0001", kernelEntry("linux", "Ubuntu:26.04:LTS", "7.0.0-45.45", linux2604, "generic", "generic-64k"),
			kernelEntry("linux-aws", "Ubuntu:26.04:LTS", "7.0.0-1005.5", aws2604, "aws"),
			kernelEntry("linux", "Ubuntu:24.04:LTS", "6.8.0-139.139", linux2404, "generic")),
		kernelRecord("UBUNTU-CVE-2026-0002", "CVE-2026-0002", kernelEntry("linux", "Ubuntu:26.04:LTS", "7.0.0-44.44", linux2604[:2], "generic")),
		kernelRecord("UBUNTU-CVE-2026-0003", "CVE-2026-0003", kernelEntry("linux", "Ubuntu:26.04:LTS", "", linux2604),
			kernelEntry("bluez", "Ubuntu:26.04:LTS", "5.80-1", []string{"5.79-1"})),
		kernelRecord("UBUNTU-CVE-2026-0004", "CVE-2026-0004", kernelEntry("linux", "Ubuntu:Pro:26.04:LTS", "7.0.0-46.46", linux2604, "generic")),
		kernelRecord("UBUNTU-CVE-2026-0005", "CVE-2026-0005", kernelEntry("linux-azure", "Ubuntu:26.04:LTS", "7.0.0-1006.6", azure2604, "azure")),
		kernelRecord("UBUNTU-CVE-2026-0006", "CVE-2026-0006", kernelEntry("bluez", "Ubuntu:26.04:LTS", "5.80-1", []string{"5.79-1"})),
		kernelRecord("UBUNTU-CVE-2026-0007", "CVE-2026-0007", kernelEntry("linux-fips", "Ubuntu:Pro:FIPS:22.04:LTS", "5.15.0-200.210+fips1", []string{"5.15.0-199.209+fips1"}, "fips")),
		entry("UBUNTU-CVE-2026-0099.json", gone),
	)
}

// contained is a Debian container whose host's kernel states signature.
func contained(signature string) *osfingerprint.OSInfo {
	return &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12.15", KernelVersion: "7.0.0-44-generic",
		Container: &osfingerprint.Container{Runtime: osfingerprint.ContainerDocker}, KernelBuild: osfingerprint.KernelBuildOf(signature)}
}

// The dataset is for a Linux host whose kernel states that Ubuntu built it,
// whatever its own distribution, and for no other; it judges that kernel
// alone, as one unit at the version of its package, fetched as Ubuntu's own
// dump is; and its release is named as the kernel names its build.
func TestTheBuiltKernelsDataset(t *testing.T) {
	d := dump(t, "osv-ubuntu-kernel")
	host := contained("Ubuntu 7.0.0-44.44-generic 7.0.14")
	alpine := contained("Ubuntu 7.0.0-44.44-generic 7.0.14")
	alpine.Platform = "alpine"
	named, err := osfingerprint.ParseTarget(host.Target())
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		host *osfingerprint.OSInfo
		want bool
	}{
		"a Debian container":          {host, true},
		"an Alpine container":         {alpine, true},
		"the container by its target": {named, true},
		"a kernel that states none":   {&osfingerprint.OSInfo{OS: "linux", Platform: "debian", Container: host.Container}, false},
		"an Ubuntu host":              {&osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "26.04", KernelVersion: "7.0.0-44-generic"}, false},
		"another builder's kernel":    {&osfingerprint.OSInfo{OS: "linux", Platform: "debian", KernelBuild: &osfingerprint.KernelBuild{Distribution: "Debian", Version: "6.1.76-1", Flavour: "amd64"}}, false},
		"not Linux":                   {&osfingerprint.OSInfo{OS: "windows", KernelBuild: host.KernelBuild}, false},
		"no host":                     {nil, false},
	} {
		if got := d.AppliesTo(tt.host); got != tt.want {
			t.Errorf("%s: applies %v, want %v", name, got, tt.want)
		}
		units, unjudged := d.Systems(tt.host)
		if (len(units) == 1) != tt.want || unjudged != nil {
			t.Errorf("%s: names the units %+v, %+v", name, units, unjudged)
		}
		if _, err := d.Release(tt.host); (err == nil) != tt.want || (!tt.want && !strings.Contains(err.Error(), "osv-ubuntu-kernel is for containers whose host's kernel Ubuntu built")) {
			t.Errorf("%s: release gave %v", name, err)
		}
	}
	want := []softwarelist.SoftwareEntry{{Name: "Ubuntu kernel", Version: "7.0.0-44.44", Manager: softwarelist.ManagerDpkg, Kernel: "7.0.0-44-generic"}}
	if got, _ := d.Systems(host); !slices.EqualFunc(got, want, softwarelist.SoftwareEntry.Equal) {
		t.Errorf("the unit is %+v, want %+v", got, want)
	}
	if release, err := d.Release(host); err != nil || release != "Ubuntu kernel, flavour generic" {
		t.Errorf("the release is %q, %v", release, err)
	}
	own := dump(t, "osv-ubuntu")
	if d.Origin(host).URL != own.Origin(nil).URL || d.Origin(host).License != own.Origin(nil).License || d.FetchMaxBytes() != own.FetchMaxBytes() ||
		d.Manager() != softwarelist.ManagerDpkg || d.Gives() != "matching of the running kernel" || !d.KernelAlone() || own.KernelAlone() || !dump(t, "osv-linux").KernelAlone() {
		t.Errorf("the dataset states %q, %q, %q", d.Origin(host).URL, d.Manager(), d.Gives())
	}
	if units, _ := own.Systems(host); units != nil || own.AppliesTo(host) {
		t.Errorf("Ubuntu's own dataset applies to the container, naming %+v", units)
	}
}

// What is kept is the records of the one source package, in the one release
// and its Ubuntu Pro stream, that the kernel's version and flavour name, with
// what they are of: no other source's, no other release's, no other
// package's, no Livepatch notice, and no withdrawn record. They are given to
// matching as the kernel's unit, and the note names the release and source.
func TestKeepsTheBuiltKernelsRecords(t *testing.T) {
	d := dump(t, "osv-ubuntu-kernel")
	host := contained("Ubuntu 7.0.0-44.44-generic 7.0.14")
	kept, err := keep(t, d, kernelDump(t), host)
	if err != nil {
		t.Fatal(err)
	}
	if got := keptIDs(t, kept); !slices.Equal(got, []string{"UBUNTU-CVE-2026-0001", "UBUNTU-CVE-2026-0002", "UBUNTU-CVE-2026-0003", "UBUNTU-CVE-2026-0004"}) {
		t.Errorf("kept %q", got)
	}
	type given struct {
		id, pkg, eco string
		terms        vulnrecord.Terms
		bounds       []vulnrecord.Bound
	}
	var got []given
	facts, err := d.Records(asRead(kept), host, func(r vulnrecord.Record) error {
		for _, a := range r.Affected {
			got = append(got, given{r.ID, a.Package, a.Ecosystem, a.Terms, a.Ranges[0]})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	rng := func(fixed string) []vulnrecord.Bound {
		bounds := []vulnrecord.Bound{{Kind: vulnrecord.From, Version: "0"}}
		if fixed != "" {
			bounds = append(bounds, vulnrecord.Bound{Kind: vulnrecord.Before, Version: fixed})
		}
		return bounds
	}
	want := []given{
		{"UBUNTU-CVE-2026-0001", "Ubuntu kernel", "Ubuntu:26.04:LTS", vulnrecord.Carried, rng("7.0.0-45.45")},
		{"UBUNTU-CVE-2026-0002", "Ubuntu kernel", "Ubuntu:26.04:LTS", vulnrecord.Carried, rng("7.0.0-44.44")},
		{"UBUNTU-CVE-2026-0003", "Ubuntu kernel", "Ubuntu:26.04:LTS", vulnrecord.Carried, rng("")},
		{"UBUNTU-CVE-2026-0004", "Ubuntu kernel", "Ubuntu:Pro:26.04:LTS", vulnrecord.Subscription, rng("7.0.0-46.46")},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the records are %+v, want %+v", got, want)
	}
	if facts.Version != "Ubuntu kernel, flavour generic" || !strings.HasPrefix(facts.Note, "Ubuntu 26.04, source package linux") {
		t.Errorf("the facts are %+v", facts)
	}
	if checked, err := d.Check(asRead(kept), host); err != nil || checked != facts {
		t.Errorf("Check gave %+v, %v", checked, err)
	}
}

// The kept records judge the kernel's unit at its package's version: a fix
// above it is one available, a fix at it clears it, a vulnerability with no
// fix is unfixed, and Ubuntu Pro's fix is one that needs a subscription.
func TestTheBuiltKernelIsMatched(t *testing.T) {
	d := dump(t, "osv-ubuntu-kernel")
	host := contained("Ubuntu 7.0.0-44.44-generic 7.0.14")
	kept, err := keep(t, d, kernelDump(t), host)
	if err != nil {
		t.Fatal(err)
	}
	judged, _ := d.Systems(host)
	m, err := vulnmatch.New(softwarelist.ManagerDpkg, d.Combining(), nil, judged, host.KernelVersion)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Records(asRead(kept), host, m.Add); err != nil {
		t.Fatal(err)
	}
	v := m.Result()
	found := map[string]string{}
	for _, p := range v.Packages {
		for _, vuln := range p.Vulnerabilities {
			found[vuln.ID] = p.Package + " " + p.Installed + " " + vuln.Status + " " + vuln.Fixed
		}
	}
	wantFound := map[string]string{
		"CVE-2026-0001": "Ubuntu kernel 7.0.0-44.44 " + vulnmatch.StatusFixAvailable + " 7.0.0-45.45",
		"CVE-2026-0003": "Ubuntu kernel 7.0.0-44.44 " + vulnmatch.StatusUnfixed + " ",
		"CVE-2026-0004": "Ubuntu kernel 7.0.0-44.44 " + vulnmatch.StatusFixSubscription + " 7.0.0-46.46",
	}
	if !reflect.DeepEqual(found, wantFound) {
		t.Errorf("matched %+v, want %+v", found, wantFound)
	}
	if len(v.Systems) != 1 || v.Systems[0] != (vulnmatch.System{Name: "Ubuntu kernel", Installed: "7.0.0-44.44", Kernel: "7.0.0-44-generic", Running: true}) {
		t.Errorf("the units are %+v", v.Systems)
	}
}

// A kernel of another flavour, of another source package, is kept as its
// own.
func TestKeepsAnotherFlavoursSource(t *testing.T) {
	d := dump(t, "osv-ubuntu-kernel")
	aws := contained("Ubuntu 7.0.0-1003.3-aws 7.0.14")
	kept, err := keep(t, d, kernelDump(t), aws)
	if err != nil || !slices.Equal(keptIDs(t, kept), []string{"UBUNTU-CVE-2026-0001"}) {
		t.Fatalf("for the aws kernel kept %q, %v", keptIDs(t, kept), err)
	}
	if facts, err := d.Check(asRead(kept), aws); err != nil || facts.Version != "Ubuntu kernel, flavour aws" || !strings.HasPrefix(facts.Note, "Ubuntu 26.04, source package linux-aws") {
		t.Errorf("the aws kernel's facts are %+v, %v", facts, err)
	}

	// The record that lists the kernel's version need not be the one that
	// lists its image, nor come after it: an unfixed record lists every
	// version and no image, and a fixed one the image and the versions
	// before its fix.
	apart := zipped(t,
		kernelRecord("UBUNTU-CVE-2026-0011", "CVE-2026-0011", kernelEntry("linux-oem", "Ubuntu:26.04:LTS", "", []string{"7.0.0-1001.1", "7.0.0-1002.2"})),
		kernelRecord("UBUNTU-CVE-2026-0012", "CVE-2026-0012", kernelEntry("linux-oem", "Ubuntu:26.04:LTS", "7.0.0-1002.2", []string{"7.0.0-1001.1"}, "oem")))
	oem := contained("Ubuntu 7.0.0-1002.2-oem 7.0.14")
	kept, err = keep(t, d, apart, oem)
	if err != nil || !slices.Equal(keptIDs(t, kept), []string{"UBUNTU-CVE-2026-0011", "UBUNTU-CVE-2026-0012"}) {
		t.Fatalf("with the version and the image in two records kept %q, %v", keptIDs(t, kept), err)
	}
	if _, err := d.Check(asRead(kept), oem); err != nil {
		t.Errorf("with the version and the image in two records: %v", err)
	}
}

// A kernel whose version and flavour the dump's records name in no release,
// or as more than one source, is refused, saying which; and one that states
// no build, or whose host is not a container's, is refused before the dump
// is read.
func TestKeepRefusesABuiltKernelItCannotName(t *testing.T) {
	d := dump(t, "osv-ubuntu-kernel")
	dumped := kernelDump(t)
	for name, tt := range map[string]struct {
		signature string
		says      string
	}{
		"a version newer than the dump":       {"Ubuntu 7.0.0-45.45-generic 7.0.15", "name no kernel package of version 7.0.0-45.45 and flavour generic in a release of Ubuntu"},
		"a flavour the source does not build": {"Ubuntu 7.0.0-44.44-aws 7.0.14", "name no kernel package of version 7.0.0-44.44 and flavour aws"},
		"a product's stream":                  {"Ubuntu 5.15.0-199.209+fips1-fips 5.15.99", "name no kernel package of version 5.15.0-199.209+fips1 and flavour fips"},
	} {
		if _, err := keep(t, d, dumped, contained(tt.signature)); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: kept, %v; want a refusal saying %q", name, err, tt.says)
		}
	}
	twice := zipped(t,
		kernelRecord("UBUNTU-CVE-2026-0001", "CVE-2026-0001", kernelEntry("linux-aws", "Ubuntu:26.04:LTS", "7.0.0-1005.5", aws2604, "aws"),
			kernelEntry("linux-aws", "Ubuntu:25.10", "7.0.0-1005.5", aws2604, "aws")))
	if _, err := keep(t, d, twice, contained("Ubuntu 7.0.0-1004.4-aws 7.0.14")); err == nil ||
		!strings.Contains(err.Error(), "as more than one kernel package, linux-aws of Ubuntu 25.10 and linux-aws of Ubuntu 26.04, and the kernel does not say which it is") {
		t.Errorf("a version of two releases kept: %v", err)
	}
	if _, err := keep(t, d, dumped, &osfingerprint.OSInfo{OS: "linux", Platform: "debian"}); err == nil || !strings.Contains(err.Error(), "osv-ubuntu-kernel is for containers whose host's kernel Ubuntu built") {
		t.Errorf("a host whose kernel states no build kept: %v", err)
	}
	if _, err := keep(t, d, []byte("not a zip"), contained("Ubuntu 7.0.0-44.44-generic 7.0.14")); err == nil {
		t.Error("a dump that is no zip was kept")
	}
}

// Kept records are refused for a kernel they are not of: another flavour, a
// version the source does not list, as a newer kernel's or one of another
// release, and records that do not say what they are of, name a release that
// is none, list no version, or hold another package; and a distribution's
// own records are refused when they say they are of one source package.
func TestBuiltKernelsRecordsRefuse(t *testing.T) {
	d := dump(t, "osv-ubuntu-kernel")
	host := contained("Ubuntu 7.0.0-44.44-generic 7.0.14")
	kept, err := keep(t, d, kernelDump(t), host)
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		signature string
		says      string
	}{
		"another flavour":          {"Ubuntu 7.0.0-44.44-aws 7.0.14", "the records are for Ubuntu kernel, flavour generic, not this host's release, Ubuntu kernel, flavour aws"},
		"a newer kernel":           {"Ubuntu 7.0.0-45.45-generic 7.0.15", "the records are of Ubuntu 26.04, source package linux, which lists no version 7.0.0-45.45: the kernel is of another release or source package, or newer than the records"},
		"another release's kernel": {"Ubuntu 6.8.0-138.138-generic 6.8.12", "which lists no version 6.8.0-138.138"},
	} {
		if _, err := d.Check(asRead(kept), contained(tt.signature)); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: checked, %v; want a refusal saying %q", name, err, tt.says)
		}
	}
	if _, err := d.Check(asRead(kept), contained("Ubuntu 7.0.0-43.43-generic 7.0.13")); err != nil {
		t.Errorf("an older kernel of the same source was refused: %v", err)
	}

	const head = `{"format":3,"release":"Ubuntu kernel, flavour generic"`
	const one = `{"id":"UBUNTU-CVE-2026-0001","cves":["CVE-2026-0001"],"modified":"2026-12-01T10:00:00Z","affected":[{"package":"linux","ecosystem":"Ubuntu:26.04:LTS","ranges":[[{"introduced":"0"}]]}]}`
	const tail = `{"records":1,"modified":"2026-12-01T10:00:00Z"}`
	of := func(part string) string { return head + `,"of":` + part + `}` }
	sound := of(`{"release":"26.04","source":"linux","versions":["7.0.0-43.43","7.0.0-44.44"]}`)
	if _, err := d.Check(asRead(keptData(t, sound, one, tail)), host); err != nil {
		t.Fatalf("what Keep keeps is refused: %v", err)
	}
	for name, tt := range map[string]struct {
		lines []string
		says  string
	}{
		"not saying what they are of": {[]string{head + `}`, one, tail}, "do not say which release and source package they are of"},
		"a release that is none":      {[]string{of(`{"release":"noble","source":"linux","versions":["7.0.0-44.44"]}`), one, tail}, "noble"},
		"no source":                   {[]string{of(`{"release":"26.04","source":"","versions":["7.0.0-44.44"]}`), one, tail}, "the source package is empty"},
		"no version":                  {[]string{of(`{"release":"26.04","source":"linux","versions":[]}`), one, tail}, "not listed once each, in order"},
		"versions out of order":       {[]string{of(`{"release":"26.04","source":"linux","versions":["7.0.0-44.44","7.0.0-43.43"]}`), one, tail}, "not listed once each, in order"},
		"another package":             {[]string{sound, strings.Replace(one, `"package":"linux"`, `"package":"bluez"`, 1), tail}, "bluez is kept where the records are of linux alone"},
		"another release's record":    {[]string{sound, strings.Replace(one, "Ubuntu:26.04:LTS", "Ubuntu:24.04:LTS", 1), tail}, "is in Ubuntu:24.04:LTS"},
		"a field not written":         {[]string{of(`{"release":"26.04","source":"linux","versions":["7.0.0-44.44"],"flavour":"generic"}`), one, tail}, "not kept OSV records"},
	} {
		if _, err := d.Check(asRead(keptData(t, tt.lines...)), host); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: checked, %v; want a refusal saying %q", name, err, tt.says)
		}
	}
	ubuntu := &osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "26.04"}
	own := `{"format":3,"release":"Ubuntu:26.04","of":{"release":"26.04","source":"linux","versions":["7.0.0-44.44"]}}`
	if _, err := dump(t, "osv-ubuntu").Check(asRead(keptData(t, own, one, tail)), ubuntu); err == nil || !strings.Contains(err.Error(), "say they are of one source package, which osv-ubuntu's are not") {
		t.Errorf("Ubuntu's own records of one source package were checked: %v", err)
	}
}
