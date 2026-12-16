// internal/dataset/osv/snaps_test.go

package osv

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// snapHost is a Linux host of platform at version whose snaps list packages
// of releases, each a distribution and a release, "ubuntu 22.04".
func snapHost(platform, version string, releases ...string) *osfingerprint.OSInfo {
	host := &osfingerprint.OSInfo{OS: osfingerprint.OSLinux, Platform: platform, PlatformVersion: version, Snaps: &osfingerprint.SnapReleases{}}
	for _, r := range releases {
		distribution, release, _ := strings.Cut(r, " ")
		host.Snaps.Listed = append(host.Snaps.Listed, softwarelist.Release{Distribution: distribution, Release: release})
	}
	return host
}

// snapsDump is a dump with records of Ubuntu 20.04, 22.04, and 24.04, and
// Ubuntu Pro's of 22.04.
func snapsDump(t *testing.T) []byte {
	t.Helper()
	return zipped(t,
		osvRecord("UBUNTU-CVE-2026-2001", "CVE-2026-2001", "zlib", "Ubuntu:20.04:LTS", "1.2.11-2", "No subscription required"),
		osvRecord("UBUNTU-CVE-2026-2002", "CVE-2026-2002", "openssl", "Ubuntu:22.04:LTS", "3.0.2-2", "No subscription required"),
		osvRecord("UBUNTU-CVE-2026-2003", "CVE-2026-2003", "swish-e", "Ubuntu:Pro:22.04:LTS", "2.4.7-7~esm1", "Available with Ubuntu Pro: https://ubuntu.com/pro"),
		osvRecord("UBUNTU-CVE-2026-2004", "CVE-2026-2004", "curl", "Ubuntu:24.04:LTS", "8.5.0-3", "No subscription required"))
}

// keepSnaps keeps from dumped for host's snaps and returns what was kept.
func keepSnaps(t *testing.T, dumped []byte, host *osfingerprint.OSInfo) ([]byte, error) {
	t.Helper()
	var out bytes.Buffer
	err := Snaps{}.Keep(datasettest.Fetched(dumped, Snaps{}.Origin(host).Places()[0]), host, &out)
	return out.Bytes(), err
}

// ownKept is what Ubuntu's own dataset keeps from dumped for a host of
// version.
func ownKept(t *testing.T, dumped []byte, version string) []byte {
	t.Helper()
	kept, err := keep(t, dump(t, "osv-ubuntu"), dumped, &osfingerprint.OSInfo{OS: osfingerprint.OSLinux, Platform: "ubuntu", PlatformVersion: version})
	if err != nil {
		t.Fatal(err)
	}
	return kept
}

// The records are for a Linux host whose snaps list packages of an Ubuntu
// release its own dataset does not hold: any Ubuntu release on a host of
// another distribution, and any but its own on an Ubuntu host. A release of
// another distribution, one not named as Ubuntu numbers its releases, and
// snaps that could not be read give none, as does a host that is not Linux.
func TestSnapsApplyTo(t *testing.T) {
	unread := snapHost("ubuntu", "24.04")
	unread.Snaps.NotRead = "the snaps could not be read"
	windows := snapHost("ubuntu", "24.04", "ubuntu 22.04")
	windows.OS = osfingerprint.OSWindows
	for name, tt := range map[string]struct {
		host *osfingerprint.OSInfo
		want []string
	}{
		"another release on Ubuntu":      {snapHost("ubuntu", "24.04", "ubuntu 22.04", "ubuntu 24.04", "ubuntu 20.04", "ubuntu 22.04"), []string{"20.04", "22.04"}},
		"its own release alone":          {snapHost("ubuntu", "24.04", "ubuntu 24.04"), nil},
		"an Ubuntu release on Fedora":    {snapHost("fedora", "44", "ubuntu 24.04"), []string{"24.04"}},
		"a release numbered as Fedora's": {snapHost("fedora", "24.04", "ubuntu 24.04"), []string{"24.04"}},
		"another distribution's":         {snapHost("ubuntu", "24.04", "debian 12", "fedora 22.04"), nil},
		"no Ubuntu number":               {snapHost("ubuntu", "24.04", "ubuntu core22", "ubuntu 22.04.1", "ubuntu "), nil},
		"snaps not read":                 {unread, nil},
		"no snaps stated":                {&osfingerprint.OSInfo{OS: osfingerprint.OSLinux, Platform: "ubuntu", PlatformVersion: "24.04"}, nil},
		"not Linux":                      {windows, nil},
		"no host":                        {nil, nil},
	} {
		if got := snapVersions(tt.host); !slices.Equal(got, tt.want) {
			t.Errorf("%s: releases %q, want %q", name, got, tt.want)
		}
		if got := (Snaps{}).AppliesTo(tt.host); got != (tt.want != nil) {
			t.Errorf("%s: applies %t", name, got)
		}
	}
}

// One reading of Ubuntu's dump keeps each release a host's snaps list
// packages of as Ubuntu's own dataset keeps it for a host of that release,
// byte for byte, after a member that lists them; the host's own release, and
// a release of another distribution, are not kept, and a release the dump
// holds no record of is listed as without any and does not cost the others
// theirs. The data is checked as the releases it holds, dated by the newest,
// with each release's note under its name.
func TestSnapsKeep(t *testing.T) {
	dumped := snapsDump(t)
	host := snapHost("ubuntu", "24.04", "ubuntu 22.04", "ubuntu 18.04", "ubuntu 24.04", "debian 12", "ubuntu 20.04")
	kept, err := keepSnaps(t, dumped, host)
	if err != nil {
		t.Fatal(err)
	}
	lead := keptData(t, `{"format":1,"releases":["20.04","22.04"],"without":["18.04"]}`)
	want := slices.Concat(lead, ownKept(t, dumped, "20.04"), ownKept(t, dumped, "22.04"))
	if !bytes.Equal(kept, want) {
		t.Fatalf("kept %d bytes, want the %d of the list and of what osv-ubuntu keeps of 20.04 and 22.04", len(kept), len(want))
	}

	facts, err := Snaps{}.Check(bytes.NewReader(kept), host)
	if err != nil {
		t.Fatal(err)
	}
	own, err := dump(t, "osv-ubuntu").Check(bytes.NewReader(ownKept(t, dumped, "22.04")), snapHost("ubuntu", "22.04"))
	if err != nil {
		t.Fatal(err)
	}
	if facts.Version != "Ubuntu:20.04, Ubuntu:22.04" || !facts.Date.Equal(own.Date) || !facts.NewestPublished.Equal(own.NewestPublished) {
		t.Errorf("checked as %+v, want both releases, dated as 22.04's, %+v", facts, own)
	}
	for _, part := range []string{"Ubuntu's records hold none of Ubuntu 18.04", "Ubuntu:22.04: " + own.Note} {
		if !strings.Contains(facts.Note, part) {
			t.Errorf("the note is %q, want %q in it", facts.Note, part)
		}
	}
	if strings.Contains(facts.Note, "data refresh") {
		t.Errorf("the note is %q, where every release the snaps name was asked of the dump", facts.Note)
	}
}

// Records kept for other snaps than the host's now has are not refused: a
// release the data holds that no snap lists any more is read with the rest,
// and one a snap lists that the data was never asked for is noted with how
// to fetch it. A host the records are not for is refused.
func TestSnapsCheckAfterTheSnapsChange(t *testing.T) {
	kept, err := keepSnaps(t, snapsDump(t), snapHost("ubuntu", "26.04", "ubuntu 20.04", "ubuntu 22.04"))
	if err != nil {
		t.Fatal(err)
	}
	facts, err := Snaps{}.Check(bytes.NewReader(kept), snapHost("ubuntu", "26.04", "ubuntu 22.04", "ubuntu 24.04"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "the records of Ubuntu 24.04, which a snap of this host lists packages of, are not held; fetch them with owatch data refresh"; !strings.Contains(facts.Note, want) {
		t.Errorf("the note is %q, want %q in it", facts.Note, want)
	}
	if facts.Version != "Ubuntu:20.04, Ubuntu:22.04" {
		t.Errorf("checked as %q", facts.Version)
	}
	if _, err := (Snaps{}).Check(bytes.NewReader(kept), snapHost("ubuntu", "22.04", "ubuntu 22.04")); err == nil || !strings.Contains(err.Error(), "osv-ubuntu-snaps is for") {
		t.Errorf("a host with no snap of another release gave %v", err)
	}
}

// Keep refuses a host the records are not for, a dump with no record of any
// release the snaps list, naming those it holds, and a dump that cannot be
// read.
func TestSnapsKeepRefuses(t *testing.T) {
	for name, tt := range map[string]struct {
		dumped []byte
		host   *osfingerprint.OSInfo
		want   string
	}{
		"not for the host":    {snapsDump(t), snapHost("ubuntu", "24.04", "ubuntu 24.04"), "osv-ubuntu-snaps is for"},
		"no record of any":    {snapsDump(t), snapHost("ubuntu", "24.04", "ubuntu 16.04", "ubuntu 18.04"), "the dump holds no record of Ubuntu 16.04, 18.04; it holds Ubuntu:20.04:LTS, Ubuntu:22.04:LTS, Ubuntu:24.04:LTS, Ubuntu:Pro:22.04:LTS"},
		"not a zip":           {[]byte("not a zip"), snapHost("ubuntu", "24.04", "ubuntu 22.04"), "zip"},
		"a record of no form": {zipped(t, entry("UBUNTU-CVE-2026-2002.json", []byte(`{"id":`))), snapHost("ubuntu", "24.04", "ubuntu 22.04"), "the dump holds an entry that is not an OSV record"},
		"a release's bad one": {zipped(t, entry("UBUNTU-CVE-2026-2002.json", rec("UBUNTU-CVE-2026-2002", func(r map[string]any) {
			r["affected"].([]map[string]any)[0]["package"] = map[string]string{"name": "openssl", "ecosystem": "Ubuntu:22.04:LTS"}
			r["modified"] = "yesterday"
		}))), snapHost("ubuntu", "24.04", "ubuntu 20.04", "ubuntu 22.04"), "UBUNTU-CVE-2026-2002"},
	} {
		kept, err := keepSnaps(t, tt.dumped, tt.host)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: gave %v, want %q", name, err, tt.want)
		}
		if len(kept) != 0 {
			t.Errorf("%s: %d bytes were written of a dump that was refused", name, len(kept))
		}
	}
}

// Check refuses kept data Keep does not write: a list of another form, with
// no release, with a release named twice, out of order, both ways, or not
// as Ubuntu numbers its releases, or with text after it; a release's records
// that do not follow, follow out of order, are damaged, or are not that
// release's in the form Ubuntu's own are kept in; and anything after the
// last release's.
func TestSnapsCheckRefuses(t *testing.T) {
	dumped := snapsDump(t)
	focal, jammy := ownKept(t, dumped, "20.04"), ownKept(t, dumped, "22.04")
	both := `{"format":1,"releases":["20.04","22.04"]}`
	damaged := slices.Clone(jammy)
	damaged[len(damaged)-5] ^= 0xff
	host := snapHost("ubuntu", "24.04", "ubuntu 20.04", "ubuntu 22.04")

	for name, tt := range map[string]struct {
		parts [][]byte
		want  string
	}{
		"sound":                        {[][]byte{keptData(t, both), focal, jammy}, ""},
		"no list":                      {[][]byte{focal, jammy}, `not kept OSV records: json: unknown field "release"`},
		"not gzip":                     {[][]byte{[]byte("plain text")}, "not kept OSV records"},
		"another form":                 {[][]byte{keptData(t, `{"format":2,"releases":["20.04","22.04"]}`), focal, jammy}, "listed in form 2, where this version of owatch reads 1"},
		"no release":                   {[][]byte{keptData(t, `{"format":1,"without":["18.04"]}`)}, "no release is listed as kept"},
		"a release twice":              {[][]byte{keptData(t, `{"format":1,"releases":["20.04","20.04"]}`), focal, focal}, "not listed once each, in order"},
		"out of order":                 {[][]byte{keptData(t, `{"format":1,"releases":["22.04","20.04"]}`), jammy, focal}, "not listed once each, in order"},
		"without out of order":         {[][]byte{keptData(t, `{"format":1,"releases":["20.04"],"without":["18.04","16.04"]}`), focal}, "not listed once each, in order"},
		"kept and without":             {[][]byte{keptData(t, `{"format":1,"releases":["20.04"],"without":["20.04"]}`), focal}, "the release 20.04 is listed both as kept and as without a record"},
		"no release of Ubuntu's":       {[][]byte{keptData(t, `{"format":1,"releases":["20.04","jammy"]}`), focal, jammy}, "jammy is listed, which is no release of Ubuntu's"},
		"text after the list":          {[][]byte{keptData(t, both, `{"format":1}`), focal, jammy}, "text follows the list of the releases kept"},
		"a list past its limit":        {[][]byte{keptData(t, both, strings.Repeat(" ", snapsLeadLimit)), focal, jammy}, "the list of the releases kept expands past"},
		"a release does not follow":    {[][]byte{keptData(t, both), focal}, "the records of Ubuntu:22.04, which the data lists, do not follow"},
		"none follows":                 {[][]byte{keptData(t, both)}, "the records of Ubuntu:20.04, which the data lists, do not follow"},
		"releases in another order":    {[][]byte{keptData(t, both), jammy, focal}, "the records of Ubuntu:22.04 follow where the data lists those of Ubuntu:20.04"},
		"a release not listed follows": {[][]byte{keptData(t, both), focal, jammy, focal}, "data follows the kept OSV data"},
		"bytes after the last":         {[][]byte{keptData(t, both), focal, jammy, []byte("x")}, "data follows the kept OSV data"},
		"a release damaged":            {[][]byte{keptData(t, both), focal, damaged}, "Ubuntu:22.04: gzip: invalid checksum"},
		"a release cut short":          {[][]byte{keptData(t, both), focal, jammy[:len(jammy)-4]}, "Ubuntu:22.04: unexpected EOF"},
		"what follows is not gzip":     {[][]byte{keptData(t, both), []byte("plain text")}, "what follows the list of the releases kept is not the kept OSV data"},
		"a release of another form":    {[][]byte{keptData(t, both), focal, keptData(t, `{"format":5,"release":"Ubuntu:22.04"}`)}, "Ubuntu:22.04: kept OSV records of format 5"},
		"a release without a trailer":  {[][]byte{keptData(t, both), focal, keptData(t, `{"format":6,"release":"Ubuntu:22.04"}`)}, "Ubuntu:22.04: the records end before their trailer"},
	} {
		_, err := Snaps{}.Check(bytes.NewReader(slices.Concat(tt.parts...)), host)
		switch {
		case tt.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
			t.Errorf("%s: gave %v, want %q", name, err, tt.want)
		}
	}
}

// The records are kept from the file Ubuntu's own are, under its license,
// within the limit on a fetch of it, and may hold several releases.
func TestSnapsOrigin(t *testing.T) {
	host := snapHost("ubuntu", "24.04", "ubuntu 22.04")
	own := dump(t, "osv-ubuntu")
	if got, want := (Snaps{}).Origin(host), own.Origin(host); got.URL != want.URL || got.License != want.License || got.Attribution != want.Attribution || got.Index != nil || got.Pages != nil {
		t.Errorf("fetched from %+v, want what osv-ubuntu is, %+v", got, want)
	}
	if (Snaps{}).FetchMaxBytes() != own.FetchMaxBytes() || (Snaps{}).MaxBytes() <= own.MaxBytes() {
		t.Errorf("may fetch %d and hold %d, where osv-ubuntu may %d and %d", Snaps{}.FetchMaxBytes(), Snaps{}.MaxBytes(), own.FetchMaxBytes(), own.MaxBytes())
	}
}

// The packages inside a snap are judged by the dataset that holds their
// release: the one an Ubuntu host runs by its own, and any other Ubuntu
// release, on a host of any distribution, by the records kept for its snaps.
// Those records are given release by release, each of the binaries wanted
// of that release alone, with the releases the data holds.
func TestCarriedRecords(t *testing.T) {
	own := dump(t, "osv-ubuntu")
	ubuntu := func(release string) softwarelist.Release {
		return softwarelist.Release{Distribution: "ubuntu", Release: release}
	}
	for name, tt := range map[string]struct {
		host           *osfingerprint.OSInfo
		of             softwarelist.Release
		byOwn, bySnaps bool
	}{
		"an Ubuntu host's own release": {snapHost("ubuntu", "24.04"), ubuntu("24.04"), true, false},
		"another release on Ubuntu":    {snapHost("ubuntu", "24.04"), ubuntu("22.04"), false, true},
		"an Ubuntu release on Fedora":  {snapHost("fedora", "44"), ubuntu("24.04"), false, true},
		"another distribution's":       {snapHost("ubuntu", "24.04"), softwarelist.Release{Distribution: "debian", Release: "12"}, false, false},
		"no Ubuntu number":             {snapHost("fedora", "44"), ubuntu("core22"), false, false},
		"a Debian host's own release":  {snapHost("debian", "12"), softwarelist.Release{Distribution: "debian", Release: "12"}, false, false},
	} {
		if got := own.Carries(tt.host, tt.of); got != tt.byOwn {
			t.Errorf("%s: osv-ubuntu judges it %t", name, got)
		}
		if got := (Snaps{}).Carries(tt.host, tt.of); got != tt.bySnaps {
			t.Errorf("%s: osv-ubuntu-snaps judges it %t", name, got)
		}
		if dump(t, "osv-ubuntu-kernel").Carries(tt.host, tt.of) || dump(t, "osv-debian").Carries(tt.host, tt.of) {
			t.Errorf("%s: a dataset kept without each source's binaries judges it", name)
		}
	}

	host := snapHost("fedora", "44", "ubuntu 20.04", "ubuntu 22.04")
	kept, err := keepSnaps(t, snapsDump(t), host)
	if err != nil {
		t.Fatal(err)
	}
	var given []string
	wanted := map[softwarelist.Release][]string{ubuntu("20.04"): {"openssl", "zlib"}, ubuntu("22.04"): {"swish-e"}, ubuntu("24.04"): {"curl"}}
	facts, held, err := Snaps{}.CarriedRecords(bytes.NewReader(kept), host, wanted, func(of softwarelist.Release, r vulnrecord.Record) error {
		for _, a := range r.Affected {
			given = append(given, of.String()+" "+r.ID+" "+a.Package)
		}
		return nil
	})
	if err != nil || !slices.Equal(held, []softwarelist.Release{ubuntu("20.04"), ubuntu("22.04")}) || facts.Version != "Ubuntu:20.04, Ubuntu:22.04" {
		t.Fatalf("the data holds %v as %q, %v", held, facts.Version, err)
	}
	if want := []string{"ubuntu 20.04 UBUNTU-CVE-2026-2001 zlib", "ubuntu 22.04 UBUNTU-CVE-2026-2003 swish-e"}; !slices.Equal(given, want) {
		t.Errorf("given %q, want %q", given, want)
	}
}
