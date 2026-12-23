// cmd/commands/matching/matchingtest/matchingtest.go

// Package matchingtest holds the records, hosts, and run's data the tests of
// matching and of the commands that match are made with, so both judge one
// set. It does not import matching, whose own tests import it. Nothing
// outside a test imports it.
package matchingtest

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/contents"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// Now is when the tests read their data.
var Now = time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)

// Debian is a Debian 12 host, which Source applies to.
var Debian = &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12"}

// Windows11 is a Windows 11 client host.
var Windows11 = &osfingerprint.OSInfo{OS: "windows", Platform: "Microsoft Windows 11 Pro", PlatformVersion: "10.0.26300.9711", Architecture: "amd64",
	AdditionalInfo: map[string]string{"InstallationType": "Client"}}

// Source is the test dataset as a source of records for Debian hosts: its
// data checked as the test dataset's, and one record of openssl given.
type Source struct{ datasettest.Dataset }

// AppliesTo is whether host is a Debian host.
func (Source) AppliesTo(host *osfingerprint.OSInfo) bool { return host.Platform == "debian" }

// Manager is dpkg, whose packages the test records name.
func (Source) Manager() string { return softwarelist.ManagerDpkg }

// Combining is how the test records combine, as a distribution's do.
func (Source) Combining() vulnrecord.Combining { return vulnrecord.FixClears }

// Release is the release the test records are of, the Version a match of
// them carries.
func (Source) Release(*osfingerprint.OSInfo) (string, error) { return "Debian:12", nil }

// Systems is none: the test records name packages alone.
func (Source) Systems(*osfingerprint.OSInfo) ([]softwarelist.SoftwareEntry, []vulnmatch.System) {
	return nil, nil
}

// Records checks data as the test dataset's and gives the one record.
func (r Source) Records(data io.Reader, host *osfingerprint.OSInfo, each func(vulnrecord.Record) error) (dataset.Facts, error) {
	facts, err := r.Check(data, host)
	if err != nil {
		return facts, err
	}
	facts.Version = "Debian:12"
	return facts, each(vulnrecord.Record{ID: "DSA-1", Vulnerabilities: []string{"CVE-2026-0001"}, Modified: "2026-11-20T00:00:00Z",
		Description: vulnrecord.Text{Text: "openssl - security update"},
		Affected:    []vulnrecord.Affected{{Package: "openssl", Ecosystem: "Debian:12", Ranges: [][]vulnrecord.Bound{{{Kind: vulnrecord.From, Version: vulnrecord.First}, {Kind: vulnrecord.Before, Version: "3.0.15-1"}}}}}})
}

// Noting is the test records, noting in Judged the system each read of them
// judges.
type Noting struct {
	Source
	Judged *[]*osfingerprint.OSInfo
}

// Records notes host and gives the test records.
func (n Noting) Records(data io.Reader, host *osfingerprint.OSInfo, each func(vulnrecord.Record) error) (dataset.Facts, error) {
	*n.Judged = append(*n.Judged, host)
	return n.Source.Records(data, host, each)
}

// Vendor is the test dataset as a source of records of the units of the
// manager Of, for every host: one record, of the vendor kite's product atlas
// below 1.5.
type Vendor struct {
	datasettest.Dataset
	Of string
}

// Manager is the manager whose units the records name.
func (r Vendor) Manager() string { return r.Of }

// Combining is how the records combine, as a vendor's do.
func (Vendor) Combining() vulnrecord.Combining { return vulnrecord.AnyRange }

// Release is the one release the records are of, on every host.
func (Vendor) Release(*osfingerprint.OSInfo) (string, error) { return "every release", nil }

// Systems is none: the records name a product alone.
func (Vendor) Systems(*osfingerprint.OSInfo) ([]softwarelist.SoftwareEntry, []vulnmatch.System) {
	return nil, nil
}

// Records checks data as the test dataset's and gives the one record.
func (r Vendor) Records(data io.Reader, host *osfingerprint.OSInfo, each func(vulnrecord.Record) error) (dataset.Facts, error) {
	facts, err := r.Check(data, host)
	if err != nil {
		return facts, err
	}
	return facts, each(vulnrecord.Record{ID: "CVE-2026-0101", Affected: []vulnrecord.Affected{{Package: "atlas", Vendor: "kite", Ecosystem: "every release",
		Ranges: [][]vulnrecord.Bound{{{Kind: vulnrecord.From, Version: vulnrecord.First}, {Kind: vulnrecord.Before, Version: "1.5"}}}}}})
}

// Snaps is the test dataset as a source of records for the packages inside
// snaps that are of an Ubuntu release, on any host: its data checked as the
// test dataset's, and one record of libssl3 and one of sudo given for each
// release wanted. A store reads it in part, so what is put for it is
// datasettest.PartContent.
type Snaps struct{ datasettest.Dataset }

// AppliesTo is whether host's snaps list packages of an Ubuntu release.
func (r Snaps) AppliesTo(host *osfingerprint.OSInfo) bool {
	return host.Snaps != nil && slices.ContainsFunc(host.Snaps.Listed, func(of softwarelist.Release) bool { return r.Carries(host, of) })
}

// Check is the test dataset's check of data kept as a store reads in part.
func (r Snaps) Check(data io.Reader, host *osfingerprint.OSInfo) (dataset.Facts, error) {
	whole, err := datasettest.Whole(data)
	if err != nil {
		return dataset.Facts{}, err
	}
	return r.Dataset.Check(whole, host)
}

// Manager is dpkg, whose packages the test records name.
func (Snaps) Manager() string { return softwarelist.ManagerDpkg }

// Combining is how the test records combine, as a distribution's do.
func (Snaps) Combining() vulnrecord.Combining { return vulnrecord.FixClears }

// Carries is whether of is an Ubuntu release.
func (Snaps) Carries(_ *osfingerprint.OSInfo, of softwarelist.Release) bool {
	return of.Distribution == "ubuntu"
}

// CarriedRecords checks the data ahead of its index as the test dataset's
// and gives the two records for each release wanted, in the releases' order,
// all of them held.
func (r Snaps) CarriedRecords(data io.ReaderAt, at int64, _ []byte, host *osfingerprint.OSInfo, wanted map[softwarelist.Release][]string,
	each func(softwarelist.Release, vulnrecord.Record) error) (dataset.Facts, []softwarelist.Release, error) {
	facts, err := r.Dataset.Check(datasettest.Part(data, at), host)
	if err != nil {
		return facts, nil, err
	}
	releases := slices.SortedFunc(maps.Keys(wanted), func(a, b softwarelist.Release) int { return strings.Compare(a.String(), b.String()) })
	for _, release := range releases {
		for _, r := range []struct{ id, names, pkg, fixed string }{
			{"USN-1", "CVE-2026-0002", "libssl3", "3.0.15-1"},
			{"USN-2", "CVE-2026-0003", "sudo", "1.9.9-1ubuntu2.6"},
		} {
			err := each(release, vulnrecord.Record{ID: r.id, Vulnerabilities: []string{r.names}, Modified: "2026-11-20T00:00:00Z",
				Affected: []vulnrecord.Affected{{Package: r.pkg, Ecosystem: release.String(), Ranges: [][]vulnrecord.Bound{{{Kind: vulnrecord.From, Version: vulnrecord.First}, {Kind: vulnrecord.Before, Version: r.fixed}}}}}})
			if err != nil {
				return facts, nil, err
			}
		}
	}
	return facts, releases, nil
}

// Held is the test records named "records" with a run's data that knows
// them, over a store in a temporary directory, read at Now.
func Held(t *testing.T) (Source, *held.Run, store.Store) {
	t.Helper()
	s := store.At(filepath.Join(t.TempDir(), "store"))
	records := Source{datasettest.Dataset{Name: "records", Applies: true}}
	return records, HeldIn(s, records), s
}

// HeldIn is a run's data that reads s, knowing known, at Now.
func HeldIn(s store.Store, known ...dataset.Dataset) *held.Run {
	return held.New(func(context.Context, []dataset.Dataset, *osfingerprint.OSInfo, time.Time) (store.Store, store.Adoption, error) {
		return s, store.Adoption{}, nil
	}, known, Now)
}

// Installed is a host with openssl at version installed.
func Installed(version string) []softwarelist.SoftwareEntry {
	return []softwarelist.SoftwareEntry{{Name: "libssl3", Version: version, Manager: "dpkg", Source: "openssl", SourceVersion: version}}
}

// Files is the test dataset as the file lists of Ubuntu's releases, on any
// host: its data checked as the test dataset's, and usr/bin/sudo of each
// release wanted installed by sudo, all of them held. It keeps no file
// under usr/share. A store reads it in part, so what is put for it is
// datasettest.PartContent.
type Files struct{ datasettest.Dataset }

// Lists is whether of is an Ubuntu release.
func (Files) Lists(_ *osfingerprint.OSInfo, of softwarelist.Release) bool {
	return of.Distribution == "ubuntu"
}

// NotKept is why the lists hold no file under usr/share.
func (Files) NotKept(path string) string {
	if strings.HasPrefix(path, "usr/share/") {
		return "the test lists keep no file under usr/share"
	}
	return ""
}

// Files checks the data ahead of its index as the test dataset's and gives
// sudo for usr/bin/sudo of each release wanted.
func (r Files) Files(data io.ReaderAt, at int64, _ []byte, host *osfingerprint.OSInfo, wanted map[softwarelist.Release][]string) (dataset.Facts, map[softwarelist.Release]map[string][]string, []softwarelist.Release, error) {
	facts, err := r.Check(datasettest.Part(data, at), host)
	if err != nil {
		return facts, nil, nil, err
	}
	found := map[softwarelist.Release]map[string][]string{}
	for release, paths := range wanted {
		found[release] = map[string][]string{}
		if slices.Contains(paths, "usr/bin/sudo") {
			found[release]["usr/bin/sudo"] = []string{"sudo"}
		}
	}
	return facts, found, slices.Collect(maps.Keys(wanted)), nil
}

// SudoInSnap is the file of sudo inside Core22, as the host names it.
const SudoInSnap = "/snap/core22/3177/usr/bin/sudo"

// Core22 is a revision of core22, mounted as snapd mounts one, that lists
// sudo of Ubuntu 22.04.
var Core22 = softwarelist.SoftwareEntry{Name: "core22", Version: "20260101", Manager: softwarelist.ManagerSnap, Revision: "3177", Path: "/snap/core22/3177",
	Carries: &softwarelist.Carried{Distribution: "ubuntu", Release: "22.04", Packages: []softwarelist.SoftwareEntry{{Name: "sudo", Version: "1.9.9-1ubuntu2.5", Manager: softwarelist.ManagerDpkg}}}}

// SudoRest is what a condition that rests on SudoInSnap states before a
// match names the file's package.
var SudoRest = finding.RestsOn{Kind: finding.RestPackage, Name: "core22", Manager: softwarelist.ManagerSnap, File: SudoInSnap}

// PutFileLists writes in root, a directory in the store's layout, what the
// file lists of Ubuntu's archive keep for host of indexes, the text of the
// index of each release host's snaps list packages of, in the releases'
// order.
func PutFileLists(t *testing.T, root string, host *osfingerprint.OSInfo, indexes ...string) {
	t.Helper()
	var served bytes.Buffer
	var parts []dataset.Part
	for _, text := range indexes {
		at := int64(served.Len())
		z := gzip.NewWriter(&served)
		if _, err := z.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		parts = append(parts, dataset.Part{Offset: at, Size: int64(served.Len()) - at})
	}
	lists := contents.Ubuntu{}
	var kept bytes.Buffer
	if err := lists.Keep(dataset.Fetched{Data: bytes.NewReader(served.Bytes()), Size: int64(served.Len()), Parts: parts}, host, &kept); err != nil {
		t.Fatal(err)
	}
	datasettest.Put(t, root, lists, kept.String(), Now.Add(-time.Hour), nil)
}
