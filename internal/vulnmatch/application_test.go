// internal/vulnmatch/application_test.go

package vulnmatch

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/apptie"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// ofVendor is a record naming cve, affecting vendor's product with ranges.
func ofVendor(cve, vendor, product string, ranges ...[]vulnrecord.Bound) vulnrecord.Record {
	r := record(cve, nil, product, ranges...)
	r.Affected[0].Vendor = vendor
	return r
}

// application is an application's entry as an inventory lists it.
func application(name, version, publisher string) softwarelist.SoftwareEntry {
	return softwarelist.SoftwareEntry{Name: name, Version: version, Manager: softwarelist.ManagerApplication, Publisher: publisher}
}

// applicationsMatched runs a match of manager, with the host's system units
// in systems, over records of a dataset of applications.
func applicationsMatched(t *testing.T, manager string, entries, systems []softwarelist.SoftwareEntry, records ...vulnrecord.Record) View {
	t.Helper()
	m, err := New(manager, vulnrecord.FixClears, entries, systems, "")
	if err != nil {
		t.Fatal(err)
	}
	add := m.From("applications", softwarelist.ManagerApplication, vulnrecord.FixClears)
	for _, r := range records {
		if err := add(r); err != nil {
			t.Fatal(err)
		}
	}
	return m.Result()
}

// An application is a package of a match of any manager, judged by the
// records that name a product it answers to under a vendor it states, in the
// order of applications. One a record names under a vendor nothing confirms,
// and one no record names, are not covered; one that is the system's own is
// counted and not held; a package of another manager than the match's is not
// held, as before.
func TestApplicationsAreTiedToVendorsProducts(t *testing.T) {
	windows := softwarelist.SoftwareEntry{Name: "Windows 11", Version: "10.0.26100.1", Manager: softwarelist.ManagerWindows}
	entries := []softwarelist.SoftwareEntry{
		application("Kite Atlas Studio (User)", "1.4.0", "Kite Corporation"),
		application("Sled 3.12.3 (64-bit)", "3.12.3150.0", "Sled Software Foundation"),
		application("Rocket Frame 4.8 Kit", "4.8.03928", "Rocket"),
		application("Finch", "2.0", `Finch\Browser`),
		application("Blank", "1.0", "Blank Co"),
		{Name: "Photos", Version: "10.0", Manager: softwarelist.ManagerApplication, Origin: "apple", Publisher: "Kite"},
		{Name: "bash", Version: "5.2", Manager: softwarelist.ManagerDpkg},
	}
	v := applicationsMatched(t, softwarelist.ManagerWindows, entries, []softwarelist.SoftwareEntry{windows},
		ofVendor("CVE-2026-0001", "kite", "atlas_studio", events("introduced", "0", "fixed", "1.5.0")),
		ofVendor("CVE-2026-0002", "kestrel", "atlas_studio", events("introduced", "0")),
		ofVendor("CVE-2026-0008", "kite", "atlas_studio", events("introduced", "0", "fixed", "1.2.0")),
		ofVendor("CVE-2026-0003", "sled", "sled", events("introduced", "3.12.0", "fixed", "3.12.4")),
		ofVendor("CVE-2026-0003", "sled_software_foundation", "sled", events("introduced", "3.12.0", "fixed", "3.12.4")),
		ofVendor("CVE-2026-0004", "rocket", "frame_kit", events("introduced", "0", "fixed", "4.8.03000")),
		ofVendor("CVE-2026-0005", "finch", "finch", events("introduced", "0")),
		ofVendor("CVE-2026-0006", "kite", "photos", events("introduced", "0")),
		ofVendor("CVE-2026-0007", "gnu", "bash", events("introduced", "0")),
	)

	want := []PackageMatches{
		{Package: "Kite Atlas Studio (User)", Installed: "1.4.0", Order: softwarelist.ManagerApplication,
			Tied: []Tie{{Vendor: "kite", Product: "atlas_studio", By: apptie.Publisher}}},
		{Package: "Sled 3.12.3 (64-bit)", Installed: "3.12.3", Stated: "3.12.3150.0", Order: softwarelist.ManagerApplication,
			Tied: []Tie{{Vendor: "sled", Product: "sled", By: apptie.Publisher}, {Vendor: "sled_software_foundation", Product: "sled", By: apptie.Publisher}}},
	}
	found := map[string]match{}
	for _, m := range flatten(v) {
		found[m.ID] = m
	}
	if len(v.Packages) != len(want) {
		t.Fatalf("packages %+v, want %d", v.Packages, len(want))
	}
	for i, pkg := range v.Packages {
		pkg.Vulnerabilities = nil
		if !reflect.DeepEqual(pkg, want[i]) {
			t.Errorf("package %d is %+v, want %+v", i, pkg, want[i])
		}
	}
	if len(found) != 2 || found["CVE-2026-0001"].Fixed != "1.5.0" || found["CVE-2026-0001"].Status != StatusFixAvailable ||
		found["CVE-2026-0003"].Fixed != "3.12.4" || len(found["CVE-2026-0003"].Records) != 1 {
		t.Errorf("found %+v", found)
	}
	if c := v.Counts; c.Packages != 5 || c.NotCovered != 2 || c.OfSystem != 1 || c.NotMatched != 0 {
		t.Errorf("counts %+v, want 5 packages, 2 not covered, 1 of the system", c)
	}
	if len(v.Systems) != 1 || v.Systems[0].Name != windows.Name || v.Order != softwarelist.ManagerWindows {
		t.Errorf("systems %+v, order %q", v.Systems, v.Order)
	}
}

// A unit of the host's system of another manager than the match's states its
// order as a system does, and not as a package of the match.
func TestSystemUnitStatesNoPackageOrder(t *testing.T) {
	windows := softwarelist.SoftwareEntry{Name: "Windows 11", Version: "10.0.26100.1", Manager: softwarelist.ManagerWindows}
	m, err := New(softwarelist.ManagerDpkg, vulnrecord.FixClears, nil, []softwarelist.SoftwareEntry{windows}, "")
	if err != nil {
		t.Fatal(err)
	}
	add := m.From("guide", softwarelist.ManagerWindows, vulnrecord.FixClears)
	if err := add(record("CVE-2026-0001", nil, windows.Name, events("introduced", "0", "fixed", "10.0.26100.2"))); err != nil {
		t.Fatal(err)
	}
	v := m.Result()
	if len(v.Packages) != 1 || !v.Packages[0].System || v.Packages[0].Order != "" || v.Systems[0].Order != softwarelist.ManagerWindows {
		t.Errorf("packages %+v, systems %+v", v.Packages, v.Systems)
	}
}

// Entries of one name and version are one application, and a record of
// another manager's dataset that names a vendor judges no application.
func TestApplicationsAreHeldOnce(t *testing.T) {
	entries := []softwarelist.SoftwareEntry{
		application("Kite Atlas", "1.4.0", "Kite Corporation"),
		application("Kite Atlas", "1.4.0", "Kite Corporation"),
		application("Kite Atlas", "1.3.0", "Kite Corporation"),
	}
	m, err := New(softwarelist.ManagerWindows, vulnrecord.FixClears, entries, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Add(ofVendor("CVE-2026-0001", "kite", "atlas", events("introduced", "0"))); err != nil {
		t.Fatal(err)
	}
	if v := m.Result(); v.Counts.Packages != 2 || v.Counts.NotCovered != 2 || len(v.Packages) != 0 {
		t.Errorf("a record of the match's own manager gave %+v, %+v", v.Counts, v.Packages)
	}
	v := applicationsMatched(t, softwarelist.ManagerWindows, entries, nil, ofVendor("CVE-2026-0001", "kite", "atlas", events("introduced", "0")))
	if v.Counts.Packages != 2 || v.Counts.NotCovered != 0 || len(v.Packages) != 2 || v.Counts.Unfixed != 2 {
		t.Errorf("counts %+v, packages %+v", v.Counts, v.Packages)
	}
}

// An application whose versions cannot be ordered against a record's is not
// matched, with the reason, as a package is.
func TestApplicationCannotCompare(t *testing.T) {
	v := applicationsMatched(t, softwarelist.ManagerWindows, []softwarelist.SoftwareEntry{application("Kite Atlas", "1.4.0b", "Kite")}, nil,
		ofVendor("CVE-2026-0001", "kite", "atlas", events("introduced", "0", "fixed", "1.4.0")))
	if len(v.Packages) != 0 || len(v.NotMatched) != 1 || !strings.Contains(v.NotMatched[0].Reason, "cannot be compared") || v.NotMatched[0].Package != "Kite Atlas" {
		t.Errorf("packages %+v, not matched %+v", v.Packages, v.NotMatched)
	}
}

// The version an application is compared by is its entry's own where its
// name states none or the entry's begins with the name's numbers, and the
// name's otherwise.
func TestComparedVersion(t *testing.T) {
	for _, tt := range [][3]string{
		{"", "1.4.0", "1.4.0"},
		{"1.4.0", "1.4.0", "1.4.0"},
		{"4.8", "4.8.03928", "4.8.03928"},
		{"3.12.3", "3.12.3150.0", "3.12.3"},
		{"6.0.33", "48.132.18378", "6.0.33"},
		{"4.8", "4.80", "4.8"},
		{"7.95", "", "7.95"},
		{"", "", ""},
	} {
		if got := comparedVersion(tt[0], tt[1]); got != tt[2] {
			t.Errorf("comparedVersion(%q, %q) = %q, want %q", tt[0], tt[1], got, tt[2])
		}
	}
}

// What a match states of an application is serialized under the keys every
// report carries.
func TestApplicationKeys(t *testing.T) {
	pkg := PackageMatches{Package: "Sled", Installed: "3.12.3", Stated: "3.12.3150.0", Order: softwarelist.ManagerApplication,
		Tied: []Tie{{Vendor: "sled", Product: "sled", By: apptie.Address}}, Vulnerabilities: []Vulnerability{}}
	raw, err := json.Marshal(struct {
		Package PackageMatches `json:"package"`
		Counts  Counts         `json:"counts"`
	}{pkg, Counts{OfSystem: 3}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"version_stated":"3.12.3150.0"`, `"version_order":"application"`,
		`"tied":[{"vendor":"sled","product":"sled","confirmed_by":"address"}]`, `"applications_of_system":3`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("%s lacks %s", raw, want)
		}
	}
	raw, err = json.Marshal(PackageMatches{Package: "bash", Installed: "5.2", Vulnerabilities: []Vulnerability{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"version_stated", "version_order", "tied"} {
		if strings.Contains(string(raw), key) {
			t.Errorf("%s holds %s", raw, key)
		}
	}
}
