//go:build darwin

// internal/softwarelist/softwarelist_darwin_test.go

package softwarelist

import (
	"slices"
	"testing"
)

// The report is in the shape system_profiler wrote on a Mac: applications of
// one name at two paths with different versions, bundles of one name and
// version at two paths, one with no version, one an identified developer
// signed, one of the App Store, and one inside another application. Each
// bundle is an entry with its path and where it was obtained from; the
// developer's name and team identifier are read from the first signer
// alone, and from no signer that names no developer. A bundle with no name
// is not listed.
func TestParseApplications(t *testing.T) {
	report := []byte(`{
  "SPApplicationsDataType" : [
    {
      "_name" : "Siri",
      "arch_kind" : "arch_arm_i64",
      "lastModified" : "2026-09-23T02:33:57Z",
      "obtained_from" : "apple",
      "path" : "/System/Library/CoreServices/Siri.app",
      "signed_by" : [
        "Software Signing",
        "Apple Code Signing Certification Authority",
        "Apple Root CA"
      ],
      "version" : "3406.12.1"
    },
    {
      "_name" : "Photos",
      "arch_kind" : "arch_arm_i64",
      "obtained_from" : "apple",
      "path" : "/System/Applications/Photos.app",
      "version" : "10.0"
    },
    {
      "_name" : "Siri",
      "obtained_from" : "apple",
      "path" : "/System/Applications/Siri.app",
      "version" : "1.0"
    },
    {
      "_name" : "Photos",
      "obtained_from" : "apple",
      "path" : "/Volumes/Backup/Applications/Photos.app",
      "version" : "10.0"
    },
    {
      "_name" : "Unversioned Helper",
      "arch_kind" : "arch_other",
      "obtained_from" : "unknown",
      "path" : "/Library/Application Support/Helper.app"
    },
    {
      "_name" : "Example Editor",
      "obtained_from" : "identified_developer",
      "path" : "/Applications/Example Editor.app",
      "signed_by" : [
        "Developer ID Application: Example Software (Pty) Ltd (AB12CD34EF)",
        "Developer ID Certification Authority",
        "Apple Root CA"
      ],
      "version" : "4.2.1"
    },
    {
      "_name" : "Example Editor Helper",
      "obtained_from" : "identified_developer",
      "path" : "/Applications/Example Editor.app/Contents/Frameworks/Example Editor Helper.app",
      "signed_by" : [
        "Developer ID Application: Example Software (Pty) Ltd (AB12CD34EF)",
        "Developer ID Certification Authority",
        "Apple Root CA"
      ],
      "version" : "4.2.1"
    },
    {
      "_name" : "Example Notes",
      "obtained_from" : "mac_app_store",
      "path" : "/Applications/Example Notes.app",
      "signed_by" : [
        "Apple Mac OS Application Signing",
        "Developer ID Application: Not The Signer (ZZ99ZZ99ZZ)",
        "Apple Root CA"
      ],
      "version" : "2.0"
    },
    {
      "_name" : "",
      "obtained_from" : "unknown",
      "path" : "/Library/Application Support/Nameless.app",
      "version" : "1.0"
    },
    {
      "_name" : "Example Tool",
      "obtained_from" : "identified_developer",
      "path" : "/Applications/Example Tool.app",
      "signed_by" : [
        "Developer ID Application: Example Software (ab12cd34ef)"
      ],
      "version" : "1.0"
    }
  ]
}`)
	got, err := parseApplications(report)
	if err != nil {
		t.Fatal(err)
	}
	const developer, team = "Example Software (Pty) Ltd", "AB12CD34EF"
	want := []SoftwareEntry{
		{Name: "Example Editor", Manager: ManagerApplication, Version: "4.2.1", Origin: "identified_developer", Path: "/Applications/Example Editor.app", Publisher: developer, PublisherID: team},
		{Name: "Example Editor Helper", Manager: ManagerApplication, Version: "4.2.1", Origin: "identified_developer", Publisher: developer, PublisherID: team, Component: true,
			Path: "/Applications/Example Editor.app/Contents/Frameworks/Example Editor Helper.app"},
		{Name: "Example Notes", Manager: ManagerApplication, Version: "2.0", Origin: "mac_app_store", Path: "/Applications/Example Notes.app"},
		{Name: "Example Tool", Manager: ManagerApplication, Version: "1.0", Origin: "identified_developer", Path: "/Applications/Example Tool.app"},
		{Name: "Photos", Manager: ManagerApplication, Version: "10.0", Origin: "apple", Path: "/System/Applications/Photos.app"},
		{Name: "Photos", Manager: ManagerApplication, Version: "10.0", Origin: "apple", Path: "/Volumes/Backup/Applications/Photos.app"},
		{Name: "Siri", Manager: ManagerApplication, Version: "1.0", Origin: "apple", Path: "/System/Applications/Siri.app"},
		{Name: "Siri", Manager: ManagerApplication, Version: "3406.12.1", Origin: "apple", Path: "/System/Library/CoreServices/Siri.app"},
		{Name: "Unversioned Helper", Manager: ManagerApplication, Origin: "unknown", Path: "/Library/Application Support/Helper.app"},
	}
	if !slices.EqualFunc(got, want, SoftwareEntry.Equal) {
		t.Errorf("parseApplications() =\n  %+v\nwant\n  %+v", got, want)
	}

	if _, err := parseApplications([]byte("Usage: system_profiler")); err == nil {
		t.Error("output that is not a report was read as an inventory")
	}
	if got, err := parseApplications([]byte(`{"SPApplicationsDataType":[]}`)); err != nil || len(got) != 0 {
		t.Errorf("an empty report read as %+v, %v", got, err)
	}
}
