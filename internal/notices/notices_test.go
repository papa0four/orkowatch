// internal/notices/notices_test.go

package notices

import (
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/apple"
	"github.com/papa0four/orkowatch/internal/dataset/contents"
	"github.com/papa0four/orkowatch/internal/dataset/epss"
	"github.com/papa0four/orkowatch/internal/dataset/fedora"
	"github.com/papa0four/orkowatch/internal/dataset/kev"
	"github.com/papa0four/orkowatch/internal/dataset/msrc"
	"github.com/papa0four/orkowatch/internal/dataset/oracle"
	"github.com/papa0four/orkowatch/internal/dataset/osv"
	"github.com/papa0four/orkowatch/internal/dataset/redhat"
	"github.com/papa0four/orkowatch/internal/dataset/vuxml"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
)

// The notices state each place a dataset owatch reads but does not carry is
// fetched from, and the attribution every report that reads data from that
// place states, as the dataset itself gives them, so the two cannot drift
// apart; of OSV's, those whose data OSV states no license for. A dataset
// fetched from an address of the host's release is stated by that address
// with <release> in place of the first place the release is named in it,
// which the address for a host of that release must be; one asked by a query
// is stated without the query.
func TestNoticesStateWhatReportsAttribute(t *testing.T) {
	fedora44 := &osfingerprint.OSInfo{OS: "linux", Platform: "fedora", PlatformVersion: "44"}
	jammySnap := &osfingerprint.SnapReleases{Listed: []softwarelist.Release{{Distribution: "ubuntu", Release: "22.04"}}}
	of := map[string]dataset.Dataset{}
	for _, d := range osv.Datasets() {
		of[d.ID()] = d
	}
	for _, id := range []string{"osv-debian", "osv-opensuse-leap", "osv-opensuse-tumbleweed", "osv-suse"} {
		if of[id] == nil {
			t.Fatalf("no %s dataset", id)
		}
	}
	for _, tt := range []struct {
		d       dataset.Dataset
		host    *osfingerprint.OSInfo
		release string
	}{
		{epss.Scores{}, nil, ""},
		{kev.Catalog{}, nil, ""},
		{vuxml.Document{}, nil, ""},
		{fedora.Updates{}, fedora44, "44"},
		{fedora.TrackingBugs{}, fedora44, ""},
		{oracle.OVAL{}, &osfingerprint.OSInfo{OS: "linux", Platform: "oracle", PlatformVersion: "9.7", Architecture: "amd64"}, "9"},
		{of["osv-debian"], &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12.15"}, ""},
		{of["osv-opensuse-leap"], &osfingerprint.OSInfo{OS: "linux", Platform: "opensuse-leap", PlatformVersion: "15.6"}, ""},
		{of["osv-opensuse-tumbleweed"], &osfingerprint.OSInfo{OS: "linux", Platform: "opensuse-tumbleweed", PlatformVersion: "20261128"}, ""},
		{of["osv-suse"], &osfingerprint.OSInfo{OS: "linux", Platform: "sles", PlatformVersion: "15.6"}, ""},
		{msrc.Guide{}, &osfingerprint.OSInfo{OS: "windows", Platform: "Microsoft Windows 11 Pro", PlatformVersion: "10.0.26300.9711", Architecture: "amd64"}, ""},
		{apple.MacOS{}, &osfingerprint.OSInfo{OS: "darwin", Platform: "darwin", PlatformVersion: "26.1"}, ""},
		{redhat.Statements{}, &osfingerprint.OSInfo{OS: "linux", Platform: "rocky", PlatformVersion: "9.4"}, ""},
		{msrc.WSL{}, &osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04", WSL: &osfingerprint.WSL{Kernel: osfingerprint.WSLKernelCustom}}, ""},
		{contents.Ubuntu{}, &osfingerprint.OSInfo{OS: "linux", Platform: "fedora", PlatformVersion: "44", Architecture: "amd64", Snaps: jammySnap}, "jammy"},
		{contents.Ubuntu{}, &osfingerprint.OSInfo{OS: "linux", Platform: "fedora", PlatformVersion: "44", Architecture: "arm64", Snaps: jammySnap}, "jammy"},
	} {
		origin := tt.d.Origin(tt.host)
		for _, place := range origin.Places() {
			stated, _, _ := strings.Cut(place.URL, "?")
			if tt.release != "" {
				stated = strings.Replace(stated, tt.release, "<release>", 1)
			}
			_, attribution := origin.TermsAt(place)
			if !strings.Contains(Text(), stated) || !strings.Contains(Text(), attribution) {
				t.Errorf("the notices do not state %s's address %q and attribution %q", tt.d.ID(), stated, attribution)
			}
		}
	}
}
