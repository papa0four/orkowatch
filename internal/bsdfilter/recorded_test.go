// internal/bsdfilter/recorded_test.go

package bsdfilter

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/papa0four/orkowatch/internal/arrival"
	"github.com/papa0four/orkowatch/internal/arrival/arrivaltest"
)

// recording is one rule set as the system printed it back, what the host adds to
// it, and which packets sent through it arrived. TestKernel writes one for each
// it compares, where OWATCH_KERNEL_RECORD names a file.
type recording struct {
	Filter  string              `json:"filter"`
	Listing string              `json:"listing"`
	Device  string              `json:"device"`
	Skipped []string            `json:"skipped,omitempty"`
	Groups  map[string][]string `json:"groups,omitempty"`
	Since15 bool                `json:"since15,omitempty"`
	IPv4    bool                `json:"ipv4,omitempty"`
	IPv6    bool                `json:"ipv6,omitempty"`
	OpenBSD bool                `json:"openbsd,omitempty"`
	Arrived arrivaltest.Arrived `json:"arrived"`

	// Translations are the rules FreeBSD prints apart.
	Translations string `json:"translations,omitempty"`

	// Elsewhere is whether a rule sends packets to what does not listen.
	Elsewhere bool `json:"elsewhere,omitempty"`

	tables Tables
}

// rules is what the package reads of the recording.
func (r recording) rules() Rules {
	if r.Filter == "ipfw" {
		return IPFW(r.Listing, IPFWHost{IPv4: r.IPv4, IPv6: r.IPv6, HeldTables: r.tables})
	}
	return PF(r.Listing, PFHost{Skipped: r.Skipped, Since15: r.Since15, OpenBSD: r.OpenBSD, Translations: r.Translations, Groups: r.Groups, HeldTables: r.tables})
}

// TestRecorded holds the package to what FreeBSD and OpenBSD did with each rule set of
// testdata/recorded, a file a release, on any system.
func TestRecorded(t *testing.T) {
	files, err := filepath.Glob("testdata/recorded/*.jsonl")
	if err != nil || len(files) == 0 {
		t.Fatalf("%d recordings, %v", len(files), err)
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			from, err := os.Open(file) // #nosec G304 -- a file of testdata
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = from.Close() }() //nolint:errcheck // it was only read
			var count arrivaltest.Tally
			for lines := json.NewDecoder(bufio.NewReader(from)); lines.More(); {
				r := recording{tables: held}
				if err := lines.Decode(&r); err != nil {
					t.Fatal(err)
				}
				device := []*arrival.Device{{Name: r.Device, Routed: true, Outside: true, Address: host[0].Address, Addresses: host[0].Addresses}}
				rules := r.rules()
				count.Answered = !r.Elsewhere
				if unread := rules.Unread(); len(unread) > 0 {
					t.Errorf("not read: %q", unread)
				}
				arrivaltest.Hold(t, r.Listing, arrival.Fates(device, rules.Follow), arrival.Any(device, rules.Blocks), r.Arrived, &count)
			}
			if count.Unclear*20 > count.Right {
				t.Errorf("too many answers are unclear to show anything")
			}
			t.Logf("%+v", count)
		})
	}
}
