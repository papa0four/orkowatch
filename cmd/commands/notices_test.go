// cmd/commands/notices_test.go

package cmd

import (
	"regexp"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/notices"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

// varying is what differs from host to host in the addresses a dataset is
// fetched from, by the dataset, and what the notices state in its place.
var varying = map[string]struct {
	part   *regexp.Regexp
	stated string
}{
	"fedora-updates":  {regexp.MustCompile(`/updates/\d+/`), "/updates/<release>/"},
	"freexian-elts":   {regexp.MustCompile(`/dists/[a-z]+`), "/dists/<release>"},
	"lifecycle":       {regexp.MustCompile(`/products/[a-z-]+/`), "/products/<product>/"},
	"oracle-oval":     {regexp.MustCompile(`-ol\d+\.`), "-ol<release>."},
	"ubuntu-contents": {regexp.MustCompile(`/dists/[a-z]+/`), "/dists/<release>/"},
}

// The notices state, for every dataset owatch knows, each place it is fetched
// from, without the query of one asked by a query, and the attribution every
// report that reads data from that place states, as the dataset itself gives
// them for each host it applies to, so a dataset added is stated and neither
// can drift from the other. Of the further files fetched beside the first, the
// notices state those of the part main, and name the other parts.
func TestNoticesStateEveryDataset(t *testing.T) {
	text := notices.Text()
	for _, k := range held.Known() {
		applies := false
		for _, host := range matchedHosts {
			if !k.AppliesTo(host) {
				continue
			}
			applies = true
			for _, stated := range toState(k, host) {
				if stated == "" || !strings.Contains(text, stated) {
					t.Errorf("the notices do not state %q, of %s", stated, k.ID())
				}
			}
		}
		if !applies {
			t.Errorf("%s applies to none of the systems owatch matches", k.ID())
		}
	}
}

// toState lists what the notices are to state of k as host fetches it: the
// attribution and the address of each place, and the addresses of its further
// files of the part main.
func toState(k dataset.Dataset, host *osfingerprint.OSInfo) []string {
	origin := k.Origin(host)
	var attributions, addresses []string
	for _, place := range origin.Places() {
		_, attribution := origin.TermsAt(place)
		attributions = append(attributions, attribution)
		addresses = append(addresses, place.URL)
	}
	for _, file := range origin.Files {
		if strings.Contains(file, "/main/") {
			addresses = append(addresses, file)
		}
	}
	for i, address := range addresses {
		address, _, _ = strings.Cut(address, "?")
		if v, ok := varying[k.ID()]; ok {
			address = v.part.ReplaceAllString(address, v.stated)
		}
		addresses[i] = address
	}
	return append(attributions, addresses...)
}
