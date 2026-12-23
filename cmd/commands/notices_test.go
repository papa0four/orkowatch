// cmd/commands/notices_test.go

package cmd

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/internal/notices"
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
			origin := k.Origin(host)
			var addresses []string
			for _, place := range origin.Places() {
				addresses = append(addresses, place.URL)
				if _, attribution := origin.TermsAt(place); attribution == "" || !strings.Contains(text, attribution) {
					t.Errorf("the notices do not state the attribution of %s, %q", k.ID(), attribution)
				}
			}
			addresses = append(addresses, slices.DeleteFunc(slices.Clone(origin.Files), func(file string) bool {
				return !strings.Contains(file, "/main/")
			})...)
			for _, address := range addresses {
				address, _, _ = strings.Cut(address, "?")
				if v, ok := varying[k.ID()]; ok {
					address = v.part.ReplaceAllString(address, v.stated)
				}
				if !strings.Contains(text, address) {
					t.Errorf("the notices do not state %s, where %s is fetched from", address, k.ID())
				}
			}
		}
		if !applies {
			t.Errorf("%s applies to none of the systems owatch matches", k.ID())
		}
	}
}
