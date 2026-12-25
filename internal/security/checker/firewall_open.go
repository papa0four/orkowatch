// internal/security/checker/firewall_open.go

package checker

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/papa0four/orkowatch/internal/arrival"
	"github.com/papa0four/orkowatch/internal/security/finding"
)

// openings records what each interface is reached at: the ports the host's
// firewall lets new connections in at, for each protocol and version of IP,
// those it sends elsewhere, and those its rules do not show. It is recorded
// whatever the rule concludes, since what is open is a fact of the host.
func openings(arrivals []arrival.Arrival) []finding.Evidence {
	names := map[arrival.Protocol]map[arrival.Family]finding.FactName{
		arrival.TCP: {arrival.IPv4: finding.FactTCP4, arrival.IPv6: finding.FactTCP6},
		arrival.UDP: {arrival.IPv4: finding.FactUDP4, arrival.IPv6: finding.FactUDP6},
	}
	var listed []finding.Evidence
	for i := 0; i < len(arrivals); {
		var facts []finding.Fact
		other := make(map[arrival.Fate][]string)
		on := arrivals[i]
		for ; i < len(arrivals) && arrivals[i].Interface == on.Interface; i++ {
			a := arrivals[i]
			facts = append(facts, fact(names[a.Protocol][a.Family], cmp.Or(a.At(arrival.Accepted), "none")))
			for _, fate := range []arrival.Fate{arrival.Redirected, arrival.Unclear} {
				if ports := a.At(fate); ports != "" {
					other[fate] = append(other[fate], fmt.Sprintf("%s over %s: %s", a.Protocol, a.Family, ports))
				}
			}
		}
		if !on.Outside {
			facts = append(facts, fact(finding.FactScope, "not judged, since no default route leaves by it"))
		}
		listed = append(listed, evidence(finding.KindInterface, on.Interface, append(facts,
			fact(finding.FactRedirected, strings.Join(other[arrival.Redirected], "; ")), fact(finding.FactUnclear, strings.Join(other[arrival.Unclear], "; ")))...))
	}
	return listed
}

// reportUnread names what owatch does not know how to read, so whoever runs it
// can ask for it to be read. Nothing it decides is concluded.
func reportUnread(unread []string, r *report) {
	if len(unread) == 0 {
		return
	}
	r.note(finding.SymbolWarning, "owatch does not read these parts of the firewall's rules, and what they decide is left unknown:")
	r.lines(unread...)
	r.note(finding.SymbolInfo, "To have them read, open an issue at https://github.com/papa0four/orkowatch/issues with the lines above, and any address in them taken out")
}
