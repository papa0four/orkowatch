// internal/dataset/lifecycle/support.go

package lifecycle

import (
	"io"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

// The phases of a release's support endoflife.date's record dates, in the
// order it gives them: the first to end, the one whose end ends the
// release's updates for all, and the one that follows for those who take it.
// What each means is the product's own, which its label says. beyond is a
// phase a vendor's record dates that the record has no place for.
const (
	active = iota
	security
	extended
	phases
	beyond
)

// fields names each phase's date as the record does, which names a phase the
// product gives no label, and ends is what each phase's end is, as a
// statement's phases say it.
var (
	fields = [phases]string{"eoasFrom", "eolFrom", "eoesFrom"}
	ends   = [phases]string{osfingerprint.PhaseActive, osfingerprint.PhaseSecurity, osfingerprint.PhaseExtended}
)

// estimate is the source of a date no vendor's own record gives, which a
// statement holds as an estimate.
const estimate = "endoflife.date"

// Release is a host's release as endoflife.date's record states it: its
// name, the vendor's page of its releases, and each phase of its support
// with the product's name for it and the date it ends; or why the record
// names no release of the host.
type Release struct {
	name    string
	page    string
	phases  [phases]phase
	unnamed string
}

// phase is a phase of a release: the product's name for it and the date it
// ends, both empty where the release has no such phase.
type phase struct {
	label, ends string
}

// VendorRelease is a host's release as its vendor's own record states it,
// and is the zero value where no such record was read or it names none.
type VendorRelease struct {
	vendor vendor
	stated stated
	named  bool
}

// Read reads the record as Check judges it, and gives host's release in it.
func (Releases) Read(data io.Reader, host *osfingerprint.OSInfo) (Release, dataset.Facts, error) {
	r, p, facts, err := checked(data, host)
	if err != nil {
		return Release{}, facts, err
	}
	rel, _, why := r.releaseOf(p, host)
	if why != "" {
		return Release{unnamed: why}, facts, nil
	}
	out := Release{name: dataset.Printable(releaseName(r.Result.Label, rel.Label))}
	if page := r.Result.Links.ReleasePolicy; page != nil {
		out.page = dataset.Printable(*page)
	}
	labels := r.Result.Labels
	for at, of := range [phases][2]*string{{labels.Eoas, rel.EoasFrom}, {labels.Eol, rel.EolFrom}, {labels.Eoes, rel.EoesFrom}} {
		if of[1] == nil {
			continue
		}
		out.phases[at] = phase{label: fields[at], ends: *of[1]}
		if of[0] != nil && *of[0] != "" {
			out.phases[at].label = dataset.Printable(*of[0])
		}
	}
	return out, facts, nil
}

// releaseName is a release named with its product, each as the record
// labels it. A release whose label opens with a word of the product's, as
// Windows Server 2025 does, names the product itself and stands alone.
func releaseName(product, release string) string {
	first, _, _ := strings.Cut(release, " ")
	for word := range strings.FieldsSeq(product) {
		if word == first {
			return release
		}
	}
	return product + " " + release
}

// Read reads the record as Check judges it, and gives host's release in it.
func (Vendor) Read(data io.Reader, host *osfingerprint.OSInfo) (VendorRelease, dataset.Facts, error) {
	v, s, named, facts, err := vendorChecked(data, host)
	if err != nil || !named {
		return VendorRelease{}, facts, err
	}
	return VendorRelease{vendor: v, stated: s, named: true}, facts, nil
}

// hostProduct is what a report calls the file of a host's installed product
// as the source of a date, and as what gives it.
const hostProduct = "this host's product file"

// HostStates is host's release as the host itself states it: the end of its
// product's life, where its fingerprint holds one that is a date, which ends
// the phase whose end ends the release's updates for all. It is false for a
// host that states none.
func HostStates(host *osfingerprint.OSInfo) (VendorRelease, bool) {
	if host == nil {
		return VendorRelease{}, false
	}
	end := host.AdditionalInfo[osfingerprint.ProductEndOfLife]
	if _, err := time.Parse(day, end); err != nil {
		return VendorRelease{}, false
	}
	own := VendorRelease{vendor: vendor{source: hostProduct, by: hostProduct}, named: true}
	own.stated.ends[security] = end
	return own, true
}

// Statement is what the two records state of the support of a host's
// release at now: each phase endoflife.date's record dates, under the
// product's name for it, with the vendor's own date where its record gives
// one, and endoflife.date's beside it where they differ, or endoflife.date's
// as an estimate, with the vendor's page, each saying which end it is; then
// the phases the vendor alone dates, which are none of them. A release endoflife.date's record does not name has nothing
// stated, and why.
func Statement(rel Release, own VendorRelease, now time.Time) osfingerprint.Support {
	if rel.unnamed != "" {
		return osfingerprint.Support{NotStated: "endoflife.date's record names no release of this host: " + rel.unnamed}
	}
	support := osfingerprint.Support{Release: rel.name, VendorPage: rel.page}
	if own.named && own.vendor.states {
		support.State = dataset.Printable(own.stated.note) + " in " + own.vendor.source
	}
	today := now.UTC().Format(day)
	for at, of := range rel.phases {
		if of.ends == "" {
			continue
		}
		p := osfingerprint.Phase{Name: of.label, Of: ends[at], Ends: of.ends, Source: estimate, Estimate: true}
		if theirs := own.stated.ends[at]; theirs != "" {
			p.Ends, p.Source, p.By, p.Estimate = theirs, own.vendor.source, own.vendor.by, false
			if theirs != of.ends {
				p.EndOfLifeDate = of.ends
			}
		}
		p.Ended = p.Ends <= today
		support.Phases = append(support.Phases, p)
	}
	for _, f := range own.stated.further {
		support.Phases = append(support.Phases, osfingerprint.Phase{Name: f.name, Ends: f.ends, Ended: f.ends <= today, Source: own.vendor.source, By: own.vendor.by})
	}
	return support
}
