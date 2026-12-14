// internal/dataset/cvelist/keep.go

package cvelist

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

const (
	// repository is the list's repository, latest the address that
	// redirects to its newest release, releasePath the path that release's
	// own address has before its tag, and downloads where the files of a
	// release are, each under the release's tag.
	repository  = "https://github.com/CVEProject/cvelistV5"
	latest      = repository + "/releases/latest"
	releasePath = "/CVEProject/cvelistV5/releases/tag/"
	downloads   = repository + "/releases/download/"

	// assetHost is where the repository's host redirects a download.
	assetHost = "release-assets.githubusercontent.com"

	// notesName is a release's notes, the one file every release has, read
	// as a refresh is planned so what is fetched opens with the release it
	// is of. dayStart is the hour of the release that opens a day, which
	// holds the whole list as of midnight, and the names after it those of
	// that zip, of the zip of what changed since midnight in a release made
	// at an hour, and of the zip of what changed in a day in the release
	// that closes it, each after its day.
	notesName = "release_notes.md"
	dayStart  = "0000"
	wholeName = "_all_CVEs_at_midnight.zip.zip"
	hourName  = "_delta_CVEs_at_%sZ.zip"
	dayName   = "_delta_CVEs_at_end_of_day.zip"
	hourTag   = "cve_%s_%sZ"
	dayTag    = "cve_%s_at_end_of_day"

	// maxAssets is the most files a refresh fetches: the zip of the whole
	// list and the zip of what changed since.
	maxAssets = 2

	// maxListing is the most the page of the newest release, and its
	// notes, may hold. In late 2026 the page held 146 KB and the notes 1 KB.
	maxListing = 1 << 20

	// maxFetched is the most the files of a refresh may hold together. In
	// late 2026 the zip of the whole list held 697 MB.
	maxFetched = 2 << 30

	// wholeStanding is what holding a copy read from the whole list says
	// of it, where what changed since the copy held could not be fetched.
	wholeStanding = "read whole, as the file that states what changed since the copy held is gone"

	// beforeStanding is what holding a copy read from the release before
	// the newest says of it, where the newest lacks a file it should hold.
	beforeStanding = "read from the release before the newest, which lacks a file of its own"

	// license and attribution are the CVE Program's terms of use, which
	// grant the license and ask that MITRE's copyright designation go with
	// a copy, and that designation as the program's site states it.
	license     = "CVE Program Terms of Use, https://www.cve.org/Legal/TermsOfUse"
	attribution = "CVE Records from the CVE Program, https://www.cve.org. Copyright © 1999-2026, The MITRE Corporation. " +
		"CVE is a trademark and the CVE logo is a registered trademark of The MITRE Corporation."
)

type (
	// reading is how a place reads the list: from the release before the
	// newest, and whole whatever copy is held.
	reading struct {
		before, whole bool
	}

	// choice is the files a refresh fetches, chosen from the newest release
	// and the copy held: the release, why the whole list, when it is the
	// whole list, and the header of the copy held where it is kept from.
	choice struct {
		tag    string
		assets []string
		why    string
		over   header
	}

	// change is what a CVE that changed is now: the CVE as it is kept, and
	// whether it is.
	change struct {
		now  kept
		keep bool
	}

	// tally is what keeping a copy current did: the release the copy held
	// was current to, how many CVEs changed since, and of those how many
	// were already held as they are, replaced one kept, were added, are no
	// longer kept, and are not kept before or now; and how many CVEs kept
	// were left as they were.
	tally struct {
		Over      string `json:"over"`
		Given     int    `json:"given"`
		Same      int    `json:"same"`
		Replaced  int    `json:"replaced"`
		Added     int    `json:"added"`
		Removed   int    `json:"removed"`
		NotKept   int    `json:"not_kept"`
		Untouched int    `json:"untouched"`
	}
)

var (
	// readings are how each place of the list's origin reads it, by the
	// place's standing, the first place having none.
	readings = map[string]reading{
		"":             {},
		wholeStanding:  {whole: true},
		beforeStanding: {before: true},
	}

	// elsewhere are the standings of the places after the first, in the
	// order they are tried: the newest release is read whole before the
	// release before it is read at all.
	elsewhere = []string{wholeStanding, beforeStanding}
)

// FetchMaxBytes is the most the files of a refresh may hold together.
func (List) FetchMaxBytes() int64 { return maxFetched }

// Origin is the address that redirects to the list's newest release, whose
// own address names it. Its one page is that release's notes, read as a
// refresh is planned, and the files a refresh fetches are named over the
// copy held. Further places at the same address are read where a file the
// one before names is gone: the whole list of the newest release whatever
// copy is held, and then the release before the newest, so a newest release
// that lacks a file does not leave a host without the list. It is the same
// for every host.
func (List) Origin(*osfingerprint.OSInfo) dataset.Origin {
	pages := func(how reading) *dataset.Pages {
		return &dataset.Pages{MaxBytes: maxListing, MaxPages: 1,
			List: func(_ io.Reader, at *url.URL) ([]string, error) { return listNotes(at, how) },
			Then: &dataset.Then{PerPage: maxAssets, Ahead: true,
				List: func(_ io.Reader, held dataset.Held, at *url.URL) (dataset.Further, error) {
					return listAssets(at, held, how)
				}}}
	}
	origin := dataset.Origin{
		URL:           latest,
		Pages:         pages(readings[""]),
		RedirectHosts: []string{assetHost},
		License:       license,
		Attribution:   attribution,
	}
	for _, standing := range elsewhere {
		origin.Elsewhere = append(origin.Elsewhere, dataset.Place{URL: latest, Standing: standing, Pages: pages(readings[standing])})
	}
	return origin
}

// releaseAt is the tag of the release how reads, where the newest release's
// address redirected to at: the release at is the address of, or the one
// before it.
func releaseAt(at *url.URL, how reading) (string, error) {
	tag, found := strings.CutPrefix(at.Path, releasePath)
	if !found {
		return "", fmt.Errorf("the newest release answered from %q, which is not the address of a release", dataset.Printable(at.String()))
	}
	newest, err := readRelease(tag)
	switch {
	case err != nil:
		return "", err
	case how.before:
		return newest.before(), nil
	}
	return tag, nil
}

// listNotes names the notes of the release how reads, where the newest
// answered from at.
func listNotes(at *url.URL, how reading) ([]string, error) {
	tag, err := releaseAt(at, how)
	if err != nil {
		return nil, err
	}
	return []string{downloads + tag + "/" + notesName}, nil
}

// listAssets names the files a refresh fetches of the release how reads,
// where the newest answered from at, chosen over held, or the whole list
// whatever is held where how reads it whole.
func listAssets(at *url.URL, held dataset.Held, how reading) (dataset.Further, error) {
	tag, err := releaseAt(at, how)
	if err != nil {
		return dataset.Further{}, err
	}
	chosen, err := choose(tag, held, how.whole)
	return dataset.Further{Pages: chosen.assets}, err
}

// notesOf is the tag of the release address is the notes of.
func notesOf(address string) (string, bool) {
	tag, found := strings.CutPrefix(address, downloads)
	if !found {
		return "", false
	}
	return strings.CutSuffix(tag, "/"+notesName)
}

// dayOf is the day at is in as an address writes it.
func dayOf(at time.Time) string { return at.Format(dayLayout) }

// wholeAssets are the files that hold the whole list as of r, tagged tag:
// the zip of every record at the midnight r's day began, and the zip of what
// changed from then to r.
func wholeAssets(tag string, r release) []string {
	d := dayOf(r.day)
	if r.daily() {
		return []string{downloads + fmt.Sprintf(hourTag, d, dayStart) + "/" + d + wholeName, dayAsset(r.day)}
	}
	return []string{downloads + tag + "/" + d + wholeName, hourAsset(tag, r)}
}

// hourAsset is the zip of what changed from midnight to r, a release made
// at an hour, tagged tag.
func hourAsset(tag string, r release) string {
	return downloads + tag + "/" + dayOf(r.day) + fmt.Sprintf(hourName, r.at().Format(hourLayout))
}

// dayAsset is the zip of what changed in the day at, in the release that
// closes it.
func dayAsset(at time.Time) string {
	d := dayOf(at)
	return downloads + fmt.Sprintf(dayTag, d) + "/" + d + dayName
}

// currentAsset is the file that states what changed from the midnight r's
// day began to r, tagged tag: the zip of its hour, or of its day.
func currentAsset(tag string, r release) string {
	if r.daily() {
		return dayAsset(r.day)
	}
	return hourAsset(tag, r)
}

// choose is the files a refresh fetches of the release tagged tag, the
// newest. Where the copy held is current to it, or to the release that
// opens the day after the one it closes, none; where it is current to an
// earlier release of the same day, the file of what changed since
// that day's midnight, unless whole is set, which says it is gone; and
// otherwise the whole list, with why. A day's files state what changed
// since the whole list of that day was written, some time after its
// midnight, and none states what changed between the last file of one day
// and the whole list of the next, so a copy of an earlier day is never kept
// current from them. A release before the one the copy held is current to
// is refused, since nothing it holds could keep that copy current.
func choose(tag string, held dataset.Held, whole bool) (choice, error) {
	newest, err := readRelease(tag)
	if err != nil {
		return choice{}, err
	}
	all := choice{tag: tag, assets: wholeAssets(tag, newest), why: whyNone}
	if held == nil {
		return all, nil
	}
	var over header
	if held(func(data io.Reader) error {
		stored, err := dataset.OpenGzipped(data, maxExpanded, "the kept CVE list")
		if err != nil {
			return err
		}
		over, _, err = readHeader(bufio.NewReader(stored))
		return err
	}) != nil {
		all.why = whyUnread
		return all, nil
	}
	since, err := readRelease(over.Release)
	if err != nil {
		return choice{}, err
	}
	switch {
	case over.Release == tag, newest.at().Equal(since.at()) && newest.daily():
		// The release that closes a day and the one that opens the next
		// are made together, and either may be the newest: a copy of the
		// one that opens the next day holds all the other does.
		return choice{tag: tag, over: over}, nil
	case newest.at().Before(since.at()):
		return choice{}, fmt.Errorf("the newest release of the CVE list is %s, before %s, which the copy held is current to", tag, over.Release)
	case !since.day.Equal(newest.day):
		all.why = whyOlder
	case whole:
		all.why = whyMissing
	default:
		return choice{tag: tag, assets: []string{currentAsset(tag, newest)}, over: over}, nil
	}
	return all, nil
}

// called is what the files of c are, as a refusal of other parts names
// them.
func (c choice) called() string {
	switch {
	case c.why != "":
		return "the zip of the whole CVE list and the zip of what changed since it, of the release " + c.tag
	case len(c.assets) == 0:
		return "none, where the copy held is current to the newest release, " + c.tag
	}
	return fmt.Sprintf("the zip of what changed, which keeps the copy of the release %s current to the release %s", c.over.Release, c.tag)
}

// Keep reads the notes' address for the release fetched and keeps what the
// files fetched with it call for, as chosen over the copy held: that copy as
// it is, where it is current to the release; that copy with each CVE that
// changed since in place of the one held, where the file of what changed
// was fetched; and otherwise every record of the whole list, with what
// changed since its midnight over them. Each CVE whose record states
// something is written as owatch keeps it, compressed with gzip, as it is
// read. Where the data came from a place that reads the whole list
// whatever is held, the whole list is what the files must be. Data from a
// place the list does not name, files that are not those the release and
// the copy held call for, and a CVE twice in the whole list, are refused.
func (List) Keep(fetched dataset.Fetched, _ *osfingerprint.OSInfo, w io.Writer) error {
	if fetched.From.URL != latest || len(fetched.Parts) == 0 {
		return fmt.Errorf("the data came from %s, which is not the CVE list's newest release", dataset.Printable(fetched.From.URL))
	}
	how, named := readings[fetched.From.Standing]
	if !named {
		return fmt.Errorf("the data came from a place of the standing %q, which is none the CVE list names", dataset.Printable(fetched.From.Standing))
	}
	tag, noted := notesOf(fetched.Parts[0].URL)
	if !noted {
		return errors.New("the data does not open with the notes of a release of the CVE list")
	}
	chosen, err := choose(tag, fetched.Held, how.whole)
	if err != nil {
		return err
	}
	assets := fetched.Parts[1:]
	if !slices.EqualFunc(assets, chosen.assets, func(part dataset.Part, asset string) bool { return part.URL == asset }) {
		return fmt.Errorf("the files fetched are not %s", chosen.called())
	}
	switch {
	case chosen.why != "":
		return keepWhole(chosen, fetched.Data, assets, w)
	case len(assets) == 0:
		return fetched.Held(func(held io.Reader) error {
			_, err := io.Copy(w, held)
			return err
		})
	}
	return keepCurrent(fetched.Held, chosen, fetched.Data, assets, w)
}

// changes reads parts of data, zips of what changed, in order, and gives
// what each CVE they hold is now, a later record over an earlier.
func changes(data io.ReaderAt, parts []dataset.Part) (map[string]change, error) {
	changed := map[string]change{}
	for _, part := range parts {
		err := changedRecords(io.NewSectionReader(data, part.Offset, part.Size), part.Size, func(raw []byte) error {
			now, keep, err := lineOf(raw)
			if err != nil {
				return err
			}
			changed[now.ID] = change{now: now, keep: keep}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", part.URL, err)
		}
	}
	return changed, nil
}

// keepWhole keeps every CVE of the whole list, the first of assets, parts
// of data, as what the second, the zip of what changed since, says it is
// now, and then each CVE that zip alone holds, in the order of the
// identifiers.
func keepWhole(chosen choice, data io.ReaderAt, assets []dataset.Part, w io.Writer) error {
	list := assets[0]
	changed, err := changes(data, assets[1:])
	if err != nil {
		return err
	}
	k, err := begin(w, header{Format: keptFormat, Release: chosen.tag, Whole: whole{Release: chosen.tag, Why: chosen.why}})
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	err = wholeRecords(io.NewSectionReader(data, list.Offset, list.Size), list.Size, func(raw []byte) error {
		now, keep, err := lineOf(raw)
		switch {
		case err != nil:
			return err
		case seen[now.ID]:
			return fmt.Errorf("%s is in the whole list twice", now.ID)
		}
		seen[now.ID] = true
		if later, given := changed[now.ID]; given {
			now, keep = later.now, later.keep
			delete(changed, now.ID)
		}
		if !keep {
			return nil
		}
		return k.put(now)
	})
	if err != nil {
		return fmt.Errorf("%s: %w", list.URL, err)
	}
	for _, id := range slices.Sorted(maps.Keys(changed)) {
		if later := changed[id]; later.keep {
			if err := k.put(later.now); err != nil {
				return err
			}
		}
	}
	return k.close(nil)
}

// keepCurrent keeps the copy held, whose header chosen holds, with each CVE
// that assets, parts of data, say changed in place of the one held: a held
// CVE that did not change, and one that is now as it is held, stays where
// it is, as it is; one that changed otherwise is replaced where it is by
// what it is now, or left out where it is no longer kept; and a CVE the
// copy does not hold is written after them, in the order of the
// identifiers. What that did is counted and closes what is kept. A copy
// held that is not the one the files were chosen over is refused.
func keepCurrent(held dataset.Held, chosen choice, data io.ReaderAt, assets []dataset.Part, w io.Writer) error {
	changed, err := changes(data, assets)
	if err != nil {
		return err
	}
	did := tally{Over: chosen.over.Release, Given: len(changed)}
	var k *keeping
	replace := func(l kept) error {
		later, given := changed[l.ID]
		if !given {
			did.Untouched++
			return k.put(l)
		}
		delete(changed, l.ID)
		switch {
		case !later.keep:
			did.Removed++
			return nil
		case reflect.DeepEqual(later.now, l):
			did.Same++
			return k.put(l)
		}
		did.Replaced++
		return k.put(later.now)
	}
	if err := held(func(data io.Reader) error {
		_, err := scan(data, func(head header) (err error) {
			if head != chosen.over {
				return errors.New("the copy held is not the one the files were chosen over")
			}
			k, err = begin(w, header{Format: keptFormat, Release: chosen.tag, Whole: head.Whole})
			return err
		}, replace)
		return err
	}); err != nil {
		return err
	}
	for _, id := range slices.Sorted(maps.Keys(changed)) {
		later := changed[id]
		if !later.keep {
			did.NotKept++
			continue
		}
		did.Added++
		if err := k.put(later.now); err != nil {
			return err
		}
	}
	return k.close(&did)
}

// valid refuses what keeping a copy current did that is not what head and
// n, the header and counts of what is kept, bear out: a copy kept current
// is current to a later release than the whole list was read from and than
// the copy it was kept from, and one read whole is current to the release
// it was read from; the CVEs that changed are those counted by what became
// of them; and the CVEs kept are those left as they were, those already
// held as they are, and those replaced or added.
func (t *tally) valid(head header, n counts) error {
	if t == nil {
		if head.Release != head.Whole.Release {
			return fmt.Errorf("the CVE list kept is current to %s and read whole from %s, and does not say what keeping it current did", head.Release, head.Whole.Release)
		}
		return nil
	}
	over, err := readRelease(t.Over)
	if err != nil {
		return fmt.Errorf("the CVE list kept is said to be kept current from a copy of a release that is none: %w", err)
	}
	current, err := readRelease(head.Release)
	if err != nil {
		return err
	}
	read, err := readRelease(head.Whole.Release)
	if err != nil {
		return err
	}
	switch {
	case !over.at().Before(current.at()) || over.at().Before(read.at()):
		return fmt.Errorf("the CVE list kept is said to be kept current to %s from a copy of %s, the whole list read from %s", head.Release, t.Over, head.Whole.Release)
	case min(t.Given, t.Same, t.Replaced, t.Added, t.Removed, t.NotKept, t.Untouched) < 0:
		return errors.New("the CVE list kept counts fewer than no CVEs in what keeping it current did")
	case t.Given != t.Same+t.Replaced+t.Added+t.Removed+t.NotKept:
		return fmt.Errorf("the CVE list kept counts %d CVEs that changed, and %d by what became of them", t.Given, t.Same+t.Replaced+t.Added+t.Removed+t.NotKept)
	case n.Records != t.Untouched+t.Same+t.Replaced+t.Added:
		return fmt.Errorf("the CVE list kept counts %d CVEs, and %d left, held, replaced, or added by keeping it current", n.Records, t.Untouched+t.Same+t.Replaced+t.Added)
	}
	return nil
}
