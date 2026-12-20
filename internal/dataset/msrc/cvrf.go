// internal/dataset/msrc/cvrf.go

package msrc

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/pkgversion"
)

// documentsListing is Microsoft's listing of its monthly CVRF documents,
// each a month's security updates as Microsoft has revised them since.
const documentsListing = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"

const (
	// documentsStanding is what holding data fetched from the monthly
	// documents says of it, which every report shows.
	documentsStanding = "fetched from Microsoft's monthly CVRF documents, as the Security Update Guide's address answers that it is gone"

	// documentsAttribution is owatch's attribution of data fetched from the
	// monthly documents, naming the address it is fetched from.
	documentsAttribution = "Microsoft Security Response Center, monthly CVRF documents, " + documentsListing

	// maxDocumentsListing bounds the listing, 55 KB of 218 documents on
	// 2026-11-29, 253 bytes an entry; maxDocuments bounds the documents it
	// may name, 218 then and 12 more a year.
	maxDocumentsListing = 256 << 10
	maxDocuments        = 512

	// maxDocumentsFetched bounds the documents together: 322 MiB on
	// 2026-11-29, of which the eleven documents of 2026 were 122 MB, as
	// Microsoft revises recent documents to add products.
	maxDocumentsFetched = 1 << 30
)

// The types of a document's threats and remediations that Keep reads.
// Microsoft writes an update's article in two forms: a remediation of type
// remedyArticle whose subtype is the update's KB, and one of type
// remedyArticleDescribed with no subtype whose description is the KB. The
// 218 documents of 2026-11-30 held 80,786 of the first and 60,707 of the
// second.
const (
	threatImpact           = 0
	threatSeverity         = 3
	remedyVendorFix        = 2
	remedyArticle          = 3
	remedyArticleDescribed = 6
)

// documentLayouts are the forms a document writes a time in: with no zone,
// read as UTC, and in UTC marked Z, which Microsoft writes in 40 of its 218
// documents on 2026-11-29, those of 2016 on among them.
var documentLayouts = []string{"2006-01-02T15:04:05", "2006-01-02T15:04:05Z"}

type (
	// tracking is what a document states of itself that is read: when it
	// was first released.
	tracking struct {
		InitialReleaseDate string `json:"InitialReleaseDate"`
	}

	// productTree is a document's products, each named once.
	productTree struct {
		FullProductName []struct {
			ProductID string `json:"ProductID"`
			Value     string `json:"Value"`
		} `json:"FullProductName"`
	}

	// ofProducts is the products a part of a vulnerability is of.
	ofProducts struct {
		ProductID []string `json:"ProductID"`
	}

	// text is a document's text, as a description writes it.
	text struct {
		Value string `json:"Value"`
	}

	// vulnerability is one vulnerability of a document, as far as Keep
	// reads it.
	vulnerability struct {
		CVE             string        `json:"CVE"`
		Title           text          `json:"Title"`
		Threats         []threat      `json:"Threats"`
		CVSSScoreSets   []scoreSet    `json:"CVSSScoreSets"`
		Remediations    []remediation `json:"Remediations"`
		ProductStatuses []ofProducts  `json:"ProductStatuses"`
		RevisionHistory []struct {
			Date string `json:"Date"`
		} `json:"RevisionHistory"`
	}

	// threat is a vulnerability's severity or impact for some products.
	threat struct {
		ofProducts
		Type        int  `json:"Type"`
		Description text `json:"Description"`
	}

	// scoreSet is a vulnerability's CVSS vector for some products.
	scoreSet struct {
		ofProducts
		Vector string `json:"Vector"`
	}

	// remediation is an update that fixes a vulnerability for some
	// products, or the article of one.
	remediation struct {
		ofProducts
		Type        int    `json:"Type"`
		SubType     string `json:"SubType"`
		Description text   `json:"Description"`
		URL         string `json:"URL"`
		FixedBuild  string `json:"FixedBuild"`
	}
)

// keepDocuments reads the documents and writes p's vulnerabilities as owatch
// keeps them, in two passes: the first picks the products of p the documents
// name, and the second keeps their vulnerabilities.
func keepDocuments(fetched io.ReaderAt, size int64, p product, w io.Writer) error {
	all := windowsProducts{names: map[string]string{}, bases: map[string]map[string]int{}}
	if err := eachDocument(io.NewSectionReader(fetched, 0, size), all.tree, all.vulnerability); err != nil {
		return err
	}
	picked := all.picked(p)
	if len(picked) == 0 {
		return errors.New("the monthly CVRF documents name no Windows product of this host's build, architecture, and installation type")
	}
	d := documentEntries{base: p.base, picked: picked, entries: map[string]*entry{}, named: map[string]time.Time{}}
	if err := eachDocument(io.NewSectionReader(fetched, 0, size), d.document, d.vulnerability); err != nil {
		return err
	}
	head := keptHeader{Format: keptFormat, Release: p.release()}
	records, err := d.records(&head)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return errors.New("the monthly CVRF documents give no vulnerability of this host's product named by a CVE or an advisory")
	}
	if head.Product, err = productsNamed(maps.Values(picked)); err != nil {
		return err
	}
	return dataset.WriteKept(w, head, records)
}

// listDocuments reads Microsoft's listing of its monthly documents for the
// address of each, in the order it gives them. A listing of none, an entry
// with no address, an address named twice, and more documents than the
// dataset may take are refused before any document is asked for.
func listDocuments(r io.Reader, _ *url.URL) ([]string, error) {
	var l struct {
		Value []struct {
			ID      string `json:"ID"`
			CvrfURL string `json:"CvrfUrl"`
		} `json:"value"`
	}
	if err := json.NewDecoder(r).Decode(&l); err != nil {
		return nil, fmt.Errorf("not Microsoft's listing of its documents: %w", err)
	}
	switch {
	case len(l.Value) == 0:
		return nil, errors.New("the listing names no document")
	case len(l.Value) > maxDocuments:
		return nil, fmt.Errorf("the listing names %d documents, more than the %d the dataset may take", len(l.Value), maxDocuments)
	}
	seen := map[string]bool{}
	pages := make([]string, 0, len(l.Value))
	for _, d := range l.Value {
		switch {
		case d.CvrfURL == "":
			return nil, fmt.Errorf("the listing gives document %s no address", dataset.Printable(d.ID))
		case seen[d.CvrfURL]:
			return nil, fmt.Errorf("the listing names %s twice", dataset.Printable(d.CvrfURL))
		}
		seen[d.CvrfURL] = true
		pages = append(pages, d.CvrfURL)
	}
	return pages, nil
}

// eachDocument reads the documents one after another, as a fetch writes
// them, and gives tree each one's tracking and products and each its
// vulnerabilities one at a time, so no document is held whole. A page
// that is not a document, one that names no products, and one that names
// its vulnerabilities before its products, are refused.
func eachDocument(r io.Reader, tree func(tracking, productTree) error, each func(vulnerability) error) error {
	dec := json.NewDecoder(r)
	for n := 1; ; n++ {
		opens, err := dec.Token()
		switch {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return fmt.Errorf("document %d is not a CVRF document: %w", n, err)
		case opens != json.Delim('{'):
			return fmt.Errorf("document %d is not a CVRF document: it is not an object", n)
		}
		if err := readDocument(dec, tree, each); err != nil {
			return fmt.Errorf("document %d: %w", n, err)
		}
	}
}

// readDocument reads one document's members after its opening brace, and
// its closing brace.
func readDocument(dec *json.Decoder, tree func(tracking, productTree) error, each func(vulnerability) error) error {
	var t tracking
	treed := false
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		switch key {
		case "DocumentTracking":
			err = dec.Decode(&t)
		case "ProductTree":
			var products productTree
			if err = dec.Decode(&products); err == nil {
				treed = true
				err = tree(t, products)
			}
		case "Vulnerability":
			if !treed {
				return errors.New("it names its vulnerabilities before its products")
			}
			err = eachVulnerability(dec, each)
		default:
			var skipped json.RawMessage
			err = dec.Decode(&skipped)
		}
		if err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	if !treed {
		return errors.New("it names no products")
	}
	return nil
}

// eachVulnerability reads a document's array of vulnerabilities one at a
// time, giving them to each in turn.
func eachVulnerability(dec *json.Decoder, each func(vulnerability) error) error {
	if _, err := dec.Token(); err != nil {
		return err
	}
	for dec.More() {
		var v vulnerability
		if err := dec.Decode(&v); err != nil {
			return err
		}
		if err := each(v); err != nil {
			return fmt.Errorf("%s: %w", dataset.Printable(v.CVE), err)
		}
	}
	_, err := dec.Token()
	return err
}

// windowsProducts is what the documents state of each Windows product: its
// name, and how many of its ordinary fixed builds are on each base.
type windowsProducts struct {
	names map[string]string
	bases map[string]map[string]int
}

// tree notes the name of each Windows product a document names, its spaces
// folded, as Microsoft writes a name with one space or two.
func (w *windowsProducts) tree(_ tracking, t productTree) error {
	for _, n := range t.FullProductName {
		name := strings.Join(strings.Fields(n.Value), " ")
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "windows 10") || strings.HasPrefix(lower, "windows 11") || strings.HasPrefix(lower, "windows server") {
			if _, ok := w.names[n.ProductID]; !ok {
				w.names[n.ProductID] = name
			}
		}
	}
	return nil
}

// vulnerability counts the base of each ordinary fixed build v gives a
// Windows product.
func (w *windowsProducts) vulnerability(v vulnerability) error {
	for _, r := range v.Remediations {
		if r.Type != remedyVendorFix || kindOf(r.SubType) != "" {
			continue
		}
		base, err := pkgversion.WindowsBase(r.FixedBuild)
		if err != nil {
			continue
		}
		for _, id := range r.ProductID {
			if _, ok := w.names[id]; !ok {
				continue
			}
			if w.bases[id] == nil {
				w.bases[id] = map[string]int{}
			}
			w.bases[id][base]++
		}
	}
	return nil
}

// picked is the products of p, by identifier and name: each Windows product
// whose ordinary fixed builds are mostly on p's base, and whose name states
// p's architecture and installation type. A product whose two most common
// bases are as common has no base, and is not picked.
func (w windowsProducts) picked(p product) map[string]string {
	picked := map[string]string{}
	for id, name := range w.names {
		if baseOf(w.bases[id]) == p.base && archOfName(name) == p.arch && installationOfName(name) == p.installation {
			picked[id] = name
		}
	}
	return picked
}

// baseOf is the base most of counts are on, or none when two are as common.
func baseOf(counts map[string]int) string {
	best, tied := "", false
	for base, n := range counts {
		switch {
		case best == "" || n > counts[best]:
			best, tied = base, false
		case n == counts[best]:
			tied = true
		}
	}
	if tied {
		return ""
	}
	return best
}

// archOfName is the architecture a product's name states, as the guide names
// it, and a server's when it states none, since Windows Server is built for
// x64 alone from Windows Server 2016 on.
func archOfName(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "x64-based"):
		return "x64"
	case strings.Contains(lower, "32-bit"):
		return "x86"
	case strings.Contains(lower, "arm64-based"):
		return "ARM"
	case strings.HasPrefix(lower, "windows server"):
		return "x64"
	}
	return ""
}

// installationOfName is the installation type a product's name states, as
// Windows states it.
func installationOfName(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "server core"):
		return "Server Core"
	case strings.Contains(lower, "server"):
		return "Server"
	}
	return "Client"
}

// documentEntries is what Keep keeps of the picked products'
// vulnerabilities as it reads the documents: the release of the document
// being read, each vulnerability's entry in the newest document that names
// it for the picked products, the release of the newest document that names
// it for any product, and how many identifiers were left out.
type documentEntries struct {
	base     string
	picked   map[string]string
	released time.Time
	entries  map[string]*entry
	named    map[string]time.Time
	leftIDs  int
}

// entry is a vulnerability as kept from the entries that name it, the
// newest document's or the guide's rows: what is kept, what its source
// states of it, a document its title alone, the fixed builds left out of it, the release of its
// document, where its entries are, and why they cannot be kept together,
// which for a document counts only once no newer document names it.
type entry struct {
	k        kept
	stated   titled
	left     int
	released time.Time
	where    string
	conflict error
}

// document notes the release of the document whose vulnerabilities follow.
func (d *documentEntries) document(t tracking, _ productTree) error {
	if t.InitialReleaseDate == "" {
		return errors.New("it states no release")
	}
	released, err := documentTime(t.InitialReleaseDate)
	if err != nil {
		return fmt.Errorf("its release: %w", err)
	}
	d.released = released
	return nil
}

// vulnerability keeps v when it is of a picked product, in place of an entry
// from an older document or merged with another entry of the same
// document, which keeps the first title either states, or counts its
// identifier left out. Every v is noted as named by
// the document, whatever its products, since a newer document that names a
// vulnerability without the picked products takes them out of it.
func (d *documentEntries) vulnerability(v vulnerability) error {
	if newest, ok := d.named[v.CVE]; !ok || d.released.After(newest) {
		d.named[v.CVE] = d.released
	}
	if !v.of(d.picked) {
		return nil
	}
	if !identified(v.CVE) {
		d.leftIDs++
		return nil
	}
	k, left, err := v.kept(d.picked, d.base)
	if err != nil {
		return err
	}
	switch e, ok := d.entries[v.CVE]; {
	case !ok || d.released.After(e.released):
		d.entries[v.CVE] = &entry{k: k, stated: titled{Title: v.Title.Value}, left: left, released: d.released, where: "in the document of " + d.released.Format(time.RFC3339)}
	case d.released.Equal(e.released):
		e.merge(k, left)
		e.stated.Title = cmp.Or(e.stated.Title, v.Title.Value)
	}
	return nil
}

// merge keeps in e another entry of its vulnerability from where e's are, k,
// so nothing either states is lost: every fix of both, each of k's stating
// k's severity where it is not e's, a severity only one gives as the
// vulnerability's, and the later time either was modified. Two entries that
// give the vulnerability two publish times, impacts, or vectors are a
// conflict, since one is kept and nothing says which; in a document it
// stands only if no newer document names the vulnerability.
func (e *entry) merge(k kept, left int) {
	for _, field := range []struct{ name, held, other string }{
		{"publish time", e.k.Published, k.Published},
		{"impact", e.k.Impact, k.Impact},
		{"vector", e.k.Vector, k.Vector},
	} {
		if field.held != field.other && e.conflict == nil {
			e.conflict = fmt.Errorf("%s is named twice %s with two of its %s, %s and %s", e.k.ID, e.where, field.name, dataset.Printable(field.held), dataset.Printable(field.other))
		}
	}
	if e.conflict != nil {
		return
	}
	if e.k.Severity == "" {
		e.k.Severity = k.Severity
	}
	if later(k.Modified, e.k.Modified) {
		e.k.Modified = k.Modified
	}
	for _, f := range k.Fixes {
		if k.Severity != "" && k.Severity != e.k.Severity {
			f.Severity = k.Severity
		}
		if !slices.Contains(e.k.Fixes, f) {
			e.k.Fixes = append(e.k.Fixes, f)
		}
	}
	slices.SortFunc(e.k.Fixes, func(a, b fix) int {
		return cmp.Or(strings.Compare(a.KB, b.KB), strings.Compare(a.Build, b.Build), strings.Compare(a.Severity, b.Severity))
	})
	e.left += left
}

// records is every vulnerability kept, in the order of their identifiers,
// counted in head as keptRecords counts them. A vulnerability a newer document
// names without the picked products is not theirs: Microsoft restates a
// vulnerability it named against the wrong products for those it affects,
// as the September 2022 document does CVE-2020-35538 for CBL-Mariner alone
// after August's named it against Windows. A vulnerability whose newest
// document names it twice in conflict is refused.
func (d *documentEntries) records(head *keptHeader) ([]kept, error) {
	maps.DeleteFunc(d.entries, func(id string, e *entry) bool { return d.named[id].After(e.released) })
	head.LeftIDs = d.leftIDs
	return keptRecords(d.entries, head)
}

// keptRecords is every vulnerability of entries, in the order of their
// identifiers, each with what its source states of it, read at its page in
// the guide. It counts in head the records, the fixed builds left out of
// them, and what of their statements cannot be kept. One whose entries are in conflict is
// refused.
func keptRecords(entries map[string]*entry, head *keptHeader) ([]kept, error) {
	var records []kept
	for _, id := range slices.Sorted(maps.Keys(entries)) {
		e := entries[id]
		if e.conflict != nil {
			return nil, e.conflict
		}
		e.k.statement = e.stated.statement(pageOf(id), &head.left)
		records = append(records, e.k)
		head.LeftBuilds += e.left
	}
	head.Records = len(records)
	return records, nil
}

// later reports whether a is a later time than b. A time that does not parse
// was refused when its vulnerability was kept, so it is never later.
func later(a, b string) bool {
	at, errA := time.Parse(time.RFC3339, a)
	bt, errB := time.Parse(time.RFC3339, b)
	return errA == nil && errB == nil && at.After(bt)
}

// productsNamed is the products what is kept is of, as its header names them:
// each name once, in order, joined by "and".
func productsNamed(names iter.Seq[string]) (string, error) {
	product := strings.Join(slices.Compact(slices.Sorted(names)), " and ")
	return product, dataset.CheckText("the product", product)
}

// of reports whether v names a fix or a status of any of picked.
func (v vulnerability) of(picked map[string]string) bool {
	for _, r := range v.Remediations {
		if r.ofAny(picked) {
			return true
		}
	}
	for _, s := range v.ProductStatuses {
		if s.ofAny(picked) {
			return true
		}
	}
	return false
}

// ofAny reports whether the part is of any of picked.
func (o ofProducts) ofAny(picked map[string]string) bool {
	return slices.ContainsFunc(o.ProductID, func(id string) bool {
		_, ok := picked[id]
		return ok
	})
}

// kept is v as owatch keeps it for the picked products on base, judged as
// the guide's rows are, with how many of its fixed builds were left out.
func (v vulnerability) kept(picked map[string]string, base string) (kept, int, error) {
	published, err := v.published()
	if err != nil {
		return kept{}, 0, err
	}
	k := kept{ID: v.CVE, Published: published, Modified: published}
	if k.Severity, err = only("severity", v.threats(threatSeverity, picked)); err != nil {
		return kept{}, 0, err
	}
	if k.Impact, err = only("impact", v.threats(threatImpact, picked)); err != nil {
		return kept{}, 0, err
	}
	var vectors []string
	for _, s := range v.CVSSScoreSets {
		if s.ofAny(picked) {
			vectors = append(vectors, s.Vector)
		}
	}
	if k.Vector, err = only("vector", vectors); err != nil {
		return kept{}, 0, err
	}
	fixes, left, err := v.fixes(picked, base)
	if err != nil {
		return kept{}, 0, err
	}
	k.Fixes = fixes
	if _, _, err := k.valid(); err != nil {
		return kept{}, 0, err
	}
	return k, left, nil
}

// published is the earliest time v was revised, the time it was published,
// as RFC 3339 in UTC, in whichever form the document writes it; only its day
// is read.
func (v vulnerability) published() (string, error) {
	var earliest time.Time
	for _, r := range v.RevisionHistory {
		t, err := documentTime(r.Date)
		if err != nil {
			return "", fmt.Errorf("its revision: %w", err)
		}
		if earliest.IsZero() || t.Before(earliest) {
			earliest = t
		}
	}
	if earliest.IsZero() {
		return "", errors.New("it states no revision")
	}
	return earliest.Format(time.RFC3339), nil
}

// documentTime is a time as a document writes it, in one of
// documentLayouts, as UTC. Any other form is refused, since nothing says
// which time it is.
func documentTime(s string) (time.Time, error) {
	for _, layout := range documentLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("%q is not a time as a document writes one", dataset.Printable(s))
}

// threats is the descriptions of v's threats of type for the picked
// products.
func (v vulnerability) threats(kind int, picked map[string]string) []string {
	var values []string
	for _, t := range v.Threats {
		if t.Type == kind && t.ofAny(picked) {
			values = append(values, t.Description.Value)
		}
	}
	return values
}

// only is the one value of what among values, none when values give none,
// and an error when they give two.
func only(what string, values []string) (string, error) {
	one := ""
	for _, v := range values {
		switch {
		case v == "" || v == one:
		case one == "":
			one = v
		default:
			return "", fmt.Errorf("it names two of its %s, %s and %s", what, dataset.Printable(one), dataset.Printable(v))
		}
	}
	return one, nil
}

// fixes is each update that fixes v for the picked products, each distinct
// update kept once, in the order of its KB and then its build, with its
// article where the document names one, its build moved onto base, and its
// kind, and how many builds were left out as not four numbers.
func (v vulnerability) fixes(picked map[string]string, base string) ([]fix, int, error) {
	articles, described := map[string]string{}, map[string]string{}
	for _, r := range v.Remediations {
		switch {
		case !r.ofAny(picked):
		case r.Type == remedyArticle:
			articles[r.SubType] = r.URL
		case r.Type == remedyArticleDescribed && r.SubType == "":
			described[r.Description.Value] = r.URL
		}
	}
	// An update with an article in both forms keeps the first form's.
	for kb, url := range described {
		if _, ok := articles[kb]; !ok {
			articles[kb] = url
		}
	}
	var fixes []fix
	left := 0
	for _, r := range v.Remediations {
		if r.Type != remedyVendorFix || !r.ofAny(picked) {
			continue
		}
		f := fix{KB: r.Description.Value, URL: articles[r.Description.Value], Kind: kindOf(r.SubType)}
		if r.FixedBuild != "" {
			build, err := pkgversion.WindowsOnBase(r.FixedBuild, base)
			if err != nil {
				left++
			}
			f.Build = build
		}
		if err := f.valid(base); err != nil {
			return nil, 0, err
		}
		if !slices.Contains(fixes, f) {
			fixes = append(fixes, f)
		}
	}
	slices.SortFunc(fixes, func(a, b fix) int { return cmp.Or(strings.Compare(a.KB, b.KB), strings.Compare(a.Build, b.Build)) })
	return fixes, left, nil
}
