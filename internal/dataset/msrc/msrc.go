// internal/dataset/msrc/msrc.go

// Package msrc is Microsoft's Security Update Guide as a dataset, read from
// its monthly CVRF documents when the guide's address is gone: the CVEs and
// advisories of the Windows product a host runs, every product its build,
// architecture, and installation type name, each with the builds of the
// updates that fix it, kept in a form that names no source, and given to
// matching as records of the host's system. It is also the guide's rows of
// the Windows Subsystem for Linux, for a Linux host under it.
package msrc

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/pkgversion"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	guideID = "msrc-windows"

	// guide is the Security Update Guide's rows of affected products, one
	// row for each vulnerability of each product.
	guide = "https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct"

	// pageSize is how many rows each page asks for: about 1.9 MB a page on
	// 2026-11-28.
	pageSize = 1000

	// titlesName names the guide's rows of vulnerabilities, each with its
	// title and what else the guide states of it, at the address beside the
	// rows of affected products, which state no title.
	titlesName = "vulnerability"

	// titlesPerPage is how many vulnerabilities one request for titles
	// names: on 2026-12-09 the guide answered an address naming 300 and
	// refused one naming 400, of 8.9 KB, as too long. titlePages is the most
	// such requests a page of rows may need, were each row of it another
	// vulnerability.
	titlesPerPage = 300
	titlePages    = (pageSize + titlesPerPage - 1) / titlesPerPage

	// vulnerabilityPage and advisoryPage are the addresses of a
	// vulnerability's page and an advisory's in the guide, before its
	// identifier, where its title is read.
	vulnerabilityPage = "https://msrc.microsoft.com/update-guide/vulnerability/"
	advisoryPage      = "https://msrc.microsoft.com/update-guide/advisory/"

	// keptFormat is the form of what is kept, written in its header. Data
	// kept in another is refused until it is refreshed.
	keptFormat = 3

	// maxListing bounds the listing and each answer read on the way to it,
	// one row and the count: about 2 KiB on 2026-11-28.
	maxListing = 64 << 10

	// maxProducts bounds the products one base, architecture, and
	// installation type may name, each of which the lead asks one answer
	// to find: on 2026-11-30 every such key of Windows 10, Windows 11, and
	// Windows Server named one, and the most of any key with an
	// architecture was three, 5.0.0 on x86 naming Windows Vista and the
	// 32-bit Malicious Software Removal Tool.
	maxProducts = 8

	// productPages and productFetched bound one product's pages and what
	// they hold: Windows Server 2019 (Server Core installation), the most of
	// any product read on 2026-11-30, was 7,131 rows in 8 pages of 10.4 MiB.
	// maxPages and maxFetched, the most the guide's place may serve, are
	// those of maxProducts products, so no product the lead may find is
	// refused for room. The titles are held to the same room: Windows
	// Server 2019's 8 pages of rows and the 27 of their vulnerabilities'
	// titles were 30.6 MiB together on 2026-12-09.
	productPages   = 16
	productFetched = 64 << 20
	maxPages       = maxProducts * productPages
	maxFetched     = maxProducts * productFetched

	// maxKept bounds what is kept, compressed, and maxExpanded what it may
	// expand to: Windows Server 2019's was kept as 314 KiB compressed and
	// Windows 11 26H2's as 103 KiB on 2026-12-18, each with every
	// vulnerability's description.
	maxKept     = 4 << 20
	maxExpanded = 64 << 20

	license     = "No license stated for the data; owatch keeps facts of each vulnerability, its title, and what Microsoft states of it in a sentence, a mitigation, or a workaround"
	attribution = "Microsoft Security Update Guide, https://msrc.microsoft.com/update-guide"
)

// The kinds of update a fix is kept as when the build Windows reports cannot
// show it installed, so its build is kept and not compared. Every other
// update is ordinary, and its build is compared.
const (
	// kindHotpatch is a hotpatch, which a host enrolled in hotpatching
	// installs without the build an ordinary update brings.
	kindHotpatch = "hotpatch"

	// kindServicingStack is a servicing stack update, which updates the
	// component that installs updates and does not move the build Windows
	// reports.
	kindServicingStack = "servicing stack"
)

// installationFilters pick a product of a build and architecture by its
// installation type, as Windows states it: the guide names a Server Core
// installation as a product of its own.
var installationFilters = map[string]string{
	"Client":      "not contains(product,'Server')",
	"Server":      "contains(product,'Server') and not contains(product,'Server Core')",
	"Server Core": "contains(product,'Server Core')",
}

// guideArchitectures name each architecture a host is named by as the guide
// names it.
var guideArchitectures = map[string]string{"amd64": "x64", "386": "x86", "arm64": "ARM"}

// advisoryPattern is the identifier of a Microsoft security advisory, as
// ADV230002, which the guide gives in place of a CVE.
var advisoryPattern = regexp.MustCompile(`^ADV[0-9]{6}$`)

type (
	// Guide is the Security Update Guide as a dataset of the host's
	// product.
	Guide struct{}

	// product is the product of the guide a host runs: its base build, as
	// 10.0.26300.0, its architecture as the guide names it, and its
	// installation type.
	product struct{ base, arch, installation string }

	// page is the guide's answer: the count of rows the query matches, and
	// rows of it.
	page struct {
		Count *int  `json:"@odata.count"`
		Value []row `json:"value"`
	}

	// row is one vulnerability of one product as the guide gives it.
	row struct {
		ID        string    `json:"id"`
		CVE       string    `json:"cveNumber"`
		Initial   string    `json:"initialReleaseDate"`
		Released  string    `json:"releaseDate"`
		Product   string    `json:"product"`
		ProductID int       `json:"productId"`
		Base      string    `json:"baseProductVersion"`
		Arch      string    `json:"architecture"`
		Severity  string    `json:"severity"`
		Impact    string    `json:"impact"`
		Vector    string    `json:"vectorString"`
		Articles  []article `json:"kbArticles"`
	}

	// article is an update that fixes a row's vulnerability.
	article struct {
		Name        string `json:"articleName"`
		URL         string `json:"articleUrl"`
		Download    string `json:"downloadName"`
		DownloadURL string `json:"downloadUrl"`
		Build       string `json:"fixedBuildNumber"`
	}

	// titlePage is the guide's answer of vulnerabilities: the count the
	// query matches, and each of them.
	titlePage struct {
		Count *int     `json:"@odata.count"`
		Value []titled `json:"value"`
	}

	// titled is a vulnerability as the guide titles it, with what else its
	// record states of it: the component it is in, the weaknesses it is
	// classed by, whether it is exploited, and its articles.
	titled struct {
		CVE       string   `json:"cveNumber"`
		Title     string   `json:"cveTitle"`
		Tag       string   `json:"tag"`
		CWEs      []string `json:"cweList"`
		Exploited string   `json:"exploited"`
		Articles  []noted  `json:"articles"`
	}

	// noted is an article of a vulnerability's record: its type, and its
	// text, written in HTML.
	noted struct {
		Type        string `json:"articleType"`
		Description string `json:"description"`
	}

	// keptHeader opens what is kept: its form, the release it was kept for,
	// the product the guide named, how many records follow, how many rows
	// and fixed builds the guide gave that were left out, and what of the
	// vulnerabilities' own statements was.
	keptHeader struct {
		Format     int    `json:"format"`
		Release    string `json:"release"`
		Product    string `json:"product"`
		Records    int    `json:"records"`
		LeftIDs    int    `json:"left_ids"`
		LeftBuilds int    `json:"left_builds"`
		left
	}

	// kept is a vulnerability as owatch keeps it, with what the guide
	// states of it.
	kept struct {
		ID        string `json:"id"`
		Published string `json:"published"`
		Modified  string `json:"modified"`
		Severity  string `json:"severity,omitempty"`
		Impact    string `json:"impact,omitempty"`
		Vector    string `json:"vector,omitempty"`
		statement
		Fixes []fix `json:"fixes,omitempty"`
	}

	// fix is an update that fixes a kept vulnerability: its KB, its article,
	// the build it brings the product to on the product's own base, or none
	// where the guide states none, its kind when its build is not compared,
	// and its own severity when it is not the vulnerability's: Microsoft's
	// monthly documents can name a vulnerability twice in one document
	// with different severities, and each is kept with the update its
	// entry names, so neither is lost.
	fix struct {
		KB       string `json:"kb"`
		URL      string `json:"url,omitempty"`
		Build    string `json:"build,omitempty"`
		Kind     string `json:"kind,omitempty"`
		Severity string `json:"severity,omitempty"`
	}
)

// ID names the dataset.
func (Guide) ID() string { return guideID }

// AppliesTo reports whether host runs a Windows product the guide could name.
func (Guide) AppliesTo(host *osfingerprint.OSInfo) bool {
	_, err := productOf(host)
	return err == nil
}

// Gives is what the guide gives a run.
func (Guide) Gives() string { return "matching of the host's Windows build" }

// MaxBytes is the most what is kept may hold, compressed.
func (Guide) MaxBytes() int64 { return maxKept }

// FetchMaxBytes is the most either place may serve: the monthly documents,
// the larger, since the guide's own place states its own.
func (Guide) FetchMaxBytes() int64 { return maxDocumentsFetched }

// Manager is the manager of the system the guide's builds name.
func (Guide) Manager() string { return softwarelist.ManagerWindows }

// Combining is how records combine: a build that has reached any ordinary
// fix of a vulnerability has it.
func (Guide) Combining() vulnrecord.Combining { return vulnrecord.FixClears }

// Release is the product a match of host reads, as its build, architecture,
// and installation type, which the version of what was kept states.
func (Guide) Release(host *osfingerprint.OSInfo) (string, error) {
	p, err := productOf(host)
	if err != nil {
		return "", err
	}
	return p.release(), nil
}

// Systems is the host's Windows at its full build, the one unit the guide's
// records name, and none it cannot judge.
func (Guide) Systems(host *osfingerprint.OSInfo) ([]softwarelist.SoftwareEntry, []vulnmatch.System) {
	if _, err := productOf(host); err != nil {
		return nil, nil
	}
	return []softwarelist.SoftwareEntry{{Name: host.Platform, Version: host.PlatformVersion, Manager: softwarelist.ManagerWindows}}, nil
}

// Origin is the guide's first row of host's product in the order of product
// IDs, which leads to the count of the rows of every product of its base,
// architecture, and installation type, which names the pages they are
// fetched in, pageSize a page, whose rows name the pages of their
// vulnerabilities' titles, and then Microsoft's listing of its monthly
// documents, which names each document, tried when the guide answers that it
// holds nothing there. It is no origin at all for a host the dataset does not
// apply to, which a fetch refuses.
func (Guide) Origin(host *osfingerprint.OSInfo) dataset.Origin {
	p, err := productOf(host)
	if err != nil {
		return dataset.Origin{License: license, Attribution: attribution}
	}
	query := url.Values{"$filter": {p.filter()}, "$top": {"1"}, "$count": {"true"}, "$orderby": {"productId"}}
	return dataset.Origin{
		URL:      guide + "?" + query.Encode(),
		MaxBytes: maxFetched,
		Pages: &dataset.Pages{MaxBytes: maxListing, MaxPages: maxPages, List: list, Lead: p.lead, MaxAsks: maxProducts,
			Then: &dataset.Then{PerPage: titlePages, List: listTitles}},
		Elsewhere: []dataset.Place{{URL: documentsListing, Standing: documentsStanding, MaxBytes: maxDocumentsFetched,
			Pages:   &dataset.Pages{MaxBytes: maxDocumentsListing, MaxPages: maxDocuments, List: listDocuments, Accept: "application/json"},
			License: license, Attribution: documentsAttribution}},
		License:     license,
		Attribution: attribution,
	}
}

// productOf is the product host runs: a Windows build of four numbers, an
// architecture the guide names, and the installation type the host states,
// or, for a host named by a target that states none, a client or a server as
// its platform says.
func productOf(host *osfingerprint.OSInfo) (product, error) {
	if host == nil || host.OS != osfingerprint.OSWindows {
		return product{}, errors.New("msrc-windows is for Windows hosts")
	}
	base, err := pkgversion.WindowsBase(host.PlatformVersion)
	if err != nil {
		return product{}, fmt.Errorf("the host's build: %w", err)
	}
	arch, ok := guideArchitectures[host.Architecture]
	if !ok {
		return product{}, fmt.Errorf("the guide names no product of architecture %q", host.Architecture)
	}
	installation := host.Installation()
	if _, ok := installationFilters[installation]; !ok {
		return product{}, fmt.Errorf("the guide names no product of installation type %q", dataset.Printable(installation))
	}
	return product{base: base, arch: arch, installation: installation}, nil
}

// filter is the guide's query of the rows of p's base, architecture, and
// installation type, whose product IDs name the products p is.
func (p product) filter() string {
	return fmt.Sprintf("baseProductVersion eq '%s' and architecture eq '%s' and %s", p.base, p.arch, installationFilters[p.installation])
}

// release names the product as 10.0.26300 x64 client.
func (p product) release() string {
	return strings.TrimSuffix(p.base, ".0") + " " + p.arch + " " + strings.ToLower(p.installation)
}

// lead reads the guide's rows of p's base, architecture, and installation
// type one at a time in the order of their product IDs, for every product
// they name: the place's answer names the lowest, and each answer asked
// after it the next above the one before, until one names none. It gives the
// count of every row of those products, whatever base and architecture each
// states, since the guide names some of a product's rows by no base, by
// 10.0.0, or by a release that shares its updates. A key that names no
// product is refused, and a lead that would ask for more products than the
// dataset may take is refused by the fetch, so what is kept is never part
// of what the guide holds for the host.
func (p product) lead(answer io.Reader, at *url.URL, ask func(string) (io.Reader, error)) (string, error) {
	var named []string
	last := 0
	for {
		id, err := firstProduct(answer)
		switch {
		case err != nil:
			return "", err
		case id == 0:
			if len(named) == 0 {
				return "", errors.New("the Security Update Guide names no Windows product of this host's build, architecture, and installation type")
			}
			listing := *at
			listing.RawQuery = url.Values{"$filter": {strings.Join(named, " or ")}, "$top": {"1"}, "$count": {"true"}}.Encode()
			return listing.String(), nil
		case id <= last:
			return "", fmt.Errorf("the guide named product %d after %d, out of their order", id, last)
		}
		named, last = append(named, "productId eq "+strconv.Itoa(id)), id
		next := *at
		q := next.Query()
		q.Set("$filter", p.filter()+" and productId gt "+strconv.Itoa(id))
		next.RawQuery = q.Encode()
		if answer, err = ask(next.String()); err != nil {
			return "", err
		}
	}
}

// firstProduct is the product ID of the one row of answer, or 0 when the
// answer counts none.
func firstProduct(answer io.Reader) (int, error) {
	var a page
	if err := json.NewDecoder(answer).Decode(&a); err != nil {
		return 0, fmt.Errorf("not the guide's answer: %w", err)
	}
	switch {
	case a.Count == nil:
		return 0, errors.New("the guide's answer states no count of rows")
	case *a.Count == 0 && len(a.Value) == 0:
		return 0, nil
	case *a.Count <= 0 || len(a.Value) != 1:
		return 0, fmt.Errorf("the guide's answer counts %d rows and gives %d, not the first of them", *a.Count, len(a.Value))
	case a.Value[0].ProductID <= 0:
		return 0, fmt.Errorf("the guide's row %s names no product", dataset.Printable(a.Value[0].ID))
	}
	return a.Value[0].ProductID, nil
}

// list is listPages for the rows of a host's Windows products.
func list(r io.Reader, at *url.URL) ([]string, error) {
	return listPages(r, at, maxPages, "the guide counts no rows of the products of this host's build, architecture, and installation type")
}

// listPages reads the guide's count of the rows a query at at matches for the
// pages that hold them, in the order of their identifiers, each asking for
// the count again so the pages can be held to it. A count of none is refused
// with none rather than kept as nothing, and a count more than most pages
// hold is refused before any page is named.
func listPages(r io.Reader, at *url.URL, most int, none string) ([]string, error) {
	var l page
	if err := json.NewDecoder(r).Decode(&l); err != nil {
		return nil, fmt.Errorf("not the guide's answer: %w", err)
	}
	switch {
	case l.Count == nil:
		return nil, errors.New("the guide's answer states no count of rows")
	case *l.Count <= 0:
		return nil, errors.New(none)
	case *l.Count > most*pageSize:
		return nil, fmt.Errorf("the guide counts %d rows, more than the %d pages of %d it may take hold", *l.Count, most, pageSize)
	}
	var pages []string
	for skip := 0; skip < *l.Count; skip += pageSize {
		q := at.Query()
		q.Set("$top", strconv.Itoa(pageSize))
		q.Set("$skip", strconv.Itoa(skip))
		q.Set("$orderby", "id")
		q.Set("$count", "true")
		u := *at
		u.RawQuery = q.Encode()
		pages = append(pages, u.String())
	}
	return pages, nil
}

// listTitles reads the pages of rows fetched from the address beside at for
// the vulnerabilities they name, and names the pages of their titles: the
// guide's rows of those vulnerabilities, titlesPerPage a page, in the order
// of their identifiers. Only an identifier that is a CVE or an advisory is
// asked for, so nothing a row states is written into an address but those.
func listTitles(fetched io.Reader, _ dataset.Held, at *url.URL) (dataset.Further, error) {
	named := map[string]bool{}
	dec := json.NewDecoder(fetched)
	for {
		var pg page
		err := dec.Decode(&pg)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return dataset.Further{}, fmt.Errorf("a page is not the guide's answer: %w", err)
		}
		for _, r := range pg.Value {
			if identified(r.CVE) {
				named[r.CVE] = true
			}
		}
	}
	var pages []string
	for ids := range slices.Chunk(slices.Sorted(maps.Keys(named)), titlesPerPage) {
		u := *at
		u.Path = path.Join(path.Dir(at.Path), titlesName)
		u.RawQuery = url.Values{"$filter": {"cveNumber in ('" + strings.Join(ids, "','") + "')"}, "$top": {strconv.Itoa(pageSize)}, "$count": {"true"}}.Encode()
		pages = append(pages, u.String())
	}
	return dataset.Further{Pages: pages}, nil
}

// identified reports whether id is a CVE or an advisory, the identifiers a
// vulnerability is kept by.
func identified(id string) bool {
	return dataset.ValidCVE(id) || advisoryPattern.MatchString(id)
}

// pageOf is the address of the page of the vulnerability or advisory named
// id in the guide, where its title is read.
func pageOf(id string) string {
	if advisoryPattern.MatchString(id) {
		return advisoryPage + id
	}
	return vulnerabilityPage + id
}

// describedAt is stated as a description read at at is kept. One that cannot
// be kept is none, and counted in left.
func describedAt(stated, at string, left *dataset.Undescribed) vulnrecord.Text {
	text, cut := left.Keep(stated)
	if text == "" {
		return vulnrecord.Text{}
	}
	return vulnrecord.Text{Text: text, Cut: cut, Address: at}
}

// Keep reads what was fetched in the form of the place it came from, the
// guide's pages from the guide's own address or Microsoft's monthly CVRF
// documents from their listing, and writes the product's vulnerabilities as
// owatch keeps them, compressed with gzip, in the one form either is kept
// in. A download from anywhere else is refused.
func (g Guide) Keep(fetched dataset.Fetched, host *osfingerprint.OSInfo, w io.Writer) error {
	p, err := productOf(host)
	if err != nil {
		return err
	}
	switch fetched.From.URL {
	case g.Origin(host).URL:
		return keepPages(fetched, p, w)
	case documentsListing:
		return keepDocuments(fetched.Data, fetched.Size, p, w)
	}
	return fmt.Errorf("the data came from %s, which is neither the guide nor Microsoft's monthly documents", dataset.Printable(fetched.From.URL))
}

// keepPages reads the guide's pages of p and writes its vulnerabilities.
// Every page must state the one count the rows add up to, and no row may be
// on two pages, so pages of rows that changed while they were fetched are
// refused. A row is kept whatever base and architecture it states, since the
// guide names some of a product's rows by no base, by 10.0.0, by a release
// that shares its updates, or by no architecture; every product the rows name
// must have a row of p's base and architecture, as every product p's base
// names does, so the rows of a product it does not name are refused. A
// vulnerability named by more than one row is kept once, with what each
// states. A row whose identifier is neither a CVE nor an advisory, and a
// fixed build that is not four numbers, are left out and counted, and pages
// that leave no vulnerability are refused, since Check refuses data of none.
// Each vulnerability is kept with what the guide's record of it states,
// where it has one.
func keepPages(fetched dataset.Fetched, p product, w io.Writer) error {
	g := gathered{product: p, entries: map[string]*entry{}, names: map[string]bool{}, ofBase: map[int]bool{}}
	titles, err := readGuide(fetched, g.add)
	if err != nil {
		return err
	}
	for _, id := range slices.Sorted(maps.Keys(g.ofBase)) {
		if !g.ofBase[id] {
			return fmt.Errorf("the rows name product %d, none of whose rows is of %s on %s", id, p.base, p.arch)
		}
	}
	for id, e := range g.entries {
		e.stated = titles[id]
	}
	head := keptHeader{Format: keptFormat, Release: p.release(), LeftIDs: g.leftIDs}
	records, err := keptRecords(g.entries, &head)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return errors.New("the guide gave no vulnerability named by a CVE or an advisory")
	}
	if head.Product, err = productsNamed(maps.Keys(g.names)); err != nil {
		return err
	}
	return dataset.WriteKept(w, head, records)
}

// readGuide reads what was fetched from the guide by the address of each
// part: the pages of rows, which come first, each row given to add as
// readPages reads them, and the pages of titles after them, each
// vulnerability of which it gives by its identifier. A page of rows after
// one of titles is refused, as is a page whose address cannot be read, and
// a page of titles that is not the guide's answer or does not hold every
// vulnerability it counts. A vulnerability titled twice keeps the first.
func readGuide(fetched dataset.Fetched, add func(row) error) (map[string]titled, error) {
	rows := fetched.Size
	var after []dataset.Part
	for _, part := range fetched.Parts {
		at, err := url.Parse(part.URL)
		switch {
		case err != nil:
			return nil, fmt.Errorf("a page of the guide was fetched from an address that cannot be read: %w", err)
		case path.Base(at.Path) == titlesName:
			if after == nil {
				rows = part.Offset
			}
			after = append(after, part)
		case after != nil:
			return nil, errors.New("a page of the guide's rows follows the pages of their titles")
		}
	}
	if err := readPages(fetched.Data, rows, add); err != nil {
		return nil, err
	}
	titles := map[string]titled{}
	for _, part := range after {
		var pg titlePage
		if err := json.NewDecoder(io.NewSectionReader(fetched.Data, part.Offset, part.Size)).Decode(&pg); err != nil {
			return nil, fmt.Errorf("a page of titles is not the guide's answer: %w", err)
		}
		if pg.Count == nil || *pg.Count != len(pg.Value) {
			return nil, fmt.Errorf("a page of titles holds %d vulnerabilities, not each one the guide counts for it", len(pg.Value))
		}
		for _, t := range pg.Value {
			if _, held := titles[t.CVE]; !held {
				titles[t.CVE] = t
			}
		}
	}
	return titles, nil
}

// guidePages is the guide's pages of rows.
var guidePages = dataset.CountedPages[page, row]{Source: "the guide", Whose: "the guide's", Entry: "row",
	Total: func(pg page) *int { return pg.Count }, Entries: func(pg page) []row { return pg.Value }, ID: func(r row) string { return r.ID }}

// readPages reads the guide's pages as they were fetched and gives each row
// to add, as dataset.CountedPages reads them.
func readPages(fetched io.ReaderAt, size int64, add func(row) error) error {
	return guidePages.Read(fetched, size, add)
}

// gathered is what Keep has read of the pages of product: each
// vulnerability's entry, the identifiers left out, the names of the
// products the rows name, and for each of their product IDs whether a row
// of it is of product's base and architecture.
type gathered struct {
	product product
	entries map[string]*entry
	leftIDs int
	names   map[string]bool
	ofBase  map[int]bool
}

// add reads r, notes its product, and keeps it, merged with any row before
// it of the same vulnerability, or counts it left out.
func (g *gathered) add(r row) error {
	g.names[r.Product] = true
	g.ofBase[r.ProductID] = g.ofBase[r.ProductID] || (r.Base == g.product.base && r.Arch == g.product.arch)
	k, leftBuilds, ok, err := r.kept(g.product.base)
	switch e, held := g.entries[k.ID]; {
	case err != nil:
		return fmt.Errorf("%s: %w", dataset.Printable(r.CVE), err)
	case !ok:
		g.leftIDs++
	case held:
		e.merge(k, leftBuilds)
	default:
		g.entries[k.ID] = &entry{k: k, left: leftBuilds, where: "in the guide's rows"}
	}
	return nil
}

// kept is the row as owatch keeps it, with how many of its fixed builds
// were left out, or not ok when its identifier is neither a CVE nor an
// advisory. A fixed build is kept on the product's own base with its update
// revision, since the guide names some by a release that shares the
// product's updates, as 10.0.22621.5335 for Windows 11 23H2. An update whose
// build is left out is kept without one, since the guide named it.
func (r row) kept(base string) (kept, int, bool, error) {
	if !identified(r.CVE) {
		return kept{}, 0, false, nil
	}
	k := kept{ID: r.CVE, Published: r.Initial, Modified: r.Released, Severity: r.Severity, Impact: r.Impact, Vector: r.Vector}
	if _, _, err := k.valid(); err != nil {
		return kept{}, 0, false, err
	}
	left := 0
	for _, a := range r.Articles {
		f := fix{KB: a.Name, URL: a.URL, Kind: kindOf(a.Download)}
		if a.Build != "" {
			build, err := pkgversion.WindowsOnBase(a.Build, base)
			if err != nil {
				left++
			}
			f.Build = build
		}
		if err := f.valid(base); err != nil {
			return kept{}, 0, false, err
		}
		k.Fixes = append(k.Fixes, f)
	}
	return k, left, true, nil
}

// kindOf is the kind of the update a type names when its build is not
// compared, or none for an ordinary update, its spaces and case set aside:
// the guide writes Security Hotpatch Update, SecurityHotpatchUpdate,
// Security HotPatch Update, and AzureHotpatch for a hotpatch, and Servicing
// Stack Update and ServicingStackUpdate for a servicing stack update.
func kindOf(download string) string {
	switch folded := strings.ToLower(strings.Join(strings.Fields(download), "")); {
	case strings.Contains(folded, "hotpatch"):
		return kindHotpatch
	case strings.Contains(folded, "servicingstack"):
		return kindServicingStack
	}
	return ""
}

// valid refuses a kept vulnerability whose identifier, dates, or text are
// not as Keep keeps them, or what the guide states of it is not read at its
// own page in the guide, and gives when it was published and last modified.
func (k kept) valid() (published, modified time.Time, err error) {
	if !identified(k.ID) {
		return time.Time{}, time.Time{}, fmt.Errorf("%s is neither a CVE nor an advisory", dataset.Printable(k.ID))
	}
	if published, err = time.Parse(time.RFC3339, k.Published); err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("its published time %q is not a time", dataset.Printable(k.Published))
	}
	if modified, err = time.Parse(time.RFC3339, k.Modified); err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("its modified time %q is not a time", dataset.Printable(k.Modified))
	}
	for _, of := range []struct{ what, text string }{{"severity", k.Severity}, {"impact", k.Impact}, {"vector", k.Vector}} {
		if of.text == "" {
			continue
		}
		if err := dataset.CheckText("its "+of.what, of.text); err != nil {
			return time.Time{}, time.Time{}, err
		}
	}
	if err := k.statement.valid(pageOf(k.ID)); err != nil {
		return time.Time{}, time.Time{}, err
	}
	return published, modified, nil
}

// valid refuses a fix whose KB or article is not text, whose kind is not one
// Keep keeps, or whose build is not four numbers on base.
func (f fix) valid(base string) error {
	if err := dataset.CheckText("its KB", f.KB); err != nil {
		return err
	}
	if f.URL != "" {
		if err := dataset.CheckText("its article", f.URL); err != nil {
			return err
		}
	}
	if f.Severity != "" {
		if err := dataset.CheckText("its severity", f.Severity); err != nil {
			return err
		}
	}
	if f.Kind != "" && f.Kind != kindHotpatch && f.Kind != kindServicingStack {
		return fmt.Errorf("its kind %q is not one kept", dataset.Printable(f.Kind))
	}
	if f.Build == "" {
		return nil
	}
	if !strings.HasPrefix(f.Build, strings.TrimSuffix(base, ".0")+".") {
		return fmt.Errorf("its build %s is not on %s", dataset.Printable(f.Build), base)
	}
	_, err := pkgversion.Windows(f.Build, f.Build)
	return err
}

// Check reads what was kept whole and refuses it unless it is host's
// product's vulnerabilities as Keep keeps them.
func (g Guide) Check(data io.Reader, host *osfingerprint.OSInfo) (dataset.Facts, error) {
	return g.Records(data, host, nil)
}

// Records is Check that gives each kept vulnerability to each as records of
// the host's system, as its platform names it, one for each update that fixes
// it, named by its KB and stating what the guide states of the vulnerability. A build at
// or above any of its ordinary fixes has it. A hotpatch's build and a
// servicing stack update's are kept and not compared:
// an ordinary build can fall between a vulnerability's hotpatch fix and its
// ordinary fix, and a servicing stack update does not move the build. One
// with no ordinary fixed build is a fix named with no version, and one the
// guide names no update for, as an advisory that is not a vulnerability, is
// checked, counted in the note, and not given, since no build has or lacks
// it. One whose ordinary updates the guide states no build for is given
// last, once every update is dated, bounded as cumulative's bar settles. The
// data's date is the newest change, its newest publication the latest time a
// vulnerability was first released, its version the release, and its note
// the product the guide named and what was left out of it, and, when records
// are given, how they were judged against the end of the host's servicing:
// Check gives none and judges nothing, so the data's own note says nothing
// of a host whose support it never read.
func (Guide) Records(data io.Reader, host *osfingerprint.OSInfo, each func(vulnrecord.Record) error) (dataset.Facts, error) {
	p, err := productOf(host)
	if err != nil {
		return dataset.Facts{}, err
	}
	release := p.release()
	stored, dec, head, err := openKept(data, release)
	if err != nil {
		return dataset.Facts{}, err
	}
	var newest, newestPublished time.Time
	named, unnamed, ratedApart := map[string]bool{}, 0, 0
	later := cumulative{days: map[string]map[string]int{}, builds: map[string]string{}}
	var serviced servicing
	if each != nil {
		serviced = servicingOf(host, head.Product)
	}
	for i := range head.Records {
		var k kept
		if err := dec.Decode(&k); err != nil {
			return dataset.Facts{}, stored.Err(fmt.Errorf("vulnerability %d of %d cannot be read: %w", i+1, head.Records, err))
		}
		recs, published, modified, err := k.records(host.Platform, release, p.base, nil, serviced)
		if err != nil {
			return dataset.Facts{}, fmt.Errorf("%s: %w", dataset.Printable(k.ID), err)
		}
		if named[k.ID] {
			return dataset.Facts{}, fmt.Errorf("%s is named twice", k.ID)
		}
		named[k.ID] = true
		newest = dataset.Later(newest, modified)
		newestPublished = dataset.Later(newestPublished, published)
		if len(recs) == 0 {
			unnamed++
		}
		ratedApart += k.ratedApart()
		if err := later.take(each, k, published, recs); err != nil {
			return dataset.Facts{}, err
		}
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return dataset.Facts{}, stored.Err(errors.New("text follows the vulnerabilities the header counts"))
	}
	if err := stored.End(); err != nil {
		return dataset.Facts{}, err
	}
	if err := later.give(each, host.Platform, release, p.base, serviced); err != nil {
		return dataset.Facts{}, err
	}
	return dataset.Facts{Date: newest, NewestPublished: newestPublished, Version: release, Note: head.note(unnamed, ratedApart) + serviced.note()}, nil
}

// The product and the needs of a fix Microsoft releases to the Extended
// Security Updates program alone.
const (
	extendedProduct = "Extended Security Updates"
	extendedNeeds   = "valid license for the Extended Security Updates is required"
)

// servicing is when the host's release stops getting the fixes Microsoft
// releases, as the support of the release states its phases: the name and
// the last day of the phase whose end ends its updates for every host, and
// whether that day has passed; the last day of the extended phase after it,
// where there is one; the years of Extended Security Updates the host's
// license is read for; and the product the guide names, which goes on
// getting fixes the release no longer does. A host whose support states no
// such day is not judged, and unjudged says why.
type servicing struct {
	name, security, extended string
	ended                    bool
	license                  *osfingerprint.ESULicense
	product, unjudged        string
}

// servicingOf is the servicing of host's release, the guide naming it product.
func servicingOf(host *osfingerprint.OSInfo, product string) servicing {
	s := servicing{license: host.ESU, product: product}
	switch {
	case host.Support == nil:
		s.unjudged = "the support of its release was not read"
		return s
	case host.Support.NotStated != "":
		s.unjudged = "the support of its release is not stated: " + host.Support.NotStated
		return s
	}
	for _, p := range host.Support.Phases {
		switch p.Of {
		case osfingerprint.PhaseSecurity:
			s.name, s.security, s.ended = p.Name, p.Ends, p.Ended
		case osfingerprint.PhaseExtended:
			s.extended = p.Ends
		}
	}
	if _, err := time.Parse(time.DateOnly, s.security); err != nil {
		return servicing{unjudged: "the support of its release states no day its security support ends"}
	}
	if _, err := time.Parse(time.DateOnly, s.extended); s.extended != "" && err != nil {
		return servicing{unjudged: "the support of its release states no day its extended support ends"}
	}
	return s
}

// judge sets what a's fix of a vulnerability first released at published
// takes: the release's own fix to the end of its security support; after
// it, Extended Security Updates', which the host's own updates carry when
// its license is for the year the fix was released in, to that phase's end;
// and a fix not released for the host's edition, published for the product
// the guide names, after both.
func (s servicing) judge(a *vulnrecord.Affected, published time.Time) {
	day := published.Format(time.DateOnly)
	switch {
	case s.security == "" || day <= s.security:
	case day <= s.extended:
		a.Ecosystem, a.ByProduct, a.Needs = extendedProduct, true, extendedNeeds
		if !s.licensed(day) {
			a.Terms = vulnrecord.Subscription
		}
	default:
		a.Ecosystem, a.ByProduct, a.Terms = s.product, true, vulnrecord.NotReleased
	}
}

// licensed reports whether the host's license is for the year of Extended
// Security Updates day falls in.
func (s servicing) licensed(day string) bool {
	at := slices.IndexFunc(osfingerprint.ESUYears, func(y osfingerprint.ESUYear) bool { return day <= y.Ends })
	return at >= 0 && s.license != nil && slices.Contains(s.license.Licensed, osfingerprint.ESUYears[at].Year)
}

// note is what of the fixes s judged a note states: those released after the
// security support ended and what they take, or why they were not judged.
func (s servicing) note() string {
	switch {
	case s.unjudged != "":
		return "; fixes not judged against the end of its servicing, " + s.unjudged
	case !s.ended:
		return ""
	case s.extended != "":
		return fmt.Sprintf("; fixes released after its %s ended on %s need Extended Security Updates, to %s; those after are not released for this edition",
			s.name, s.security, s.extended)
	}
	return fmt.Sprintf("; fixes released after its %s ended on %s are not released for this edition, which has no Extended Security Updates", s.name, s.security)
}

// give gives each of records to each, when there is one to give them to.
func give(each func(vulnrecord.Record) error, records []vulnrecord.Record) error {
	if each == nil {
		return nil
	}
	for _, r := range records {
		if err := each(r); err != nil {
			return err
		}
	}
	return nil
}

// cumulative is what Records gathers to bound an ordinary update the guide
// states no build for by the build that has it, since each update of the
// product holds every one before it: for each ordinary update, how many of
// the vulnerabilities it fixes were published on each day, the build of each
// ordinary update, and the vulnerabilities held back to be bounded. A day is
// the date a publish time is written in, in its own zone: the guide writes
// one Patch Tuesday in zones up to nine hours apart, and Microsoft's monthly
// documents in none, so only the day is the same in both.
type cumulative struct {
	days   map[string]map[string]int
	builds map[string]string
	held   []kept
}

// take dates k's updates by the day it was published and gives each its
// records, or holds k back for give when every ordinary update it names has
// no build.
func (c *cumulative) take(each func(vulnrecord.Record) error, k kept, published time.Time, recs []vulnrecord.Record) error {
	day := published.Format(time.DateOnly)
	for _, f := range k.Fixes {
		c.date(f, day)
	}
	if k.unbuilt() {
		c.held = append(c.held, k)
		return nil
	}
	return give(each, recs)
}

// date counts day as one more on which f's update fixed a vulnerability
// when it is ordinary, and notes its build.
func (c *cumulative) date(f fix, day string) {
	if f.Kind != "" {
		return
	}
	if c.days[f.KB] == nil {
		c.days[f.KB] = map[string]int{}
	}
	c.days[f.KB][day]++
	if f.Build != "" {
		c.builds[f.KB] = f.Build
	}
}

// dated is the day of each ordinary update: the day most of the
// vulnerabilities it fixes were published, and the earliest such day when
// two are as common. Microsoft revises old vulnerabilities to name newer
// updates, so an update's earliest vulnerability can be years before it,
// where most of them are published with it.
func (c *cumulative) dated() map[string]string {
	dated := map[string]string{}
	for kb, counts := range c.days {
		best := ""
		for day, n := range counts {
			if best == "" || n > counts[best] || (n == counts[best] && day < best) {
				best = day
			}
		}
		dated[kb] = best
	}
	return dated
}

// latest is the latest day a vulnerability kb fixes was published.
func (c *cumulative) latest(kb string) string {
	return slices.Max(slices.Collect(maps.Keys(c.days[kb])))
}

// floor is the highest ordinary build of an update dated on or before by, or
// none.
func (c *cumulative) floor(by string, dated map[string]string) (string, error) {
	floor := ""
	for kb, build := range c.builds {
		if dated[kb] > by {
			continue
		}
		higher, err := above(build, floor)
		if err != nil {
			return "", err
		}
		if higher {
			floor = build
		}
	}
	return floor, nil
}

// bar is the build that has the ordinary update kb, which the guide states no
// build for: the lowest ordinary build of an update dated after it and above
// floor, or none. kb is dated by the latest day of its vulnerabilities, so no
// update is taken as published after kb on a day kb's own vulnerabilities
// reach; a build below one dated by then is not a cumulative update of the
// product and is passed over.
func (c *cumulative) bar(kb string, dated map[string]string) (string, error) {
	by := c.latest(kb)
	floor, err := c.floor(by, dated)
	if err != nil {
		return "", err
	}
	bar := ""
	for other, build := range c.builds {
		if dated[other] <= by {
			continue
		}
		over, err := above(build, floor)
		if err != nil {
			return "", err
		}
		if !over {
			continue
		}
		if bar != "" {
			lower, err := above(bar, build)
			if err != nil {
				return "", err
			}
			if !lower {
				continue
			}
		}
		bar = build
	}
	return bar, nil
}

// give gives each the records of every vulnerability held back, each update
// with no build bounded by its bar, judged by serviced.
func (c *cumulative) give(each func(vulnrecord.Record) error, system, release, base string, serviced servicing) error {
	dated := c.dated()
	for _, k := range c.held {
		bars := map[string]string{}
		for _, f := range k.Fixes {
			if f.Build != "" || f.Kind != "" {
				continue
			}
			bar, err := c.bar(f.KB, dated)
			if err != nil {
				return fmt.Errorf("%s: %w", dataset.Printable(k.ID), err)
			}
			bars[f.KB] = bar
		}
		recs, _, _, err := k.records(system, release, base, bars, serviced)
		if err != nil {
			return fmt.Errorf("%s: %w", dataset.Printable(k.ID), err)
		}
		if err := give(each, recs); err != nil {
			return err
		}
	}
	return nil
}

// unbuilt reports whether every ordinary update k names has no build, and it
// names one.
func (k kept) unbuilt() bool {
	plain := false
	for _, f := range k.Fixes {
		switch {
		case f.Kind != "":
		case f.Build != "":
			return false
		default:
			plain = true
		}
	}
	return plain
}

// above reports whether build a is above build b, as every build is above
// none.
func above(a, b string) (bool, error) {
	if b == "" {
		return true, nil
	}
	n, err := pkgversion.Windows(a, b)
	return n > 0, err
}

// openKept opens data as what Keep kept for release: the data, a decoder of
// the vulnerabilities that follow its header, which admits no field Keep does
// not write, and the header.
func openKept(data io.Reader, release string) (*dataset.Gzipped, *json.Decoder, keptHeader, error) {
	stored, err := dataset.OpenGzipped(data, maxExpanded, "the kept guide data")
	if err != nil {
		return nil, nil, keptHeader{}, fmt.Errorf("not the guide's data kept: %w", err)
	}
	dec := json.NewDecoder(stored)
	dec.DisallowUnknownFields()
	var head keptHeader
	if err := dec.Decode(&head); err != nil {
		return nil, nil, keptHeader{}, stored.Err(fmt.Errorf("not the guide's data kept: %w", err))
	}
	return stored, dec, head, head.check(release)
}

// records are the kept vulnerability as records of system, one for each
// update that fixes it, named by its KB as the guide names the update and
// stating what the guide states of the vulnerability, after judging it as
// Keep would have kept it, when it was published, and when it
// last changed. Each ordinary fix is a record of its own, so the build that
// reaches any one of them is cleared by it, as FixClears settles; with none,
// each update is a fix named with no version, below the build bars names for
// its KB when there is one. A vulnerability the guide names no update for gives none.
// Each fix is judged by serviced by when the vulnerability was first released.
func (k kept) records(system, release, base string, bars map[string]string, serviced servicing) ([]vulnrecord.Record, time.Time, time.Time, error) {
	published, modified, err := k.valid()
	if err != nil {
		return nil, time.Time{}, time.Time{}, err
	}
	var scores []vulnrecord.Score
	if s, ok := vulnrecord.CVSS(k.Vector); ok {
		scores = []vulnrecord.Score{s}
	}
	var ordinary, unversioned []vulnrecord.Record
	for _, f := range k.Fixes {
		if err := f.valid(base); err != nil {
			return nil, time.Time{}, time.Time{}, err
		}
		if f.Severity != "" && f.Severity == k.Severity {
			return nil, time.Time{}, time.Time{}, fmt.Errorf("its update %s states the vulnerability's own severity as its own", dataset.Printable(f.KB))
		}
		rec := vulnrecord.Record{ID: "KB" + f.KB, Vulnerabilities: []string{k.ID}, Published: k.Published, Modified: k.Modified,
			Advisory: f.URL, Rating: cmp.Or(f.Severity, k.Severity), Scores: scores}
		k.state(&rec, k.ID)
		if f.Build == "" || f.Kind != "" {
			rec.Claim = vulnrecord.FixUnversioned
			bounds := []vulnrecord.Bound{{Kind: vulnrecord.From, Version: vulnrecord.First}}
			if bar := bars[f.KB]; bar != "" {
				bounds = append(bounds, vulnrecord.Bound{Kind: vulnrecord.Before, Version: bar})
			}
			rec.Affected = []vulnrecord.Affected{{Package: system, Ecosystem: release, Ranges: [][]vulnrecord.Bound{bounds}}}
			serviced.judge(&rec.Affected[0], published)
			unversioned = append(unversioned, rec)
			continue
		}
		rec.Affected = []vulnrecord.Affected{{Package: system, Ecosystem: release,
			Ranges: [][]vulnrecord.Bound{{{Kind: vulnrecord.From, Version: vulnrecord.First}, {Kind: vulnrecord.Before, Version: f.Build}}}}}
		serviced.judge(&rec.Affected[0], published)
		ordinary = append(ordinary, rec)
	}
	if len(ordinary) > 0 {
		return ordinary, published, modified, nil
	}
	return unversioned, published, modified, nil
}

// ratedApart is 1 when an update of k states a severity of its own, and 0
// otherwise, so Records can count the vulnerabilities whose updates are
// rated apart.
func (k kept) ratedApart() int {
	for _, f := range k.Fixes {
		if f.Severity != "" {
			return 1
		}
	}
	return 0
}

// check refuses a header of another form, not kept for release, counting no
// vulnerability, stating a count that cannot be, or naming a product that is
// not text.
func (h keptHeader) check(release string) error {
	switch {
	case h.Format != keptFormat:
		return fmt.Errorf("kept guide data of format %d, where this version of owatch reads %d", h.Format, keptFormat)
	case h.Release != release:
		return fmt.Errorf("the guide's data was kept for %s, not %s", dataset.Printable(h.Release), release)
	case h.Records <= 0:
		return errors.New("the guide's data kept counts no vulnerability")
	case h.LeftIDs < 0 || h.LeftBuilds < 0 || !h.leftValid():
		return errors.New("the guide's data kept states a count that cannot be")
	}
	return dataset.CheckText("the product", h.Product)
}

// note is the product the guide named, what of its rows was left out, how
// many of its vulnerabilities, unnamed, it names no update for, how many,
// ratedApart, are rated differently for different updates, and what of the
// vulnerabilities' own statements was left out.
func (h keptHeader) note(unnamed, ratedApart int) string {
	note := h.Product
	if h.LeftIDs > 0 {
		note += fmt.Sprintf("; %d left out, their identifiers neither a CVE nor an advisory", h.LeftIDs)
	}
	if h.LeftBuilds > 0 {
		note += fmt.Sprintf("; %d fixed builds left out, not four numbers", h.LeftBuilds)
	}
	if unnamed > 0 {
		note += fmt.Sprintf("; %d not matched, Microsoft naming no update for them", unnamed)
	}
	if ratedApart > 0 {
		note += fmt.Sprintf("; %d rated differently for different updates, each rating kept with its update", ratedApart)
	}
	return note + h.left.note()
}
