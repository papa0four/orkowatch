// internal/dataset/oracle/keep.go

package oracle

import (
	"cmp"
	"compress/bzip2"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/xmldoc"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	// ovalNamespace is the namespace of an OVAL document's root.
	ovalNamespace = "http://oval.mitre.org/XMLSchema/oval-definitions-5"

	// document is what a refusal calls the file.
	document = "Oracle's OVAL definitions"

	// The elements Oracle writes its tests, objects, and states as: those
	// of an installed package, and those of a file's text, by which it
	// tests that a module stream is enabled.
	packageTest, packageObject, packageState = "rpminfo_test", "rpminfo_object", "rpminfo_state"
	textTest, textObject, textState          = "textfilecontent54_test", "textfilecontent54_object", "textfilecontent54_state"

	// The operations Oracle's states use.
	lessThan, patternMatch, equals = "less than", "pattern match", "equals"

	// operatorAnd and operatorOr are how criteria join what they hold.
	operatorAnd, operatorOr = "AND", "OR"

	// patchClass is the class of every definition Oracle publishes: an
	// advisory, whose criteria state the fix.
	patchClass = "patch"

	// cveSource is the source of a reference that names a CVE, which an
	// advisory's own reference is told from.
	cveSource = "CVE"

	// moduleDir and moduleFile open and close the path of the file dnf
	// keeps a module's state in, which a test that a stream is enabled
	// reads.
	moduleDir, moduleFile = "/etc/dnf/modules.d/", ".module"

	// streamOpens, streamBetween, and streamCloses are the pattern by which
	// Oracle tests that the file holds a stream, enabled, around the stream
	// in its two places.
	streamOpens   = `\nstream\s*=\s*`
	streamBetween = `\b[\w\W]*\nstate\s*=\s*(enabled|1|true)|\nstate\s*=\s*(enabled|1|true)[\w\W]*\nstream\s*=\s*`
	streamCloses  = `\b`

	// cvss2Opens is what Oracle opens some CVSS v2.0 vectors with, which
	// the vector itself does not.
	cvss2Opens = "CVSS:2/"
)

var (
	// releaseOf is the pattern by which a state tests the major release of
	// the package that names the system's, archOf the one by which it tests
	// an architecture, and seriesOf the one by which it tests the series of
	// versions a fix is of, written as a pattern of that version's opening.
	releaseOf = regexp.MustCompile(`^\^([1-9][0-9]{0,3})$`)
	archOf    = regexp.MustCompile(`^[a-z0-9_]+$`)
	seriesOf  = regexp.MustCompile(`^\^?[0-9]+(\\?\.[0-9]+)*(\\\.)?$`)

	// statedEVR is a fixed version as a state writes it, always with its
	// epoch.
	statedEVR = regexp.MustCompile(`^[0-9]{1,10}:[^-:\s]+-[^-:\s]+$`)

	// unescaped reads the pattern of a literal as the literal.
	unescaped = strings.NewReplacer(`\.`, ".", `\-`, "-", `\+`, "+")
)

type (
	// definition is one definition element: its class, its references, of
	// which one names the advisory, the advisory's severity, the day it was
	// issued, its CVEs, and the repositories it is published in, as CPE
	// names, and its criteria. Its description, the changelog of every
	// build, is not read.
	definition struct {
		Class      string `xml:"class,attr"`
		References []struct {
			Source string `xml:"source,attr"`
			ID     string `xml:"ref_id,attr"`
		} `xml:"metadata>reference"`
		Severity string `xml:"metadata>advisory>severity"`
		Issued   struct {
			Date string `xml:"date,attr"`
		} `xml:"metadata>advisory>issued"`
		CVEs []struct {
			ID    string `xml:",chardata"`
			CVSS3 string `xml:"cvss3,attr"`
			CVSS2 string `xml:"cvss2,attr"`
		} `xml:"metadata>advisory>cve"`
		Repositories []string  `xml:"metadata>advisory>affected_cpe_list>cpe"`
		Criteria     *criteria `xml:"criteria"`
	}

	// criteria is a group of criteria: how it joins what it holds, the
	// tests it names, and the groups within it. Negate and Extends are
	// read to refuse a group that negates what it holds or extends another
	// definition, neither of which Oracle writes.
	criteria struct {
		Operator  string      `xml:"operator,attr"`
		Negate    string      `xml:"negate,attr"`
		Criterion []criterion `xml:"criterion"`
		Criteria  []criteria  `xml:"criteria"`
		Extends   []struct{}  `xml:"extend_definition"`
	}

	// criterion names a test.
	criterion struct {
		Ref    string `xml:"test_ref,attr"`
		Negate string `xml:"negate,attr"`
	}

	// test is a test element: the object it tests and the state it tests
	// it against. text says it is a test of a file's text.
	test struct {
		ID     string `xml:"id,attr"`
		Object struct {
			Ref string `xml:"object_ref,attr"`
		} `xml:"object"`
		States []struct {
			Ref string `xml:"state_ref,attr"`
		} `xml:"state"`
		text bool
	}

	// object is an object element: the package it names, or the file.
	object struct {
		ID       string `xml:"id,attr"`
		Name     string `xml:"name"`
		Filepath string `xml:"filepath"`
	}

	// state is a state element: each thing it tests of a package, nil
	// where it does not test it, or the pattern it tests a file's text by.
	// Other is whatever else it holds, which refuses it.
	state struct {
		ID        string  `xml:"id,attr"`
		EVR       *tested `xml:"evr"`
		Version   *tested `xml:"version"`
		Arch      *tested `xml:"arch"`
		Release   *tested `xml:"release"`
		Signature *tested `xml:"signature_keyid"`
		Text      *tested `xml:"text"`
		Other     []struct {
			XMLName xml.Name
		} `xml:",any"`
	}

	// tested is what a state tests one thing against, and how.
	tested struct {
		Operation string `xml:"operation,attr"`
		Value     string `xml:",chardata"`
	}

	// generator is the document's generator element, which states when the
	// file was generated.
	generator struct {
		Timestamp string `xml:"timestamp"`
	}
)

// The kinds of condition a criterion states.
const (
	// ofRelease, ofArch, and ofModule are of the host: its major release,
	// its architecture, and a module stream enabled on it.
	ofRelease = iota
	ofArch
	ofModule

	// fixedAt, signedBy, and releaseHolds are of a package: that it is
	// below a version, that Oracle's key signed it, which owatch does not
	// read, and that its release holds text.
	fixedAt
	signedBy
	releaseHolds
)

// condition is what a criterion states: its kind, the package it is of
// where it is of one, and its value, with the version the fix's series
// opens with where a fix states one.
type condition struct {
	kind         int
	pkg          string
	value, from  string
	major        int
	criterionRef string
}

// scope is the host a group of criteria is of, as the groups around it
// state: its major release, its architecture, and a module stream enabled
// on it, each unset where none states it.
type scope struct {
	major        int
	arch, module string
}

// keeper is one read of a file Oracle serves: the definitions as they are
// read, and the tests, objects, and states their criteria name, which the
// file holds after them.
type keeper struct {
	of          target
	generated   string
	definitions []definition
	tests       map[string]test
	objects     map[string]object
	states      map[string]state
}

// Keep reads the definitions Oracle serves and writes the advisories of
// host's release and architecture, one a line, compressed with gzip. Every
// definition's criteria are read, so a file whose criteria state anything
// owatch does not read is refused whole, and nothing is kept from it; an
// advisory of another release or architecture alone is left out. A file
// that is not Oracle's definitions, or holds no advisory for the host, is
// refused.
func (OVAL) Keep(fetched dataset.Fetched, host *osfingerprint.OSInfo, kept io.Writer) error {
	return keepWithin(fetched, host, kept, maxExpanded)
}

// keepWithin is Keep of a file that may expand to limit bytes.
func keepWithin(fetched dataset.Fetched, host *osfingerprint.OSInfo, kept io.Writer, limit int64) error {
	of, err := targetOf(host)
	if err != nil {
		return err
	}
	expanded := dataset.Limited(bzip2.NewReader(io.NewSectionReader(fetched.Data, 0, fetched.Size)), limit)
	if err := keepOf(expanded, of, kept); err != nil {
		if expanded.Past() {
			return fmt.Errorf("%s expand past %d bytes", document, limit)
		}
		return err
	}
	return nil
}

// keepOf is Keep of the definitions expanded, for the host of.
func keepOf(expanded io.Reader, of target, kept io.Writer) error {
	k := &keeper{of: of, tests: map[string]test{}, objects: map[string]object{}, states: map[string]state{}}
	if err := k.read(xml.NewDecoder(expanded)); err != nil {
		return err
	}
	return k.write(kept)
}

// read reads the document from its root to its end.
func (k *keeper) read(dec *xml.Decoder) error {
	if err := xmldoc.Root(dec, xml.Name{Space: ovalNamespace, Local: "oval_definitions"}, document); err != nil {
		return err
	}
	err := within(dec, func(start xml.StartElement) error {
		switch start.Name.Local {
		case "generator":
			var g generator
			if err := dec.DecodeElement(&g, &start); err != nil {
				return fmt.Errorf("the generator cannot be read: %w", err)
			}
			k.generated = strings.TrimSpace(g.Timestamp)
			return nil
		case "definitions":
			return within(dec, func(start xml.StartElement) error { return k.definition(dec, start) })
		case "tests":
			return within(dec, func(start xml.StartElement) error { return k.test(dec, start) })
		case "objects":
			return within(dec, func(start xml.StartElement) error { return k.object(dec, start) })
		case "states":
			return within(dec, func(start xml.StartElement) error { return k.state(dec, start) })
		}
		return fmt.Errorf("the document holds %s, which is no part of %s", dataset.Printable(start.Name.Local), document)
	})
	if err != nil {
		return err
	}
	return xmldoc.End(dec)
}

// within gives each the elements of the element dec has just opened, to its
// end, and refuses text between them.
func within(dec *xml.Decoder, each func(xml.StartElement) error) error {
	for {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%s end before their last element: %w", document, err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if err := each(t); err != nil {
				return err
			}
		case xml.EndElement:
			return nil
		case xml.CharData:
			if len(strings.TrimSpace(string(t))) > 0 {
				return fmt.Errorf("%s hold text between their elements", document)
			}
		}
	}
}

// definition reads the definition start opens.
func (k *keeper) definition(dec *xml.Decoder, start xml.StartElement) error {
	if start.Name.Local != "definition" {
		return fmt.Errorf("%s is not a definition", dataset.Printable(start.Name.Local))
	}
	var d definition
	if err := dec.DecodeElement(&d, &start); err != nil {
		return fmt.Errorf("a definition cannot be read: %w", err)
	}
	k.definitions = append(k.definitions, d)
	return nil
}

// test reads the test start opens, of a package or of a file's text.
func (k *keeper) test(dec *xml.Decoder, start xml.StartElement) error {
	if start.Name.Local != packageTest && start.Name.Local != textTest {
		return fmt.Errorf("%s is a test owatch does not read", dataset.Printable(start.Name.Local))
	}
	t := test{text: start.Name.Local == textTest}
	if err := dec.DecodeElement(&t, &start); err != nil {
		return fmt.Errorf("a test cannot be read: %w", err)
	}
	return put(k.tests, t.ID, t, "test")
}

// object reads the object start opens.
func (k *keeper) object(dec *xml.Decoder, start xml.StartElement) error {
	if start.Name.Local != packageObject && start.Name.Local != textObject {
		return fmt.Errorf("%s is an object owatch does not read", dataset.Printable(start.Name.Local))
	}
	var o object
	if err := dec.DecodeElement(&o, &start); err != nil {
		return fmt.Errorf("an object cannot be read: %w", err)
	}
	o.Name, o.Filepath = strings.TrimSpace(o.Name), strings.TrimSpace(o.Filepath)
	return put(k.objects, o.ID, o, "object")
}

// state reads the state start opens.
func (k *keeper) state(dec *xml.Decoder, start xml.StartElement) error {
	if start.Name.Local != packageState && start.Name.Local != textState {
		return fmt.Errorf("%s is a state owatch does not read", dataset.Printable(start.Name.Local))
	}
	var s state
	if err := dec.DecodeElement(&s, &start); err != nil {
		return fmt.Errorf("a state cannot be read: %w", err)
	}
	return put(k.states, s.ID, s, "state")
}

// put holds value by id among those of its kind, what, refusing an
// identifier that names none or names two.
func put[T any](held map[string]T, id string, value T, what string) error {
	if _, twice := held[id]; id == "" || twice {
		return fmt.Errorf("the %s %q is named twice or not at all", what, dataset.Printable(id))
	}
	held[id] = value
	return nil
}

// write writes what is kept of the definitions read: the header, each
// advisory that fixes a package for the host, in the file's order, its
// fixes confined to their repository's line, and the counts.
func (k *keeper) write(kept io.Writer) error {
	if _, err := time.Parse(generatedLayout, k.generated); err != nil {
		return fmt.Errorf("%s state %q as when they were generated, which is no time", document, dataset.Printable(k.generated))
	}
	var n counts
	held, err := k.advisories(&n)
	if err != nil {
		return err
	}
	if len(held) == 0 {
		return fmt.Errorf("%s hold no advisory for %s", document, k.of)
	}
	confine(held)
	out, err := dataset.BeginKept(kept, header{Format: keptFormat, Release: k.of.major, Arch: k.of.arch, Generated: k.generated})
	if err != nil {
		return err
	}
	for _, a := range held {
		if _, err := a.valid(); err != nil {
			return fmt.Errorf("advisory %s: %w", a.ID, err)
		}
		n.Records++
		if err := out.Add(a); err != nil {
			return err
		}
	}
	if err := out.Add(closing{End: n}); err != nil {
		return err
	}
	return out.End()
}

// advisories are the advisories read that fix a package for the host, in
// the file's order, refusing an advisory defined twice. The scores of their
// CVEs that are no vector of CVSS are counted in n.
func (k *keeper) advisories(n *counts) ([]advisory, error) {
	var held []advisory
	named := map[string]bool{}
	for _, d := range k.definitions {
		a, err := k.advisory(d, n)
		switch {
		case err != nil:
			return nil, err
		case named[a.ID]:
			return nil, fmt.Errorf("advisory %s is defined twice", a.ID)
		}
		named[a.ID] = true
		if len(a.Fixes) > 0 {
			held = append(held, a)
		}
	}
	return held, nil
}

// advisory is d as owatch keeps it for the host: with its fixes for the
// host's release and architecture, none where it has none for them. The
// scores of its CVEs that are no vector of CVSS are counted in n.
func (k *keeper) advisory(d definition, n *counts) (advisory, error) {
	a := advisory{Issued: d.Issued.Date, Severity: strings.TrimSpace(d.Severity)}
	for _, r := range d.Repositories {
		if r = strings.TrimSpace(r); r != "" {
			a.repositories = append(a.repositories, r)
		}
	}
	for _, ref := range d.References {
		if ref.Source == cveSource {
			continue
		}
		if a.ID != "" {
			return advisory{}, fmt.Errorf("a definition names the advisories %s and %s", dataset.Printable(a.ID), dataset.Printable(ref.ID))
		}
		a.ID = ref.ID
	}
	switch {
	case !idPattern.MatchString(a.ID):
		return advisory{}, fmt.Errorf("a definition names %q, which is not an advisory's identifier", dataset.Printable(a.ID))
	case d.Class != patchClass:
		return advisory{}, fmt.Errorf("advisory %s is of the class %q, where Oracle publishes patches", a.ID, dataset.Printable(d.Class))
	case d.Criteria == nil:
		return advisory{}, fmt.Errorf("advisory %s states no criteria", a.ID)
	}
	if a.Severity == "N/A" {
		a.Severity = ""
	}
	for _, c := range d.CVEs {
		cve := strings.TrimSpace(c.ID)
		if slices.ContainsFunc(a.CVEs, func(other scored) bool { return other.ID == cve }) {
			continue
		}
		s := scored{ID: cve}
		for _, vector := range []string{vectorOf(c.CVSS3, vulnrecord.ScoreCVSS3, n), vectorOf(c.CVSS2, vulnrecord.ScoreCVSS2, n)} {
			if vector != "" {
				s.Scores = append(s.Scores, vulnrecord.Score{Type: typeOf(vector), Score: vector})
			}
		}
		a.CVEs = append(a.CVEs, s)
	}
	fixes, err := k.fixes(d.Criteria, scope{})
	if err != nil {
		return advisory{}, fmt.Errorf("advisory %s: %w", a.ID, err)
	}
	a.Fixes = fixes
	return a, nil
}

// vectorOf is the vector of stated, a score as Oracle writes one, the base
// score and a slash ahead of its vector, where the vector is of the type
// wanted, and nothing where stated is empty or its vector is not, which is
// counted in n.
func vectorOf(stated, wanted string, n *counts) string {
	if stated == "" {
		return ""
	}
	_, vector, _ := strings.Cut(stated, "/")
	vector = strings.TrimPrefix(vector, cvss2Opens)
	if dataset.CheckText("a vector", vector) != nil || typeOf(vector) != wanted {
		n.LeftScores++
		return ""
	}
	return vector
}

// typeOf is the type of vector: the version it opens as, or CVSS v2.0,
// whose vectors state none.
func typeOf(vector string) string {
	if typed, stated := vulnrecord.CVSS(vector); stated {
		return typed.Type
	}
	return vulnrecord.ScoreCVSS2
}

// fixes are the fixes the group c states for the host, within the scope in
// that the groups around it state. A group joined by AND states of the host
// what its own tests of the host state, for the groups within it, or is one
// package's fix, its tests those of that package. A group joined by OR
// holds groups, each judged apart, or tests that are each a package's fix.
// A fix is the host's where its scope names the host's release and no other
// architecture. Anything else a group states is refused, since a condition
// not read would give a fix to a host it is not for.
func (k *keeper) fixes(c *criteria, in scope) ([]fix, error) {
	of, err := k.conditions(c)
	if err != nil {
		return nil, err
	}
	switch c.Operator {
	case operatorOr:
		out, err := k.either(of, in)
		if err != nil {
			return nil, err
		}
		return k.grouped(c.Criteria, in, out)
	case operatorAnd:
		packaged, err := in.narrow(of)
		if err != nil {
			return nil, err
		}
		if len(packaged) == 0 {
			return k.grouped(c.Criteria, in, nil)
		}
		f, err := fixOf(packaged)
		if err != nil || len(c.Criteria) > 0 {
			return nil, cmp.Or(err, errors.New("its criteria hold groups beside the tests of a package"))
		}
		return in.add(nil, k.of, f), nil
	}
	return nil, fmt.Errorf("its criteria are joined by %q", dataset.Printable(c.Operator))
}

// conditions are what the tests of the group c state, refusing a group or
// a test that is negated and a group that extends another definition.
func (k *keeper) conditions(c *criteria) ([]condition, error) {
	if c.Negate != "" && c.Negate != "false" || len(c.Extends) > 0 {
		return nil, errors.New("its criteria negate a group or extend another definition")
	}
	of := make([]condition, 0, len(c.Criterion))
	for _, criterion := range c.Criterion {
		if criterion.Negate != "" && criterion.Negate != "false" {
			return nil, errors.New("its criteria negate a test")
		}
		cond, err := k.condition(criterion.Ref)
		if err != nil {
			return nil, err
		}
		of = append(of, cond)
	}
	return of, nil
}

// either is the fixes of tests joined by OR, each of which must be a
// package's fix.
func (k *keeper) either(of []condition, in scope) ([]fix, error) {
	var out []fix
	for _, cond := range of {
		if cond.kind != fixedAt {
			return nil, fmt.Errorf("the test %s is one of several that may hold, and is no fix", dataset.Printable(cond.criterionRef))
		}
		out = in.add(out, k.of, fix{Package: cond.pkg, Fixed: cond.value, From: cond.from})
	}
	return out, nil
}

// grouped is out with the fixes of the groups, each within the scope in.
func (k *keeper) grouped(groups []criteria, in scope, out []fix) ([]fix, error) {
	for i := range groups {
		fixes, err := k.fixes(&groups[i], in)
		if err != nil {
			return nil, err
		}
		for _, f := range fixes {
			if !slices.Contains(out, f) {
				out = append(out, f)
			}
		}
	}
	return out, nil
}

// narrow sets the scope to the release, architecture, and module stream
// the tests of a group joined by AND state, and gives the tests of a
// package among them.
func (s *scope) narrow(of []condition) ([]condition, error) {
	var packaged []condition
	for _, cond := range of {
		var err error
		switch cond.kind {
		case ofRelease:
			err = set(&s.major, cond.major, "release")
		case ofArch:
			err = set(&s.arch, cond.value, "architecture")
		case ofModule:
			err = set(&s.module, cond.value, "module stream")
		default:
			packaged = append(packaged, cond)
		}
		if err != nil {
			return nil, err
		}
	}
	return packaged, nil
}

// set sets to, part of a scope named what, to value, refusing a second
// value for it.
func set[T comparable](to *T, value T, what string) error {
	var unset T
	if *to != unset && *to != value {
		return fmt.Errorf("its criteria state the %s %v within %v", what, value, *to)
	}
	*to = value
	return nil
}

// add is fixes with f, for the module stream s states, where s is of the
// host of: of its release, which a fix must state, and of no other
// architecture. A fix already among fixes is not added again.
func (s scope) add(fixes []fix, of target, f fix) []fix {
	f.Module = s.module
	if s.major != of.major || s.arch != "" && s.arch != of.arch || slices.Contains(fixes, f) {
		return fixes
	}
	return append(fixes, f)
}

// fixOf is the fix the tests of one package state together: exactly one
// version it is fixed at, with what else they state of it.
func fixOf(of []condition) (fix, error) {
	var f fix
	for _, cond := range of {
		switch {
		case f.Package != "" && cond.pkg != f.Package:
			return fix{}, fmt.Errorf("its criteria test %s and %s as one package", f.Package, cond.pkg)
		case cond.kind == fixedAt && f.Fixed != "":
			return fix{}, fmt.Errorf("its criteria state two fixes of %s as one", cond.pkg)
		case cond.kind == releaseHolds && f.ReleaseHolds != "":
			return fix{}, fmt.Errorf("its criteria state twice what the release of %s holds", cond.pkg)
		}
		f.Package = cond.pkg
		switch cond.kind {
		case fixedAt:
			f.Fixed, f.From = cond.value, cond.from
		case releaseHolds:
			f.ReleaseHolds = cond.value
		}
	}
	if f.Fixed == "" {
		return fix{}, fmt.Errorf("its criteria test %s and state no fix of it", f.Package)
	}
	return f, nil
}

// condition is what the test named ref states, read from its object and its
// state, which alone say what it tests: the comment a criterion carries is
// prose.
func (k *keeper) condition(ref string) (condition, error) {
	t, ok := k.tests[ref]
	if !ok || len(t.States) != 1 {
		return condition{}, fmt.Errorf("the test %s is not defined with one state", dataset.Printable(ref))
	}
	o, known := k.objects[t.Object.Ref]
	s, stated := k.states[t.States[0].Ref]
	if !known || !stated {
		return condition{}, fmt.Errorf("the test %s names an object or a state the file does not hold", dataset.Printable(ref))
	}
	var cond condition
	var err error
	if t.text {
		cond, err = moduleOf(o, s)
	} else {
		cond, err = packageOf(o, s)
	}
	if err != nil {
		return condition{}, fmt.Errorf("the test %s: %w", dataset.Printable(ref), err)
	}
	cond.criterionRef = ref
	return cond, nil
}

// moduleOf is the module stream a test of a file's text tests is enabled:
// the module the file is of, and the stream its text is tested to hold.
func moduleOf(o object, s state) (condition, error) {
	name, isModule := strings.CutPrefix(o.Filepath, moduleDir)
	name, isFile := strings.CutSuffix(name, moduleFile)
	if !isModule || !isFile || s.Text == nil || s.Text.Operation != patternMatch || s.only(s.Text) != nil {
		return condition{}, errors.New("it tests a file's text and not that a module stream is enabled")
	}
	stream, opens := strings.CutPrefix(strings.TrimSpace(s.Text.Value), streamOpens)
	stream, closes := strings.CutSuffix(stream, streamCloses)
	first, second, between := strings.Cut(stream, streamBetween)
	module := name + ":" + unescaped.Replace(first)
	if !opens || !closes || !between || first != second || !modulePattern.MatchString(module) {
		return condition{}, errors.New("it tests a module's file by a pattern that is not of one stream enabled")
	}
	return condition{kind: ofModule, value: module}, nil
}

// packageOf is what a test of an installed package tests, told by what its
// state tests: the version of the package that names the system's release,
// an architecture, a version below which the package is not fixed, with the
// series of versions the fix is of where it tests one, which the fix's own
// version must open with, Oracle's signing key, or text of the release.
func packageOf(o object, s state) (condition, error) {
	if err := dataset.CheckText("a package's name", o.Name); err != nil {
		return condition{}, err
	}
	value := func(t *tested) string { return strings.TrimSpace(t.Value) }
	switch {
	case s.EVR != nil && s.only(s.EVR, s.Version) == nil:
		cond := condition{kind: fixedAt, pkg: o.Name, value: strings.TrimPrefix(value(s.EVR), "0:")}
		switch {
		case s.EVR.Operation != lessThan || !statedEVR.MatchString(value(s.EVR)):
			return condition{}, fmt.Errorf("it tests the version of %s as %s %q, which states no fix", o.Name, dataset.Printable(s.EVR.Operation), dataset.Printable(value(s.EVR)))
		case s.Version == nil:
			return cond, nil
		case s.Version.Operation != patternMatch || !seriesOf.MatchString(value(s.Version)):
			return condition{}, fmt.Errorf("it tests the version of %s by %q, which names no series of versions", o.Name, dataset.Printable(value(s.Version)))
		}
		cond.from = strings.TrimSuffix(unescaped.Replace(strings.TrimPrefix(value(s.Version), "^")), ".")
		if f := (fix{Fixed: cond.value}); !strings.HasPrefix(f.version(), cond.from) {
			return condition{}, fmt.Errorf("it tests the version of %s by %q, a series its fix at %s is not of", o.Name, dataset.Printable(value(s.Version)), cond.value)
		}
		return cond, nil
	case s.Version != nil && s.only(s.Version) == nil && s.Version.Operation == patternMatch:
		major := releaseOf.FindStringSubmatch(value(s.Version))
		if major == nil {
			return condition{}, fmt.Errorf("it tests the version of %s by %q, which names no major release", o.Name, dataset.Printable(value(s.Version)))
		}
		n, err := strconv.Atoi(major[1])
		return condition{kind: ofRelease, major: n}, err
	case s.Arch != nil && s.only(s.Arch) == nil && s.Arch.Operation == patternMatch && archOf.MatchString(value(s.Arch)):
		return condition{kind: ofArch, value: value(s.Arch)}, nil
	case s.Signature != nil && s.only(s.Signature) == nil && s.Signature.Operation == equals:
		return condition{kind: signedBy, pkg: o.Name}, nil
	case s.Release != nil && s.only(s.Release) == nil && s.Release.Operation == patternMatch && holdsPattern.MatchString(value(s.Release)):
		return condition{kind: releaseHolds, pkg: o.Name, value: value(s.Release)}, nil
	}
	return condition{}, fmt.Errorf("it tests %s by a state owatch does not read", o.Name)
}

// only refuses a state that tests anything but allowed, each of which may
// be nil.
func (s state) only(allowed ...*tested) error {
	for _, t := range []*tested{s.EVR, s.Version, s.Arch, s.Release, s.Signature, s.Text} {
		if t != nil && !slices.Contains(allowed, t) {
			return errors.New("the state tests more than is read")
		}
	}
	if len(s.Other) > 0 {
		return errors.New("the state tests more than is read")
	}
	return nil
}
