// internal/dataset/cvelist/record_test.go

package cvelist

import (
	"reflect"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// recorded is a record of id in state whose containers are cna and each
// of adp, written as the list writes one.
func recorded(id, state, cna string, adp ...string) []byte {
	return []byte(`{"dataType":"CVE_RECORD","dataVersion":"5.2","cveMetadata":{"cveId":"` + id + `","state":"` + state + `","dateUpdated":"2026-12-11T10:00:00.000Z"},` +
		`"containers":{"cna":{` + cna + `},"adp":[{` + strings.Join(adp, "},{") + `}]}}`)
}

// A published record is kept as what its containers state together, the
// assigning authority's first, each entry and text once in the order
// stated, with texts in English alone, folded and cut as prose is kept.
func TestLineOfAPublishedRecord(t *testing.T) {
	long := strings.Repeat("word ", dataset.MaxProse/len("word ")+2)
	cna := `"affected":[
		{"vendor":"a","product":"one","programFiles":["src/a.c"," src/b.c "],"modules":["core"],"programRoutines":[{"name":"parse"},{"name":"read"}]},
		{"vendor":"a","product":"two","programFiles":["src/a.c","src/c.c"],"modules":["core","net"],"programRoutines":[{"name":"parse"}]}],
		"problemTypes":[{"descriptions":[{"lang":"en","description":"CWE-79 XSS","cweId":"CWE-79","type":"CWE"},{"lang":"en","description":"no identifier"}]},
			{"descriptions":[{"cweId":"CWE-89"},{"cweId":"CWE-79"}]}],
		"impacts":[{"capecId":"CAPEC-63","descriptions":[{"lang":"en","value":"x"}]},{"descriptions":[]},{"capecId":"CAPEC-63"}],
		"workarounds":[{"lang":"en","value":"Disable\n  the   feature."},{"lang":"fr","value":"Désactiver."},{"lang":"en-US","value":"Disable the feature."},{"lang":"en-US","value":"Restart the service."},{"lang":"EN_gb","value":"` + long + `"}],
		"solutions":[{"lang":"en","value":"Update to 2.0."},{"lang":"eng","value":"Rebuild it."},{"lang":"ENG-us","value":"Restart it."},{"lang":"enx","value":"Not a language owatch reads."},{"lang":"en","value":"   "}],
		"configurations":[{"lang":"en","value":"Only with the proxy\n  module loaded."},{"lang":"de","value":"Nur mit Proxy."}],
		"exploits":[{"lang":"eng","value":"Exploit code is public."}]`
	adp := `"affected":[{"programFiles":["src/d.c","src/a.c"]}],"problemTypes":[{"descriptions":[{"cweId":"CWE-20"}]}],"impacts":[{"capecId":"CAPEC-7"}],
		"workarounds":[{"lang":"en","value":"Filter the input."}],"solutions":[{"lang":"en","value":"Update to 2.0."}],
		"configurations":[{"lang":"en","value":"Only on 64-bit hosts."}],"exploits":[{"lang":"en","value":"Exploit code is public."},{"lang":"en","value":"Seen in attacks."}]`
	got, keep, err := lineOf(recorded("CVE-2026-0001", "PUBLISHED", cna, adp, `"title":"states nothing owatch keeps"`))
	if err != nil || !keep {
		t.Fatalf("read %+v, %v, %v", got, keep, err)
	}
	cut := strings.Repeat("word ", dataset.MaxProse/len("word ")) + "word"
	want := kept{ID: "CVE-2026-0001", Detail: vulnrecord.Detail{
		Files:       []string{"src/a.c", "src/b.c", "src/c.c", "src/d.c"},
		Components:  []string{"core", "net"},
		Routines:    []string{"parse", "read"},
		CWE:         []string{"CWE-79", "CWE-89", "CWE-20"},
		CAPEC:       []string{"CAPEC-63", "CAPEC-7"},
		Workarounds: []vulnrecord.Text{{Text: "Disable\n  the feature."}, {Text: "Disable the feature."}, {Text: "Restart the service."}, {Text: cut, Cut: true}, {Text: "Filter the input."}},
		Solutions:   []vulnrecord.Text{{Text: "Update to 2.0."}, {Text: "Rebuild it."}, {Text: "Restart it."}},

		Configurations: []vulnrecord.Text{{Text: "Only with the proxy\n  module loaded."}, {Text: "Only on 64-bit hosts."}},
		Exploits:       []vulnrecord.Text{{Text: "Exploit code is public."}, {Text: "Seen in attacks."}},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("read\n%+v, want\n%+v", got, want)
	}
	if err := got.valid(); err != nil {
		t.Errorf("what is kept of the record is not as Check reads one: %v", err)
	}
}

// An entry or a text that cannot be kept is left out and counted, and the
// CVE keeps the rest; one with nothing left that can be kept is not kept.
func TestLineOfLeavesOutWhatCannotBeKept(t *testing.T) {
	long := strings.Repeat("x", dataset.MaxProse+1)
	cna := `"affected":[{"programFiles":["a\u001b.c","` + long + `","ok.c"],"modules":["m\u0000"],"programRoutines":[{"name":"r\n1"},{"name":""}]}],
		"problemTypes":[{"descriptions":[{"cweId":"79"},{"cweId":"CWE-79"},{"cweId":"NVD-CWE-noinfo"}]}],
		"impacts":[{"capecId":"capec-1"}],
		"workarounds":[{"lang":"en","value":"Press \u001b[2J now."}],
		"solutions":[{"lang":"en","value":"Bell \u0007."},{"lang":"en","value":"Update."}]`
	got, keep, err := lineOf(recorded("CVE-2026-0002", "PUBLISHED", cna))
	want := kept{ID: "CVE-2026-0002", Detail: vulnrecord.Detail{Files: []string{"ok.c"}, CWE: []string{"CWE-79"}, Solutions: []vulnrecord.Text{{Text: "Update."}}},
		LeftEntries: 7, LeftTexts: 2}
	if err != nil || !keep || !reflect.DeepEqual(got, want) {
		t.Errorf("read\n%+v, %v, %v, want\n%+v", got, keep, err, want)
	}
	if err := got.valid(); err != nil {
		t.Errorf("what is kept of the record is not as Check reads one: %v", err)
	}

	for name, cna := range map[string]string{
		"nothing stated":       `"title":"x","descriptions":[{"lang":"en","value":"x"}]`,
		"nothing that is kept": `"affected":[{"programFiles":["a\u001b.c"]}],"workarounds":[{"lang":"en","value":"\u0007"}]`,
		"texts in no English":  `"workarounds":[{"lang":"de","value":"Abschalten."}],"solutions":[{"lang":"","value":"Update."}]`,
		"entries stating none": `"affected":[{"programFiles":["", "  "],"modules":[],"programRoutines":[{}]}],"problemTypes":[{"descriptions":[{}]}],"impacts":[{}]`,
	} {
		if got, keep, err := lineOf(recorded("CVE-2026-0003", "PUBLISHED", cna)); err != nil || keep {
			t.Errorf("%s: read %+v, %v, %v, want no CVE kept", name, got, keep, err)
		}
	}
}

// A workaround is kept past the sentence Red Hat opens one with where it
// gives no mitigation, however the sentence is spelled and broken over
// lines; one that states nothing more is left out and counted, where it is
// in English; and a CVE that states nothing else is not kept.
func TestLineOfLeavesOutNoMitigation(t *testing.T) {
	const none = "Mitigation for this issue is either not available or the currently available options"
	cna := `"problemTypes":[{"descriptions":[{"cweId":"CWE-79"}]}],"workarounds":[
		{"lang":"en","value":"` + none + ` do not meet the Red Hat Product Security criteria comprising ease of use and deployment, applicability to widespread installation base or stability."},
		{"lang":"en","value":"  Mitigation for this\nissue is  either not available or the currently\tavailable options don't meet the criteria"},
		{"lang":"en","value":"` + none + ` do not meet the criteria.\n\nAvoid processing untrusted scripts. Restart it."},
		{"lang":"en","value":"Updates alone resolve this. ` + none + ` do not meet the criteria."},
		{"lang":"en","value":"` + none + ` do not meet the criteria. \n"},
		{"lang":"de","value":"` + none + ` do not meet the criteria."},
		{"lang":"en","value":""}]`
	got, keep, err := lineOf(recorded("CVE-2026-0006", "PUBLISHED", cna))
	want := kept{ID: "CVE-2026-0006", NoMitigation: 3, Detail: vulnrecord.Detail{CWE: []string{"CWE-79"}, Workarounds: []vulnrecord.Text{
		{Text: "Avoid processing untrusted scripts. Restart it."},
		{Text: "Updates alone resolve this. " + none + " do not meet the criteria."},
	}}}
	if err != nil || !keep || !reflect.DeepEqual(got, want) {
		t.Errorf("read\n%+v, %v, %v, want\n%+v", got, keep, err, want)
	}
	if err := got.valid(); err != nil {
		t.Errorf("what is kept of the record is not as Check reads one: %v", err)
	}
	alone := `"workarounds":[{"lang":"en","value":"` + none + ` do not meet the criteria."}]`
	if got, keep, err := lineOf(recorded("CVE-2026-0007", "PUBLISHED", alone)); err != nil || keep {
		t.Errorf("a record that states no mitigation alone read %+v, %v, %v, want no CVE kept", got, keep, err)
	}
}

// A rejected record is not kept, whatever it states, and a record that
// cannot be read, names no CVE, or is in another state is refused.
func TestLineOfOtherRecords(t *testing.T) {
	stating := `"problemTypes":[{"descriptions":[{"cweId":"CWE-79"}]}]`
	if got, keep, err := lineOf(recorded("CVE-2026-0004", "REJECTED", stating)); err != nil || keep {
		t.Errorf("a rejected record read %+v, %v, %v", got, keep, err)
	}
	for name, tt := range map[string]struct {
		raw  []byte
		what string
	}{
		"no JSON":         {[]byte(`{"cveMetadata":`), "not a CVE record"},
		"another shape":   {[]byte(`{"cveMetadata":[]}`), "not a CVE record"},
		"no identifier":   {recorded("", "PUBLISHED", stating), `a record names "", which is not a CVE identifier`},
		"no CVE":          {recorded("GHSA-1", "PUBLISHED", stating), `a record names "GHSA-1", which is not a CVE identifier`},
		"reserved":        {recorded("CVE-2026-0005", "RESERVED", stating), `the record of CVE-2026-0005 is in the state "RESERVED", which is neither published nor rejected`},
		"no state":        {recorded("CVE-2026-0005", "", stating), `is in the state "", which is neither published nor rejected`},
		"a state's case":  {recorded("CVE-2026-0005", "published", stating), `is in the state "published"`},
		"an empty object": {[]byte(`{}`), "which is not a CVE identifier"},
	} {
		if got, keep, err := lineOf(tt.raw); err == nil || keep || !strings.Contains(err.Error(), tt.what) {
			t.Errorf("%s: read %+v, %v, %v, want it refused: %s", name, got, keep, err, tt.what)
		}
	}
}
