// internal/dataset/cvelist/cvelist_test.go

package cvelist

import (
	"bytes"
	"compress/gzip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	// hourly and daily are the two kinds of release, and head a header
	// of the whole list read from hourly.
	hourly = "cve_2026-12-12_0300Z"
	daily  = "cve_2026-12-11_at_end_of_day"
	head   = `{"format":3,"release":"cve_2026-12-12_0300Z","whole":{"release":"cve_2026-12-12_0300Z","why":"none"}}`

	// xz is a CVE kept with one of each thing a record states.
	xz = `{"id":"CVE-2024-3094","files":["src/liblzma/check/crc64_fast.c"],"components":["liblzma"],"routines":["_get_cpuid"],` +
		`"cwe":["CWE-506"],"capec":["CAPEC-442"],"workarounds":[{"text":"Downgrade.","cut":true}],"solutions":[{"text":"Update."}]}`
)

// gzipped is lines, each ended, compressed as one gzip member.
func gzipped(t *testing.T, lines ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	for _, line := range lines {
		if _, err := gz.Write([]byte(line + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// end is the line that closes records CVEs.
func end(records int) string {
	return `{"end":{"records":` + string(rune('0'+records)) + `,"left_entries":0,"left_texts":0,"no_mitigation":0}}`
}

// What the writer of the kept form writes is read back: the CVEs wanted,
// as they were put, each text read at its record's page, and none that is
// not wanted, with the release as the version, when it is current to as the
// date, and the counts of what was left out in the note.
func TestWhatIsKeptIsReadBack(t *testing.T) {
	first := kept{ID: "CVE-2024-3094", Detail: vulnrecord.Detail{
		Files: []string{"src/liblzma/check/crc64_fast.c"}, CWE: []string{"CWE-506"},
		Configurations: []vulnrecord.Text{{Text: "Only with sshd linked to it."}}, Exploits: []vulnrecord.Text{{Text: "Seen in attacks."}},
		Workarounds: []vulnrecord.Text{{Text: "Downgrade.", Cut: true}},
		Solutions:   []vulnrecord.Text{{Text: "Update."}, {Text: "Rebuild."}},
	}, LeftEntries: 2}
	second := kept{ID: "CVE-2021-44228", Detail: vulnrecord.Detail{Components: []string{"log4j-core"}}, LeftTexts: 1}
	var b bytes.Buffer
	k, err := begin(&b, header{Format: keptFormat, Release: hourly, Whole: whole{Release: hourly, Why: whyOlder}})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []kept{first, second} {
		if err := k.put(l); err != nil {
			t.Fatal(err)
		}
	}
	if err := k.close(nil); err != nil {
		t.Fatal(err)
	}

	facts, err := List{}.Check(bytes.NewReader(b.Bytes()), nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 12, 12, 3, 0, 0, 0, time.UTC); !facts.Date.Equal(want) || facts.Version != hourly {
		t.Errorf("the facts are %+v, want the release %s and %s", facts, hourly, want)
	}
	for _, says := range []string{"what the records of 2 CVEs state of them", "kept from the whole list, the copy held being of an earlier day than the newest release, where no file states all that changed between two days",
		"2 files, components, routines, weaknesses, and attack patterns left out", "1 configurations, exploit statements, workarounds, and solutions left out"} {
		if !strings.Contains(facts.Note, says) {
			t.Errorf("the note is %q, want it to say %q", facts.Note, says)
		}
	}

	x, read, err := List{}.Read(bytes.NewReader(b.Bytes()), func(cve string) bool { return cve == first.ID })
	if err != nil || read != facts {
		t.Fatalf("read %+v, %v, want the facts Check gave", read, err)
	}
	page := "https://github.com/CVEProject/cvelistV5/blob/main/cves/2024/3xxx/CVE-2024-3094.json"
	want := first.Detail
	want.Configurations = []vulnrecord.Text{{Text: "Only with sshd linked to it.", Address: page}}
	want.Exploits = []vulnrecord.Text{{Text: "Seen in attacks.", Address: page}}
	want.Workarounds = []vulnrecord.Text{{Text: "Downgrade.", Cut: true, Address: page}}
	want.Solutions = []vulnrecord.Text{{Text: "Update.", Address: page}, {Text: "Rebuild.", Address: page}}
	if got, ok := x.Detail(first.ID); !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("read %+v, %v of %s, want %+v", got, ok, first.ID, want)
	}
	if got, ok := x.Detail(second.ID); ok {
		t.Errorf("read %+v of %s, which was not wanted", got, second.ID)
	}
	if x, _, err := (List{}).Read(bytes.NewReader(b.Bytes()), nil); err != nil || len(x.details) != 0 {
		t.Errorf("with nothing wanted read %d CVEs, %v", len(x.details), err)
	}
}

// A record's page is under its year, in the directory of its number's
// thousand.
func TestRecordPage(t *testing.T) {
	for cve, want := range map[string]string{
		"CVE-2024-3094":    "2024/3xxx/CVE-2024-3094.json",
		"CVE-2021-44228":   "2021/44xxx/CVE-2021-44228.json",
		"CVE-2024-0001":    "2024/0xxx/CVE-2024-0001.json",
		"CVE-2025-1234567": "2025/1234xxx/CVE-2025-1234567.json",
	} {
		if got := recordPage(cve); got != recordPages+want {
			t.Errorf("%s is read at %s, want %s", cve, got, recordPages+want)
		}
	}
}

// A release is one of the two kinds its tags name, current to its hour or
// to the end of its day, and anything else is none.
func TestReadRelease(t *testing.T) {
	for tag, want := range map[string]time.Time{
		hourly:                 time.Date(2026, 12, 12, 3, 0, 0, 0, time.UTC),
		"cve_2026-12-12_0000Z": time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC),
		"cve_2026-12-12_2345Z": time.Date(2026, 12, 12, 23, 45, 0, 0, time.UTC),
		daily:                  time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC),
	} {
		if got, err := readRelease(tag); err != nil || !got.at().Equal(want) {
			t.Errorf("%s is current to %s, %v, want %s", tag, got.at(), err, want)
		}
	}
	for tag, what := range map[string]string{
		"":                              "is not a release of the CVE list",
		"cve_2026-12-12_baseline":       "is not a release of the CVE list",
		"cve_2026-12-12_0300":           "is not a release of the CVE list",
		"CVE_2026-12-12_0300Z":          "is not a release of the CVE list",
		"cve_2026-12-12_0300Z\n":        "is not a release of the CVE list",
		"cve_2026-13-12_0300Z":          "names no day",
		"cve_2026-12-12_2500Z":          "names no hour",
		"cve_2026-12-12_at_end_of_day ": "is not a release of the CVE list",
	} {
		if _, err := readRelease(tag); err == nil || !strings.Contains(err.Error(), what) {
			t.Errorf("%q gave %v, want it refused: %s", tag, err, what)
		}
	}
}

// Check refuses what is not the list as it is kept, each for what it is.
func TestCheckRefuses(t *testing.T) {
	long := strings.Repeat("x", dataset.MaxProse+1)
	with := func(member string) string { return `{"id":"CVE-2024-3094",` + member + `}` }
	for name, tt := range map[string]struct {
		lines []string
		what  string
	}{
		"not gzip":                      {nil, "not the CVE list kept"},
		"no header":                     {[]string{xz, end(1)}, "not the CVE list kept"},
		"another form":                  {[]string{strings.Replace(head, `"format":3`, `"format":2`, 1), xz, end(1)}, "was kept in form 2, where this version of owatch reads 3"},
		"a header member":               {[]string{strings.Replace(head, `"format":3`, `"format":3,"more":1`, 1), xz, end(1)}, "unknown field"},
		"a header and a CVE":            {[]string{head + xz, end(1)}, "not the CVE list kept: it holds more than one value"},
		"no release":                    {[]string{strings.Replace(head, hourly, "latest", 1), xz, end(1)}, `"latest" is not a release of the CVE list`},
		"no whole release":              {[]string{strings.Replace(head, `{"release":"`+hourly, `{"release":"`, 1), xz, end(1)}, "read from a release that is none"},
		"whole after current":           {[]string{strings.Replace(head, `{"release":"`+hourly, `{"release":"cve_2026-12-12_0400Z`, 1), xz, end(1)}, "read from cve_2026-12-12_0400Z, after cve_2026-12-12_0300Z"},
		"no reason":                     {[]string{strings.Replace(head, `"why":"none"`, `"why":"often"`, 1), xz, end(1)}, `for the reason "often", which is none`},
		"no closing":                    {[]string{head, xz}, "ends without the counts that close it"},
		"no CVE":                        {[]string{head, end(0)}, "counts no CVE"},
		"counts of other lines":         {[]string{head, xz, end(2)}, "counts 2 CVEs with 0 entries and 0 texts left out, and 0 statements of no mitigation, where its lines are 1 CVEs with 0 entries and 0 texts left out, and 0 statements of no mitigation"},
		"entries left not counted":      {[]string{head, with(`"cwe":["CWE-79"],"left_entries":1`), end(1)}, "where its lines are 1 CVEs with 1 entries and 0 texts left out"},
		"texts left not counted":        {[]string{head, with(`"cwe":["CWE-79"],"left_texts":1`), end(1)}, "where its lines are 1 CVEs with 0 entries and 1 texts left out"},
		"text after the counts":         {[]string{head, xz, end(1), xz}, "text follows the counts that close the CVE list"},
		"a line that is no value":       {[]string{head, `{"id":`, end(1)}, "line 1 after the header cannot be read"},
		"a member not written":          {[]string{head, with(`"cwe":["CWE-79"],"modified":"2026-12-12"`), end(1)}, "line 1 after the header cannot be read"},
		"two CVEs on a line":            {[]string{head, xz + xz, end(1)}, "line 1 after the header cannot be read: it holds more than one value"},
		"a CVE that closes":             {[]string{head, strings.Replace(xz, `{"id"`, `{"end":{"records":1,"left_entries":0,"left_texts":0,"no_mitigation":0},"id"`, 1)}, "line 1 after the header cannot be read: it is more than one kind of line"},
		"counts that state":             {[]string{head, xz, `{"end":{"records":1,"left_entries":0,"left_texts":0,"no_mitigation":0},"cwe":["CWE-79"]}`}, "it is more than one kind of line"},
		"counts that name a CVE":        {[]string{head, xz, `{"end":{"records":1,"left_entries":0,"left_texts":0,"no_mitigation":0},"id":"CVE-2024-3094"}`}, "line 2 after the header cannot be read: it is more than one kind of line"},
		"counts that leave entries":     {[]string{head, xz, `{"end":{"records":1,"left_entries":0,"left_texts":0,"no_mitigation":0},"left_entries":1}`}, "it is more than one kind of line"},
		"counts that count a line":      {[]string{head, xz, `{"end":{"records":1,"left_entries":0,"left_texts":0,"no_mitigation":0},"left_texts":1}`}, "it is more than one kind of line"},
		"a CVE twice":                   {[]string{head, xz, xz, end(2)}, "CVE-2024-3094 is named twice"},
		"no CVE identifier":             {[]string{head, strings.Replace(xz, "CVE-2024-3094", "GHSA-2024-3094", 1), end(1)}, "GHSA-2024-3094: it is not a CVE identifier"},
		"a CVE stating nothing":         {[]string{head, `{"id":"CVE-2024-3094"}`, end(1)}, "CVE-2024-3094: it states nothing"},
		"fewer left than none":          {[]string{head, with(`"cwe":["CWE-79"],"left_entries":-1`), end(1)}, "it counts -1 entries and 0 texts left out"},
		"fewer texts than none":         {[]string{head, with(`"cwe":["CWE-79"],"left_texts":-1`), end(1)}, "it counts 0 entries and -1 texts left out"},
		"a file past its length":        {[]string{head, with(`"files":["` + long + `"]`), end(1)}, "its file"},
		"a file with a control":         {[]string{head, with(`"files":["a\u001bb"]`), end(1)}, `its file "a?b" is not one Keep keeps`},
		"a component with spaces":       {[]string{head, with(`"components":[" liblzma"]`), end(1)}, `its component " liblzma" is not one Keep keeps`},
		"an empty routine":              {[]string{head, with(`"routines":[""]`), end(1)}, `its routine "" is not one Keep keeps`},
		"a file twice":                  {[]string{head, with(`"files":["a.c","a.c"]`), end(1)}, `its file "a.c" is kept twice`},
		"a component twice":             {[]string{head, with(`"components":["a","b","a"]`), end(1)}, `its component "a" is kept twice`},
		"a routine twice":               {[]string{head, with(`"routines":["f","f"]`), end(1)}, `its routine "f" is kept twice`},
		"no weakness":                   {[]string{head, with(`"cwe":["79"]`), end(1)}, `its weakness "79" is not one Keep keeps`},
		"a weakness twice":              {[]string{head, with(`"cwe":["CWE-79","CWE-79"]`), end(1)}, `its weakness "CWE-79" is kept twice`},
		"no attack pattern":             {[]string{head, with(`"capec":["CWE-79"]`), end(1)}, `its attack pattern "CWE-79" is not one Keep keeps`},
		"an attack pattern twice":       {[]string{head, with(`"capec":["CAPEC-1","CAPEC-1"]`), end(1)}, `its attack pattern "CAPEC-1" is kept twice`},
		"a workaround with none":        {[]string{head, with(`"workarounds":[{"text":""}]`), end(1)}, "its workaround holds no text"},
		"a workaround cut to none":      {[]string{head, with(`"workarounds":[{"text":"","cut":true}]`), end(1)}, "its workaround is said to be cut and holds no text"},
		"a workaround's address":        {[]string{head, with(`"workarounds":[{"text":"Stop it.","address":"https://example.com"}]`), end(1)}, "its workaround is said to be read somewhere but its record's page"},
		"a workaround too long":         {[]string{head, with(`"workarounds":[{"text":"` + long + `"}]`), end(1)}, "its workaround is longer than 16384 bytes"},
		"a workaround twice":            {[]string{head, with(`"workarounds":[{"text":"Stop it."},{"text":"Stop it."}]`), end(1)}, "its workaround is kept twice"},
		"a mitigation":                  {[]string{head, with(`"mitigations":[{"text":"Off by default."}]`), end(1)}, "it states a mitigation, which a record of the list states none of"},
		"statements not counted":        {[]string{head, with(`"cwe":["CWE-79"],"no_mitigation":1`), end(1)}, "where its lines are 1 CVEs with 0 entries and 0 texts left out, and 1 statements of no mitigation"},
		"fewer statements than none":    {[]string{head, with(`"cwe":["CWE-79"],"no_mitigation":-1`), end(1)}, "it counts 0 entries and 0 texts left out, and -1 statements of no mitigation"},
		"counts that count a statement": {[]string{head, xz, `{"end":{"records":1,"left_entries":0,"left_texts":0,"no_mitigation":0},"no_mitigation":1}`}, "it is more than one kind of line"},
		"a workaround of no mitigation": {[]string{head, with(`"workarounds":[{"text":"Mitigation for this issue is either not available or the currently available options do not meet the criteria. Update."}]`), end(1)},
			"a workaround of it opens by stating that Red Hat gives no mitigation, which Keep leaves out"},
		"a solution with none":      {[]string{head, with(`"solutions":[{"text":""}]`), end(1)}, "its solution holds no text"},
		"a solution with a control": {[]string{head, with(`"solutions":[{"text":"a\u0007b"}]`), end(1)}, "its solution holds a control character"},
		"a solution twice":          {[]string{head, with(`"solutions":[{"text":"Update."},{"text":"Update."}]`), end(1)}, "its solution is kept twice"},
	} {
		data := gzipped(t, tt.lines...)
		if tt.lines == nil {
			data = []byte("not gzip")
		}
		if _, err := (List{}).Check(bytes.NewReader(data), nil); err == nil || !strings.Contains(err.Error(), tt.what) {
			t.Errorf("%s gave %v, want it refused: %s", name, err, tt.what)
		}
	}
	whole := gzipped(t, head, xz, end(1))
	if _, err := (List{}).Check(bytes.NewReader(whole), nil); err != nil {
		t.Fatalf("the list whole gave %v", err)
	}
	if _, err := (List{}).Check(bytes.NewReader(append(whole, whole...)), nil); err == nil || !strings.Contains(err.Error(), "data follows the kept CVE list") {
		t.Errorf("a second member gave %v", err)
	}
	if _, err := (List{}).Check(bytes.NewReader(whole[:len(whole)-4]), nil); err == nil || !strings.Contains(err.Error(), "unexpected EOF") {
		t.Errorf("a member cut short gave %v", err)
	}
}

// A copy read from the whole list says why it was, each reason in its own
// words, and one that states a reason owatch does not give is refused, so
// it is read whole again.
func TestNoteOfAWholeCopy(t *testing.T) {
	for why, says := range wholeReasons {
		at := strings.Replace(head, `"why":"none"`, `"why":"`+why+`"`, 1)
		facts, err := List{}.Check(bytes.NewReader(gzipped(t, at, xz, end(1))), nil)
		if want := "what the records of 1 CVEs state of them; kept from the whole list, " + says; err != nil || facts.Note != want {
			t.Errorf("%s: the note is %q, %v, want %q", why, facts.Note, err, want)
		}
	}
	stating := strings.Replace(xz, `{"id"`, `{"no_mitigation":2,"id"`, 1)
	closed := strings.Replace(end(1), `"no_mitigation":0`, `"no_mitigation":2`, 1)
	facts, err := List{}.Check(bytes.NewReader(gzipped(t, head, stating, closed)), nil)
	if want := "; 2 workarounds of the CVEs kept left out, each stating only that Red Hat gives no mitigation"; err != nil || !strings.HasSuffix(facts.Note, want) {
		t.Errorf("the note of a copy that left statements of no mitigation out is %q, %v, want it to end %q", facts.Note, err, want)
	}
	if len(wholeReasons) != 3 {
		t.Errorf("%d reasons are stated, where a copy is read whole for 3", len(wholeReasons))
	}
	other := gzipped(t, strings.Replace(head, `"why":"none"`, `"why":"missing"`, 1), xz, end(1))
	if _, err := (List{}).Check(bytes.NewReader(other), nil); err == nil || !strings.Contains(err.Error(), `for the reason "missing", which is none`) {
		t.Errorf("a copy read whole for a reason that is none gave %v", err)
	}
	if chosen, err := choose(hourly, holding(other)); err != nil || chosen.why != whyUnread || len(chosen.assets) != maxAssets {
		t.Errorf("over such a copy a refresh chose %+v, %v, want the whole list as the copy is not read", chosen, err)
	}
}
