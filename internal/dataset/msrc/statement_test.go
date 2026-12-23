// internal/dataset/msrc/statement_test.go

package msrc

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// The records below are written for the tests in the form the Security
// Update Guide answers a query of vulnerabilities; none is a copy of
// Microsoft's data.

const statedPage = "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1001"

// at is text as a statement keeps it, read at statedPage.
func at(text string) vulnrecord.Text { return vulnrecord.Text{Text: text, Address: statedPage} }

// A vulnerability's record is kept as its title, each sentence of what it is
// once, its component, its weaknesses by their identifiers in either form
// the guide writes one, its mitigations and its workarounds apart, as prose,
// and whether it is exploited. What is stated as nothing is passed over;
// what cannot be kept is counted and costs the record nothing else.
func TestStatementOf(t *testing.T) {
	const word = "word "
	long := strings.Repeat(word, dataset.MaxProse/len(word)+2)
	cut := vulnrecord.Text{Text: strings.TrimSuffix(strings.Repeat(word, (dataset.MaxProse+1)/len(word)), " "), Cut: true, Address: statedPage}
	for name, tt := range map[string]struct {
		stated titled
		want   statement
		left   left
	}{
		"nothing stated": {titled{}, statement{}, left{}},
		"a title alone":  {titled{Title: " A  title "}, statement{Description: at("A title")}, left{}},
		"a title that cannot be kept": {titled{Title: "A\u009b2J", Tag: "Windows Kernel"},
			statement{Detail: vulnrecord.Detail{Components: []string{"Windows Kernel"}}}, left{Undescribed: 1}},
		"a component":                       {titled{Tag: "  Windows Kernel "}, statement{Detail: vulnrecord.Detail{Components: []string{"Windows Kernel"}}}, left{}},
		"a component of white space":        {titled{Tag: " \t "}, statement{}, left{}},
		"a component that is not kept":      {titled{Tag: "Windows\u001b[2J"}, statement{}, left{LeftEntries: 1}},
		"a weakness with its name":          {titled{CWEs: []string{"CWE-416: Use After Free"}}, statement{Detail: vulnrecord.Detail{CWE: []string{"CWE-416"}}}, left{}},
		"a weakness set off by a dash":      {titled{CWEs: []string{"CWE-1329 - Reliance on Component That is Not Updateable"}}, statement{Detail: vulnrecord.Detail{CWE: []string{"CWE-1329"}}}, left{}},
		"a weakness alone":                  {titled{CWEs: []string{" CWE-20 "}}, statement{Detail: vulnrecord.Detail{CWE: []string{"CWE-20"}}}, left{}},
		"a weakness stated as nothing":      {titled{CWEs: []string{"", "  "}}, statement{}, left{}},
		"a weakness run into its name":      {titled{CWEs: []string{"CWE-416Use After Free"}}, statement{}, left{LeftEntries: 1}},
		"a weakness with no number":         {titled{CWEs: []string{"CWE-: Use After Free"}}, statement{}, left{LeftEntries: 1}},
		"a weakness of too long a number":   {titled{CWEs: []string{"CWE-1234567890"}}, statement{}, left{LeftEntries: 1}},
		"a weakness named after other text": {titled{CWEs: []string{"NVD-CWE-noinfo", "See CWE-416"}}, statement{}, left{LeftEntries: 2}},
		"three weaknesses, one twice, one not read": {titled{CWEs: []string{"CWE-416: Use After Free", "CWE-122: Heap-based Buffer Overflow", "CWE-416", "none", "CWE-20 - Improper Input Validation"}},
			statement{Detail: vulnrecord.Detail{CWE: []string{"CWE-416", "CWE-122", "CWE-20"}}}, left{LeftEntries: 1}},
		"exploited":                 {titled{Exploited: "Yes"}, statement{Exploited: true}, left{}},
		"not exploited":             {titled{Exploited: "No"}, statement{}, left{}},
		"exploited in another case": {titled{Exploited: "yes"}, statement{}, left{}},
		"exploited in other words":  {titled{Exploited: "Yes, widely"}, statement{}, left{}},
		"sentences, in order, each once, and not the title": {titled{Title: "A title", Articles: []noted{
			{articleSummary, "<p>Use after free in Windows OLE allows code to run.</p>"}, {articleSummary, "A  title"},
			{articleSummary, "No cwe for this issue in Windows Kernel"}, {articleSummary, "Use after free in Windows OLE allows code to run."}}},
			statement{Description: at("A title"), Summaries: []vulnrecord.Text{at("Use after free in Windows OLE allows code to run."), at("No cwe for this issue in Windows Kernel")}}, left{}},
		"a sentence with no title": {titled{Articles: []noted{{articleSummary, "A sentence."}}},
			statement{Summaries: []vulnrecord.Text{at("A sentence.")}}, left{}},
		"mitigations and workarounds apart": {titled{Articles: []noted{
			{articleMitigation, "<p>The service is <b>off</b> by default.</p><p>It listens on no port.</p>"}, {articleWorkaround, "<ul><li>Stop the service</li><li>Block port 445</li></ul>"},
			{articleMitigation, "A second mitigation"}, {articleMitigation, "A  second mitigation"}}},
			statement{Detail: vulnrecord.Detail{Mitigations: []vulnrecord.Text{at("The service is off by default.\nIt listens on no port."), at("A second mitigation")},
				Workarounds: []vulnrecord.Text{at("- Stop the service\n- Block port 445")}}}, left{}},
		"a mitigation that reads as the title": {titled{Title: "A title", Articles: []noted{{articleMitigation, "A title"}, {articleWorkaround, "A title"}}},
			statement{Description: at("A title"), Detail: vulnrecord.Detail{Mitigations: []vulnrecord.Text{at("A title")}, Workarounds: []vulnrecord.Text{at("A title")}}}, left{}},
		"an article of another type": {titled{Articles: []noted{{"FAQ", "A question"}, {"RevisionNote", "A note"}, {"VulnerabilityDescription", "A text"}, {"mitigation", "Another case"}, {"", "No type"}}}, statement{}, left{}},
		"an article with no text":    {titled{Articles: []noted{{articleMitigation, ""}, {articleWorkaround, "<p> </p>"}, {articleSummary, "<br>"}}}, statement{}, left{}},
		"entities, a link, and code": {titled{Articles: []noted{{articleWorkaround, `Run <code>sc &quot;stop&quot; spooler</code> &amp; see <a href="https://learn.microsoft.com/x">the guidance</a>`}}},
			statement{Detail: vulnrecord.Detail{Workarounds: []vulnrecord.Text{at(`Run sc "stop" spooler & see the guidance (https://learn.microsoft.com/x)`)}}}, left{}},
		"a text past what is kept": {titled{Articles: []noted{{articleMitigation, "<p>" + long + "</p>"}}},
			statement{Detail: vulnrecord.Detail{Mitigations: []vulnrecord.Text{cut}}}, left{}},
		"texts that cannot be kept": {titled{Articles: []noted{{articleMitigation, "Off\u001b[2J by default"}, {articleSummary, "A\u009b sentence"}, {articleWorkaround, "Stop it"}}},
			statement{Detail: vulnrecord.Detail{Workarounds: []vulnrecord.Text{at("Stop it")}}}, left{LeftTexts: 2}},
	} {
		var out left
		got := tt.stated.statement(statedPage, &out)
		if !reflect.DeepEqual(got, tt.want) || out != tt.left {
			t.Errorf("%s: kept %+v, leaving %+v; want %+v, leaving %+v", name, got, out, tt.want, tt.left)
		}
		if err := got.valid(statedPage); err != nil {
			t.Errorf("%s: what is kept is refused when read back: %v", name, err)
		}
	}
}

// A note says what was left out of the statements kept, each part of its
// own, and nothing where nothing was.
func TestLeftNote(t *testing.T) {
	for want, l := range map[string]left{
		"":                                   {},
		"; " + dataset.Undescribed(2).Note(): {Undescribed: 2},
		"; 3 components and weaknesses left out, not written as one is kept":                                                                                                                                              {LeftEntries: 3},
		"; 4 summaries, mitigations, and workarounds left out, each holding a character a terminal would act on":                                                                                                          {LeftTexts: 4},
		"; " + dataset.Undescribed(1).Note() + "; 1 components and weaknesses left out, not written as one is kept; 1 summaries, mitigations, and workarounds left out, each holding a character a terminal would act on": {Undescribed: 1, LeftEntries: 1, LeftTexts: 1},
	} {
		if got := l.note(); got != want {
			t.Errorf("%+v notes %q, want %q", l, got, want)
		}
		if !l.leftValid() {
			t.Errorf("%+v is refused", l)
		}
	}
	for _, l := range []left{{Undescribed: -1}, {LeftEntries: -1}, {LeftTexts: -1}} {
		if l.leftValid() {
			t.Errorf("%+v is allowed", l)
		}
	}
}

// statedRecord is a record of the guide that states everything one may.
func statedRecord(id string) titled {
	return titled{CVE: id, Title: "Windows Kernel Elevation of Privilege Vulnerability", Tag: "Windows Kernel",
		CWEs: []string{"CWE-416: Use After Free", "CWE-1329 - Reliance on Component That is Not Updateable", "unread"}, Exploited: "Yes",
		Articles: []noted{
			{"FAQ", "<p>What privileges could an attacker gain?</p>"},
			{"100000000", "<p>Use after free in Windows Kernel allows an authorized attacker to elevate privileges locally.</p>"},
			{articleMitigation, "<p>The driver is not loaded by default.</p>"},
			{articleMitigation, "<p>Off\u001b[2J</p>"},
			{articleWorkaround, "<p>Disable the driver.</p>"},
		}}
}

// wantStated is what a record of the vulnerability id holds of statedRecord.
func wantStated(t *testing.T, r vulnrecord.Record, id string) {
	t.Helper()
	page := pageOf(id)
	text := func(s string) vulnrecord.Text { return vulnrecord.Text{Text: s, Address: page} }
	title, sentence := text("Windows Kernel Elevation of Privilege Vulnerability"), text("Use after free in Windows Kernel allows an authorized attacker to elevate privileges locally.")
	detail := vulnrecord.Detail{Components: []string{"Windows Kernel"}, CWE: []string{"CWE-416", "CWE-1329"},
		Mitigations: []vulnrecord.Text{text("The driver is not loaded by default.")}, Workarounds: []vulnrecord.Text{text("Disable the driver.")}}
	if r.Description != title || !reflect.DeepEqual(r.Described, map[string][]vulnrecord.Text{id: {title, sentence}}) ||
		!reflect.DeepEqual(r.Detail, detail) || r.ExploitedPer != "Microsoft" {
		t.Errorf("%s of %s states %+v, %+v, %+v, exploited per %q", r.ID, id, r.Description, r.Described, r.Detail, r.ExploitedPer)
	}
}

// What the guide's record of a vulnerability states is on each record of
// it, one for each update: its title and its sentence, its detail, and that
// Microsoft states it is exploited. A vulnerability with a title alone, or
// with no record, states no more, the note counts what was left out, and a
// match shows the detail and names who states the exploitation.
func TestGuideRecordsStateWhatTheGuideStates(t *testing.T) {
	rows := []row{
		testRow("a1", "CVE-2026-1001", 11, update("5070001", "10.0.26300.10075", "Security Update"), update("5070002", "10.0.26300.10080", "Security Update")),
		testRow("a2", "CVE-2026-1002", 11, update("5070001", "10.0.26300.10075", "Security Update")),
		testRow("a3", "CVE-2026-1003", 11, update("5070001", "10.0.26300.10075", "Security Update")),
	}
	kept, err := keepTitled(t, client, pagesOf(t, len(rows), rows),
		titlesOf(t, statedRecord("CVE-2026-1001"), titled{CVE: "CVE-2026-1002", Title: "A title", Exploited: "No"}))
	if err != nil {
		t.Fatal(err)
	}
	records, facts := recordsOf(t, kept, client)
	seen := 0
	for _, r := range records {
		switch r.Vulnerabilities[0] {
		case "CVE-2026-1001":
			seen++
			wantStated(t, r, "CVE-2026-1001")
		case "CVE-2026-1002":
			if r.Description.Text != "A title" || r.Described != nil || !r.Detail.Empty() || r.ExploitedPer != "" {
				t.Errorf("a vulnerability with a title alone states %+v, %+v, %+v, %q", r.Description, r.Described, r.Detail, r.ExploitedPer)
			}
		default:
			if r.Description.Text != "" || r.Described != nil || !r.Detail.Empty() || r.ExploitedPer != "" {
				t.Errorf("a vulnerability with no record states %+v, %+v, %+v, %q", r.Description, r.Described, r.Detail, r.ExploitedPer)
			}
		}
	}
	if seen != 2 {
		t.Errorf("%d records are of the vulnerability two updates fix", seen)
	}
	if !strings.HasSuffix(facts.Note, "; 1 components and weaknesses left out, not written as one is kept; 1 summaries, mitigations, and workarounds left out, each holding a character a terminal would act on") {
		t.Errorf("the note is %q", facts.Note)
	}
	var text strings.Builder
	if err := vulnmatch.WriteText(&text, matchedWindows(t, kept, "10.0.26300.9711")); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Windows Kernel", "CWE-416", "CWE-1329", "The driver is not loaded by default.", "Disable the driver.",
		"Use after free in Windows Kernel allows an authorized attacker to elevate privileges locally.", "; stated by Microsoft"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("a match does not show %q:\n%s", want, text.String())
		}
	}
	if n := strings.Count(text.String(), "The driver is not loaded by default."); n != 1 {
		t.Errorf("a match shows the mitigation of a vulnerability two updates fix %d times:\n%s", n, text.String())
	}
}

// The monthly documents state a vulnerability's title and nothing else of
// it, and are kept in the guide's form with that alone.
func TestTheDocumentsStateTheTitleAlone(t *testing.T) {
	const pid = "21946"
	r := "2026-11-10T08:00:00"
	kept, err := keepDocs(documentsOf(t, testDoc{id: "2026-Nov", released: r, products: map[string]string{pid: product26300}, vulns: []map[string]any{
		testVuln("CVE-2026-8001", r, "Important", "Spoofing", vector, pid, testFix{"5070801", "10.0.26300.10075", "Security Update", true}),
	}}), client)
	if err != nil {
		t.Fatal(err)
	}
	records, _ := recordsOf(t, kept, client)
	if len(records) != 1 {
		t.Fatalf("the records are %+v", records)
	}
	if r := records[0]; r.Description.Text != "Title of CVE-2026-8001" || r.Described != nil || !r.Detail.Empty() || r.ExploitedPer != "" {
		t.Errorf("a document's vulnerability states %+v, %+v, %+v, %q", r.Description, r.Described, r.Detail, r.ExploitedPer)
	}
}

// What the guide's record of a vulnerability of WSL states is on each
// record of it, as on a record of Windows.
func TestWSLRecordsStateWhatTheGuideStates(t *testing.T) {
	rows := wslRows()
	host := wslHostAt("3.0.5.0", "")
	var kept bytes.Buffer
	fetched := fetchedOf(t, WSL{}.Origin(host).Places()[0], pagesOf(t, len(rows), rows), titlesOf(t, statedRecord("CVE-2026-0005")))
	if err := (WSL{}).Keep(fetched, host, &kept); err != nil {
		t.Fatal(err)
	}
	seen := 0
	facts, err := WSL{}.Records(asRead(kept.Bytes()), host, func(r vulnrecord.Record) error {
		if r.ID == "CVE-2026-0005" {
			seen++
			wantStated(t, r, "CVE-2026-0005")
		} else if r.Description.Text != "" || r.Described != nil || !r.Detail.Empty() || r.ExploitedPer != "" {
			t.Errorf("%s, with no record in the guide, states %+v, %+v, %+v, %q", r.ID, r.Description, r.Described, r.Detail, r.ExploitedPer)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen != 2 {
		t.Errorf("%d records are of the vulnerability two fixes are of", seen)
	}
	if !strings.HasSuffix(facts.Note, "; 1 components and weaknesses left out, not written as one is kept; 1 summaries, mitigations, and workarounds left out, each holding a character a terminal would act on") {
		t.Errorf("the note is %q", facts.Note)
	}
}

// What was kept is refused when what it states of a vulnerability is not as
// Keep keeps it, in either dataset.
func TestRecordsRefuseStatements(t *testing.T) {
	const (
		head  = `{"format":3,"release":"10.0.26300 x64 client","product":"Windows 11","records":1,"left_ids":0,"left_builds":0}`
		page  = "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1301"
		other = "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1302"
		title = `"description":{"text":"A title","address":"` + page + `"}`
	)
	asWSL := strings.NewReplacer(`"format":3`, `"format":4`, `"release":"10.0.26300 x64 client","product":"Windows 11"`, `"release":"Windows Subsystem for Linux"`, `"left_builds"`, `"left_fixes"`)
	read := func(s string) string { return `{"text":"` + s + `","address":"` + page + `"}` }
	checks := map[string]func(head, stated string) error{
		"the guide": func(head, stated string) error {
			_, err := (Guide{}).Check(asRead(gzipped(t, head,
				`{"id":"CVE-2026-1301","published":"2026-10-14T07:00:00Z","modified":"2026-11-11T08:00:00Z",`+stated+`,"fixes":[{"kb":"5070001","build":"10.0.26300.10075"}]}`)), client)
			return err
		},
		"WSL": func(head, stated string) error {
			_, err := (WSL{}).Check(asRead(gzipped(t, asWSL.Replace(head),
				`{"id":"CVE-2026-1301","published":"2026-10-13T07:00:00Z","modified":"2026-10-14T07:00:00Z",`+stated+`}`)), wslHostAt("3.0.5.0", ""))
			return err
		},
	}
	whole := title + `,"summaries":[` + read("A sentence.") + `,` + read("Another.") + `],"detail":{"components":["Windows Kernel"],"cwe":["CWE-416","CWE-20"],"mitigations":[` +
		read("Off by default.") + `],"workarounds":[` + read("Stop it.") + `]},"exploited":true`
	for of, check := range checks {
		if err := check(head, whole); err != nil {
			t.Errorf("%s: a statement as Keep keeps one is refused: %v", of, err)
		}
		for name, tt := range map[string]struct{ head, stated, says string }{
			"entries left below 0":             {strings.Replace(head, `"left_ids":0`, `"left_ids":0,"left_entries":-1`, 1), title, "states a count that cannot be"},
			"texts left below 0":               {strings.Replace(head, `"left_ids":0`, `"left_ids":0,"left_texts":-1`, 1), title, "states a count that cannot be"},
			"a summary of another's page":      {head, title + `,"summaries":[{"text":"A sentence.","address":"` + other + `"}]`, "its summary is said to be read at"},
			"a summary read nowhere":           {head, title + `,"summaries":[{"text":"A sentence."}]`, "which is not its page"},
			"a summary with no text":           {head, title + `,"summaries":[{}]`, "its summary holds no text"},
			"a summary of a control character": {head, title + `,"summaries":[` + read(`A\u001b[2J`) + `]`, "its summary holds a control character"},
			"a summary that is the title":      {head, title + `,"summaries":[` + read("A title") + `]`, "its summary is its description"},
			"a summary twice":                  {head, title + `,"summaries":[` + read("A sentence.") + `,` + read("A sentence.") + `]`, "its summary is kept twice"},
			"two components":                   {head, title + `,"detail":{"components":["Windows Kernel","Windows OLE"]}`, "it is kept in 2 components"},
			"a component with a space led":     {head, title + `,"detail":{"components":[" Windows Kernel"]}`, "is not one Keep keeps"},
			"a file":                           {head, title + `,"detail":{"files":["ntoskrnl.exe"]}`, "detail of a kind the guide states none of"},
			"a routine":                        {head, title + `,"detail":{"routines":["NtOpenFile"]}`, "detail of a kind the guide states none of"},
			"an attack pattern":                {head, title + `,"detail":{"capec":["CAPEC-100"]}`, "detail of a kind the guide states none of"},
			"a solution":                       {head, title + `,"detail":{"solutions":[` + read("Update.") + `]}`, "detail of a kind the guide states none of"},
			"a configuration":                  {head, title + `,"detail":{"configurations":[` + read("Only with the proxy.") + `]}`, "detail of a kind the guide states none of"},
			"an exploit":                       {head, title + `,"detail":{"exploits":[` + read("Seen in attacks.") + `]}`, "detail of a kind the guide states none of"},
			"a weakness with its name":         {head, title + `,"detail":{"cwe":["CWE-416: Use After Free"]}`, "is not one Keep keeps"},
			"a weakness twice":                 {head, title + `,"detail":{"cwe":["CWE-416","CWE-416"]}`, "is kept twice"},
			"a mitigation of another's page":   {head, title + `,"detail":{"mitigations":[{"text":"Off by default.","address":"` + other + `"}]}`, "its mitigation is said to be read at"},
			"a mitigation read nowhere":        {head, title + `,"detail":{"mitigations":[{"text":"Off by default."}]}`, "which is not its page"},
			"a workaround with no text":        {head, title + `,"detail":{"workarounds":[{}]}`, "its workaround holds no text"},
			"a workaround twice":               {head, title + `,"detail":{"workarounds":[` + read("Stop it.") + `,` + read("Stop it.") + `]}`, "its workaround is kept twice"},
			"exploited as text":                {head, title + `,"exploited":"Yes"`, "cannot be read"},
			"a field not written":              {head, title + `,"publicly_disclosed":true`, "unknown field"},
		} {
			if err := check(tt.head, tt.stated); err == nil || !strings.Contains(err.Error(), tt.says) {
				t.Errorf("%s, %s: gave %v, want it refused: %s", of, name, err, tt.says)
			}
		}
	}
}
