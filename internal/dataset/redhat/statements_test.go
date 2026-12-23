// internal/dataset/redhat/statements_test.go

package redhat

import (
	"bytes"
	"compress/gzip"
	"reflect"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	// head opens a copy kept from the newest archive, tipc and bluetooth
	// are CVEs kept, and end closes a copy of both.
	head      = `{"format":1,"archive":"csaf_vex_2026-12-13.tar.zst","sha256":"94e7d9b22f4a1ab2833c6703562b4fb763e631c657a80ecb3c969c30968c900c"}`
	tipc      = `{"id":"CVE-2026-1234","statements":[{"text":"Unload the module:\n\n    rmmod tipc","releases":[8,9]},{"text":"Or block the port.","cut":true,"releases":[9]}]}`
	bluetooth = `{"id":"CVE-2026-1238","statements":[{"text":"Disable Bluetooth.","releases":[10]}]}`
	end       = `{"end":{"records":2,"files":5,"no_mitigation":1,"other_products":1,"left_texts":0}}`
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

// linux is a Linux host of platform at version.
func linux(platform, version string) *osfingerprint.OSInfo {
	return &osfingerprint.OSInfo{OS: osfingerprint.OSLinux, Platform: platform, PlatformVersion: version}
}

// The statements are shown on a host of Red Hat Enterprise Linux,
// AlmaLinux, Rocky Linux, Oracle Linux, or CentOS Stream whose version states
// a major release, and on no other.
func TestAppliesTo(t *testing.T) {
	for name, tt := range map[string]struct {
		host *osfingerprint.OSInfo
		want bool
	}{
		"Red Hat Enterprise Linux": {linux("redhat", "9.4"), true},
		"AlmaLinux":                {linux("almalinux", "8.10"), true},
		"Rocky Linux":              {linux("rocky", "10.0"), true},
		"a major alone":            {linux("rocky", "9"), true},
		"Oracle Linux":             {linux("oracle", "9.4"), true},
		"CentOS Stream":            {linux("centos-stream", "9"), true},
		"CentOS Linux":             {linux("centos", "7.9.2009"), false},
		"Fedora":                   {linux("fedora", "44"), false},
		"Debian":                   {linux("debian", "12.15"), false},
		"no version":               {linux("redhat", ""), false},
		"no release":               {linux("redhat", "0.1"), false},
		"a release past the last":  {linux("redhat", "64.0"), false},
		"a version of no numbers":  {linux("rocky", "9.4 (Blue Onyx)"), false},
		"the platform's case":      {linux("Rocky", "9.4"), false},
		"Windows":                  {&osfingerprint.OSInfo{OS: "windows", Platform: "redhat", PlatformVersion: "9.4"}, false},
		"no host":                  {nil, false},
	} {
		if got := (Statements{}).AppliesTo(tt.host); got != tt.want {
			t.Errorf("%s: applies %t, want %t", name, got, tt.want)
		}
	}
}

// A read keeps, of the CVEs wanted, what Red Hat states for the release
// the system is of or built from, each statement a workaround named as Red
// Hat's of that release and read at Red Hat's page of the CVE, and nothing
// of a CVE with no statement for that release, of one not wanted, or for a
// system the statements are not shown on.
func TestRead(t *testing.T) {
	data := gzipped(t, head, tipc, bluetooth, end)
	page := "https://access.redhat.com/security/cve/CVE-2026-1234"
	unload := vulnrecord.Text{Text: "Unload the module:\n\n    rmmod tipc", By: "Red Hat, of Red Hat Enterprise Linux 9", Address: page}
	block := vulnrecord.Text{Text: "Or block the port.", Cut: true, By: "Red Hat, of Red Hat Enterprise Linux 9", Address: page}
	older := unload
	older.By = "Red Hat, of Red Hat Enterprise Linux 8"
	all := func(string) bool { return true }
	for name, tt := range map[string]struct {
		system *osfingerprint.OSInfo
		wanted func(string) bool
		want   map[string]vulnrecord.Detail
	}{
		"Rocky Linux 9":   {linux("rocky", "9.4"), all, map[string]vulnrecord.Detail{"CVE-2026-1234": {Workarounds: []vulnrecord.Text{unload, block}}}},
		"AlmaLinux 8":     {linux("almalinux", "8.10"), all, map[string]vulnrecord.Detail{"CVE-2026-1234": {Workarounds: []vulnrecord.Text{older}}}},
		"Red Hat 10":      {linux("redhat", "10.1"), all, map[string]vulnrecord.Detail{"CVE-2026-1238": {Workarounds: []vulnrecord.Text{{Text: "Disable Bluetooth.", By: "Red Hat, of Red Hat Enterprise Linux 10", Address: "https://access.redhat.com/security/cve/CVE-2026-1238"}}}}},
		"Red Hat 7":       {linux("redhat", "7.9"), all, map[string]vulnrecord.Detail{}},
		"one CVE wanted":  {linux("redhat", "10.1"), func(cve string) bool { return cve == "CVE-2026-1234" }, map[string]vulnrecord.Detail{}},
		"nothing wanted":  {linux("rocky", "9.4"), nil, map[string]vulnrecord.Detail{}},
		"another release": {linux("rocky", "1.0"), all, map[string]vulnrecord.Detail{}},
	} {
		x, facts, err := Statements{}.Read(bytes.NewReader(data), tt.system, tt.wanted)
		if err != nil || !reflect.DeepEqual(x.details, tt.want) || facts.Version != "csaf_vex_2026-12-13" {
			t.Errorf("%s: read\n%+v, %+v, %v, want\n%+v", name, x.details, facts, err, tt.want)
		}
		for cve, d := range x.details {
			if got, ok := x.Detail(cve); !ok || !reflect.DeepEqual(got, d) {
				t.Errorf("%s: the index gives %+v, %t of %s", name, got, ok, cve)
			}
		}
	}
	if d, ok := (Index{}).Detail("CVE-2026-1234"); ok || !d.Empty() {
		t.Errorf("an index of nothing gives %+v", d)
	}
	for name, system := range map[string]*osfingerprint.OSInfo{"Debian": linux("debian", "12.15"), "no system": nil, "no release": linux("rocky", "")} {
		if x, _, err := (Statements{}).Read(bytes.NewReader(data), system, all); err == nil || x.details != nil {
			t.Errorf("%s: read %+v, %v, want it refused", name, x.details, err)
		}
	}
	if _, _, err := (Statements{}).Read(bytes.NewReader(gzipped(t, head, tipc, end)), linux("rocky", "9.4"), all); err == nil {
		t.Error("a copy Check refuses was read")
	}
}

// What is kept is refused unless it is as Keep writes it.
func TestCheckRefuses(t *testing.T) {
	with := func(statements string) string { return `{"id":"CVE-2026-1234","statements":` + statements + `}` }
	one := `{"end":{"records":1,"files":5,"no_mitigation":0,"other_products":0,"left_texts":0}}`
	long := strings.Repeat("a", dataset.MaxProse+1)
	for name, tt := range map[string]struct {
		lines []string
		what  string
	}{
		"not gzip":                     {nil, "not Red Hat's statements kept"},
		"no header":                    {[]string{tipc, bluetooth, end}, "not Red Hat's statements kept"},
		"another form":                 {[]string{strings.Replace(head, `"format":1`, `"format":2`, 1), tipc, bluetooth, end}, "is in form 2, where this version of owatch reads 1"},
		"a header member":              {[]string{strings.Replace(head, `"format":1`, `"format":1,"more":1`, 1), tipc, bluetooth, end}, "unknown field"},
		"no archive":                   {[]string{strings.Replace(head, "csaf_vex_2026-12-13.tar.zst", "latest", 1), tipc, bluetooth, end}, `"latest" is not an archive of Red Hat's VEX files`},
		"an archive of no day":         {[]string{strings.Replace(head, "2026-12-13", "2026-13-41", 1), tipc, bluetooth, end}, "names no day"},
		"an archive elsewhere":         {[]string{strings.Replace(head, "csaf_vex", "../csaf_vex", 1), tipc, bluetooth, end}, "is not an archive of Red Hat's VEX files"},
		"no checksum":                  {[]string{strings.Replace(head, "94e7", "94E7", 1), tipc, bluetooth, end}, "the archive's checksum is not a SHA-256 checksum"},
		"no counts":                    {[]string{head, tipc, bluetooth}, "ends without the counts that close it"},
		"nothing after the header":     {[]string{head}, "ends without the counts that close it"},
		"no CVE":                       {[]string{head, strings.Replace(end, `"records":2`, `"records":0`, 1)}, "are of no CVE"},
		"counts of other lines":        {[]string{head, tipc, end}, "are of 2 CVEs, where their lines are 1"},
		"fewer files than CVEs":        {[]string{head, tipc, bluetooth, strings.Replace(end, `"files":5`, `"files":1`, 1)}, "are of 1 files for 2 CVEs"},
		"fewer left than none":         {[]string{head, tipc, bluetooth, strings.Replace(end, `"other_products":1`, `"other_products":-1`, 1)}, "and of 1, -1, and 0 statements left out"},
		"fewer placeholders than none": {[]string{head, tipc, bluetooth, strings.Replace(end, `"no_mitigation":1`, `"no_mitigation":-1`, 1)}, "and of -1, 1, and 0 statements left out"},
		"fewer texts than none":        {[]string{head, tipc, bluetooth, strings.Replace(end, `"left_texts":0`, `"left_texts":-1`, 1)}, "and of 1, 1, and -1 statements left out"},
		"a CVE after the counts":       {[]string{head, tipc, one, bluetooth}, "text follows the counts that close Red Hat's statements"},
		"counts twice":                 {[]string{head, tipc, one, one}, "text follows the counts that close Red Hat's statements"},
		"counts that name a CVE":       {[]string{head, tipc, strings.Replace(one, `{"end"`, `{"id":"CVE-2026-1","end"`, 1)}, "it is more than one kind of line"},
		"counts that state":            {[]string{head, tipc, strings.Replace(one, `{"end"`, `{"statements":[],"end"`, 1)}, "it is more than one kind of line"},
		"a line that is no JSON":       {[]string{head, `{"id":`, one}, "line 1 after the header cannot be read"},
		"a member no line has":         {[]string{head, strings.Replace(tipc, `{"id"`, `{"more":1,"id"`, 1), one}, "unknown field"},
		"a CVE twice":                  {[]string{head, tipc, tipc, end}, "CVE-2026-1234 is named twice"},
		"no identifier":                {[]string{head, strings.Replace(tipc, "CVE-2026-1234", "RHSA-2026:1", 1), one}, "RHSA-2026:1: it is not a CVE identifier"},
		"no statement":                 {[]string{head, with(`[]`), one}, "CVE-2026-1234: it states nothing"},
		"a statement with no text":     {[]string{head, with(`[{"text":"","releases":[9]}]`), one}, "its statement holds no text"},
		"a statement cut to none":      {[]string{head, with(`[{"text":"","cut":true,"releases":[9]}]`), one}, "its statement is said to be cut and holds no text"},
		"a statement too long":         {[]string{head, with(`[{"text":"` + long + `","releases":[9]}]`), one}, "its statement is longer than 16384 bytes"},
		"a statement with a control":   {[]string{head, with(`[{"text":"a\u001b[2Jb","releases":[9]}]`), one}, "its statement holds a control character"},
		"a statement not laid out":     {[]string{head, with(`[{"text":" Unload it. ","releases":[9]}]`), one}, "its statement is not laid out as prose is kept"},
		"a statement's address":        {[]string{head, with(`[{"text":"Unload it.","address":"https://example.com/","releases":[9]}]`), one}, "its statement is said to be read somewhere but its record's page"},
		"who states a statement":       {[]string{head, with(`[{"text":"Unload it.","by":"Someone","releases":[9]}]`), one}, `its statement is kept with who states it, "Someone"`},
		"a statement of no mitigation": {[]string{head, with(`[{"text":"` + none + ` do not meet the criteria. Update.","releases":[9]}]`), one}, "its statement opens by stating that Red Hat gives no mitigation, which Keep leaves out"},
		"a statement of no release":    {[]string{head, with(`[{"text":"Unload it.","releases":[]}]`), one}, "which are not major releases in their order, each once"},
		"a statement with no releases": {[]string{head, with(`[{"text":"Unload it."}]`), one}, "which are not major releases in their order, each once"},
		"a release that is none":       {[]string{head, with(`[{"text":"Unload it.","releases":[0,9]}]`), one}, "of the releases [0 9], which are not major releases"},
		"a release past the last":      {[]string{head, with(`[{"text":"Unload it.","releases":[9,64]}]`), one}, "of the releases [9 64], which are not major releases"},
		"releases out of order":        {[]string{head, with(`[{"text":"Unload it.","releases":[9,8]}]`), one}, "of the releases [9 8], which are not major releases"},
		"a release twice":              {[]string{head, with(`[{"text":"Unload it.","releases":[9,9]}]`), one}, "of the releases [9 9], which are not major releases"},
		"a statement twice":            {[]string{head, with(`[{"text":"Unload it.","releases":[9]},{"text":"Unload it.","releases":[8]}]`), one}, "its statement is kept twice"},
		"an identifier that would act": {[]string{head, strings.Replace(tipc, "CVE-2026-1234", `CVE\u001b[2J`, 1), one}, "CVE?[2J: it is not a CVE identifier"},
	} {
		data := gzipped(t, tt.lines...)
		if tt.lines == nil {
			data = []byte("not gzip")
		}
		if _, err := (Statements{}).Check(bytes.NewReader(data), nil); err == nil || !strings.Contains(err.Error(), tt.what) {
			t.Errorf("%s gave %v, want it refused: %s", name, err, tt.what)
		}
	}
	whole := gzipped(t, head, tipc, bluetooth, end)
	if _, err := (Statements{}).Check(bytes.NewReader(whole), nil); err != nil {
		t.Fatalf("the statements whole gave %v", err)
	}
	if _, err := (Statements{}).Check(bytes.NewReader(append(whole, whole...)), nil); err == nil || !strings.Contains(err.Error(), "data follows Red Hat's statements kept") {
		t.Errorf("a second member gave %v", err)
	}
	if _, err := (Statements{}).Check(bytes.NewReader(whole[:len(whole)-4]), nil); err == nil || !strings.Contains(err.Error(), "unexpected EOF") {
		t.Errorf("a member cut short gave %v", err)
	}
}
