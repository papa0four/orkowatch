// internal/dataset/redhat/vex_test.go

package redhat

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	// none is how the sentence Red Hat states no mitigation by opens.
	none = "Mitigation for this issue is either not available or the currently available options"

	// tree is a product tree as Red Hat writes one: streams of Red Hat
	// Enterprise Linux 8, 9, and 10, an extended stream of 9, products that
	// are no stream of it, and components of each.
	tree = `"product_tree":{"branches":[{"category":"vendor","name":"Red Hat","branches":[
		{"category":"product_name","name":"Red Hat Enterprise Linux 9","product":{"name":"Red Hat Enterprise Linux 9","product_id":"red_hat_enterprise_linux_9","product_identification_helper":{"cpe":"cpe:/o:redhat:enterprise_linux:9"}}},
		{"category":"product_family","name":"Red Hat Enterprise Linux","branches":[
			{"category":"product_name","name":"EUS","product":{"name":"EUS","product_id":"AppStream-9.4.0.Z.EUS","product_identification_helper":{"cpe":"cpe:/a:redhat:rhel_eus:9.4::appstream"}}},
			{"category":"product_name","name":"8","product":{"name":"8","product_id":"red_hat_enterprise_linux_8","product_identification_helper":{"cpe":"cpe:/o:redhat:enterprise_linux:8"}}},
			{"category":"product_name","name":"10","product":{"name":"10","product_id":"BaseOS-10.1","product_identification_helper":{"cpe":"cpe:/o:redhat:enterprise_linux:10.1"}}},
			{"category":"product_name","name":"OpenShift","product":{"name":"OpenShift","product_id":"openshift","product_identification_helper":{"cpe":"cpe:/a:redhat:openshift:4.16::el9"}}},
			{"category":"product_name","name":"Collections","product":{"name":"Collections","product_id":"collections","product_identification_helper":{"cpe":"cpe:/a:redhat:rhel_software_collections:3::el7"}}},
			{"category":"product_version","name":"kernel","product":{"name":"kernel","product_id":"kernel-0:5.14","product_identification_helper":{"purl":"pkg:rpm/redhat/kernel@5.14"}}}]}]}],
		"relationships":[
			{"category":"default_component_of","full_product_name":{"name":"kernel in EUS","product_id":"AppStream-9.4.0.Z.EUS:kernel-0:5.14"},"product_reference":"kernel-0:5.14","relates_to_product_reference":"AppStream-9.4.0.Z.EUS"},
			{"category":"default_component_of","full_product_name":{"name":"kernel in 8","product_id":"red_hat_enterprise_linux_8:kernel"},"product_reference":"kernel","relates_to_product_reference":"red_hat_enterprise_linux_8"},
			{"category":"default_component_of","full_product_name":{"name":"tools","product_id":"shared:tools"},"product_reference":"tools","relates_to_product_reference":"AppStream-9.4.0.Z.EUS"},
			{"category":"default_component_of","full_product_name":{"name":"tools","product_id":"shared:tools"},"product_reference":"tools","relates_to_product_reference":"red_hat_enterprise_linux_8"},
			{"category":"default_component_of","full_product_name":{"name":"kernel in OpenShift","product_id":"openshift:kernel"},"product_reference":"kernel","relates_to_product_reference":"openshift"}]}`
)

// remedy is a remediation of category whose text is details, for the
// products ids, written as Red Hat writes one.
func remedy(category, details string, ids ...string) string {
	text, err := json.Marshal(details)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf(`{"category":%q,"details":%s,"product_ids":["%s"],"url":"https://access.redhat.com/errata/RHSA-2026:1"}`, category, text, strings.Join(ids, `","`))
}

// vex is a VEX file of cve with remediations, written as Red Hat writes
// one: the document, the product tree, and one vulnerability.
func vex(cve string, remediations ...string) string {
	return `{"document":{"category":"csaf_vex","notes":[{"category":"legal_disclaimer","text":"CC BY 4.0"}],"tracking":{"id":"` + cve + `","revision_history":[{"number":"1"}]}},` + tree +
		`,"vulnerabilities":[{"cve":"` + cve + `","product_status":{"fixed":["AppStream-9.4.0.Z.EUS:kernel-0:5.14"],"known_affected":["openshift:kernel"]},` +
		`"references":[{"category":"self","url":"https://access.redhat.com/security/cve/` + cve + `"}],"remediations":[` + strings.Join(remediations, ",") + `],"scores":[{"cvss_v3":{"baseScore":7.5}}]}]}`
}

// keptOf reads file and gives what it states of each vulnerability, as kept.
func keptOf(t *testing.T, file string) (map[string][]statement, counts, error) {
	t.Helper()
	out := map[string][]statement{}
	var n counts
	err := readFile(strings.NewReader(file), func(v found) error {
		out[v.cve] = v.statements(&n)
		return nil
	})
	return out, n, err
}

// A file's workarounds are read with the releases of Red Hat Enterprise
// Linux their products are streams of, or components of streams of, a
// release's own stream and an extended one alike, and of every stream a
// component is said to be of, in order and each once;
// a remediation of another category is not read; a statement of other
// products alone, one that states only that there is no mitigation, and one
// that cannot be kept are left out and counted; what follows the sentence
// that states none is kept; and a text stated twice is kept once for the
// releases of both.
func TestReadFile(t *testing.T) {
	got, n, err := keptOf(t, vex("CVE-2026-1234",
		remedy("vendor_fix", "Update the kernel.", "AppStream-9.4.0.Z.EUS:kernel-0:5.14"),
		remedy("workaround", "Unload the module:\n\n    rmmod tipc\n", "AppStream-9.4.0.Z.EUS:kernel-0:5.14", "openshift:kernel", "BaseOS-10.1", "unknown"),
		remedy("workaround", "Unload the module:\n\n    rmmod tipc", "red_hat_enterprise_linux_8:kernel", "red_hat_enterprise_linux_9"),
		remedy("workaround", none+" do not meet the criteria.", "red_hat_enterprise_linux_9"),
		remedy("workaround", none+" don't meet the criteria.\n\nAvoid untrusted scripts.", "shared:tools"),
		remedy("workaround", "Restrict the route.", "openshift:kernel", "collections", "kernel-0:5.14"),
		remedy("workaround", "Press \x1b[2J now.", "red_hat_enterprise_linux_9"),
		remedy("workaround", " \n", "red_hat_enterprise_linux_9"),
		remedy("mitigation", "Not a category Red Hat files.", "red_hat_enterprise_linux_9")))
	want := map[string][]statement{"CVE-2026-1234": {
		{Text: vulnrecord.Text{Text: "Unload the module:\n\n    rmmod tipc"}, Releases: []int{8, 9, 10}},
		{Text: vulnrecord.Text{Text: "Avoid untrusted scripts."}, Releases: []int{8, 9}},
	}}
	if err != nil || !reflect.DeepEqual(got, want) || n != (counts{NoMitigation: 1, OtherProducts: 1, LeftTexts: 1}) {
		t.Errorf("read\n%+v, %+v, %v, want\n%+v", got, n, err, want)
	}
	for cve, statements := range got {
		if err := (kept{ID: cve, Statements: statements}).valid(); err != nil {
			t.Errorf("what is kept of %s is not as Check reads it: %v", cve, err)
		}
	}
	if got, n, err := keptOf(t, vex("CVE-2026-1235")); err != nil || len(got["CVE-2026-1235"]) != 0 || n != (counts{}) {
		t.Errorf("a file with no remediation read %+v, %+v, %v", got, n, err)
	}
}

// A file that is not a CSAF document as Red Hat writes one is refused: no
// JSON, another shape, a second value, its vulnerabilities before its
// products, and what a product is a component of before the products.
func TestReadFileRefuses(t *testing.T) {
	whole := vex("CVE-2026-1234", remedy("workaround", "Unload it.", "red_hat_enterprise_linux_9"))
	late := strings.Replace(strings.Replace(whole, tree+",", "", 1), "}]}", "}],"+tree+"}", 1)
	for name, tt := range map[string]struct{ file, what string }{
		"no JSON":                  {`{"document":`, "EOF"},
		"an array":                 {`[]`, "where { opens"},
		"a tree that is none":      {`{"product_tree":[]}`, "where { opens"},
		"branches that are none":   {`{"product_tree":{"branches":{}}}`, "where [ opens"},
		"a product that is none":   {`{"product_tree":{"branches":[{"product":[]}]}}`, "cannot unmarshal"},
		"a CVE that is none":       {`{"product_tree":{},"vulnerabilities":[{"cve":7}]}`, "cannot unmarshal"},
		"a second value":           {whole + `{}`, "it holds more than one value"},
		"cut short":                {whole[:len(whole)-2], "unexpected end of JSON input"},
		"vulnerabilities first":    {late, "it states its vulnerabilities before its products"},
		"relationships first":      {`{"product_tree":{"relationships":[],"branches":[]}}`, "it states what its products are components of before its products"},
		"products named by number": {strings.Replace(whole, `"product_ids":["red_hat_enterprise_linux_9"]`, `"product_ids":[9]`, 1), "cannot unmarshal"},
	} {
		if _, _, err := keptOf(t, tt.file); err == nil || !strings.Contains(err.Error(), tt.what) {
			t.Errorf("%s gave %v, want it refused: %s", name, err, tt.what)
		}
	}
	if _, _, err := keptOf(t, late); err == nil {
		t.Fatal("a file read by what follows it was read")
	}
}

// A product is of a release of Red Hat Enterprise Linux where its CPE name
// is of a stream of the release itself at a version that states its major
// release, and of none otherwise.
func TestReleaseOf(t *testing.T) {
	for cpe, want := range map[string][]int{
		"cpe:/o:redhat:enterprise_linux:9":                  {9},
		"cpe:/a:redhat:enterprise_linux:8::appstream":       {8},
		"cpe:/o:redhat:enterprise_linux:10.1":               {10},
		"cpe:/o:redhat:enterprise_linux_eus:9.4":            {9},
		"cpe:/o:redhat:rhel_els:7":                          {7},
		"cpe:/a:redhat:rhel_eus:9.4::appstream":             {9},
		"cpe:/o:redhat:rhel_eus_long_life:10.0":             {10},
		"cpe:/o:redhat:rhel_aus:8.6::baseos":                {8},
		"cpe:/o:redhat:rhel_e4s:9.0":                        {9},
		"cpe:/o:redhat:rhel_tus:8.8":                        {8},
		"cpe:/o:redhat:rhel_mission_critical:9.6":           {9},
		"cpe:/a:redhat:rhel_software_collections:3::el7":    nil,
		"cpe:/a:redhat:rhel_dotnet:8.0::el9":                nil,
		"cpe:/a:redhat:openshift:4.16::el9":                 nil,
		"cpe:/o:redhat:enterprise_linux":                    nil,
		"cpe:/o:redhat:enterprise_linux:":                   nil,
		"cpe:/o:redhat:enterprise_linux:0":                  nil,
		"cpe:/o:redhat:enterprise_linux:64":                 nil,
		"cpe:/o:redhat:enterprise_linux:900":                nil,
		"cpe:/o:redhat:enterprise_linux:9beta":              nil,
		"cpe:/o:fedoraproject:enterprise_linux:9":           nil,
		"x cpe:/o:redhat:enterprise_linux:9":                nil,
		"cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*": nil,
		"": nil,
	} {
		if got := releaseOf(cpe).list(); !reflect.DeepEqual(got, want) {
			t.Errorf("%q is of the releases %v, want %v", cpe, got, want)
		}
	}
	if got := (releases(1<<1 | 1<<63)).list(); !reflect.DeepEqual(got, []int{1, 63}) {
		t.Errorf("the first and last releases a set holds are listed %v", got)
	}
}
