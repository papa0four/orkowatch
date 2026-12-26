// internal/security/registry/emitted_test.go

package registry

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// unemitted are the definitions no checker reports, for the reason beside each
// in windows.yaml: the local account database does not hold an account that is
// authenticated off the host.
var unemitted = []FindingKey{
	"users.azure_ad_account_no_local_password",
	"users.domain_account_no_local_password",
	"users.unknown_principal_no_local_password",
}

// A definition no checker names can never be in a report, so its condition goes
// unreported on every host with no word of it. One is named here where the
// condition cannot be read yet, and not where the check was never written.
func TestEveryDefinitionIsEmitted(t *testing.T) {
	files, err := filepath.Glob("../checker/*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("%d files of the checkers, %v", len(files), err)
	}
	var source strings.Builder
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		data, err := os.ReadFile(file) // #nosec G304 -- a file of this repository
		if err != nil {
			t.Fatal(err)
		}
		source.Write(data)
	}
	seen := make(map[FindingKey]bool)
	for label := range allDefinitions() {
		key := FindingKey(label[strings.LastIndex(label, "/")+1:])
		if seen[key] {
			continue
		}
		seen[key] = true
		switch emitted := strings.Contains(source.String(), `"`+string(key)+`"`); {
		case !emitted && !slices.Contains(unemitted, key):
			t.Errorf("%s: no checker names it", key)
		case emitted && slices.Contains(unemitted, key):
			t.Errorf("%s: a checker names it, and it is listed as one none does", key)
		}
	}
}
