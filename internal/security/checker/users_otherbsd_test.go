//go:build openbsd || netbsd

// internal/security/checker/users_otherbsd_test.go

package checker

import (
	"bytes"
	"os"
	"testing"

	"github.com/papa0four/orkowatch/internal/account"
)

// Every account the passwd file declares is read, each with the identifier
// the file gives it.
func TestHostAccountsReadEveryAccount(t *testing.T) {
	data, err := os.ReadFile(account.PasswdFile)
	if err != nil {
		t.Fatalf("read %s: %v", account.PasswdFile, err)
	}
	declared := map[string]bool{}
	for _, line := range bytes.Split(data, []byte("\n")) {
		if name, _, ok := bytes.Cut(line, []byte(":")); ok && !bytes.HasPrefix(line, []byte("#")) {
			declared[string(name)] = true
		}
	}

	host := hostRead(t)
	if len(host.accounts) != len(declared) {
		t.Errorf("%d accounts are read of the %d %s declares", len(host.accounts), len(declared), account.PasswdFile)
	}
	for _, read := range host.accounts {
		if !declared[read.username] {
			t.Errorf("%s is read and is not declared in %s", read.username, account.PasswdFile)
		}
	}
	if root := host.accounts[0]; root.username != "root" || root.uid != rootUID || !root.isSystem {
		t.Errorf("the first account read is %+v, want root as a system account", root)
	}
}
