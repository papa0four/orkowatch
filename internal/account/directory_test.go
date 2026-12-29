//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/account/directory_test.go

package account

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// What dscacheutil prints for a user, for nobody, and for a group, in the
// form macOS 15 prints them, the accounts made up.
const (
	userAnswer = "name: alice\npassword: ********\nuid: 501\ngid: 20\ndir: /Users/alice\nshell: /bin/zsh\ngecos: Alice Example\n\n"

	nobodyAnswer = "name: nobody\npassword: *\nuid: -2\ngid: -2\ndir: /var/empty\nshell: /usr/bin/false\ngecos: Unprivileged User\n\n"

	groupAnswer = "name: admin\npassword: *\ngid: 80\nusers: root alice \n\n"
)

func every[T Account | Group](T) bool { return true }

// A user's answer gives its account, and nobody's, printed as -2, the
// identifier it is.
func TestAccountInReadsAnAnswer(t *testing.T) {
	got, err := accountIn(userAnswer, every[Account])
	want := Account{Name: "alice", UID: 501, GID: 20, Home: "/Users/alice", Shell: "/bin/zsh"}
	if err != nil || got != want {
		t.Errorf("accountIn gave %+v, %v, want %+v", got, err, want)
	}

	const nobody uint32 = 4294967294
	got, err = accountIn(nobodyAnswer, func(a Account) bool { return a.UID == nobody })
	if err != nil || got.Name != "nobody" || got.GID != nobody {
		t.Errorf("accountIn gave %+v, %v, want nobody with the identifier and group %d", got, err, nobody)
	}
}

// An answer for every user gives each account once, in the order answered,
// though a source that also holds an account answers for it again.
func TestAccountsInGivesEachNameOnce(t *testing.T) {
	got, err := accountsIn(userAnswer + nobodyAnswer + userAnswer)
	if err != nil || len(got) != 2 || got[0].Name != "alice" || got[1].Name != "nobody" {
		t.Errorf("accountsIn gave %+v, %v, want alice and then nobody", got, err)
	}
	if got, err := accountsIn(""); err != nil || len(got) != 0 {
		t.Errorf("accountsIn gave %+v, %v for no answer", got, err)
	}
	if got, err := accountsIn(strings.Replace(userAnswer, "uid: 501", "uid: x", 1)); err == nil {
		t.Errorf("accountsIn gave %+v for a record with no identifier", got)
	}
}

// A home with a space in it is on its attribute's line whole.
func TestAccountInKeepsAValueWhole(t *testing.T) {
	answer := strings.Replace(userAnswer, "/Users/alice", "/Volumes/Home Disk/alice", 1)
	got, err := accountIn(answer, every[Account])
	if err != nil || got.Home != "/Volumes/Home Disk/alice" {
		t.Errorf("accountIn gave the home %q, %v", got.Home, err)
	}
}

// No answer is no account, and so is an answer for another account than the
// one asked for.
func TestAccountInFindsNone(t *testing.T) {
	for name, answer := range map[string]string{"no answer": "", "a blank answer": "\n\n", "another account": userAnswer} {
		got, err := accountIn(answer, func(a Account) bool { return a.UID == 502 })
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: accountIn gave %+v, %v, want ErrNotFound", name, got, err)
		}
	}
}

// An answer that is not dscacheutil's, or states no identifier that can be
// read, is an error and never an absence.
func TestAccountInRefusesWhatItCannotRead(t *testing.T) {
	for name, answer := range map[string]string{
		"usage text":        "Usage: dscacheutil -h\n       dscacheutil -q category [-a key value]\n",
		"no identifier":     strings.Replace(userAnswer, "uid: 501\n", "", 1),
		"no group":          strings.Replace(userAnswer, "gid: 20\n", "", 1),
		"a word":            strings.Replace(userAnswer, "uid: 501", "uid: alice", 1),
		"beyond 32 bits":    strings.Replace(userAnswer, "uid: 501", "uid: 4294967296", 1),
		"below signed bits": strings.Replace(userAnswer, "gid: 20", "gid: -2147483649", 1),
	} {
		got, err := accountIn(answer, every[Account])
		if err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("%s: accountIn gave %+v, %v, want an error that is no absence", name, got, err)
		}
	}
}

// A group's answer gives its identifier and the members it lists; a group
// that lists none has none; and no answer, or another group's, is no group.
func TestGroupIn(t *testing.T) {
	got, err := groupIn(groupAnswer, every[Group])
	if err != nil || got.Name != "admin" || got.GID != 80 || !slices.Equal(got.Members, []string{"root", "alice"}) {
		t.Errorf("groupIn gave %+v, %v, want admin, 80, with root and alice", got, err)
	}

	got, err = groupIn("name: nobody\npassword: *\ngid: -2\nusers: \n\n", every[Group])
	if err != nil || got.GID != 4294967294 || len(got.Members) != 0 {
		t.Errorf("groupIn gave %+v, %v, want nobody's group with no members", got, err)
	}

	// Every record is given, a group two sources hold once for each.
	all, err := groupsIn(groupAnswer + strings.Replace(groupAnswer, "alice", "bob", 1))
	if err != nil || len(all) != 2 || !slices.Equal(all[1].Members, []string{"root", "bob"}) {
		t.Errorf("groupsIn gave %+v, %v, want admin twice, the second with root and bob", all, err)
	}

	for name, answer := range map[string]string{"no answer": "", "another group": groupAnswer} {
		if got, err := groupIn(answer, func(g Group) bool { return g.GID == 20 }); !errors.Is(err, ErrGroupNotFound) {
			t.Errorf("%s: groupIn gave %+v, %v, want ErrGroupNotFound", name, got, err)
		}
	}

	if got, err := groupIn(strings.Replace(groupAnswer, "gid: 80", "gid: eighty", 1), every[Group]); err == nil || errors.Is(err, ErrGroupNotFound) {
		t.Errorf("groupIn gave %+v, %v, want an error that is no absence", got, err)
	}
}

// A name that would be read as an option, or that holds a separator, is
// asked of nothing.
func TestAskable(t *testing.T) {
	for name, want := range map[string]bool{"alice": true, "_www": true, "": false, "-q": false, "a:b": false, "a/b": false, "a\nb": false, "user@example.com": true, "host$": true} {
		if Askable(name) != want {
			t.Errorf("Askable(%q) = %v, want %v", name, !want, want)
		}
	}
}
