// internal/softwarelist/repositories_test.go

package softwarelist

import (
	"reflect"
	"strings"
	"testing"
)

// targets is apt-get indextargets' answer as aptTargets asks for it, in the
// form an Ubuntu 26.04 host gave on 2026-12-04: each component once for each
// index target, a binary target's and a source target's alike; and, as an
// Ubuntu 22.04 host gave it, a flat repository's target, which has no suite
// and no component, so apt-get leaves the component's placeholder as it is;
// each with the file and line of the entry that configures it.
const targets = "deb\thttps://dl.google.com/linux/chrome-stable/deb/\tstable\tmain\t/etc/apt/sources.list.d/google-chrome.list:3\n" +
	"deb\thttp://us.archive.ubuntu.com/ubuntu/\tresolute\tmain\t/etc/apt/sources.list.d/ubuntu.sources:1\n" +
	"deb\thttp://us.archive.ubuntu.com/ubuntu/\tresolute\tmain\t/etc/apt/sources.list.d/ubuntu.sources:1\n" +
	"deb\thttp://us.archive.ubuntu.com/ubuntu/\tresolute\trestricted\t/etc/apt/sources.list.d/ubuntu.sources:1\n" +
	"deb\thttp://us.archive.ubuntu.com/ubuntu/\tresolute\tuniverse\t/etc/apt/sources.list.d/ubuntu.sources:1\n" +
	"deb\thttp://us.archive.ubuntu.com/ubuntu/\tresolute\tmultiverse\t/etc/apt/sources.list.d/ubuntu.sources:1\n" +
	"deb\thttp://us.archive.ubuntu.com/ubuntu/\tresolute-updates\tmain\t/etc/apt/sources.list.d/ubuntu.sources:1\n" +
	"deb-src\thttp://us.archive.ubuntu.com/ubuntu/\tresolute\tmain\t/etc/apt/sources.list.d/ubuntu.sources:1\n" +
	"deb-src\thttps://src.example/debian/\tsid\tmain\t/etc/apt/sources.list:2\n" +
	"deb\thttp://security.ubuntu.com/ubuntu/\tresolute-security\tuniverse\t/etc/apt/sources.list.d/ubuntu.sources:8\n" +
	"deb\thttp://security.ubuntu.com/ubuntu/\tresolute-security\tmain\t/etc/apt/sources.list.d/ubuntu.sources:8\n" +
	"deb\thttps://developer.download.nvidia.com/compute/cuda/repos/wsl-ubuntu/x86_64/\t\t$(COMPONENT)\t/etc/apt/sources.list.d/cuda.list:1\n"

// Each binary target's repository is listed once with each of its components
// once, repositories in order of address and suite and components in order;
// a repository of source packages alone is not listed, a repository whose
// address holds no login says nothing of one or of its entry, and a line of
// any other form refuses the answer.
func TestParseTargets(t *testing.T) {
	got, err := parseTargets(targets)
	want := []Repository{
		{URI: "http://security.ubuntu.com/ubuntu/", Suite: "resolute-security", Components: []string{"main", "universe"}},
		{URI: "http://us.archive.ubuntu.com/ubuntu/", Suite: "resolute", Components: []string{"main", "multiverse", "restricted", "universe"}},
		{URI: "http://us.archive.ubuntu.com/ubuntu/", Suite: "resolute-updates", Components: []string{"main"}},
		{URI: "https://developer.download.nvidia.com/compute/cuda/repos/wsl-ubuntu/x86_64/"},
		{URI: "https://dl.google.com/linux/chrome-stable/deb/", Suite: "stable", Components: []string{"main"}},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("parsed %+v, %v", got, err)
	}
	if s := got[1].String(); s != "http://us.archive.ubuntu.com/ubuntu/ resolute main multiverse restricted universe" {
		t.Errorf("a repository is stated as %q", s)
	}
	if s := got[3].String(); s != "https://developer.download.nvidia.com/compute/cuda/repos/wsl-ubuntu/x86_64/" {
		t.Errorf("a flat repository is stated as %q", s)
	}
	for _, bad := range []string{"deb\thttp://x/\tsuite\tmain\n", "deb\t\tsuite\tmain\tentry\n", "deb\thttp://x/\t\tmain\tentry\n"} {
		if _, err := parseTargets(bad); err == nil || !strings.Contains(err.Error(), "apt-get indextargets gave") {
			t.Errorf("%q gave %v, want it refused", bad, err)
		}
	}
	if got, err := parseTargets(""); err != nil || len(got) != 0 {
		t.Errorf("no target gave %+v, %v", got, err)
	}
}

// A repository whose address holds a login is kept without it, and says
// which it held, a password before a user name alone, and each entry that
// configures one, where apt-get names it: an older apt-get leaves the
// entry's placeholder as it is.
func TestParseTargetsLeavesOutALogin(t *testing.T) {
	const withLogins = "deb\thttps://user:s3cret@repo.example/debian/\tstable\tmain\t/etc/apt/sources.list.d/private.list:1\n" +
		"deb\thttps://user:s3cret@repo.example/debian/\tstable\tcontrib\t/etc/apt/sources.list.d/private.list:1\n" +
		"deb\thttps://other@repo.example/debian/\tstable\tmain\t/etc/apt/sources.list:7\n" +
		"deb\thttps://reader@named.example/debian/\tstable\tmain\t/etc/apt/sources.list:9\n" +
		"deb\thttps://user:s3cret@old.example/debian/\tstable\tmain\t$(SOURCESENTRY)\n" +
		"deb\thttp://deb.debian.org/debian/\tstable\tmain\t/etc/apt/sources.list:1\n"
	got, err := parseTargets(withLogins)
	want := []Repository{
		{URI: "http://deb.debian.org/debian/", Suite: "stable", Components: []string{"main"}},
		{URI: "https://named.example/debian/", Suite: "stable", Components: []string{"main"}, Login: LoginUser, ConfiguredAt: []string{"/etc/apt/sources.list:9"}},
		{URI: "https://old.example/debian/", Suite: "stable", Components: []string{"main"}, Login: LoginPassword},
		{URI: "https://repo.example/debian/", Suite: "stable", Components: []string{"contrib", "main"}, Login: LoginPassword,
			ConfiguredAt: []string{"/etc/apt/sources.list.d/private.list:1", "/etc/apt/sources.list:7"}},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("parsed %+v, %v", got, err)
	}
	for at, stated := range map[int]string{
		0: "http://deb.debian.org/debian/ stable main",
		1: "https://named.example/debian/ stable main; its address holds a user name, not shown, configured at /etc/apt/sources.list:9",
		2: "https://old.example/debian/ stable main; its address holds a password, not shown",
		3: "https://repo.example/debian/ stable contrib main; its address holds a password, not shown, configured at /etc/apt/sources.list.d/private.list:1, /etc/apt/sources.list:7",
	} {
		if s := got[at].String(); s != stated {
			t.Errorf("repository %d is stated as %q", at, s)
		}
	}
}

// No refusal states what a line held, which may be a login: a line of too
// few fields, a component with no suite, and an address that cannot be read,
// a source target's as a binary target's.
func TestParseTargetsRefusesWithoutStatingALogin(t *testing.T) {
	for _, bad := range []string{
		"deb\thttps://user:s3cret@repo.example/debian/\tstable\tmain\n",
		"deb\thttps://user:s3cret@repo.example/debian/\t\tmain\tentry\n",
		"deb\thttps://user:s3cret@repo.example:port/debian/\tstable\tmain\tentry\n",
		"deb-src\thttps://user:s3cret@repo.example:port/debian/\tstable\tmain\tentry\n",
	} {
		_, err := parseTargets(bad)
		if err == nil || !strings.Contains(err.Error(), "apt-get indextargets gave") {
			t.Errorf("%q gave %v, want it refused", bad, err)
			continue
		}
		if strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "user") {
			t.Errorf("the refusal states the login: %v", err)
		}
	}
}
