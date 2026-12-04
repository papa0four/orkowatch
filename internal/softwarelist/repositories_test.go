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
// and no component, so apt-get leaves the component's placeholder as it is.
const targets = "deb\thttps://dl.google.com/linux/chrome-stable/deb/\tstable\tmain\n" +
	"deb\thttp://us.archive.ubuntu.com/ubuntu/\tresolute\tmain\n" +
	"deb\thttp://us.archive.ubuntu.com/ubuntu/\tresolute\tmain\n" +
	"deb\thttp://us.archive.ubuntu.com/ubuntu/\tresolute\trestricted\n" +
	"deb\thttp://us.archive.ubuntu.com/ubuntu/\tresolute\tuniverse\n" +
	"deb\thttp://us.archive.ubuntu.com/ubuntu/\tresolute\tmultiverse\n" +
	"deb\thttp://us.archive.ubuntu.com/ubuntu/\tresolute-updates\tmain\n" +
	"deb-src\thttp://us.archive.ubuntu.com/ubuntu/\tresolute\tmain\n" +
	"deb-src\thttps://src.example/debian/\tsid\tmain\n" +
	"deb\thttp://security.ubuntu.com/ubuntu/\tresolute-security\tuniverse\n" +
	"deb\thttp://security.ubuntu.com/ubuntu/\tresolute-security\tmain\n" +
	"deb\thttps://developer.download.nvidia.com/compute/cuda/repos/wsl-ubuntu/x86_64/\t\t$(COMPONENT)\n"

// Each binary target's repository is listed once with each of its components
// once, repositories in order of address and suite and components in order;
// a repository of source packages alone is not listed, and a line of any
// other form refuses the answer.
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
	for _, bad := range []string{"deb\thttp://x/\tsuite\n", "deb\t\tsuite\tmain\n", "deb\thttp://x/\t\tmain\n"} {
		if _, err := parseTargets(bad); err == nil || !strings.Contains(err.Error(), "apt-get indextargets gave") {
			t.Errorf("%q gave %v, want it refused", bad, err)
		}
	}
	if got, err := parseTargets(""); err != nil || len(got) != 0 {
		t.Errorf("no target gave %+v, %v", got, err)
	}
}
