//go:build linux

// internal/security/checker/finding_linux_test.go

package checker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
	"github.com/papa0four/orkowatch/internal/softwarelist"
)

// restsOnLinux is what the condition of a rule that passed states it rests
// on, recorded as resting on program.
func restsOnLinux(t *testing.T, program string) []finding.RestsOn {
	t.Helper()
	const key = "firewall.ufw_inactive"
	r := newReport(checkIdentity{osCtx: registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}})
	r.pass(key)
	r.restsOnProgram(key, program)
	got := r.finish(context.Background())
	if len(got.Conditions) != 1 {
		t.Fatalf("conditions %+v, want the one concluded", got.Conditions)
	}
	return got.Conditions[0].RestsOn
}

// A program recorded by a link rests on the packages that install the file
// the link leads to, each naming that file, the one its manager was asked
// about, and not the link.
func TestPackageNamesTheFileItsProgramLeadsTo(t *testing.T) {
	sh, err := hostcmd.Find("sh")
	if err != nil {
		t.Skip(err)
	}
	file := fileOf(t, sh)
	link := filepath.Join(t.TempDir(), "sh")
	if err := os.Symlink(sh, link); err != nil {
		t.Fatal(err)
	}
	rests := restsOnLinux(t, link)
	if len(rests) == 0 || rests[0].Kind != finding.RestPackage {
		t.Skipf("no package installs %s on this host: %+v", file, rests)
	}
	for _, on := range rests {
		if on.Kind != finding.RestPackage || on.Name == "" || on.Manager == "" || on.File != file {
			t.Errorf("%s rests on %+v, want a package that installs %s", link, on, file)
		}
	}
}

// A program recorded by a path through a snap's link to the revision in use
// rests on the snap, naming the file under that revision's mount, where the
// package inside the snap that installs it is looked for.
func TestProgramLinkedIntoASnapIsTheSnaps(t *testing.T) {
	linked, err := filepath.Glob("/snap/*/current/meta/snap.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(linked) == 0 {
		t.Skip("no snap of this host is in use")
	}
	file := fileOf(t, linked[0])
	if strings.Contains(file, "/current/") {
		t.Fatalf("%s leads to %s, still through the link", linked[0], file)
	}
	rests := restsOnLinux(t, linked[0])
	if len(rests) != 1 {
		t.Fatalf("%s rests on %+v, want its snap alone", linked[0], rests)
	}
	snap := strings.Split(linked[0], "/")[2]
	if on := rests[0]; on.Kind != finding.RestPackage || on.Manager != softwarelist.ManagerSnap || on.Name != snap || on.File != file {
		t.Errorf("%s rests on %+v, want the snap %s naming %s", linked[0], on, snap, file)
	}
}
