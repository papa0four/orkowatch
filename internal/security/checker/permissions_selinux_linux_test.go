//go:build linux

// internal/security/checker/permissions_selinux_linux_test.go

package checker

import (
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

var rhelContext = registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroRHEL, registry.DistroFedora, registry.DistroGeneric}}

// The mode is the kernel's own word. Where it is not to be had, a label on the
// process tells SELinux that is on from SELinux that is off.
func TestSELinuxConclude(t *testing.T) {
	absent := &fs.PathError{Op: "open", Path: selinuxEnforce, Err: fs.ErrNotExist}
	for name, tc := range map[string]struct {
		status selinuxStatus
		want   finding.Result
		says   string
	}{
		"enforcing":                       {selinuxStatus{enforce: "1", config: "enforcing"}, finding.ResultPass, ""},
		"enforcing until the next start":  {selinuxStatus{enforce: "1", config: "permissive"}, finding.ResultPass, "sets it to permissive when the host starts next"},
		"permissive":                      {selinuxStatus{enforce: "0", config: "enforcing"}, finding.ResultFail, "permissive SELINUX=enforcing in /etc/selinux/config"},
		"disabled":                        {selinuxStatus{enforceErr: absent, config: "disabled"}, finding.ResultFail, "disabled SELINUX=disabled in /etc/selinux/config"},
		"disabled, with another's label":  {selinuxStatus{enforceErr: absent, label: "docker-default (enforce)"}, finding.ResultFail, "disabled "},
		"disabled by its file, as seen":   {selinuxStatus{enforceErr: absent, label: "kernel", config: "disabled"}, finding.ResultFail, "disabled SELINUX=disabled in /etc/selinux/config"},
		"disabled by the kernel, as seen": {selinuxStatus{enforceErr: absent, config: "enforcing", boot: []string{"selinux=0"}}, finding.ResultFail, "disabled SELINUX=enforcing in /etc/selinux/config; selinux=0 on the kernel command line"},
		"permissive by the kernel":        {selinuxStatus{enforce: "0", config: "enforcing", boot: []string{"enforcing=0"}}, finding.ResultFail, "permissive SELINUX=enforcing in /etc/selinux/config; enforcing=0 on the kernel command line"},
		"on, and the mode is not shown":   {selinuxStatus{enforceErr: absent, label: "system_u:system_r:container_t:s0:c1,c2"}, finding.ResultUnknown, "does not show whether it enforces"},
		"not to be read":                  {selinuxStatus{enforceErr: errors.New("input/output error")}, finding.ResultError, "input/output error"},
		"a mode there is not":             {selinuxStatus{enforce: "2"}, finding.ResultUnknown, `"2"`},
	} {
		r := newReport(checkIdentity{osCtx: rhelContext})
		tc.status.conclude(r)
		result := r.finish(t.Context())
		said := strings.Join(result.Details, "\n")
		for _, c := range result.Conditions {
			said += "\n" + c.Reason
			for _, e := range c.Evidence {
				said += "\n" + factValue(e, finding.FactState) + " " + factValue(e, finding.FactValue)
			}
		}
		if len(result.Conditions) != 1 || result.Conditions[0].Result != tc.want || !strings.Contains(said, tc.says) {
			t.Errorf("%s: %+v, said %q; want %s and %q", name, result.Conditions, said, tc.want, tc.says)
		}
	}
}

// Only a family that ships SELinux on has the rule, and only a scan of the whole
// host judges it.
func TestSELinuxIsJudgedWhereItIsDefined(t *testing.T) {
	r := newReport(checkIdentity{osCtx: hostContext})
	checkSELinux(hostContext, "/", r)
	if got := r.finish(t.Context()).Conditions; len(got) != 0 {
		t.Errorf("on Debian: %+v, want nothing", got)
	}
	r = newReport(checkIdentity{osCtx: rhelContext})
	checkSELinux(rhelContext, "/home", r)
	if got := r.finish(t.Context()).Conditions; len(got) != 1 || got[0].Result != finding.ResultNotApplicable || got[0].Reason != "the SELinux mode is the whole host's, and the scan is of /home" {
		t.Errorf("of one tree: %+v, want it not to apply", got)
	}
}

// In a container the mode is the host's to set, as on a scan of one tree.
func TestSELinuxIsNotJudgedOnAnothersKernel(t *testing.T) {
	r := newReport(checkIdentity{osCtx: rhelContext})
	if judgesKernel("/", guestContainer, "SELinux mode", r, ruleSELinux) {
		t.Fatal("judged in a container")
	}
	want := "a container is confined by its host's kernel, whose SELinux mode is the host's to set"
	if got := r.finish(t.Context()).Conditions; len(got) != 1 || got[0].Result != finding.ResultNotApplicable || got[0].Reason != want {
		t.Errorf("%+v, want it not to apply and to say %q", got, want)
	}
}

// sameKeys reports whether got is the rules want names, in order.
func sameKeys(got []registry.FindingKey, want []string) bool {
	return slices.EqualFunc(got, want, func(key registry.FindingKey, name string) bool { return string(key) == name })
}

func TestConfiguredMode(t *testing.T) {
	for config, want := range map[string]string{
		"# SELINUX= can take one of these three values:\nSELINUX=Enforcing\nSELINUXTYPE=targeted\n": "enforcing",
		"SELINUXTYPE=targeted\n": "", "": "", "#SELINUX=disabled\n": "", " SELINUX=disabled \n": "disabled",
	} {
		if got := configuredMode(config); got != want {
			t.Errorf("%q: %q, want %q", config, got, want)
		}
	}
}
