// internal/security/audit/rules_test.go

package audit

import (
	"errors"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// The report names the rules the audit applied and, where they are the
// generic Linux rules alone, why; a platform whose rules are not chosen by
// family names none.
func TestReportStatesTheRules(t *testing.T) {
	for _, tc := range []struct {
		ctx  registry.OSContext
		want string
	}{
		{registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroDebian, registry.DistroGeneric}},
			"Rules: debian, generic\n"},
		{registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric},
			Fallback: "/etc/os-release could not be read: permission denied"},
			"Rules: generic Linux rules alone: /etc/os-release could not be read: permission denied\n"},
		{registry.OSContext{Platform: registry.PlatformWindows}, ""},
	} {
		result := &Result{Rules: rulesOf(tc.ctx), HostInfo: &osfingerprint.OSInfo{}}
		var out strings.Builder
		if err := WriteViewText(&out, result.View("")); err != nil {
			t.Fatal(err)
		}
		text := out.String()
		if tc.want == "" && strings.Contains(text, "Rules:") || tc.want != "" && !strings.Contains(text, tc.want) {
			t.Errorf("%v: the text states %q, want %q:\n%s", tc.ctx, ruleLine(text), tc.want, text)
		}
	}
}

// ruleLine is the line of text that states the rules, if any.
func ruleLine(text string) string {
	for line := range strings.Lines(text) {
		if strings.HasPrefix(line, "Rules:") {
			return line
		}
	}
	return ""
}

// The report says why the host was not identified, where the audit read its
// identity and could not, and nothing of it where it identified the host.
func TestReportStatesTheHostNotIdentified(t *testing.T) {
	failed := &Result{FingerprintError: errors.New("osfingerprint: platform: /etc/os-release could not be read: permission denied")}
	view := failed.View("")
	if view.SystemInfoError != failed.FingerprintError.Error() {
		t.Errorf("the view says %q, want the fingerprint's error", view.SystemInfoError)
	}
	var out strings.Builder
	if err := WriteViewText(&out, view); err != nil {
		t.Fatal(err)
	}
	if want := "System: not identified: osfingerprint: platform: /etc/os-release could not be read: permission denied\n"; !strings.Contains(out.String(), want) {
		t.Errorf("the text lacks %q:\n%s", want, out.String())
	}

	identified := &Result{HostInfo: &osfingerprint.OSInfo{}}
	if view := identified.View(""); view.SystemInfoError != "" {
		t.Errorf("an identified host's view says %q", view.SystemInfoError)
	}
}
