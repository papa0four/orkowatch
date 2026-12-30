//go:build linux || freebsd

// internal/security/checker/kernelsetting.go

package checker

import (
	"fmt"

	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// ruleHardLinks is the rule on a kernel that lets an account make a hard link
// to a file it does not own.
const ruleHardLinks registry.FindingKey = "permissions.hard_links_unprotected"

// The states a setting of the kernel is recorded in.
const (
	kernelStateOn  = "on"
	kernelStateOff = "off"
)

// judgesKernel reports whether rules on what, a setting of the kernel, are
// to be judged, and concludes them where they are not: the setting is the
// whole host's, so a scan narrowed to one tree does not judge it, and a host
// that runs another's kernel, which guest names, has none of its own to set.
func judgesKernel(root, guest, what string, r *report, rules ...registry.FindingKey) bool {
	switch {
	case root != "/":
		r.inconclusive(finding.ResultNotApplicable, "the "+what+" is the whole host's, and the scan is of "+root, rules...)
	case guest != "":
		r.inconclusive(finding.ResultNotApplicable, fmt.Sprintf("a %s is confined by its host's kernel, whose %s is the host's to set", guest, what), rules...)
	default:
		return true
	}
	return false
}

// kernelValueEvidence is the evidence of the value the kernel states for a
// setting, then of each line of a file that sets it, one that names it by a
// pattern with the pattern.
func kernelValueEvidence(name, state, value string, lines []sysctlLine) []finding.Evidence {
	stated := []finding.Evidence{evidence(finding.KindSetting, name, fact(finding.FactState, state), fact(finding.FactValue, value))}
	for _, line := range lines {
		var pattern []finding.Fact
		if line.pattern != "" {
			pattern = append(pattern, fact(finding.FactMatch, line.pattern))
		}
		stated = append(stated, settingEvidence(name, line.setting, pattern...))
	}
	return stated
}
