// internal/vulnmatch/associated.go

package vulnmatch

import (
	"cmp"
	"slices"

	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// The ways a vulnerability bears on an audit condition.
const (
	// TiePackage is a vulnerability in a package the condition rests on.
	TiePackage ConditionTieKind = "package"

	// TieSourcePath is a vulnerability in the host's system whose records
	// name a source file of a component the condition rests on.
	TieSourcePath ConditionTieKind = "source path"

	// TieComponentName is a vulnerability in the host's system whose records
	// name a component the condition rests on as its vendor names it.
	TieComponentName ConditionTieKind = "component name"
)

type (
	// ConditionTieKind is a way a vulnerability bears on an audit condition.
	ConditionTieKind string

	// ConditionTie is why a vulnerability bears on a condition: On is what the
	// condition rests on, the package or the component as the condition
	// names it, and By the source files or the vendor's names the
	// vulnerability's records give that identify it. A package is its own
	// identification, so its tie has none.
	ConditionTie struct {
		Kind ConditionTieKind `json:"kind" yaml:"kind"`
		On   string           `json:"on" yaml:"on"`
		By   []string         `json:"by,omitempty" yaml:"by,omitempty"`
	}

	// Condition is an audit condition a vulnerability bears on, as the
	// vulnerability lists it: its check and rule, what the rule concluded,
	// the title and severity of its finding where it has one, and each tie.
	Condition struct {
		Check    string         `json:"check" yaml:"check"`
		Key      string         `json:"key" yaml:"key"`
		Result   finding.Result `json:"result" yaml:"result"`
		Title    string         `json:"title,omitempty" yaml:"title,omitempty"`
		Severity string         `json:"severity,omitempty" yaml:"severity,omitempty"`
		Ties     []ConditionTie `json:"ties" yaml:"ties"`
	}

	// Associated is a vulnerability as an audit condition it bears on lists
	// it: the unit it is in, with whether a kernel runs, each tie, and what
	// an operator acts on, its status, fix, severity, and what its sources
	// state of a mitigation or a workaround. The match holds the rest of it
	// under the same identifier and unit.
	Associated struct {
		ID          string            `json:"id" yaml:"id"`
		Package     string            `json:"package" yaml:"package"`
		Installed   string            `json:"installed" yaml:"installed"`
		System      bool              `json:"system,omitempty" yaml:"system,omitempty"`
		Kernel      string            `json:"kernel_state,omitempty" yaml:"kernel_state,omitempty"`
		Ties        []ConditionTie    `json:"ties" yaml:"ties"`
		Status      string            `json:"status" yaml:"status"`
		Fixed       string            `json:"fixed,omitempty" yaml:"fixed,omitempty"`
		Severity    Severity          `json:"severity" yaml:"severity"`
		Mitigations []vulnrecord.Text `json:"mitigations,omitempty" yaml:"mitigations,omitempty"`
		Workarounds []vulnrecord.Text `json:"workarounds,omitempty" yaml:"workarounds,omitempty"`
	}
)

// Installs reports whether name, a package of manager, is one of the
// installed packages pkg is built into. A unit of the host's system lists
// none: the match does not say which of the system's packages a
// vulnerability of it is in, so it is no package by name.
func (v View) Installs(pkg PackageMatches, manager, name string) bool {
	return cmp.Or(pkg.Order, v.Order) == manager && slices.Contains(pkg.Binaries, name)
}

// Associated is found, a vulnerability of pkg, as a condition it bears on by
// ties lists it.
func (v View) Associated(pkg PackageMatches, found Vulnerability, ties []ConditionTie) Associated {
	system, _ := v.SystemOf(pkg)
	a := Associated{
		ID:        found.ID,
		Package:   pkg.Package,
		Installed: pkg.Installed,
		System:    pkg.System,
		Kernel:    system.KernelState(),
		Ties:      ties,
		Status:    found.Status,
		Fixed:     found.Fixed,
		Severity:  found.Severity,
	}
	if found.Detail != nil {
		a.Mitigations, a.Workarounds = found.Detail.Mitigations, found.Detail.Workarounds
	}
	return a
}
