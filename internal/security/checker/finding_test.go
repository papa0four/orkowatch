// internal/security/checker/finding_test.go

package checker

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// A checker records only what the definition declares: evidence within the
// declaration is recorded, and a fact outside it panics, as a key with no
// definition does, rather than reaching the rules that read it. That holds
// for a rule that was not judged as for one that was observed.
func TestObservedHoldsEvidenceToRecords(t *testing.T) {
	newLinuxReport := func() *report {
		return &report{
			osCtx: registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}},
			index: make(map[registry.FindingKey]int),
		}
	}
	declared := evidence(finding.KindFile, "/usr/bin/x",
		fact(finding.FactMode, "-rwsr-xr-x"), fact(finding.FactReach, finding.ReachRootOnly))

	r := newLinuxReport()
	r.observed("permissions.suid_sgid_binary", declared)
	if got := r.result.Conditions; len(got) != 1 || len(got[0].Evidence) != 1 {
		t.Fatalf("declared evidence was not recorded: %+v", got)
	}

	for name, subject := range map[string]finding.Evidence{
		"an undeclared fact": evidence(finding.KindFile, "/usr/bin/x", fact(finding.FactShell, "/bin/sh")),
		"an undeclared kind": evidence(finding.KindAccount, "alice"),
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("observed accepted evidence its definition does not declare")
				}
			}()
			r := newLinuxReport()
			r.observed("permissions.suid_sgid_binary", declared)
			r.observed("permissions.suid_sgid_binary", subject)
		})
		t.Run(name+" on a rule that was not judged", func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("a rule that was not judged was recorded with evidence its definition does not declare")
				}
			}()
			newLinuxReport().record("permissions.suid_sgid_binary", finding.Condition{
				Key: "permissions.suid_sgid_binary", Result: finding.ResultError, Reason: "unread", Evidence: []finding.Evidence{subject},
			})
		})
	}

	r = newLinuxReport()
	r.record("permissions.suid_sgid_binary", finding.Condition{
		Key: "permissions.suid_sgid_binary", Result: finding.ResultError, Reason: "unread", Evidence: []finding.Evidence{declared},
	})
	if got := r.result.Conditions; len(got) != 1 || len(got[0].Evidence) != 1 || got[0].Finding != nil {
		t.Errorf("a rule that was not judged, with declared evidence: %+v", got)
	}
}

// A key the platform does not define is refused whatever a checker concludes
// for it, so a mistyped key cannot report a rule that does not exist as
// passed or as not evaluated. The empty key, which a platform uses for a rule
// it does not define, records nothing.
func TestRecordRefusesUndefinedKeys(t *testing.T) {
	const undefined registry.FindingKey = "permissions.no_such_rule"
	newLinuxReport := func() *report {
		return &report{
			osCtx: registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}},
			index: make(map[registry.FindingKey]int),
		}
	}

	for name, conclude := range map[string]func(*report){
		"pass":         func(r *report) { r.pass(undefined) },
		"inconclusive": func(r *report) { r.inconclusive(finding.ResultError, "could not look", undefined) },
		"observed":     func(r *report) { r.observed(undefined) },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("a key with no definition was recorded")
				}
			}()
			conclude(newLinuxReport())
		})
	}

	r := newLinuxReport()
	r.pass("", "permissions.suid_sgid_binary")
	r.inconclusive(finding.ResultError, "could not look", "")
	r.observed("")
	if got := r.result.Conditions; len(got) != 1 || got[0].Key != "permissions.suid_sgid_binary" {
		t.Errorf("the empty key was recorded: %+v", got)
	}
}

// A finding is scored on all the evidence recorded for it, including subjects
// observed after the first: a file any user can reach, recorded second, keeps
// the baseline that the first file alone would have modified, and the severity
// used for filtering follows the host score only when there is one.
func TestFinishScoresTheCompleteEvidence(t *testing.T) {
	ctx := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	const key = "permissions.suid_sgid_binary"
	def, ok := registry.Lookup(ctx, key)
	if !ok {
		t.Fatal("no definition for " + key)
	}
	rootOnly := func(path string) finding.Evidence {
		return evidence(finding.KindFile, path, fact(finding.FactMode, "-rwsr-xr-x"), fact(finding.FactReach, finding.ReachRootOnly))
	}

	scored := func(subjects ...finding.Evidence) *finding.Finding {
		r := &report{osCtx: ctx, index: make(map[registry.FindingKey]int)}
		for _, subject := range subjects {
			r.observed(key, subject)
		}
		result := r.finish(context.Background())
		if len(result.Conditions) != 1 || result.Conditions[0].Finding == nil || result.Conditions[0].Finding.Host == nil {
			t.Fatalf("no host score: %+v", result.Conditions)
		}
		return result.Conditions[0].Finding
	}

	all := scored(rootOnly("/usr/bin/a"), rootOnly("/usr/bin/b"))
	if all.Host.CVSS == nil || all.Host.Modified[0].Carried != 2 || finding.EffectiveSeverity(*all) != all.Host.CVSS.Severity {
		t.Errorf("every file root-only: %+v", all.Host)
	}

	mixed := scored(rootOnly("/usr/bin/a"), evidence(finding.KindFile, "/usr/bin/b", fact(finding.FactMode, "-rwsr-xr-x")))
	if mixed.Host.CVSS != nil || len(mixed.Host.Unmodified) != 1 || finding.EffectiveSeverity(*mixed) != def.Severity {
		t.Errorf("a later file reachable by others: %+v", mixed.Host)
	}
}

// The evidence helper keeps facts in the order given and leaves out one with
// no value.
func TestEvidenceOmitsEmptyFacts(t *testing.T) {
	got := evidence(finding.KindFile, "/x", fact(finding.FactMode, "-rw-r--r--"), fact(finding.FactReach, ""), fact(finding.FactUID, "0"))
	if len(got.Facts) != 2 || got.Facts[0].Name != finding.FactMode || got.Facts[1].Name != finding.FactUID {
		t.Errorf("facts = %v", got.Facts)
	}
}

// What a rule is recorded as resting on is stated by its condition whatever
// it concluded, in the order recorded and once each: a program no package
// installs as itself, and a component by its name. A rule recorded as
// resting on nothing states nothing, and a rule never concluded has no
// condition to state it.
func TestConditionsStateWhatTheyRestOn(t *testing.T) {
	program := filepath.Join(t.TempDir(), "ufw")
	if err := os.WriteFile(program, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	r := newReport(checkIdentity{osCtx: registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}})
	r.pass("firewall.ufw_inactive", "firewall.firewalld_not_running")
	r.inconclusive(finding.ResultError, "its state could not be read", "firewall.iptables_default_accept")
	for _, key := range []registry.FindingKey{"firewall.ufw_inactive", "firewall.iptables_default_accept", "firewall.no_active_manager", ""} {
		r.restsOnProgram(key, program)
		r.restsOnProgram(key, "")
		r.restsOnComponent(key, "netfilter")
		r.restsOnComponent(key, "netfilter")
	}
	got := r.finish(context.Background())

	want := []finding.RestsOn{{Kind: finding.RestProgram, Name: program}, {Kind: finding.RestComponent, Name: "netfilter", Title: "The Linux kernel's packet filter"}}
	if len(got.Conditions) != 3 {
		t.Fatalf("conditions %+v, want the three concluded", got.Conditions)
	}
	for _, condition := range got.Conditions {
		switch condition.Key {
		case "firewall.ufw_inactive", "firewall.iptables_default_accept":
			if !slices.Equal(condition.RestsOn, want) {
				t.Errorf("%s (%s) rests on %+v, want %+v", condition.Key, condition.Result, condition.RestsOn, want)
			}
		default:
			if condition.RestsOn != nil {
				t.Errorf("%s rests on %+v, want nothing", condition.Key, condition.RestsOn)
			}
		}
	}
}

// A checker states only what the definition declares: a component it does
// not name, and anything for a rule that rests on nothing, panics.
func TestRestsHeldToTheDefinition(t *testing.T) {
	for name, state := range map[string]func(*report){
		"an undeclared component":             func(r *report) { r.restsOnComponent("firewall.ufw_inactive", "pf") },
		"a program for a rule of data":        func(r *report) { r.restsOnProgram("users.empty_password_hash", "/usr/bin/passwd") },
		"a component for a rule of data":      func(r *report) { r.restsOnComponent("users.empty_password_hash", "netfilter") },
		"a rule the platform does not define": func(r *report) { r.restsOnComponent("firewall.no_such_rule", "netfilter") },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("it was recorded")
				}
			}()
			state(newReport(checkIdentity{osCtx: registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}}))
		})
	}
}

// A rule recorded as inconclusive on what was seen keeps those subjects, and
// is refused without a reason as one recorded on nothing is.
func TestInconclusiveOnKeepsTheEvidenceAndNeedsAReason(t *testing.T) {
	const rule registry.FindingKey = "users.regular_user_admin_privileges"
	linux := checkIdentity{osCtx: registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}}
	seen := []finding.Evidence{evidence(finding.KindAccount, "alice", fact(finding.FactGroup, "sudo"))}

	r := newReport(linux)
	r.inconclusiveOn(finding.ResultError, "sudo could not be asked", seen, rule)
	if got := r.result.Conditions; len(got) != 1 || got[0].Result != finding.ResultError || got[0].Reason != "sudo could not be asked" || len(got[0].Evidence) != 1 {
		t.Errorf("recorded %+v, want an error with its reason on one subject", got)
	}

	defer func() {
		if recover() == nil {
			t.Error("a result with no reason was recorded")
		}
	}()
	newReport(linux).inconclusiveOn(finding.ResultError, "", seen, rule)
}
