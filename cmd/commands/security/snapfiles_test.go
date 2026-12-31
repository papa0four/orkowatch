// cmd/commands/security/snapfiles_test.go

package security

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/cmd/commands/matching"
	"github.com/papa0four/orkowatch/cmd/commands/matching/matchingtest"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/security/audit"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/softwarelist"
)

// The audit command names the package inside a snap that installs a file a
// condition rests on, once its checks have run, from the inventory its match
// read: the condition states the package in the report's projection and its
// text, the report names the file lists read, and the command asks about
// them before it starts. The result the checks gave is not changed. Matched
// again where the lists are not held, the condition says so; and an audit
// with no match names nothing.
func TestAuditNamesThePackageInsideASnap(t *testing.T) {
	s := store.At(filepath.Join(t.TempDir(), "store"))
	lists := matchingtest.Files{Dataset: datasettest.Dataset{Name: "lists", Applies: true}}
	datasettest.Put(t, s.Root(), lists, datasettest.PartContent, matchingtest.Now.Add(-time.Hour), nil)
	data := matchingtest.HeldIn(s, lists)

	c, cmd := newAuditCmd()
	if err := c.out.Resolve(cmd); err != nil {
		t.Fatal(err)
	}
	c.matching = matching.Matching{Host: func(context.Context) (*osfingerprint.OSInfo, error) { return matchingtest.Debian, nil }, Files: lists, Coverage: "nothing"}
	c.installed = matching.Inventory{Read: func(context.Context) ([]softwarelist.SoftwareEntry, error) {
		return []softwarelist.SoftwareEntry{matchingtest.Core22}, nil
	}}
	host := *matchingtest.Debian
	result := &audit.Result{HostInfo: &host, Results: []finding.AuditResult{{Key: "permissions", Name: "Permissions", Result: finding.ResultPass, StartTime: matchingtest.Now, Duration: time.Second, Conditions: []finding.Condition{{
		Key: "permissions.suid", Result: finding.ResultPass, RestsOn: []finding.RestsOn{matchingtest.SudoRest},
	}}}}}

	var ids []string
	for _, d := range c.reads(&host) {
		ids = append(ids, d.ID())
	}
	if !slices.Contains(ids, "lists") {
		t.Errorf("the command asks about %q, want the file lists among them", ids)
	}

	matched := c.match(context.Background(), data, &host)
	c.nameSnapFiles(context.Background(), data, result, matched)
	report := c.report(result, data, matched)
	v := report.view()
	on := v.Results[0].Conditions[0].RestsOn[0]
	if want := (finding.Inside{Package: "sudo", Version: "1.9.9-1ubuntu2.5", Release: "ubuntu 22.04"}); on.Inside == nil || *on.Inside != want {
		t.Errorf("the condition rests on %+v, inside %+v", on, on.Inside)
	}
	if v.Associated == nil || v.Associated.SnapFileData == nil || v.Associated.SnapFileData.ID != "lists" {
		t.Errorf("the report names the lists read as %+v", v.Associated)
	}
	if result.Results[0].Conditions[0].RestsOn[0].Inside != nil {
		t.Error("the result of the checks was changed")
	}
	var text strings.Builder
	if err := report.WriteText(&text); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"package core22 (snap), which installs " + matchingtest.SudoInSnap + ", from its package sudo 1.9.9-1ubuntu2.5 (ubuntu 22.04)\n",
		"  Packages inside snaps named from lists, ",
	} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("the text lacks %q:\n%s", want, text.String())
		}
	}
	shown := false
	for _, record := range report.Browse(text.String()).Tabs[0].Records {
		shown = shown || strings.Contains(field(record, "rests on"), "from its package sudo 1.9.9-1ubuntu2.5 (ubuntu 22.04)")
	}
	if !shown {
		t.Error("the browser's record of the condition does not state the package inside the snap")
	}

	empty := matchingtest.HeldIn(store.At(filepath.Join(t.TempDir(), "empty")), lists)
	again, err := report.again().rematch(context.Background(), empty, &host)
	if err != nil {
		t.Fatal(err)
	}
	if want := matchingtest.SudoInSnap + ", whose package inside the snap is not known: lists is not held; fetch it with owatch data refresh"; !strings.Contains(again.Text, want) {
		t.Errorf("matched again without the lists, the report lacks %q:\n%s", want, again.Text)
	}

	c.nameSnapFiles(context.Background(), data, result, hostMatch{})
	c.nameSnapFiles(context.Background(), data, nil, matched)
}
