// cmd/commands/elevation_test.go

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/cmd/commands/delivery"
	"github.com/papa0four/orkowatch/cmd/commands/delivery/deliverytest"
	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/internal/elevation"
	"github.com/papa0four/orkowatch/internal/security/audit"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/selection"
	"github.com/papa0four/orkowatch/internal/sockets"
)

// A run states whether it was elevated where it holds the sockets or an audit,
// and not where it holds only what an unelevated run reads whole.
func TestStateElevation(t *testing.T) {
	notice := &elevation.Notice{Statement: "Not elevated."}
	for name, tc := range map[string]struct {
		result ScanResult
		want   *elevation.Notice
	}{
		"sockets":                {ScanResult{Sockets: &sockets.View{}}, notice},
		"audit":                  {ScanResult{SecurityAudit: &audit.Result{}}, notice},
		"system, software alone": {ScanResult{}, nil},
	} {
		tc.result.stateElevation(notice)
		if tc.result.Unelevated != tc.want {
			t.Errorf("%s: states %+v, want %+v", name, tc.result.Unelevated, tc.want)
		}
	}
}

// The commands state what this process is: run by a regular account, as CI
// runs the tests on Linux, each of these reports carries the notice.
func TestCommandsStateThisRunsElevation(t *testing.T) {
	if _, err := sockets.Read(context.Background()); errors.Is(err, sockets.ErrUnsupported) {
		t.Skip("the sockets are not read here")
	}
	c := &allCmd{skipModules: []string{selection.NameOS, selection.NameSoftware, selection.NameAudit}}
	if err := c.resolveSkipModules(); err != nil {
		t.Fatal(err)
	}
	var all ScanResult
	c.runModules(context.Background(), held.ForHost(), selection.ModuleListeners, &all, quiet{})
	if !reflect.DeepEqual(all.Unelevated, elevation.Unelevated()) {
		t.Errorf("all states %+v", all.Unelevated)
	}

	dir, into := deliverytest.ReportFile(t)
	cmd := newListenersCmd()
	cmd.SetArgs(into)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("saved %q, %v", files, err)
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var saved allResult
	if err := json.Unmarshal(data, &saved); err != nil || !reflect.DeepEqual(saved.Unelevated, elevation.Unelevated()) {
		t.Errorf("listeners states %+v, %v", saved.Unelevated, err)
	}
}

// The notice heads the text of every report that carries it and is the
// browser's, in a live run and in its saved file, and a file with none, as one
// saved before reports carried it, opens with none.
func TestNoticeReachesEveryReport(t *testing.T) {
	notice := &elevation.Notice{Statement: "Not elevated here.", Advice: "Do as this platform does."}
	const head = "! Not elevated here.\n  Do as this platform does.\n\n"

	check := audit.CheckView{Key: "ssh", Name: "SSH", Result: finding.ResultPass}
	alone, all := listenersRun().View().(allResult), listenersRun().View().(allResult)
	all.Modules = append(all.Modules, skippedModule(selection.NameOS))
	for name, view := range map[string]func(*elevation.Notice) any{
		"listeners": func(n *elevation.Notice) any { alone.Unelevated = n; return alone },
		"all":       func(n *elevation.Notice) any { all.Unelevated = n; return all },
		"audit": func(n *elevation.Notice) any {
			return audit.View{Results: []audit.CheckView{check}, Unelevated: n}
		},
	} {
		for _, format := range delivery.LosslessFormats() {
			for _, stated := range []*elevation.Notice{notice, nil} {
				data, err := delivery.Encode(view(stated), format)
				if err != nil {
					t.Fatal(err)
				}
				_, report, err := openSaved("saved", format, delivery.FormatText, data)
				if err != nil {
					t.Fatal(err)
				}
				if said := stated != nil; strings.Contains(string(data), "unelevated") != said || report.Notice != stated.Text() || strings.HasPrefix(report.Text, head) != said {
					t.Errorf("%s as %s, stating %+v, opens with %q over:\n%.120s\nfrom %s", name, format, stated, report.Notice, report.Text, data)
				}
			}
		}
	}

	run := listenersRun()
	run.result.Unelevated = notice
	if got := run.Browse("").Notice; got != notice.Text() {
		t.Errorf("a live run's browser states %q", got)
	}
}
