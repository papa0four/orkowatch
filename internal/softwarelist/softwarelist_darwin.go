//go:build darwin

// internal/softwarelist/softwarelist_darwin.go

package softwarelist

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/hostcmd"
)

// systemProfilerPath is the command that lists a Mac's applications, by the
// path macOS installs it at, so no other program of the same name runs.
const systemProfilerPath = "/usr/sbin/system_profiler"

// applicationsDataType is the data type system_profiler lists installed
// applications under, and the key its JSON report holds them by.
const applicationsDataType = "SPApplicationsDataType"

// bundleSuffix ends the path of an application bundle, so a path that holds
// it before its end lies inside another application.
const bundleSuffix = ".app/"

// developerSigner is the first signer of an application an identified
// developer signed, as system_profiler reports it: the developer's name and,
// in parentheses, the team identifier. Apple's own applications and the App
// Store's state a signer that names no developer.
var developerSigner = regexp.MustCompile(`^Developer ID Application: (.+) \(([A-Z0-9]{10})\)$`)

// applicationsReport is system_profiler's JSON report of that data type, as a
// Mac wrote it: one object for each application bundle it found, with the
// bundle's name and path, where it was obtained from, for most its version,
// and for a signed one the chain that signed it, the signer first. The same
// name appears more than once where bundles of one name lie at several
// paths.
type applicationsReport struct {
	Applications []struct {
		Name     string   `json:"_name"`
		Version  string   `json:"version"`
		Path     string   `json:"path"`
		Origin   string   `json:"obtained_from"`
		SignedBy []string `json:"signed_by"`
	} `json:"SPApplicationsDataType"`
}

// getPlatformSoftwareList asks system_profiler for the installed
// applications.
func getPlatformSoftwareList(ctx context.Context) ([]SoftwareEntry, error) {
	output, err := hostcmd.Run(ctx, systemProfilerPath, applicationsDataType, "-json")
	if err != nil {
		return nil, fmt.Errorf("system_profiler: %w", err)
	}
	return parseApplications([]byte(output))
}

// parseApplications reads the report. Each bundle it lists is an entry, told
// from another of its name and version by its path. An application with no
// version is listed without one, and one no identified developer signed
// without a publisher.
func parseApplications(output []byte) ([]SoftwareEntry, error) {
	var report applicationsReport
	if err := json.Unmarshal(output, &report); err != nil {
		return nil, fmt.Errorf("system_profiler: %w", err)
	}

	entries := make([]SoftwareEntry, 0, len(report.Applications))
	for _, app := range report.Applications {
		if app.Name == "" {
			continue
		}
		entry := SoftwareEntry{Name: app.Name, Version: app.Version, Manager: ManagerApplication, Origin: app.Origin, Path: app.Path,
			Component: strings.Contains(app.Path, bundleSuffix)}
		if len(app.SignedBy) > 0 {
			if signer := developerSigner.FindStringSubmatch(app.SignedBy[0]); signer != nil {
				entry.Publisher, entry.PublisherID = signer[1], signer[2]
			}
		}
		entries = append(entries, entry)
	}
	slices.SortFunc(entries, func(a, b SoftwareEntry) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Version, b.Version), strings.Compare(a.Path, b.Path))
	})
	return entries, nil
}
