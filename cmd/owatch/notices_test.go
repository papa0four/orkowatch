// cmd/owatch/notices_test.go

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/notices"
)

// standardLibrary is how the notices name what is linked of Go itself.
const standardLibrary = "the Go standard library"

// termsFile matches the name of a file that states the terms of the code
// beside and under it.
var termsFile = regexp.MustCompile(`(?i)^(licen[cs]e|notice|copying|copyright|patents)`)

// The notices name every Go module linked into owatch on any platform it
// supports, and the standard library, and reproduce each file that states the
// terms of what is linked of them, so a dependency added, or one whose terms
// change, is stated before it ships. The text of the source files is not
// read: a notice only a source file holds is added by hand.
func TestNoticesStateWhatIsLinked(t *testing.T) {
	stated := notices.Text()
	for module, files := range linkedTerms(t) {
		name := module
		if module != standardLibrary {
			name = "`" + module + "`"
		}
		if !strings.Contains(stated, name) {
			t.Errorf("the notices do not name %s, which owatch is built with", module)
		}
		if len(files) == 0 {
			t.Errorf("no file states the terms of %s", module)
		}
		for _, file := range files {
			text, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(stated, asStated(string(text))) {
				t.Errorf("the notices do not reproduce %s, the terms of %s", file, module)
			}
		}
	}
}

// asStated is the text of a terms file as the notices reproduce it: with
// newlines alone at the ends of its lines, and no blank line around it.
func asStated(text string) string {
	return strings.Trim(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
}

// linkedTerms lists, for each module linked into owatch on a supported
// platform and for the standard library, the files that state the terms of
// its linked packages: those in a package's directory and in each above it to
// the module's own.
func linkedTerms(t *testing.T) map[string][]string {
	t.Helper()
	root := strings.TrimSpace(goCommand(t, "", "env", "GOROOT"))
	of := map[string][]string{standardLibrary: termsIn(t, root)}
	seen := map[string]bool{}
	for _, target := range supportedTargets(t) {
		listed := goCommand(t, target, "list", "-deps",
			"-f", "{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Dir}}\t{{$.Dir}}{{end}}{{end}}", ".")
		for line := range strings.Lines(listed) {
			line = strings.TrimSpace(line)
			if line == "" || seen[line] {
				continue
			}
			seen[line] = true
			fields := strings.Split(line, "\t")
			if len(fields) != 3 {
				t.Fatalf("go list gave %q for a linked package", line)
			}
			module, top, dir := fields[0], fields[1], fields[2]
			of[module] = append(of[module], termsOver(t, dir, top)...)
		}
	}
	for module, files := range of {
		slices.Sort(files)
		of[module] = slices.Compact(files)
	}
	return of
}

// termsOver lists the files that state the terms of what is in dir: those of
// dir and of each directory above it to top.
func termsOver(t *testing.T, dir, top string) []string {
	t.Helper()
	files := termsIn(t, dir)
	for dir != top && dir != filepath.Dir(dir) {
		dir = filepath.Dir(dir)
		files = append(files, termsIn(t, dir)...)
	}
	return files
}

// termsIn lists the files of dir that state terms.
func termsIn(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, entry := range entries {
		if !entry.IsDir() && termsFile.MatchString(entry.Name()) && !strings.HasSuffix(entry.Name(), ".go") {
			files = append(files, filepath.Join(dir, entry.Name()))
		}
	}
	return files
}

// supportedTargets lists the platforms owatch supports, each as os/arch, from
// the Makefile, which states them once for every gate that builds them.
func supportedTargets(t *testing.T) []string {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(moduleRoot, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	_, list, found := strings.Cut(strings.ReplaceAll(string(text), "\r\n", "\n"), "\nSUPPORTED_TARGETS :=")
	list, _, _ = strings.Cut(list, "\n\n")
	targets := strings.Fields(strings.ReplaceAll(list, "\\", " "))
	if !found || len(targets) == 0 {
		t.Fatal("the Makefile states no supported platform")
	}
	return targets
}

// goCommand is what the go command prints for args, for the platform target
// where one is named, built without cgo as the Makefile builds owatch.
func goCommand(t *testing.T, target string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "go", args...)
	if target != "" {
		goos, goarch, _ := strings.Cut(target, "/")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+goos, "GOARCH="+goarch)
	}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %s for %q: %v", strings.Join(args, " "), target, err)
	}
	return string(out)
}
