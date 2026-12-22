// cmd/commands/delivery/delivery_test.go

package delivery

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/papa0four/orkowatch/cmd/commands/delivery/deliverytest"
	"github.com/papa0four/orkowatch/internal/report"
	"github.com/papa0four/orkowatch/internal/selection"
	"github.com/papa0four/orkowatch/internal/tui"
)

// sample is a report whose view and text are known.
type sample struct{}

func (sample) View() any                   { return map[string]int{"count": 2} }
func (sample) WriteText(w io.Writer) error { _, err := io.WriteString(w, "count 2\n"); return err }

// flags are the output flags of a command given args, resolved.
func flags(t *testing.T, args ...string) *Flags {
	t.Helper()
	cmd := &cobra.Command{Use: "probe", RunE: func(*cobra.Command, []string) error { return nil }}
	f := Bind(cmd)
	if err := cmd.ParseFlags(args); err != nil {
		t.Fatal(err)
	}
	if err := f.Resolve(cmd); err != nil {
		t.Fatal(err)
	}
	return f
}

// The payload is the report in the format resolved: its text by default, and
// its view encoded for -o json and -o yaml, as Deliver writes it and as the
// browser shows it under t.
func TestPayload(t *testing.T) {
	for name, c := range map[string]struct {
		args []string
		want func() ([]byte, error)
	}{
		"text": {nil, func() ([]byte, error) { return []byte("count 2\n"), nil }},
		"json": {[]string{"-o", "json"}, func() ([]byte, error) { return Encode(sample{}.View(), FormatJSON) }},
		"yaml": {[]string{"-o", "yaml"}, func() ([]byte, error) { return Encode(sample{}.View(), FormatYAML) }},
	} {
		want, err := c.want()
		if err != nil {
			t.Fatal(err)
		}
		if got, err := flags(t, c.args...).Payload(sample{}); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: %q, %v, want %q", name, got, err, want)
		}
	}
}

// A browser closed by a refresh it cannot make prints what to run instead
// and is not an error; any other error of the browser is.
func TestBrowseLeaves(t *testing.T) {
	var said bytes.Buffer
	leave := func(tui.Report) error {
		return tui.Leave{Text: "Run owatch data refresh. Then run this command again."}
	}
	if err := browseWith(leave, &said)(tui.Report{}); err != nil || said.String() != "Run owatch data refresh. Then run this command again.\n" {
		t.Errorf("a leave gave %v and printed %q", err, said.String())
	}
	said.Reset()
	acting := func(tui.Report) error {
		return tui.Leave{Text: "As the account whose store is /home/a\x1b[2J, run owatch data refresh."}
	}
	if err := browseWith(acting, &said)(tui.Report{}); err != nil || said.String() != `"As the account whose store is /home/a\x1b[2J, run owatch data refresh."`+"\n" {
		t.Errorf("a leave holding an escape gave %v and printed %q", err, said.String())
	}
	broken := errors.New("no terminal")
	said.Reset()
	if err := browseWith(func(tui.Report) error { return broken }, &said)(tui.Report{}); !errors.Is(err, broken) || said.Len() > 0 {
		t.Errorf("a failure gave %v and printed %q", err, said.String())
	}
}

// Neither encoding holds a control character of the text it encodes that a
// terminal acts on, delete and the C1 set among them, which JSON lets a string
// hold, and each decodes to the text it was given. Of text of several lines
// YAML alone keeps the newlines and tabs, which it indents as a block; with
// any other control character among them it quotes the whole.
func TestEncodeHoldsNoControlCharacter(t *testing.T) {
	const acting = "caf\u00e9 \\ \"\x1b[2J \u007f \u0080 \u009b2J \u009f \u00a0"
	for _, text := range []string{acting, "one\n\ttwo\nthree", "one\n\ttwo\n" + acting, "one\n\ttwo\rthree", "one\ttwo"} {
		encodesSafely(t, text)
	}
}

// encodesSafely holds each encoding of text to holding no control character
// but the newlines both lay a document out with and the tabs of a YAML block,
// and to decoding to text.
func encodesSafely(t *testing.T, text string) {
	t.Helper()
	decode := map[Format]func([]byte, any) error{
		FormatJSON: json.Unmarshal,
		FormatYAML: func(data []byte, v any) error { return yaml.Unmarshal(data, v) },
	}
	for format, into := range decode {
		data, err := Encode(map[string]string{"name": text}, format)
		if err != nil {
			t.Fatal(err)
		}
		if at := bytes.IndexFunc(data, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && (r != '\t' || format == FormatJSON) }); at >= 0 {
			t.Errorf("%s holds a control character at %d: %q", format, at, data)
		}
		var got map[string]string
		if err := into(data, &got); err != nil || got["name"] != text {
			t.Errorf("%s decodes to %q, %v, want %q", format, got["name"], err, text)
		}
	}
}

// closedStdout makes standard output one that cannot be written until the test
// ends, as a full disk leaves it.
func closedStdout(t *testing.T) {
	t.Helper()
	closed, err := os.Create(filepath.Join(t.TempDir(), "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	was := os.Stdout
	os.Stdout = closed
	t.Cleanup(func() { os.Stdout = was })
}

// A report that cannot be printed is an error, in every format, and never a
// success with nothing to show for it.
func TestDeliverFailsWhenTheReportCannotBePrinted(t *testing.T) {
	for _, format := range formats {
		f := flags(t, "--plain", "-o", string(format.name))
		closedStdout(t)
		if err := f.Deliver(sample{}, selection.ModuleOS); !errors.Is(err, os.ErrClosed) || !strings.Contains(err.Error(), "the report could not be printed") {
			t.Errorf("%s: %v", format.name, err)
		}
	}
}

// A report file is saved whether or not the line that names it can be
// printed, and where it cannot the error says the report is saved and where.
func TestDeliverNamesASavedFileItCannotPrint(t *testing.T) {
	dir, save := deliverytest.ReportFile(t)
	f := flags(t, save...)
	closedStdout(t)
	err := f.Deliver(sample{}, selection.ModuleOS)
	saved, globErr := filepath.Glob(filepath.Join(dir, "owatch-*.json"))
	if globErr != nil || len(saved) != 1 {
		t.Fatalf("saved %q, %v", saved, globErr)
	}
	if !errors.Is(err, os.ErrClosed) || !strings.Contains(err.Error(), "the report was saved to "+saved[0]) {
		t.Errorf("with the file saved and its line not printed: %v", err)
	}
}

// A report file's directory is judged as the flags are resolved, before
// anything runs, and the check leaves nothing in it.
func TestResolveJudgesTheReportFile(t *testing.T) {
	resolve := func(args ...string) error {
		cmd := &cobra.Command{Use: "probe", RunE: func(*cobra.Command, []string) error { return nil }}
		f := Bind(cmd)
		if err := cmd.ParseFlags(args); err != nil {
			t.Fatal(err)
		}
		return f.Resolve(cmd)
	}
	dir, save := deliverytest.ReportFile(t)
	if err := resolve(save...); err != nil {
		t.Errorf("a directory that can be written: %v", err)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Errorf("the check left %v, %v", left, err)
	}
	protected := "/etc"
	if runtime.GOOS == "windows" {
		protected = os.Getenv("SystemRoot")
	}
	if err := resolve("--report-file", protected, "--allow-elevated-write"); !errors.Is(err, report.ErrRefusedLocation) || !strings.HasPrefix(err.Error(), "--report-file: ") {
		t.Errorf("%s: %v, want it refused as the flag is read", protected, err)
	}
}

// A refusal the flag permits says so, and no other does.
func TestAdvised(t *testing.T) {
	const advice = "; pass --allow-elevated-write to permit it"
	for refusal, want := range map[error]bool{report.ErrElevatedWriteDenied: true, report.ErrElevatedExposedDir: true, report.ErrRefusedLocation: false} {
		if err := advised(refusal); !errors.Is(err, refusal) || strings.HasSuffix(err.Error(), advice) != want {
			t.Errorf("%v is given as %v", refusal, err)
		}
	}
}
