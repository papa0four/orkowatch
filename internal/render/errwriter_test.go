// internal/render/errwriter_test.go

package render

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// named is a string type of its own, as a field read from a saved report
// may be.
type named string

// Printf escapes every argument that is text, whatever its type, and leaves
// its own format and every number as they are, so a renderer's line holds
// one line however its data is made.
func TestPrintfEscapesText(t *testing.T) {
	const forged = "title\n\u2713 PASS  forged\x1b[2J"
	var out strings.Builder
	ew := NewErrWriter(&out)
	ew.Printf("Title: %s\n", forged)
	ew.Printf("Result: %s\n", named(forged))
	ew.Printf("Reason: %v\n", errors.New(forged))
	ew.Printf("Took: %s, %d of %-6s|\n", 2*time.Second, 3, "rules")
	ew.Printf("Plain: %s\n", `C:\Users\a b`)
	if err := ew.Err(); err != nil {
		t.Fatal(err)
	}
	want := "Title: \"title\\n\u2713 PASS  forged\\x1b[2J\"\n" +
		"Result: \"title\\n\u2713 PASS  forged\\x1b[2J\"\n" +
		"Reason: \"title\\n\u2713 PASS  forged\\x1b[2J\"\n" +
		"Took: 2s, 3 of rules |\n" +
		"Plain: C:\\Users\\a b\n"
	if got := out.String(); got != want {
		t.Errorf("written:\n%s\nwant:\n%s", got, want)
	}
}
