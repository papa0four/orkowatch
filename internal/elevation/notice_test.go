// internal/elevation/notice_test.go

package elevation

import (
	"strings"
	"testing"
)

// A run states the notice exactly when an elevated one would see more, and its
// text report and its browser say the same words.
func TestNotice(t *testing.T) {
	if got := Unelevated(); (got == nil) != AdministratorInEffect() {
		t.Errorf("Unelevated() = %+v with AdministratorInEffect() = %t", got, AdministratorInEffect())
	}

	var b strings.Builder
	n := noticeOf(false)
	if err := n.WriteText(&b); err != nil {
		t.Fatal(err)
	}
	if want := "! Not running with elevated privileges. Some details may be missing.\n  " + elevateAdvice + "\n\n"; b.String() != want {
		t.Errorf("the text is %q, want %q", b.String(), want)
	}
	if n.Text() != n.Statement+" "+n.Advice {
		t.Errorf("the browser's text is %q", n.Text())
	}

	b.Reset()
	none := noticeOf(true)
	if err := none.WriteText(&b); err != nil || none != nil || none.Text() != "" || b.Len() != 0 {
		t.Errorf("an elevated run states %+v, %q, %v", none, b.String(), err)
	}
}
