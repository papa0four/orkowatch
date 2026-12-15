// internal/dataset/fetch/redhat_test.go

package fetch

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/dataset/redhat"
)

const (
	// vexDirectory is the path of Red Hat's VEX files at their host, and
	// vexArchive the newest archive there.
	vexHost      = "https://security.access.redhat.com"
	vexDirectory = "/data/csaf/v2/vex/"
	vexArchive   = "csaf_vex_2026-12-13.tar.zst"
)

// vexHeld is a copy of Red Hat's statements held, kept from archive, whose
// checksum was sum.
func vexHeld(t *testing.T, archive, sum string) dataset.Held {
	t.Helper()
	return heldOpening(t, `{"format":1,"archive":"`+archive+`","sha256":"`+sum+`"}`)
}

// Red Hat's statements are located by the file that names the newest
// archive: the file that states its checksum is read as the refresh is
// planned, and the archive is named to fetch, with the size its server
// answers, only over a copy that is not of it, by its name and its
// checksum. A fetch writes the checksum and then the archive, or the
// checksum alone.
func TestRedHatsArchiveIsFetchedOnlyWhenNewer(t *testing.T) {
	sum, other := strings.Repeat("a", 64), strings.Repeat("b", 64)
	archive := strings.Repeat("the archive ", 100)
	for name, tt := range map[string]struct {
		held  dataset.Held
		fetch bool
	}{
		"no copy":                     {nil, true},
		"a copy of an earlier one":    {vexHeld(t, "csaf_vex_2026-12-12.tar.zst", sum), true},
		"a copy of other bytes named": {vexHeld(t, vexArchive, other), true},
		"a copy of it":                {vexHeld(t, vexArchive, sum), false},
	} {
		o := serve(t, map[string]http.HandlerFunc{
			vexDirectory + "archive_latest.txt":   send(t, vexArchive, true),
			vexDirectory + vexArchive + ".sha256": send(t, sum+"  "+vexArchive+"\n", true),
			vexDirectory + vexArchive:             send(t, archive, true),
		})
		to, err := url.Parse(o.URL)
		if err != nil {
			t.Fatal(err)
		}
		o.client.transport = rerouted{to: to, by: o.client.transport}
		stated := redhat.Statements{}
		src, err := o.client.Locate(context.Background(), stated, nil, tt.held)
		checksum := vexHost + vexDirectory + vexArchive + ".sha256"
		var want []string
		size := int64(0)
		if tt.fetch {
			want, size = []string{vexHost + vexDirectory + vexArchive}, int64(len(archive))
		}
		if err != nil || !slices.Equal(src.Pages, want) || len(src.Ahead) != 1 || src.Ahead[0].URL != checksum || !src.Stated || src.Size != size || src.License == "" || src.Attribution == "" {
			t.Errorf("%s: located %q, %d bytes stated %t, after %+v, %v; want %q, %d bytes, after the checksum", name, src.Pages, src.Size, src.Stated, src.Ahead, err, want, size)
			continue
		}
		var got datasettest.Buffer
		if err := o.client.Fetch(context.Background(), stated, src, t.TempDir(), &got); err != nil {
			t.Errorf("%s: fetching gave %v", name, err)
			continue
		}
		var parts []string
		for _, part := range got.Parts() {
			parts = append(parts, part.URL)
		}
		if !slices.Equal(parts, append([]string{checksum}, want...)) || tt.fetch != strings.HasSuffix(got.String(), archive) {
			t.Errorf("%s: fetched the parts %q, want the checksum and %q", name, parts, want)
		}
	}
}

// A listing that names no archive of Red Hat's, and a checksum that is
// none, end the refresh before anything is fetched.
func TestRedHatsArchiveIsNotFetchedFromAListingThatNamesNone(t *testing.T) {
	sum := strings.Repeat("a", 64)
	for name, tt := range map[string]struct{ listing, checksum, what string }{
		"another file":     {"https://example.com/" + vexArchive, sum + "  " + vexArchive, "which is not an archive of Red Hat's VEX files"},
		"a path":           {"../../" + vexArchive, sum + "  " + vexArchive, "which is not an archive of Red Hat's VEX files"},
		"no checksum":      {vexArchive, "none", "it is not a SHA-256 checksum and the name of an archive"},
		"two names":        {vexArchive, sum + "  " + vexArchive + " " + vexArchive, "it is not a SHA-256 checksum and the name of an archive"},
		"a checksum of it": {vexArchive, sum + "  https://example.com/" + vexArchive, "it is not a SHA-256 checksum and the name of an archive"},
	} {
		o := serve(t, map[string]http.HandlerFunc{
			vexDirectory + "archive_latest.txt":   send(t, tt.listing, true),
			vexDirectory + vexArchive + ".sha256": send(t, tt.checksum, true),
		})
		to, err := url.Parse(o.URL)
		if err != nil {
			t.Fatal(err)
		}
		o.client.transport = rerouted{to: to, by: o.client.transport}
		if src, err := o.client.Locate(context.Background(), redhat.Statements{}, nil, nil); !refused(err, tt.what) {
			t.Errorf("%s: located %+v, %v, want it refused: %s", name, src.Pages, err, tt.what)
		}
	}
}
