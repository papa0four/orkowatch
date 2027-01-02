//go:build freebsd || openbsd || netbsd

// internal/mounttable/mounttable_bsd_test.go

package mounttable

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// A mount made between the count and the listing is in what is returned.
func TestWholeAsksAgainWhenMoreWereMade(t *testing.T) {
	records, calls := []string{"a", "b"}, 0
	got, err := whole("list", func(into []string) (int, error) {
		if calls++; calls == 2 {
			records = append(records, "c", "d")
		}
		if into == nil {
			return len(records), nil
		}
		return copy(into, records), nil
	})
	if err != nil || !slices.Equal(got, records) {
		t.Errorf("listed %q, %v; want %q", got, err, records)
	}
}

func TestWholeFails(t *testing.T) {
	why := errors.New("no such call")
	if _, err := whole("list", func([]string) (int, error) { return 0, why }); !errors.Is(err, why) || !strings.HasPrefix(err.Error(), "list: ") {
		t.Errorf("failed with %v", err)
	}
}
