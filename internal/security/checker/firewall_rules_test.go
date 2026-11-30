//go:build linux || freebsd || windows

// internal/security/checker/firewall_rules_test.go

package checker

import (
	"slices"
	"testing"
)

// A line that begins with every word of the key gives the words after them,
// however the words are spaced; one that does not, or is shorter than the
// key, gives nothing.
func TestAfter(t *testing.T) {
	for _, tt := range []struct {
		line  string
		key   []string
		words []string
		ok    bool
	}{
		{"Status: active", []string{"Status:"}, []string{"active"}, true},
		{"  -P\tINPUT   DROP \r", []string{"-P", "INPUT"}, []string{"DROP"}, true},
		{"Status: Enabled for 0 days 00:01:02", []string{"Status:"}, []string{"Enabled", "for", "0", "days", "00:01:02"}, true},
		{"Status:", []string{"Status:"}, []string{}, true},
		{"-P FORWARD DROP", []string{"-P", "INPUT"}, nil, false},
		{"-P", []string{"-P", "INPUT"}, nil, false},
		{"status: active", []string{"Status:"}, nil, false},
		{"", []string{"State"}, nil, false},
	} {
		words, ok := after(tt.line, tt.key...)
		if ok != tt.ok || !slices.Equal(words, tt.words) {
			t.Errorf("after(%q, %q) = %q, %v; want %q, %v", tt.line, tt.key, words, ok, tt.words, tt.ok)
		}
	}
}
