//go:build linux || freebsd || windows

// internal/security/checker/firewall_rules.go

package checker

import (
	"slices"
	"strings"
)

// filterLines returns the trimmed lines of output that keep accepts. Every
// firewall tool's rule listing is reduced this way; only the predicate
// differs between them. It is built for the platforms whose firewall check
// reads a tool's listing.
func filterLines(output []byte, keep func(string) bool) []string {
	lines := make([]string, 0)
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if keep(line) {
			lines = append(lines, line)
		}
	}
	return lines
}

// after is the words of line that follow key, its leading words, and whether
// line begins with them, as each firewall tool states a setting by the words
// that begin its line: "Status: active" is ["active"] after "Status:", and
// "-P INPUT DROP" is ["DROP"] after "-P" and "INPUT".
func after(line string, key ...string) ([]string, bool) {
	words := strings.Fields(line)
	if len(words) < len(key) || !slices.Equal(words[:len(key)], key) {
		return nil, false
	}
	return words[len(key):], true
}
