//go:build linux || freebsd || openbsd || windows

// internal/security/checker/firewall_rules.go

package checker

import (
	"slices"
	"strings"
)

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
