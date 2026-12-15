// internal/dataset/osv/stated.go

package osv

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

var (
	// listItem opens a line that begins an item of a list as an advisory's
	// details write one: a mark, or a number and its stop, and white space.
	listItem = regexp.MustCompile(`^\s*([-*+]|[0-9]+[.)])\s`)

	// cveNamed is a CVE as details name it.
	cveNamed = regexp.MustCompile(`CVE-[0-9]{4}-[0-9]+`)
)

// whole is details as what they state of each of cves, for a distribution
// whose record is of one vulnerability, as each of the Linux kernel's is.
func whole(details string, cves []string) map[string]string {
	stated := map[string]string{}
	for _, cve := range cves {
		stated[cve] = details
	}
	return stated
}

// itemsNaming is, for each of cves, the items of details that name it, each
// once and in order, for a distribution whose advisory fixes several
// vulnerabilities and states each in an item of a list: of 27,959 pairs of
// an AlmaLinux advisory and a CVE it names read on 2026-12-14, 26,323 had
// one, as had 24,175 of Rocky Linux's 25,353 and 207,826 of SUSE's 410,945.
// An item that holds no word beside the CVEs it names, as a list of every
// CVE an update fixes, states nothing of any and is left out.
func itemsNaming(details string, cves []string) map[string]string {
	naming := map[string][]string{}
	for _, item := range itemsOf(details) {
		if !strings.ContainsFunc(cveNamed.ReplaceAllString(item, ""), unicode.IsLetter) {
			continue
		}
		for _, cve := range cveNamed.FindAllString(item, -1) {
			if !slices.Contains(naming[cve], item) {
				naming[cve] = append(naming[cve], item)
			}
		}
	}
	stated := map[string]string{}
	for _, cve := range cves {
		if items := naming[cve]; len(items) > 0 {
			stated[cve] = strings.Join(items, "\n")
		}
	}
	return stated
}

// itemsOf is details as its items: each item of a list, from the line that
// opens it to the next item or empty line, since an item runs on to the
// lines under it, as 23,756 of SUSE's did on 2026-12-14, and each run of
// lines that is in no list, a paragraph. An item is written from where its
// first line begins, the lines under it set in from there as they were.
func itemsOf(details string) []string {
	var items []string
	open, indent := false, 0
	for line := range strings.SplitSeq(details, "\n") {
		line = strings.TrimRightFunc(line, unicode.IsSpace)
		text := strings.TrimLeftFunc(line, unicode.IsSpace)
		switch {
		case text == "":
			open = false
		case !open || listItem.MatchString(line):
			open, indent = true, len(line)-len(text)
			items = append(items, text)
		default:
			items[len(items)-1] += "\n" + line[min(indent, len(line)-len(text)):]
		}
	}
	return items
}
