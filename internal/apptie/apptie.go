// internal/apptie/apptie.go

// Package apptie says when an installed application is a vendor's product as
// vulnerability data names it. An application states no identifier a CVE
// carries, so the tie is made from what the host states of it: its name, who
// published or signed it, and the web addresses it gives. A product is the
// application's only where its name is the application's and its vendor is
// one of those the host states; nothing nearer than equal ties, since a
// product of the same name from another vendor is other software.
package apptie

import (
	"maps"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/net/publicsuffix"

	"github.com/papa0four/orkowatch/internal/softwarelist"
)

// Evidence is what on the host stated a vendor's name.
type Evidence string

// The statements a vendor's name is read from, in the order they are
// trusted: the publisher the Windows registry gives, the developer whose
// signature macOS reports, and the registered name of a web address.
const (
	Publisher Evidence = "publisher"
	Signer    Evidence = "signer"
	Address   Evidence = "address"
)

// originApple is where macOS says its own applications were obtained from.
const originApple = "apple"

// Names are the names an application answers to. System says the entry is
// the operating system's own, which is matched as the system and has no
// names here. Version is the version the entry's name states, as Python
// 3.12.3 (64-bit) states 3.12.3, empty where it states none or more than one.
type Names struct {
	System  bool
	Version string

	products map[string]struct{}
	vendors  map[string]Evidence
}

// Of reads entry's names.
func Of(entry softwarelist.SoftwareEntry) Names {
	if entry.Origin == originApple {
		return Names{System: true}
	}
	n := Names{Version: stated(entry.Name), products: map[string]struct{}{}, vendors: map[string]Evidence{}}
	n.statedBy(entry)
	for _, address := range entry.Addresses {
		n.vendor(registered(address), Address)
	}
	for _, words := range productWords(entry.Name) {
		n.product(words)
	}
	return n
}

// Tied reports whether vendor's product is the application, and what stated
// the vendor. Both are compared as Fold leaves them, so a name ties however
// its words are joined.
func (n Names) Tied(vendor, product string) (Evidence, bool) {
	if _, named := n.products[Fold(product)]; !named {
		return "", false
	}
	by, stated := n.vendors[Fold(vendor)]
	return by, stated
}

// Products are the product names, as Fold leaves them, in no order.
func (n Names) Products() []string {
	return slices.Collect(maps.Keys(n.products))
}

// stated is the one version name states, numbers joined by dots with a v
// before them or not, or nothing where it states none or more than one.
func stated(name string) string {
	var found string
	for _, word := range strings.Fields(name) {
		bare := strings.Trim(word, "()")
		if !numbered(strings.TrimLeft(bare, "vV")) {
			continue
		}
		if found != "" && found != bare {
			return ""
		}
		found = bare
	}
	return found
}

// numbered reports whether word is two or more numbers joined by dots.
func numbered(word string) bool {
	parts := strings.Split(word, ".")
	return len(parts) > 1 && !slices.ContainsFunc(parts, func(part string) bool { return !number(part) })
}

// statedBy adds the vendor names entry's publisher gives: its words as they
// stand and without those of a company's form, and the first word of each. A
// publisher written as a path names what installed the entry, a browser its
// shortcuts, and so names no vendor, and one written as a web address is
// read as one.
func (n Names) statedBy(entry softwarelist.SoftwareEntry) {
	if strings.Contains(entry.Publisher, `\`) {
		return
	}
	if strings.Contains(entry.Publisher, "://") {
		n.vendor(registered(entry.Publisher), Address)
		return
	}
	by := Publisher
	if entry.PublisherID != "" {
		by = Signer
	}
	words := strings.FieldsFunc(strings.ToLower(entry.Publisher), func(r rune) bool {
		return !kept(r) && r != '-'
	})
	for _, form := range [][]string{words, withoutForm(words)} {
		if len(form) == 0 {
			continue
		}
		n.vendor(strings.Join(form, ""), by)
		n.vendor(form[0], by)
	}
}

// vendor adds name unless an earlier statement gave it.
func (n Names) vendor(name string, by Evidence) {
	name = Fold(name)
	if name == "" {
		return
	}
	if _, stated := n.vendors[name]; !stated {
		n.vendors[name] = by
	}
}

// product adds words as a product name, and what follows a vendor's name at
// their front as another, since data names a vendor's product without the
// vendor.
func (n Names) product(words []string) {
	if name := Fold(strings.Join(words, "")); name != "" {
		n.products[name] = struct{}{}
	}
	for i := 1; i < len(words); i++ {
		if _, vendor := n.vendors[Fold(strings.Join(words[:i], ""))]; !vendor {
			continue
		}
		if rest := Fold(strings.Join(words[i:], "")); rest != "" {
			n.products[rest] = struct{}{}
		}
	}
}

// companyForm are the words that say what kind of body a publisher is and
// are no part of the name data files it under.
var companyForm = map[string]struct{}{
	"the": {}, "inc": {}, "incorporated": {}, "corporation": {}, "corp": {}, "llc": {}, "ltd": {},
	"limited": {}, "gmbh": {}, "co": {}, "company": {}, "ag": {}, "sa": {}, "bv": {}, "srl": {},
	"pty": {}, "plc": {}, "oy": {}, "ab": {}, "as": {}, "kg": {}, "sarl": {}, "lp": {},
	"software": {}, "technologies": {}, "technology": {}, "systems": {}, "foundation": {},
	"project": {}, "team": {}, "developers": {}, "contributors": {}, "authors": {}, "group": {},
	"labs": {}, "international": {},
}

// withoutForm is words without those of a company's form.
func withoutForm(words []string) []string {
	var named []string
	for _, word := range words {
		if _, form := companyForm[word]; !form {
			named = append(named, word)
		}
	}
	return named
}

// registered is the name address's host is registered under, the label
// before its public suffix, or nothing where address has no such host.
func registered(address string) string {
	if !strings.Contains(address, "://") {
		address = "//" + address
	}
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(u.Hostname()))
	if err != nil {
		return ""
	}
	name, _, _ := strings.Cut(domain, ".")
	return name
}

// architectures are the words a name says what it was built for with.
var architectures = map[string]struct{}{
	"x64": {}, "x86": {}, "x86_64": {}, "amd64": {}, "arm64": {}, "win64": {}, "win32": {},
	"64-bit": {}, "32-bit": {},
}

// productWords are the forms of name a product may be named by, each as its
// words: name without what it was built for, that without its versions,
// that without its parenthesized text, and the last two without a number at
// their end.
func productWords(name string) [][]string {
	forms := [][]string{words(name, true)}
	for _, plain := range [][]string{words(name, false), words(unparenthesized(name), false)} {
		forms = append(forms, plain)
		if last := len(plain) - 1; last > 0 && number(plain[last]) {
			forms = append(forms, plain[:last])
		}
	}
	return forms
}

// words are name's words in lower case without those that say what it was
// built for, and without its versions unless versions is set.
func words(name string, versions bool) []string {
	var left []string
	for _, word := range strings.Fields(strings.ToLower(name)) {
		bare := strings.Trim(word, "()")
		if _, built := architectures[bare]; built {
			continue
		}
		if !versions && version(bare) {
			continue
		}
		left = append(left, word)
	}
	return left
}

// unparenthesized is name without its text in parentheses.
func unparenthesized(name string) string {
	var b strings.Builder
	depth := 0
	for _, r := range name {
		switch {
		case r == '(':
			depth++
		case r == ')' && depth > 0:
			depth--
			b.WriteRune(' ')
		case depth == 0:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// version reports whether word is a version: digits and a dot after them, a
// v before them or not. A number alone may be part of a name.
func version(word string) bool {
	first, _, dotted := strings.Cut(strings.TrimPrefix(word, "v"), ".")
	return dotted && number(first)
}

// number reports whether word is digits alone.
func number(word string) bool {
	return word != "" && strings.Trim(word, "0123456789") == ""
}

// kept reports whether r is part of a folded name.
func kept(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '+' || r == '#'
}

// Fold is name in lower case without what separates its words, the form
// names are compared in: data writes a product's words joined by an
// underscore or a hyphen or run together, and a host writes them apart.
func Fold(name string) string {
	return strings.Map(func(r rune) rune {
		if !kept(r) {
			return -1
		}
		return unicode.ToLower(r)
	}, name)
}
