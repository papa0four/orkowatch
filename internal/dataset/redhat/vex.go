// internal/dataset/redhat/vex.go

package redhat

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"regexp"
	"slices"
	"strconv"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	// workaround is the category of the remediations kept, the one Red Hat
	// files every statement of a mitigation as: on 2026-12-13 16,845 files
	// held one and none a remediation of the category mitigation.
	workaround = "workaround"

	// maxMajor is the last major release a set of releases can hold, the
	// last bit of the set.
	maxMajor = 63
)

// stream is the CPE name of a product that is a stream of Red Hat
// Enterprise Linux itself, at a version whose major release it states: the
// release's own, and its extended support streams, as Red Hat's files named
// them on 2026-12-13. A product added to the release whose version is its
// own, as rhel_software_collections, is none.
var stream = regexp.MustCompile(`^cpe:/[ao]:redhat:(?:enterprise_linux|enterprise_linux_eus|rhel_els|rhel_eus|rhel_eus_long_life|rhel_aus|rhel_e4s|rhel_tus|rhel_mission_critical):([0-9]{1,2})(?:[.:]|$)`)

type (
	// releases is a set of major releases of Red Hat Enterprise Linux,
	// each the bit of its number.
	releases uint64

	// products is what a file's product tree states of the products its
	// vulnerabilities name: the releases each stream of Red Hat Enterprise
	// Linux is of, and those each component of such a stream is a part of.
	// The products of anything else are not held, so what is held of a file
	// of any size is what it states of Red Hat Enterprise Linux.
	products struct {
		streams, components map[string]releases
		branched, read      bool
	}

	// found is what a file states of one vulnerability: its CVE, and each
	// statement of a mitigation with the releases it is stated for.
	found struct {
		cve    string
		stated []remediation
	}

	// remediation is a remediation of a file as much of it as is read.
	remediation struct {
		category string
		details  string
		of       releases
	}

	// named is a product of a file's tree: its identifier, and the CPE name
	// that says what it is.
	named struct {
		ID     string `json:"product_id"`
		Helper struct {
			CPE string `json:"cpe"`
		} `json:"product_identification_helper"`
	}

	// relationship says a product is a component of another.
	relationship struct {
		Full struct {
			ID string `json:"product_id"`
		} `json:"full_product_name"`
		Of string `json:"relates_to_product_reference"`
	}
)

// list is the releases of r in order.
func (r releases) list() []int {
	var out []int
	for ; r != 0; r &= r - 1 {
		out = append(out, bits.TrailingZeros64(uint64(r)))
	}
	return out
}

// releaseOf is the release the product named cpe is a stream of, or none.
func releaseOf(cpe string) releases {
	parts := stream.FindStringSubmatch(cpe)
	if parts == nil {
		return 0
	}
	major, err := strconv.Atoi(parts[1])
	if err != nil || major < 1 || major > maxMajor {
		return 0
	}
	return 1 << major
}

// of is the releases the product or component named id is of.
func (p products) of(id string) releases { return p.streams[id] | p.components[id] }

// readFile reads one VEX file from in a token at a time, so a file of any
// size is read in the memory its largest product or remediation takes, and
// gives each vulnerability it states to each. A file that is not a CSAF
// document as Red Hat writes one, or that states its vulnerabilities before
// its products or what a product is a component of before the products,
// each of which is read by what comes before it, is refused.
func readFile(in io.Reader, each func(found) error) error {
	dec := json.NewDecoder(in)
	var tree products
	err := object(dec, func(key string) error {
		switch key {
		case "product_tree":
			tree.read = true
			return tree.readTree(dec)
		case "vulnerabilities":
			if !tree.read {
				return errors.New("it states its vulnerabilities before its products")
			}
			return array(dec, func() error {
				v, err := tree.vulnerability(dec)
				if err != nil {
					return err
				}
				return each(v)
			})
		}
		return skip(dec)
	})
	if err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("it holds more than one value")
	}
	return nil
}

// readTree reads a product tree: its branches, and then the relationships
// that make a component of a product.
func (p *products) readTree(dec *json.Decoder) error {
	p.streams, p.components = map[string]releases{}, map[string]releases{}
	return object(dec, func(key string) error {
		switch key {
		case "branches":
			p.branched = true
			return p.branches(dec)
		case "relationships":
			if !p.branched {
				return errors.New("it states what its products are components of before its products")
			}
			return array(dec, func() error {
				var r relationship
				if err := dec.Decode(&r); err != nil {
					return err
				}
				if of := p.streams[r.Of]; of != 0 {
					p.components[r.Full.ID] |= of
				}
				return nil
			})
		}
		return skip(dec)
	})
}

// branches reads the branches of a product tree, each of which may hold a
// product and branches of its own.
func (p *products) branches(dec *json.Decoder) error {
	return array(dec, func() error {
		return object(dec, func(key string) error {
			switch key {
			case "branches":
				return p.branches(dec)
			case "product":
				var n named
				if err := dec.Decode(&n); err != nil {
					return err
				}
				if of := releaseOf(n.Helper.CPE); of != 0 {
					p.streams[n.ID] |= of
				}
				return nil
			}
			return skip(dec)
		})
	})
}

// vulnerability reads one vulnerability: its CVE and its remediations.
func (p products) vulnerability(dec *json.Decoder) (found, error) {
	var v found
	err := object(dec, func(key string) error {
		switch key {
		case "cve":
			return dec.Decode(&v.cve)
		case "remediations":
			return array(dec, func() error {
				r, err := p.remediation(dec)
				if err == nil && r.category == workaround {
					v.stated = append(v.stated, r)
				}
				return err
			})
		}
		return skip(dec)
	})
	return v, err
}

// remediation reads one remediation: its category, its text, and the
// releases the products it names are of, each product read and let go, so
// the thousands a fix names are never held together.
func (p products) remediation(dec *json.Decoder) (remediation, error) {
	var r remediation
	err := object(dec, func(key string) error {
		switch key {
		case "category":
			return dec.Decode(&r.category)
		case "details":
			return dec.Decode(&r.details)
		case "product_ids":
			return array(dec, func() error {
				var id string
				if err := dec.Decode(&id); err != nil {
					return err
				}
				r.of |= p.of(id)
				return nil
			})
		}
		return skip(dec)
	})
	return r, err
}

// object reads an object from dec, calling member with each key, which
// reads the key's value.
func object(dec *json.Decoder, member func(key string) error) error {
	if err := open(dec, '{'); err != nil {
		return err
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := t.(string)
		if !ok {
			return fmt.Errorf("it holds %v where an object has a key", t)
		}
		if err := member(key); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

// array reads an array from dec, calling element to read each of its
// elements.
func array(dec *json.Decoder, element func() error) error {
	if err := open(dec, '['); err != nil {
		return err
	}
	for dec.More() {
		if err := element(); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

// open reads the delimiter that opens an object or an array from dec.
func open(dec *json.Decoder, with json.Delim) error {
	t, err := dec.Token()
	switch {
	case err != nil:
		return err
	case t != with:
		return fmt.Errorf("it holds %v where %v opens", t, with)
	}
	return nil
}

// skip reads past the next value of dec, whatever it holds.
func skip(dec *json.Decoder) error {
	for depth := 0; ; {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}

// statements are what v states of mitigations as they are kept, in the
// order stated: each text past the sentence Red Hat states no mitigation
// by, with the releases of Red Hat Enterprise Linux it is stated for. One
// that states nothing more, that is of no such release, or whose text
// cannot be kept is left out and counted in n, one with no text at all is
// passed over, and a text stated twice is kept once, for the releases of
// both.
func (v found) statements(n *counts) []statement {
	var out []stated
	for _, r := range v.stated {
		rest, placeholder := dataset.NoMitigation(r.details)
		var left dataset.Undescribed
		text, cut := left.Keep(rest)
		switch {
		case left > 0:
			n.LeftTexts++
			continue
		case text == "" && placeholder:
			n.NoMitigation++
			continue
		case text == "":
			continue
		case r.of == 0:
			n.OtherProducts++
			continue
		}
		kept := vulnrecord.Text{Text: text, Cut: cut}
		at := slices.IndexFunc(out, func(s stated) bool { return s.text == kept })
		if at < 0 {
			out, at = append(out, stated{text: kept}), len(out)
		}
		out[at].of |= r.of
	}
	kept := make([]statement, len(out))
	for i, s := range out {
		kept[i] = statement{Text: s.text, Releases: s.of.list()}
	}
	return kept
}

// stated is a statement being kept: its text, and the releases it is
// stated for.
type stated struct {
	text vulnrecord.Text
	of   releases
}
