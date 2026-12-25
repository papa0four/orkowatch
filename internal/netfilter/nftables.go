//go:build linux

// internal/netfilter/nftables.go

package netfilter

import (
	"cmp"
	"encoding/binary"
	"slices"

	"golang.org/x/sys/unix"
)

type (
	// tableName names a table: two families can each hold one of a name.
	tableName struct {
		family uint8
		name   string
	}

	// table is what the rules of one table name: its chains and its sets.
	table struct {
		tableName
		chains map[string]*chain
		sets   map[string]*set
	}

	// set is a set or a map of nf_tables. Its elements are asked for when a
	// packet is first looked up in it, since a ban list can hold many
	// thousands and most rules are passed over before theirs is.
	set struct {
		interval bool
		fields   []int
		listed   bool
		elements []element
		load     func() ([]nfObject, error)
	}

	// element is one key of a set, or the start or the end of a range of
	// them, with what a map gives for it. end is the last key of a range
	// stated whole, and otherwise is the element for a key in no other.
	element struct {
		key, end        []byte
		data            []byte
		ends, otherwise bool
	}

	// loader gives how the elements of a set are asked for.
	loader func(t tableName, set string) func() ([]nfObject, error)

	// lists are the kernel's objects, one list of each kind.
	lists struct {
		tables, chains, rules, sets []nfObject
	}
)

const (
	familyInet   = unix.NFPROTO_INET
	familyNetdev = unix.NFPROTO_NETDEV

	// inetIngress is the ingress hook of the inet family, NF_INET_INGRESS.
	inetIngress = 5

	// Attributes and flags of nf_tables.h that golang.org/x/sys does not
	// state.
	hookDevices     = 0x4 // NFTA_HOOK_DEVS
	devicePrefix    = 0x2 // NFTA_DEVICE_PREFIX
	elementCatchAll = 0x2 // NFT_SET_ELEM_CATCHALL
	elementKeyEnd   = 0xa // NFTA_SET_ELEM_KEY_END
	setConcat       = 0x2 // NFTA_SET_DESC_CONCAT
	fieldLength     = 0x1 // NFTA_SET_FIELD_LEN
)

// readLists asks for each kind of object.
func readLists() (lists, error) {
	var l lists
	for _, ask := range []struct {
		kind uint16
		into *[]nfObject
	}{{unix.NFT_MSG_GETTABLE, &l.tables}, {unix.NFT_MSG_GETSET, &l.sets}, {unix.NFT_MSG_GETCHAIN, &l.chains}, {unix.NFT_MSG_GETRULE, &l.rules}} {
		listed, err := nfList(ask.kind, 0)
		if err != nil {
			return lists{}, err
		}
		*ask.into = listed
	}
	return l, nil
}

// kernelElements asks the kernel for the elements of a set.
func kernelElements(t tableName, set string) func() ([]nfObject, error) {
	return func() ([]nfObject, error) {
		return nfList(unix.NFT_MSG_GETSETELEM, t.family,
			nfAttribute{unix.NFTA_SET_ELEM_LIST_TABLE, append([]byte(t.name), 0)},
			nfAttribute{unix.NFTA_SET_ELEM_LIST_SET, append([]byte(set), 0)})
	}
}

// chainsOf puts what the kernel lists together, and gives the chains on the
// hooks of a packet on its way in. A dormant table filters nothing. A rule or
// a set of a table not listed was added since, so the lists are at odds.
func chainsOf(l lists, elements loader) ([]*chain, error) {
	tables := make(map[tableName]*table)
	dormant := make(map[tableName]bool)
	for _, listed := range l.tables {
		name := tableName{listed.family, listed.text(unix.NFTA_TABLE_NAME)}
		tables[name] = &table{tableName: name, chains: make(map[string]*chain), sets: make(map[string]*set)}
		dormant[name] = listed.number(unix.NFTA_TABLE_FLAGS)&unix.NFT_TABLE_F_DORMANT != 0
	}

	for _, listed := range l.sets {
		t := tables[tableName{listed.family, listed.text(unix.NFTA_SET_TABLE)}]
		if t == nil {
			return nil, errNFChanged
		}
		fields, err := setFields(listed)
		if err != nil {
			return nil, err
		}
		name := listed.text(unix.NFTA_SET_NAME)
		t.sets[name] = &set{interval: listed.number(unix.NFTA_SET_FLAGS)&unix.NFT_SET_INTERVAL != 0, fields: fields, load: elements(t.tableName, name)}
	}

	var bases []*chain
	for _, listed := range l.chains {
		t := tables[tableName{listed.family, listed.text(unix.NFTA_CHAIN_TABLE)}]
		if t == nil {
			return nil, errNFChanged
		}
		c := &chain{table: t.name, name: listed.text(unix.NFTA_CHAIN_NAME), family: listed.family}
		t.chains[c.name] = c
		if err := c.enter(listed); err != nil {
			return nil, err
		}
		if c.hook != noHook && !dormant[t.tableName] {
			bases = append(bases, c)
		}
	}

	return bases, addRules(tables, l.rules)
}

// addRules puts each rule in its chain, once every chain a rule can name is
// known.
func addRules(tables map[tableName]*table, rules []nfObject) error {
	for _, listed := range rules {
		t := tables[tableName{listed.family, listed.text(unix.NFTA_RULE_TABLE)}]
		if t == nil {
			return errNFChanged
		}
		c := t.chains[listed.text(unix.NFTA_RULE_CHAIN)]
		if c == nil {
			return errNFChanged
		}
		r, err := t.rule(listed.attributes[unix.NFTA_RULE_EXPRESSIONS])
		if err != nil {
			return err
		}
		c.rules = append(c.rules, r)
	}
	return nil
}

// inOrder sorts chains as a packet passes them. Of those of one priority the
// kernel runs the one added last first, and it lists them as they were added.
func inOrder(bases []*chain) {
	slices.Reverse(bases)
	slices.SortStableFunc(bases, func(a, b *chain) int {
		return cmp.Or(cmp.Compare(a.hook, b.hook), cmp.Compare(a.priority, b.priority))
	})
}

// enter reads where packets enter the chain. One on no hook of a packet's way
// in is left with none.
func (c *chain) enter(listed nfObject) error {
	raw, ok := listed.attributes[unix.NFTA_CHAIN_HOOK]
	if !ok {
		return nil
	}
	attributes, err := nfAttributes(raw)
	if err != nil {
		return err
	}
	of := nfObject{attributes: attributes}
	c.translates = listed.text(unix.NFTA_CHAIN_TYPE) == "nat"
	c.hook = hookOf(c.family, of.number(unix.NFTA_HOOK_HOOKNUM))
	c.priority = int32(of.number(unix.NFTA_HOOK_PRIORITY)) // #nosec G115 -- the kernel sends a signed number in four bytes
	if policy, stated := listed.attributes[unix.NFTA_CHAIN_POLICY]; stated && len(policy) == wordBytes {
		c.drops = binary.BigEndian.Uint32(policy) == nfDrop
	}

	if _, one := attributes[unix.NFTA_HOOK_DEV]; one {
		c.devices = []string{of.text(unix.NFTA_HOOK_DEV)}
	}
	several, err := nfAttributeList(attributes[hookDevices])
	for _, device := range several {
		if device.kind == devicePrefix {
			c.prefixes = append(c.prefixes, textOf(device.value))
			continue
		}
		c.devices = append(c.devices, textOf(device.value))
	}
	return err
}

// hookOf is the hook of a packet's way in that a family gives a number.
func hookOf(family uint8, number uint32) hook {
	switch family {
	case familyNetdev:
		if number == unix.NF_NETDEV_INGRESS {
			return ingress
		}
	case familyInet, unix.NFPROTO_IPV4, unix.NFPROTO_IPV6:
		switch {
		case number == unix.NF_INET_PRE_ROUTING:
			return prerouting
		case number == unix.NF_INET_LOCAL_IN:
			return input
		case number == inetIngress && family == familyInet:
			return ingress
		}
	}
	return noHook
}

// setFields is the length in bytes of each part of a set's key, for a set
// whose key has several.
func setFields(listed nfObject) ([]int, error) {
	description, err := nfAttributes(listed.attributes[unix.NFTA_SET_DESC])
	if err != nil {
		return nil, err
	}
	parts, err := nfAttributeList(description[setConcat])
	if err != nil {
		return nil, err
	}
	var fields []int
	for _, part := range parts {
		length, err := nfAttributes(part.value)
		if err != nil {
			return nil, err
		}
		fields = append(fields, int(nfObject{attributes: length}.number(fieldLength)))
	}
	return fields, nil
}

// fill asks for the set's elements, once.
func (s *set) fill() error {
	if s.listed {
		return nil
	}
	listed, err := s.load()
	if err != nil {
		return err
	}
	for _, part := range listed {
		items, err := nfAttributeList(part.attributes[unix.NFTA_SET_ELEM_LIST_ELEMENTS])
		if err != nil {
			return err
		}
		for _, item := range items {
			e, err := readElement(item.value)
			if err != nil {
				return err
			}
			s.elements = append(s.elements, e)
		}
	}
	s.listed = true
	return nil
}

func readElement(data []byte) (element, error) {
	attributes, err := nfAttributes(data)
	if err != nil {
		return element{}, err
	}
	of := nfObject{attributes: attributes}
	flags := of.number(unix.NFTA_SET_ELEM_FLAGS)
	e := element{
		data:      attributes[unix.NFTA_SET_ELEM_DATA],
		ends:      flags&unix.NFT_SET_ELEM_INTERVAL_END != 0,
		otherwise: flags&elementCatchAll != 0,
	}
	if e.key, err = of.value(unix.NFTA_SET_ELEM_KEY); err != nil {
		return element{}, err
	}
	e.end, err = of.value(elementKeyEnd)
	return e, err
}

// keyLength is how many bytes a key of the set is, from one of them.
func (s *set) keyLength() int {
	for _, e := range s.elements {
		if !e.otherwise {
			return len(e.key)
		}
	}
	return 0
}

// find looks a key up among the elements filled in, and gives what a map
// holds for it.
func (s *set) find(key []byte) (data []byte, found bool) {
	var otherwise, below *element
	for i := range s.elements {
		e := &s.elements[i]
		switch {
		case e.otherwise:
			otherwise = e
		case e.end != nil:
			if s.within(key, e) {
				return e.data, true
			}
		case !s.interval:
			if slices.Equal(e.key, key) {
				return e.data, true
			}
		case slices.Compare(e.key, key) <= 0:
			// The last element at or below the key starts the range it is in,
			// or ends the one before it. Where one range ends as another
			// starts, the start decides.
			if below == nil || slices.Compare(below.key, e.key) < 0 || slices.Equal(below.key, e.key) && below.ends {
				below = e
			}
		}
	}
	switch {
	case below != nil && !below.ends:
		return below.data, true
	case otherwise != nil:
		return otherwise.data, true
	}
	return nil, false
}

// within reports whether each part of the key is in an element's range of it.
func (s *set) within(key []byte, e *element) bool {
	fields := s.fields
	if len(fields) == 0 {
		fields = []int{len(key)}
	}
	at := 0
	for _, length := range fields {
		if length < 0 || length > min(len(key), len(e.key), len(e.end))-at {
			return false
		}
		part := key[at : at+length]
		if slices.Compare(part, e.key[at:at+length]) < 0 || slices.Compare(part, e.end[at:at+length]) > 0 {
			return false
		}
		at += alignedInt(length)
	}
	return true
}

// value is the bytes of an attribute that holds data, or nil for one not
// sent.
func (o nfObject) value(attribute uint16) ([]byte, error) {
	raw, ok := o.attributes[attribute]
	if !ok {
		return nil, nil
	}
	data, err := nfAttributes(raw)
	return data[unix.NFTA_DATA_VALUE], err
}
