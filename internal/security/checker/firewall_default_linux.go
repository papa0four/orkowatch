//go:build linux

// internal/security/checker/firewall_default_linux.go

package checker

import (
	"encoding/binary"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

type (
	// ruleReach is which of the packets no rule names a rule applies to. A
	// rule that names an address, a port, or the like applies to none, and
	// is left out of a filterChain.
	ruleReach uint8

	// ruleFate is what becomes of a packet at a rule or through a chain.
	ruleFate uint8

	// filterRule is one rule as it bears on a packet no rule names: which of
	// them it applies to, and its fate, or the chain it is sent to. returns
	// is a jump, after which the packet comes back.
	filterRule struct {
		reach   ruleReach
		fate    ruleFate
		chain   string
		returns bool
	}

	// filterChains are the chains of one table, by name.
	filterChains map[string][]filterRule
)

const (
	// everyPacket is a rule with no condition.
	everyPacket ruleReach = iota

	// mostPackets is a rule on an interface, a protocol, or a new
	// connection, which may be all that arrive. It is heeded only where it
	// blocks: a rule that lets in the loopback interface is of this kind.
	mostPackets

	// somePackets is a rule whose condition is not known to pass over a
	// packet no rule names.
	somePackets
)

const (
	// fateNext goes on to the next rule, and fateLeaves out of the chain.
	fateNext ruleFate = iota
	fateLeaves
	fateBlocked
	fateAccepted
	fateUnclear
)

// chainDepth is how many chains deep a packet is followed, the most the
// kernel lets rules jump.
const chainDepth = 16

// byDefault is what becomes of a packet no rule names that enters the chain,
// whose policy decides one that leaves it.
func (c filterChains) byDefault(chain string, policyDrops bool) ingressDefault {
	policy := fateAccepted
	if policyDrops {
		policy = fateBlocked
	}
	switch c.follow(chain, policy, chainDepth) {
	case fateBlocked:
		return ingressBlocked
	case fateAccepted:
		return ingressAccepted
	}
	return ingressUnclear
}

// follow is the fate of a packet that enters a chain: blocked, accepted, or
// unclear. left is its fate should it leave the chain undecided. The rules
// are read from the last to the first, so the fate of a packet each lets by
// is known when it is reached. A chain not listed, and one deeper than the
// kernel allows, is unclear.
func (c filterChains) follow(chain string, left ruleFate, depth int) ruleFate {
	rules, listed := c[chain]
	if !listed || depth == 0 {
		return fateUnclear
	}

	fate := left
	for _, rule := range slices.Backward(rules) {
		own := rule.fate
		switch {
		case rule.chain != "" && rule.returns:
			own = c.follow(rule.chain, fate, depth-1)
		case rule.chain != "":
			own = c.follow(rule.chain, left, depth-1)
		case own == fateNext:
			own = fate
		case own == fateLeaves:
			own = left
		}
		switch {
		case rule.reach == everyPacket:
			fate = own
		case rule.reach == mostPackets && own != fateBlocked, own == fate:
		default:
			// The packet meets one fate or the other, and which is not known.
			fate = fateUnclear
		}
	}
	return fate
}

// passingTargets are the iptables targets that do something to a packet and
// send it on to the next rule.
var passingTargets = []string{"AUDIT", "CONNMARK", "CT", "LOG", "MARK", "NFLOG", "NOTRACK", "SET", "TCPMSS", "TRACE", "ULOG"}

// targetFate is the fate an iptables target that is no chain gives. One that
// is not known, as NFQUEUE, which hands the packet to a program, is unclear.
func targetFate(target string) ruleFate {
	switch {
	case target == "DROP", target == "REJECT":
		return fateBlocked
	case target == "ACCEPT":
		return fateAccepted
	case target == "RETURN":
		return fateLeaves
	case slices.Contains(passingTargets, target):
		return fateNext
	}
	return fateUnclear
}

// parseIptablesDefault reads from iptables -S what becomes of a packet no
// rule names.
func parseIptablesDefault(output []byte) ingressDefault {
	chains := make(filterChains)
	var policyDrops bool
	var added [][]string
	for line := range strings.Lines(string(output)) {
		words := iptablesWords(line)
		if len(words) < 2 {
			continue
		}
		switch words[0] {
		case "-P":
			chains[words[1]] = nil
			if words[1] == "INPUT" {
				policyDrops = slices.Contains(words[2:], "DROP")
			}
		case "-N":
			chains[words[1]] = nil
		case "-A":
			added = append(added, words[1:])
		}
	}
	for _, words := range added {
		if rule, applies := chains.iptablesRule(words[1:]); applies {
			chains[words[0]] = append(chains[words[0]], rule)
		}
	}
	return chains.byDefault("INPUT", policyDrops)
}

// iptablesRule reads the words of one rule after its chain, and reports
// whether it applies to a packet no rule names.
func (c filterChains) iptablesRule(words []string) (filterRule, bool) {
	rule := filterRule{}
	for i := 0; i < len(words); i++ {
		value := ""
		if i+1 < len(words) {
			value = words[i+1]
		}
		switch words[i] {
		case "-j", "-g":
			// What follows a target is its own options.
			if _, chain := c[value]; chain {
				rule.chain, rule.returns = value, words[i] == "-j"
			} else {
				rule.fate = targetFate(value)
			}
			return rule, true
		case "-m":
			if !slices.Contains([]string{"addrtype", "comment", "conntrack", "state", "tcp", "udp"}, value) {
				return rule, false
			}
		case "--comment":
		case "-i", "-p":
			rule.reach = mostPackets
		case "--state", "--ctstate":
			if !slices.Contains(strings.Split(value, ","), "NEW") {
				return rule, false
			}
			rule.reach = mostPackets
		case "--dst-type":
			// Every packet on this hook is for an address of the host.
			if value != "LOCAL" {
				return rule, false
			}
		default:
			return rule, false
		}
		i++
	}
	return rule, true
}

// iptablesWords splits a line of iptables -S, in which a value that holds a
// space is in double quotes, with a backslash before each quote inside it.
func iptablesWords(line string) []string {
	var words []string
	var word strings.Builder
	var quoted, escaped, begun bool
	for _, r := range strings.TrimSpace(line) {
		switch {
		case escaped:
			word.WriteRune(r)
			escaped = false
		case r == '\\':
			escaped = true
		case r == '"':
			quoted, begun = !quoted, true
		case r == ' ' && !quoted:
			if begun {
				words = append(words, word.String())
				word.Reset()
				begun = false
			}
		default:
			word.WriteRune(r)
			begun = true
		}
	}
	if begun {
		words = append(words, word.String())
	}
	return words
}

// nfChainsOf puts the rules nf_tables lists into the chains of each table. A
// chain that holds no rule is listed with none, so one jumped to is known.
func nfChainsOf(chains, rules []nfObject) (map[nfTable]filterChains, error) {
	tables := make(map[nfTable]filterChains)
	for _, chain := range chains {
		table := nfTable{chain.family, chain.text(unix.NFTA_CHAIN_TABLE)}
		if tables[table] == nil {
			tables[table] = make(filterChains)
		}
		tables[table][chain.text(unix.NFTA_CHAIN_NAME)] = nil
	}
	for _, listed := range rules {
		table, chain := nfTable{listed.family, listed.text(unix.NFTA_RULE_TABLE)}, listed.text(unix.NFTA_RULE_CHAIN)
		if tables[table] == nil {
			// The table was made after the chains were listed.
			return nil, errNFChanged
		}
		rule, applies, err := nfRule(listed.attributes[unix.NFTA_RULE_EXPRESSIONS])
		if err != nil {
			return nil, err
		}
		if applies {
			tables[table][chain] = append(tables[table][chain], rule)
		}
	}
	return tables, nil
}

// nfRule reads one rule's expressions, which the kernel runs in turn, each
// loading a value, comparing it, or deciding. It reports whether the rule
// applies to a packet no rule names.
func nfRule(expressions []byte) (rule filterRule, applies bool, err error) {
	listed, err := nfAttributeList(expressions)
	if err != nil {
		return rule, false, err
	}
	var reading nfReading
	for _, element := range listed {
		expression, err := nfAttributes(element.value)
		if err != nil {
			return rule, false, err
		}
		data, err := nfAttributes(expression[unix.NFTA_EXPR_DATA])
		if err != nil {
			return rule, false, err
		}
		name := (nfObject{attributes: expression}).text(unix.NFTA_EXPR_NAME)
		if err := reading.take(name, nfObject{attributes: data}); err != nil {
			return rule, false, err
		}
	}
	if reading.names || reading.connection && !reading.newConnection {
		return rule, false, nil
	}
	if reading.compares && reading.rule.reach == everyPacket {
		reading.rule.reach = mostPackets
	}
	return reading.rule, true, nil
}

// nfReading is what the expressions of a rule read so far amount to. names is
// whether one of them singles out packets, connection whether the state of
// the connection is asked, and newConnection whether for a new one.
type nfReading struct {
	rule                                       filterRule
	names, compares, connection, newConnection bool
}

// take adds one expression. One that is not known leaves what the rule
// applies to unknown.
func (n *nfReading) take(name string, data nfObject) error {
	switch name {
	case "counter", "log", "meta":
	case "cmp":
		n.compares = true
	case "payload", "lookup", "range", "limit", "quota", "connlimit", "exthdr", "socket", "osf", "rt":
		n.names = true
	case "ct":
		if _, stated := data.attributes[unix.NFTA_CT_KEY]; stated && data.number(unix.NFTA_CT_KEY) == unix.NFT_CT_STATE {
			n.connection = true
		} else {
			n.names = true
		}
	case "bitwise":
		mask, err := nfAttributes(data.attributes[unix.NFTA_BITWISE_MASK])
		if err != nil {
			return err
		}
		if raw := mask[unix.NFTA_DATA_VALUE]; len(raw) == 4 && binary.NativeEndian.Uint32(raw)&ctStateNew != 0 {
			n.newConnection = true
		}
	case "match":
		n.match(data.text(unix.NFTA_MATCH_NAME))
	case "immediate":
		return n.rule.decide(data.attributes[unix.NFTA_IMMEDIATE_DATA])
	case "reject":
		n.rule.fate = fateBlocked
	case "target":
		n.rule.fate = targetFate(data.text(unix.NFTA_TARGET_NAME))
	case "queue":
		n.rule.fate = fateUnclear
	default:
		n.rule.reach = somePackets
	}
	return nil
}

// match adds a condition iptables keeps in a form of its own, of which the
// name alone is read. The kind of an address may be that of every packet.
func (n *nfReading) match(name string) {
	switch name {
	case "comment":
	case "addrtype":
		n.rule.reach = somePackets
	default:
		n.names = true
	}
}

// ctStateNew is the bit nf_tables gives a new connection in ct state,
// NF_CT_STATE_BIT(IP_CT_NEW).
const ctStateNew = 1 << 3

// decide takes the verdict of an immediate expression, which can hold a
// value for a register in its place.
func (rule *filterRule) decide(immediate []byte) error {
	data, err := nfAttributes(immediate)
	if err != nil {
		return err
	}
	raw, verdict := data[unix.NFTA_DATA_VERDICT]
	if !verdict {
		return nil
	}
	attributes, err := nfAttributes(raw)
	if err != nil {
		return err
	}
	of := nfObject{attributes: attributes}
	if len(attributes[unix.NFTA_VERDICT_CODE]) != 4 {
		return errNFMalformed
	}
	switch code := int32(of.number(unix.NFTA_VERDICT_CODE)); code { // #nosec G115 -- the kernel sends a signed number in four bytes
	case nfDrop:
		rule.fate = fateBlocked
	case nfAccept:
		rule.fate = fateAccepted
	case unix.NFT_RETURN:
		rule.fate = fateLeaves
	case unix.NFT_JUMP, unix.NFT_GOTO:
		rule.chain, rule.returns = of.text(unix.NFTA_VERDICT_CHAIN), code == unix.NFT_JUMP
	default:
		rule.fate = fateUnclear
	}
	return nil
}
