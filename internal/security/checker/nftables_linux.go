//go:build linux

// internal/security/checker/nftables_linux.go

package checker

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// nfHeaderLen is the length of struct nfgenmsg, which opens each
	// nfnetlink message with its family.
	nfHeaderLen = 4

	// nfRequestLen is the length of a request, which holds no attribute.
	nfRequestLen = unix.SizeofNlMsghdr + nfHeaderLen

	// attributeType takes the flag bits off an attribute's type.
	attributeType = 0x3fff

	// nfReceiveLen holds any message the kernel sends in answer to a dump,
	// which it builds in buffers of at most 32 KiB.
	nfReceiveLen = 64 << 10

	// nfReceiveWait bounds the wait for each part of the kernel's answer,
	// which comes at once.
	nfReceiveWait = 5 * time.Second

	// nfDumpTries is how often a list is asked for while the rules are
	// being changed under it.
	nfDumpTries = 5
)

var (
	errNFChanged   = errors.New("the rules kept changing while they were read")
	errNFMalformed = errors.New("the kernel's answer is not in the form of nfnetlink")
)

type (
	// nfObject is one table or chain the kernel lists: the family it is of
	// and its attributes by type.
	nfObject struct {
		family     uint8
		attributes map[uint16][]byte
	}

	// nfTable names a table: two families can each hold one of a name.
	nfTable struct {
		family uint8
		name   string
	}
)

// readKernelFilter reads the chains of nf_tables that filter what arrives at
// the host, whichever tool wrote them. They are asked of the kernel, since
// the nft program need not be installed where its rules are, and iptables
// lists only the tables it manages itself.
func readKernelFilter() kernelFilter {
	filter := kernelFilter{name: "nf_tables", backend: backendNetfilter}
	tables, err := nfList(unix.NFT_MSG_GETTABLE)
	if err != nil {
		filter.err = err
		return filter
	}
	chains, err := nfList(unix.NFT_MSG_GETCHAIN)
	if err != nil {
		filter.err = err
		return filter
	}
	filter.chains = ingressChains(tables, chains)
	return filter
}

// ingressChains describes the chains that filter IPv4 arriving at the host: a
// filter chain on the input hook, in a table that is not dormant, whose
// policy drops or which holds a rule, as iptables' INPUT chain is judged. A
// chain of IPv6 alone leaves IPv4 as open as it was.
func ingressChains(tables, chains []nfObject) []string {
	dormant := make(map[nfTable]bool)
	for _, t := range tables {
		if t.number(unix.NFTA_TABLE_FLAGS)&unix.NFT_TABLE_F_DORMANT != 0 {
			dormant[nfTable{t.family, t.text(unix.NFTA_TABLE_NAME)}] = true
		}
	}

	families := map[uint8]string{unix.NFPROTO_INET: "inet", unix.NFPROTO_IPV4: "ip"}
	var filtering []string
	for _, c := range chains {
		family, reaches := families[c.family]
		table := c.text(unix.NFTA_CHAIN_TABLE)
		if !reaches || dormant[nfTable{c.family, table}] || c.text(unix.NFTA_CHAIN_TYPE) != "filter" || !c.onInput() {
			continue
		}
		policy := "accept"
		if raw, stated := c.attributes[unix.NFTA_CHAIN_POLICY]; stated && len(raw) == 4 && c.number(unix.NFTA_CHAIN_POLICY) == nfDrop {
			policy = "drop"
		}
		// No rule can jump to a chain on a hook, so what uses it is its rules.
		rules := c.number(unix.NFTA_CHAIN_USE)
		if policy != "drop" && rules == 0 {
			continue
		}
		filtering = append(filtering, fmt.Sprintf("table %s %s, chain %s: policy %s, rules: %d",
			family, table, c.text(unix.NFTA_CHAIN_NAME), policy, rules))
	}
	slices.Sort(filtering)
	return filtering
}

// nfDrop is NF_DROP, the verdict of a chain whose policy drops.
const nfDrop = 0

// onInput reports whether the chain is on the hook of packets addressed to
// the host. A chain on no hook is run only when a rule jumps to it.
func (o nfObject) onInput() bool {
	hook, ok := o.attributes[unix.NFTA_CHAIN_HOOK]
	if !ok {
		return false
	}
	attributes, err := nfAttributes(hook)
	if err != nil {
		return false
	}
	number, stated := attributes[unix.NFTA_HOOK_HOOKNUM]
	return stated && len(number) == 4 && binary.BigEndian.Uint32(number) == unix.NF_INET_LOCAL_IN
}

// number is an attribute's number, which nf_tables sends in network order,
// and zero for one not sent.
func (o nfObject) number(attribute uint16) uint32 {
	raw := o.attributes[attribute]
	if len(raw) != 4 {
		return 0
	}
	return binary.BigEndian.Uint32(raw)
}

// text is an attribute's text without the zero byte that ends it.
func (o nfObject) text(attribute uint16) string {
	raw := o.attributes[attribute]
	if n := len(raw); n > 0 && raw[n-1] == 0 {
		raw = raw[:n-1]
	}
	return string(raw)
}

// nfList asks for every object of one kind, again when the rules changed
// under the answer. A kernel without nf_tables holds none.
func nfList(kind uint16) ([]nfObject, error) {
	for range nfDumpTries {
		objects, err := nfDump(kind)
		switch {
		case errors.Is(err, errNFChanged):
			continue
		case errors.Is(err, unix.EINVAL), errors.Is(err, unix.EPROTONOSUPPORT):
			return nil, nil
		}
		return objects, err
	}
	return nil, errNFChanged
}

// nfDump sends one request over a socket of its own and reads the answer to
// its end.
func nfDump(kind uint16) (objects []nfObject, err error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, unix.Close(fd)) }()

	wait := unix.NsecToTimeval(nfReceiveWait.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &wait); err != nil {
		return nil, err
	}

	request := make([]byte, nfRequestLen)
	binary.NativeEndian.PutUint32(request, nfRequestLen)
	binary.NativeEndian.PutUint16(request[4:], unix.NFNL_SUBSYS_NFTABLES<<8|kind)
	binary.NativeEndian.PutUint16(request[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	if err := unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}

	answer := make([]byte, nfReceiveLen)
	for {
		n, _, err := unix.Recvfrom(fd, answer, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		part, done, err := nfObjects(answer[:n])
		if err != nil {
			return nil, err
		}
		objects = append(objects, part...)
		if done {
			return objects, nil
		}
	}
}

// nfObjects reads one part of an answer, and whether it ends the answer. The
// objects keep nothing of data, which the next part overwrites.
func nfObjects(data []byte) (objects []nfObject, done bool, err error) {
	data = slices.Clone(data)
	for len(data) > 0 {
		if len(data) < unix.SizeofNlMsghdr {
			return nil, false, errNFMalformed
		}
		length := uint64(binary.NativeEndian.Uint32(data))
		if length < unix.SizeofNlMsghdr || length > uint64(len(data)) {
			return nil, false, errNFMalformed
		}
		body := data[unix.SizeofNlMsghdr:length]
		if binary.NativeEndian.Uint16(data[6:])&unix.NLM_F_DUMP_INTR != 0 {
			return nil, false, errNFChanged
		}

		switch binary.NativeEndian.Uint16(data[4:]) {
		case unix.NLMSG_DONE:
			return objects, true, nil
		case unix.NLMSG_ERROR:
			if len(body) < 4 {
				return nil, false, errNFMalformed
			}
			// The kernel states an error as its number below zero.
			return nil, false, unix.Errno(-binary.NativeEndian.Uint32(body))
		}

		if len(body) < nfHeaderLen {
			return nil, false, errNFMalformed
		}
		attributes, err := nfAttributes(body[nfHeaderLen:])
		if err != nil {
			return nil, false, err
		}
		objects = append(objects, nfObject{family: body[0], attributes: attributes})
		data = data[min(aligned(length), uint64(len(data))):]
	}
	return objects, false, nil
}

// nfAttributes reads a run of attributes, each its length, its type, and its
// value, padded to four bytes.
func nfAttributes(data []byte) (map[uint16][]byte, error) {
	attributes := make(map[uint16][]byte)
	for len(data) > 0 {
		if len(data) < unix.SizeofNlAttr {
			return nil, errNFMalformed
		}
		length := uint64(binary.NativeEndian.Uint16(data))
		if length < unix.SizeofNlAttr || length > uint64(len(data)) {
			return nil, errNFMalformed
		}
		attributes[binary.NativeEndian.Uint16(data[2:])&attributeType] = data[unix.SizeofNlAttr:length]
		data = data[min(aligned(length), uint64(len(data))):]
	}
	return attributes, nil
}

// aligned is length with the padding netlink adds to reach four bytes.
func aligned(length uint64) uint64 {
	return (length + unix.NLMSG_ALIGNTO - 1) &^ (unix.NLMSG_ALIGNTO - 1)
}
