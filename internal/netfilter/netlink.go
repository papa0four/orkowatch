//go:build linux

// internal/netfilter/netlink.go

package netfilter

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// nfHeaderLen is the length of struct nfgenmsg, which opens each
	// nfnetlink message with its family.
	nfHeaderLen = 4

	// attributeType takes the flag bits off an attribute's type.
	attributeType = 0x3fff

	// nfReceiveLen holds any message the kernel sends in answer to a dump,
	// which it builds in buffers of at most 32 KiB.
	nfReceiveLen = 64 << 10

	// nfReceiveWait bounds the wait for each part of the kernel's answer,
	// which comes at once.
	nfReceiveWait = 5 * time.Second
)

var (
	errNFChanged   = errors.New("the rules kept changing while they were read")
	errNFMalformed = errors.New("the kernel's answer is not in the form of nfnetlink")
)

type (
	// nfObject is one thing the kernel lists, as a chain or a rule: the
	// family it is of and its attributes by type.
	nfObject struct {
		family     uint8
		attributes map[uint16][]byte
	}

	// nfAttribute is one attribute: its type, and its value.
	nfAttribute struct {
		kind  uint16
		value []byte
	}
)

// The verdicts of netfilter itself, NF_DROP and NF_ACCEPT.
const (
	nfDrop   = 0
	nfAccept = 1
)

// number is an attribute's number, which nf_tables sends in network order,
// and zero for one not sent.
func (o nfObject) number(attribute uint16) uint32 {
	raw := o.attributes[attribute]
	if len(raw) != 4 {
		return 0
	}
	return binary.BigEndian.Uint32(raw)
}

// text is an attribute's text.
func (o nfObject) text(attribute uint16) string { return textOf(o.attributes[attribute]) }

// textOf is text up to the zero byte that ends it, if one does.
func textOf(raw []byte) string {
	text, _, _ := bytes.Cut(raw, []byte{0})
	return string(text)
}

// nfList asks for every object of one kind, or for those the attributes
// name. A kernel without nf_tables holds none.
func nfList(kind uint16, family uint8, attributes ...nfAttribute) ([]nfObject, error) {
	objects, err := nfAsk(kind, unix.NLM_F_DUMP, family, attributes)
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EPROTONOSUPPORT) {
		return nil, nil
	}
	return objects, err
}

// nfGeneration is the number the kernel gives the rules it holds, which goes
// up with every change to them.
func nfGeneration() (uint32, error) {
	objects, err := nfAsk(unix.NFT_MSG_GETGEN, 0, 0, nil)
	switch {
	case errors.Is(err, unix.EINVAL), errors.Is(err, unix.EPROTONOSUPPORT):
		return 0, nil
	case err != nil:
		return 0, err
	case len(objects) != 1:
		return 0, errNFMalformed
	}
	return objects[0].number(unix.NFTA_GEN_ID), nil
}

// nfAsk sends one request over a socket of its own and reads the answer to
// its end, which for a request that is no dump is its first part.
func nfAsk(kind, flags uint16, family uint8, attributes []nfAttribute) (objects []nfObject, err error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, unix.Close(fd)) }()

	wait := unix.NsecToTimeval(nfReceiveWait.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &wait); err != nil {
		return nil, err
	}
	if err := unix.Sendto(fd, nfRequest(kind, flags, family, attributes), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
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
		if done || flags&unix.NLM_F_DUMP == 0 {
			return objects, nil
		}
	}
}

// nfRequest is a request's bytes.
func nfRequest(kind, flags uint16, family uint8, attributes []nfAttribute) []byte {
	request := make([]byte, unix.SizeofNlMsghdr+nfHeaderLen)
	binary.NativeEndian.PutUint16(request[4:], unix.NFNL_SUBSYS_NFTABLES<<8|kind)
	binary.NativeEndian.PutUint16(request[6:], unix.NLM_F_REQUEST|flags)
	request[unix.SizeofNlMsghdr] = family
	for _, a := range attributes {
		length := unix.SizeofNlAttr + len(a.value)
		request = binary.NativeEndian.AppendUint16(request, uint16(length)) // #nosec G115 -- a table's or a set's name, at most 256 bytes
		request = binary.NativeEndian.AppendUint16(request, a.kind)
		request = append(request, a.value...)
		request = append(request, make([]byte, alignedInt(length)-length)...)
	}
	binary.NativeEndian.PutUint32(request, uint32(len(request))) // #nosec G115 -- a header and two names
	return request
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

// nfAttributes reads a run of attributes of different types, by type.
func nfAttributes(data []byte) (map[uint16][]byte, error) {
	listed, err := nfAttributeList(data)
	if err != nil {
		return nil, err
	}
	attributes := make(map[uint16][]byte, len(listed))
	for _, attribute := range listed {
		attributes[attribute.kind] = attribute.value
	}
	return attributes, nil
}

// nfAttributeList reads a run of attributes in order, each its length, its
// type, and its value, padded to four bytes. A list has many of one type.
func nfAttributeList(data []byte) ([]nfAttribute, error) {
	var attributes []nfAttribute
	for len(data) > 0 {
		if len(data) < unix.SizeofNlAttr {
			return nil, errNFMalformed
		}
		length := uint64(binary.NativeEndian.Uint16(data))
		if length < unix.SizeofNlAttr || length > uint64(len(data)) {
			return nil, errNFMalformed
		}
		attributes = append(attributes, nfAttribute{
			kind:  binary.NativeEndian.Uint16(data[2:]) & attributeType,
			value: data[unix.SizeofNlAttr:length],
		})
		data = data[min(aligned(length), uint64(len(data))):]
	}
	return attributes, nil
}

// aligned is length with the padding netlink adds to reach four bytes.
func aligned(length uint64) uint64 {
	return (length + unix.NLMSG_ALIGNTO - 1) &^ (unix.NLMSG_ALIGNTO - 1)
}

// alignedInt is a length already known to be small, aligned.
func alignedInt(length int) int { return (length + unix.NLMSG_ALIGNTO - 1) &^ (unix.NLMSG_ALIGNTO - 1) }
