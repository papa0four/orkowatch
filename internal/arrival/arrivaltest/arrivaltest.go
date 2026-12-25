// internal/arrival/arrivaltest/arrivaltest.go

// Package arrivaltest holds a reader of packet filters to the kernel that runs
// them. One process sends packets from another network, one listens here, and
// what arrives is compared with what the reader says. Nothing outside a test
// imports it.
package arrivaltest

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/arrival"
)

const (
	// The ports packets are sent to, one that no rule set names and a low one.
	unnamedPort = 40007
	lowPort     = 617

	// arrives is how long a packet is given to cross the cable.
	arrives = 40 * time.Millisecond

	// answerWait is how long the sender is given to answer, far past what its
	// packets take, so that one that stops fails the test and does not hold it.
	answerWait = 10 * time.Second

	// How the sender says a probe fared.
	opened = "opened"
	failed = "failed"

	// resends is how often packets said to be let in are sent again before
	// they are taken not to arrive.
	resends = 3
)

// probe is one packet sent: its protocol, its family, and its port.
type probe struct {
	protocol, family string
	port             int
}

var probes = func() []probe {
	var all []probe
	for _, family := range []string{"IPv4", "IPv6"} {
		for _, protocol := range []string{"TCP", "UDP"} {
			for _, port := range []int{unnamedPort, lowPort} {
				all = append(all, probe{protocol, family, port})
			}
		}
	}
	return all
}()

func (p probe) network() string {
	return strings.ToLower(p.protocol) + map[string]string{"IPv4": "4", "IPv6": "6"}[p.family]
}

func (p probe) address() string {
	return net.JoinHostPort(map[string]string{"IPv4": "192.0.2.1", "IPv6": "2001:db8::1"}[p.family], strconv.Itoa(p.port))
}

// Send sends every probe each time a line is read, and answers how each fared,
// until there is nothing more to read.
func Send(asked io.Reader, answers io.Writer) error {
	lines := bufio.NewScanner(asked)
	for lines.Scan() {
		fared := make([]chan string, len(probes))
		for i, p := range probes {
			fared[i] = make(chan string, 1)
			go func() { fared[i] <- p.send() }()
		}
		// Each is bounded, so one that has not fared by now is the system's
		// doing, and is said so in place of being waited for.
		late := time.After(answerWait / 2)
		answered := make([]string, len(probes))
		for i := range fared {
			select {
			case answered[i] = <-fared[i]:
			case <-late:
				return fmt.Errorf("%s did not return", probes[i].network()+" "+probes[i].address())
			}
		}
		if _, err := fmt.Fprintln(answers, strings.Join(answered, " ")); err != nil {
			return err
		}
	}
	return lines.Err()
}

// send sends one probe, and gives whether a connection was opened or the
// packet was handed on.
func (p probe) send() string {
	c, err := net.DialTimeout(p.network(), p.address(), arrives)
	if err != nil {
		return failed
	}
	err = c.SetDeadline(time.Now().Add(arrives))
	if err == nil && p.protocol == "UDP" {
		_, err = c.Write([]byte("x"))
	}
	if errors.Join(err, c.Close()) != nil {
		return failed
	}
	return opened
}

// Cable is the two networks: the peer that sends, and what listens here.
type Cable struct {
	send    io.Writer
	answers chan string
	heard   map[probe]net.PacketConn
}

// Listen listens for every probe at the addresses they are sent to. Asked and
// answers are the two ends of a process that runs Send in the other network.
func Listen(t *testing.T, asked io.Writer, answers io.Reader) *Cable {
	t.Helper()
	c := &Cable{send: asked, answers: make(chan string), heard: make(map[probe]net.PacketConn)}
	go func() {
		defer close(c.answers)
		for lines := bufio.NewScanner(answers); lines.Scan(); {
			c.answers <- lines.Text()
		}
	}()
	for _, p := range probes {
		if p.protocol == "UDP" {
			l, err := net.ListenPacket(p.network(), p.address())
			if err != nil {
				t.Fatal(err)
			}
			c.heard[p] = l
			continue
		}
		l, err := net.Listen(p.network(), p.address())
		if err != nil {
			t.Fatal(err)
		}
		go open(l)
	}
	return c
}

// open takes each connection and closes it, since it was only to be opened.
func open(l net.Listener) {
	for {
		taken, err := l.Accept()
		if err != nil || taken.Close() != nil {
			return
		}
	}
}

// arrived sends every probe, and gives which reached what listens here.
func (c *Cable) arrived(t *testing.T) map[probe]bool {
	t.Helper()
	if _, err := fmt.Fprintln(c.send, "send"); err != nil {
		t.Fatal(err)
	}
	var line string
	select {
	case line = <-c.answers:
	case <-time.After(answerWait):
	}
	fared := strings.Fields(line)
	if len(fared) != len(probes) {
		t.Fatalf("the sender answered %q and not how each probe fared", line)
	}
	got := make(map[probe]bool)
	for i, answer := range fared {
		p := probes[i]
		if p.protocol == "TCP" {
			got[p] = answer == opened
			continue
		}
		if err := c.heard[p].SetReadDeadline(time.Now().Add(arrives / 4)); err != nil {
			t.Fatal(err)
		}
		_, _, err := c.heard[p].ReadFrom(make([]byte, 8))
		got[p] = err == nil
	}
	return got
}

// Tally counts how the reader's answers compare. split is the kinds of packet
// that arrived at one port and not at the other.
type Tally struct{ Rulesets, Right, Unclear, Wrong, Refused, Split int }

// Compare sends the probes through the rules that are loaded and holds what the
// reader says to what arrives. filtered is whether it says that anything can be
// blocked. A port that only some rules let by is told apart from the rest by
// them, so probes that disagree by port are not of a packet no rule names.
func (c *Cable) Compare(t *testing.T, rules string, said []arrival.Arrival, filtered bool, count *Tally) {
	t.Helper()
	count.Rulesets++
	if len(said) != 4 {
		t.Fatalf("%s: %+v, want TCP and UDP over IPv4 and IPv6", rules, said)
	}
	got := c.arrived(t)
	for range resends {
		// One that arrived did, while one that did not may have been late.
		if !slices.ContainsFunc(said, func(a arrival.Arrival) bool {
			return a.Fate == arrival.Accepted && !got[probe{a.Protocol.String(), a.Family.String(), unnamedPort}]
		}) {
			break
		}
		for p, arrived := range c.arrived(t) {
			got[p] = got[p] || arrived
		}
	}
	for _, a := range said {
		high, low := got[probe{a.Protocol.String(), a.Family.String(), unnamedPort}], got[probe{a.Protocol.String(), a.Family.String(), lowPort}]
		if !high && !filtered {
			t.Errorf("%s over %s does not arrive, and nothing is said to filter: %s", a.Protocol, a.Family, rules)
		}
		switch {
		case high != low:
			count.Split++
		case a.Fate == arrival.Unclear:
			count.Unclear++
		case (a.Fate == arrival.Accepted) == high:
			count.Right++
		default:
			count.Wrong++
			t.Errorf("%s over %s arrives: %t, and the reader says %s: %s", a.Protocol, a.Family, high, a.Fate, rules)
		}
	}
}
