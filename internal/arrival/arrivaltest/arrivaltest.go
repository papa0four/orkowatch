// internal/arrival/arrivaltest/arrivaltest.go

// Package arrivaltest holds a reader of packet filters to the kernel that runs
// them. One process sends packets from another network, one listens here, and
// what arrives is compared with what the reader says. Nothing outside a test
// imports it.
package arrivaltest

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/arrival"
)

const (
	// arrives is how long a packet is given to cross the cable.
	arrives = 40 * time.Millisecond

	// answerWait is how long the sender is given to answer, far past what its
	// packets take, so that one that stops fails the test and does not hold it.
	answerWait = 10 * time.Second

	// How the sender says a probe fared.
	opened = "opened"
	failed = "failed"

	// resends is how often packets said to be let in are sent again before
	// they are taken not to arrive, and rests how long is waited before the
	// first, and longer before each after it. A machine that is busy, or one
	// that is itself run by another, can stop for longer than a packet takes.
	resends = 6
	rests   = 50 * time.Millisecond
)

// probe is one packet sent: its protocol, its family, and its port.
type probe struct {
	protocol, family string
	port             int
}

// probed are the ports packets are sent to: some that no rule set names, and
// the first and last of the ranges they do, with those beside them.
var probed = []int{1, 19, 20, 21, 22, 23, 24, 52, 53, 54, 67, 79, 80, 81, 90, 91, 99, 100, 150, 200, 201, 443, 444, 617, 999, 1000, 1500, 2000, 2001,
	7935, 7936, 8000, 8100, 8101, 8191, 8192, 40007, 65500, 65501, 65535}

var probes = func() []probe {
	var all []probe
	for _, family := range []string{"IPv4", "IPv6"} {
		for _, protocol := range []string{"TCP", "UDP"} {
			for _, port := range probed {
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

// Send sends every probe each time a line is read, a datagram with the line and
// its port in it, and answers how each fared, until there is nothing more to read.
func Send(asked io.Reader, answers io.Writer) error {
	lines := bufio.NewScanner(asked)
	for lines.Scan() {
		fared, round := make([]chan string, len(probes)), lines.Text()
		for i, p := range probes {
			fared[i] = make(chan string, 1)
			go func() { fared[i] <- p.send(round) }()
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
func (p probe) send(round string) string {
	c, err := net.DialTimeout(p.network(), p.address(), arrives)
	if err != nil {
		return failed
	}
	err = c.SetDeadline(time.Now().Add(arrives))
	if err == nil && p.protocol == "UDP" {
		_, err = c.Write(p.datagram(round))
	}
	if errors.Join(err, end(c)) != nil {
		return failed
	}
	return opened
}

// datagram is what a probe carries in one round, by which it is told from one
// of the round before that arrives late, and from one sent to another port.
func (p probe) datagram(round string) []byte { return []byte(round + " " + strconv.Itoa(p.port)) }

// end closes a connection and leaves nothing of it. One closed as usual is kept
// by the system for a minute or more, and a run opens more of them in that time
// than FreeBSD has sockets for.
func end(c net.Conn) error {
	var err error
	if tcp, ok := c.(*net.TCPConn); ok {
		err = tcp.SetLinger(0)
	}
	return errors.Join(err, c.Close())
}

// Cable is the two networks: the peer that sends, and what listens here.
type Cable struct {
	send    io.Writer
	answers chan string
	heard   map[probe]net.PacketConn

	// round is how often probes were sent.
	round int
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

// open takes each connection and holds it until the other end drops it. One
// closed here first could be known to the other end as refused.
func open(l net.Listener) {
	for {
		taken, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			// It ends with an error, as it is dropped and not closed.
			_ = taken.SetReadDeadline(time.Now().Add(answerWait)) //nolint:errcheck // it is done with either way
			_, _ = taken.Read(make([]byte, 1))                    //nolint:errcheck // as above
			_ = end(taken)                                        //nolint:errcheck // as above
		}()
	}
}

// arrived sends every probe, and gives which reached what listens here.
func (c *Cable) arrived(t *testing.T) map[probe]bool {
	t.Helper()
	c.round++
	round := "round " + strconv.Itoa(c.round)
	if _, err := fmt.Fprintln(c.send, round); err != nil {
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
	got := make([]bool, len(probes))
	var waiting sync.WaitGroup
	for i, answer := range fared {
		if probes[i].protocol == "TCP" {
			got[i] = answer == opened
			continue
		}
		waiting.Go(func() {
			from := c.heard[probes[i]]
			err := from.SetReadDeadline(time.Now().Add(arrives / 4))
			want := probes[i].datagram(round)
			for held := make([]byte, 2*len(want)); err == nil && !got[i]; {
				var n int
				n, _, err = from.ReadFrom(held)
				got[i] = err == nil && bytes.Equal(held[:n], want)
			}
		})
	}
	waiting.Wait()
	arrived := make(map[probe]bool)
	for i, p := range probes {
		arrived[p] = got[i]
	}
	return arrived
}

// Tally counts how the reader's answers compare, one a port. Answered is set
// while each rule that sends packets elsewhere sends them to what listens here,
// so that a connection sent there opens.
type Tally struct {
	Rulesets, Right, Unclear, Redirected, Wrong, Refused int

	Answered bool
}

// Arrived is which probes reached what listens here, in their order, as a 1 or
// a 0 each. A recording is of the probes there are, and not of others.
type Arrived string

// Compare sends the probes through the rules that are loaded and holds what the
// reader says to what arrives, which it returns.
func (c *Cable) Compare(t *testing.T, rules string, said []arrival.Arrival, filtered bool, count *Tally) Arrived {
	t.Helper()
	fates := fatesOf(t, rules, said)
	got := c.arrived(t)
	for again := range resends {
		// One that arrived did, while one that did not may have been late.
		if !slices.ContainsFunc(probes, func(p probe) bool { return fates[p] == arrival.Accepted && !got[p] }) {
			break
		}
		time.Sleep(rests << again)
		for p, arrived := range c.arrived(t) {
			got[p] = got[p] || arrived
		}
	}
	var arrived strings.Builder
	for _, p := range probes {
		if got[p] {
			arrived.WriteByte('1')
		} else {
			arrived.WriteByte('0')
		}
	}
	Hold(t, rules, said, filtered, Arrived(arrived.String()), count)
	return Arrived(arrived.String())
}

func fatesOf(t *testing.T, rules string, said []arrival.Arrival) map[probe]arrival.Fate {
	t.Helper()
	if len(said) != 4 {
		t.Fatalf("%s: %+v, want TCP and UDP over IPv4 and IPv6", rules, said)
	}
	fates := make(map[probe]arrival.Fate)
	for _, a := range said {
		for _, port := range probed {
			fates[probe{a.Protocol.String(), a.Family.String(), port}] = fateAt(t, a, port)
		}
	}
	return fates
}

// Hold holds what the reader says of rules to what arrived through them, now or
// when it was recorded. filtered is whether it says that anything can be
// blocked. A datagram redirected does not reach what it was sent to, and a
// connection can open to something else.
func Hold(t *testing.T, rules string, said []arrival.Arrival, filtered bool, arrived Arrived, count *Tally) {
	t.Helper()
	count.Rulesets++
	if len(arrived) != len(probes) {
		t.Fatalf("what arrived is of %d probes, and there are %d: record it again", len(arrived), len(probes))
	}
	fates := fatesOf(t, rules, said)
	var wrong []string
	for i, p := range probes {
		fate, arrives := fates[p], arrived[i] == '1'
		if !arrives && !filtered && fate != arrival.Redirected {
			t.Errorf("%s over %s to %d does not arrive, and nothing is said to filter: %s", p.protocol, p.family, p.port, rules)
		}
		switch {
		case fate == arrival.Unclear:
			count.Unclear++
		case fate == arrival.Redirected && (p.protocol == "UDP" && !arrives || p.protocol == "TCP" && (arrives || !count.Answered)):
			count.Redirected++
		case (fate == arrival.Accepted) == arrives:
			count.Right++
		default:
			count.Wrong++
			wrong = append(wrong, fmt.Sprintf("%s over %s to %d arrives: %t, and the reader says %s", p.protocol, p.family, p.port, arrives, fate))
		}
	}
	if len(wrong) > 0 {
		t.Errorf("%s\n%s", strings.Join(wrong, "\n"), rules)
	}
}

// fateAt is what is said of one port. The ranges are to hold every port once,
// in order.
func fateAt(t *testing.T, a arrival.Arrival, port int) arrival.Fate {
	t.Helper()
	next, fate := 1, arrival.Unclear
	for _, r := range a.Ports {
		if int(r.From) != next || r.To < r.From {
			t.Fatalf("%+v: the ranges leave a port out, or state one twice", a.Ports)
		}
		if port >= int(r.From) && port <= int(r.To) {
			fate = r.Fate
		}
		next = int(r.To) + 1
	}
	if next != 1<<16 {
		t.Fatalf("%+v: the ranges end before the last port", a.Ports)
	}
	return fate
}
