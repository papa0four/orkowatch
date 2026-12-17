// internal/dataset/blocks_test.go

package dataset

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
)

// testLead, testAbout, testLine, and testHead are what a dataset of keys in
// order would keep in blocks.
type (
	testLead  struct{ Format int }
	testAbout struct{ First, Last string }
	testLine  struct{ Key string }
	testHead  struct{ Lines int }
)

// testExpanded is what a block of these tests may expand to.
const testExpanded = 1 << 10

// blocksOf is groups kept in blocks, a block each, with a lead of format 2
// and a head that counts the lines.
func blocksOf(t *testing.T, groups ...[]string) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := BeginBlocks(&out, testLead{Format: 2})
	if err != nil {
		t.Fatal(err)
	}
	lines := 0
	for _, keys := range groups {
		for _, key := range keys {
			if err := w.Add(testLine{key}); err != nil {
				t.Fatal(err)
			}
			lines++
		}
		if err := w.Close(testAbout{keys[0], keys[len(keys)-1]}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.End(testHead{lines}); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// reads counts what is read of data, by where the read began.
type reads struct {
	data *bytes.Reader
	mu   sync.Mutex
	at   []int64
}

func (r *reads) ReadAt(p []byte, off int64) (int, error) {
	r.mu.Lock()
	r.at = append(r.at, off)
	r.mu.Unlock()
	return r.data.ReadAt(p, off)
}

// opened opens kept as a store would: the index from the bytes at the end.
func opened(kept []byte) (*Blocks[testAbout], *reads, error) {
	at, err := BlocksIndexAt(bytes.NewReader(kept), int64(len(kept)))
	if err != nil {
		return nil, nil, err
	}
	data := &reads{data: bytes.NewReader(kept)}
	b, err := OpenBlocks[testAbout](data, at, kept[at:], testExpanded)
	return b, data, err
}

// keysOf is the keys of a block's lines, each read as strictly as a dataset
// reads one, refusing a block whose lines are not those it is about.
func keysOf(about testAbout, lines [][]byte) ([]string, error) {
	var keys []string
	for _, raw := range lines {
		var l testLine
		if err := DecodeLine(raw, &l); err != nil {
			return nil, err
		}
		keys = append(keys, l.Key)
	}
	if keys[0] != about.First || keys[len(keys)-1] != about.Last {
		return nil, fmt.Errorf("lines %q are not those of a block about %v", keys, about)
	}
	return keys, nil
}

// walk reads kept whole and gives the format its lead states, its keys, and
// the lines its head counts.
func walk(kept []byte) (format int, keys []string, lines int, err error) {
	head, err := WalkBlocks(bytes.NewReader(kept), testExpanded, func(raw []byte) error {
		var lead testLead
		err := DecodeLine(raw, &lead)
		format = lead.Format
		return err
	}, keysOf, func(of []string) error {
		keys = append(keys, of...)
		return nil
	})
	if err != nil {
		return 0, nil, 0, err
	}
	var h testHead
	err = DecodeLine(head, &h)
	return format, keys, h.Lines, err
}

// frames is kept as its frames: the member of each, lead, blocks, and
// index, in order.
func frames(t *testing.T, kept []byte) [][]byte {
	t.Helper()
	var members [][]byte
	for at := 0; at < len(kept)-blocksEnd; {
		size := int(binary.BigEndian.Uint64(kept[at+1 : at+frameHead]))
		members = append(members, kept[at+frameHead:at+frameHead+size])
		at += frameHead + size
	}
	return members
}

// framed is members written as frames, the last the index, and its place.
func framed(members ...[]byte) []byte {
	var out []byte
	for i, member := range members {
		kind := byte(frameBlock)
		switch i {
		case 0:
			kind = frameLead
		case len(members) - 1:
			kind = frameIndex
		}
		out = append(binary.BigEndian.AppendUint64(append(out, kind), uint64(len(member))), member...)
	}
	return binary.BigEndian.AppendUint64(out, uint64(len(out)-frameHead-len(members[len(members)-1])))
}

// indexOf is the member of an index of members, the lead then the blocks,
// each about what its last line says where it has one, after change has had
// its say.
func indexOf(t *testing.T, change func(*blocksIndex), members ...[]byte) []byte {
	t.Helper()
	index := blocksIndex{Head: json.RawMessage(`{"Lines":4}`)}
	for i, m := range members {
		f := frameOf(m, nil)
		if i > 0 {
			if lines, err := expandMember(m, testExpanded); err == nil {
				f.About = lines[len(lines)-1]
			}
		}
		index.Frames = append(index.Frames, f)
	}
	if change != nil {
		change(&index)
	}
	raw, err := json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	return gzipOf(t, string(raw)+"\n")
}

var threeBlocks = [][]string{{"a", "b"}, {"c <&> é", "d"}, {"e", "f"}}

// What is kept in blocks is read back: the lead, the head, and the lines of
// the blocks asked for and of no other, whose bytes are not read, in the
// blocks' order; and a walk of the whole gives every line.
func TestBlocksAreReadInPart(t *testing.T) {
	kept := blocksOf(t, threeBlocks...)
	b, data, err := opened(kept)
	if err != nil {
		t.Fatal(err)
	}
	var lead testLead
	var head testHead
	if err := errors.Join(b.Lead(&lead), b.Head(&head)); err != nil || lead.Format != 2 || head.Lines != 6 {
		t.Fatalf("lead %+v, head %+v, %v", lead, head, err)
	}
	members := frames(t, kept)
	second := int64(frameHead + len(members[0]) + frameHead + len(members[1]) + frameHead)
	for name, c := range map[string]struct {
		need func(testAbout) bool
		keys []string
		at   []int64
	}{
		"one block":  {func(a testAbout) bool { return a.First <= "d" && "d" <= a.Last }, []string{"c <&> é", "d"}, []int64{second}},
		"no block":   {func(testAbout) bool { return false }, nil, nil},
		"all blocks": {func(testAbout) bool { return true }, []string{"a", "b", "c <&> é", "d", "e", "f"}, nil},
	} {
		data.at = nil
		var keys []string
		err := ReadBlocks(b, c.need, keysOf, func(of []string) error {
			keys = append(keys, of...)
			return nil
		})
		if err != nil || !slices.Equal(keys, c.keys) {
			t.Errorf("%s: keys %q, %v, want %q", name, keys, err, c.keys)
		}
		if name != "all blocks" && !slices.Equal(data.at, c.at) {
			t.Errorf("%s: read at %v, want %v", name, data.at, c.at)
		}
	}

	format, keys, lines, err := walk(kept)
	if err != nil || format != 2 || lines != 6 || !slices.Equal(keys, []string{"a", "b", "c <&> é", "d", "e", "f"}) {
		t.Errorf("walked format %d, keys %q, %d lines, %v", format, keys, lines, err)
	}
}

// A block whose lines work refuses, and one whose value each refuses, is
// named by its place among the blocks, alike by a walk and by a read of
// some, and the error of each is given as it was.
func TestARefusedBlockIsNamed(t *testing.T) {
	kept := blocksOf(t, threeBlocks...)
	b, _, err := opened(kept)
	if err != nil {
		t.Fatal(err)
	}
	stop := errors.New("no further")
	work := func(about testAbout, lines [][]byte) ([]string, error) {
		if about.First == "c <&> é" {
			return nil, errors.New("not these lines")
		}
		return keysOf(about, lines)
	}
	each := func(keys []string) error {
		if keys[0] == "e" {
			return stop
		}
		return nil
	}
	pass := func([]string) error { return nil }
	for name, tt := range map[string]struct {
		work func(testAbout, [][]byte) ([]string, error)
		each func([]string) error
		want string
	}{
		"the lines of the second": {work, pass, "block 2: not these lines"},
		"the value of the third":  {keysOf, each, "block 3: no further"},
	} {
		_, walked := WalkBlocks(bytes.NewReader(kept), testExpanded, func([]byte) error { return nil }, tt.work, tt.each)
		read := ReadBlocks(b, func(testAbout) bool { return true }, tt.work, tt.each)
		if walked == nil || walked.Error() != tt.want || read == nil || read.Error() != tt.want {
			t.Errorf("%s: a walk gave %v and a read %v, want %q of both", name, walked, read, tt.want)
		}
	}
	if err := ReadBlocks(b, func(testAbout) bool { return true }, keysOf, each); !errors.Is(err, stop) {
		t.Errorf("the error of each is given as %v", err)
	}
}

// A writer refuses a block with no line and lines left in no block.
func TestBlockWriterRefuses(t *testing.T) {
	w, err := BeginBlocks(&bytes.Buffer{}, testLead{})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(testAbout{}); err == nil || !strings.Contains(err.Error(), "no line") {
		t.Errorf("a block with no line: %v", err)
	}
	if err := errors.Join(w.Add(testLine{"a"}), w.End(testHead{})); err == nil || !strings.Contains(err.Error(), "in no block") {
		t.Errorf("lines left in no block: %v", err)
	}
}

// Data whose index is not one, does not cover the bytes ahead of it and no
// more, or states frames no member is, is refused when opened and when
// walked, and so is a lead that is not what the index states.
func TestBlocksIndexIsHeldToTheData(t *testing.T) {
	lead, one, two := gzipOf(t, `{"Format":2}`+"\n"), gzipOf(t, `{"Key":"a"}`+"\n"+`{"First":"a","Last":"a"}`+"\n"), gzipOf(t, `{"Key":"b"}`+"\n"+`{"First":"b","Last":"b"}`+"\n")
	whole := func(change func(*blocksIndex)) []byte {
		return framed(lead, one, two, indexOf(t, change, lead, one, two))
	}
	if _, keys, _, err := walk(whole(nil)); err != nil || !slices.Equal(keys, []string{"a", "b"}) {
		t.Fatalf("the data as it is kept: %q, %v", keys, err)
	}
	for name, c := range map[string]struct {
		kept          []byte
		opened, walks string
	}{
		"a frame too few":         {whole(func(x *blocksIndex) { x.Frames = x.Frames[:2] }), "does not cover the data ahead of it", "not that of the blocks read"},
		"a frame too many":        {whole(func(x *blocksIndex) { x.Frames = append(x.Frames, x.Frames[2]) }), "states a size no block 3 has", "not that of the blocks read"},
		"a size too small":        {whole(func(x *blocksIndex) { x.Frames[1].Size-- }), "does not cover the data ahead of it", "states another block 1"},
		"no size":                 {whole(func(x *blocksIndex) { x.Frames[1].Size = 0 }), "states a size no block 1 has", "states another block 1"},
		"a size past the bound":   {whole(func(x *blocksIndex) { x.Frames[1].Size = testExpanded + frameSlack + 1 }), "states a size no block 1 has", "states another block 1"},
		"a size past the data":    {whole(func(x *blocksIndex) { x.Frames[2].Size += 100 }), "states a size no block 2 has", "states another block 2"},
		"no frame":                {whole(func(x *blocksIndex) { x.Frames = nil }), "is not one", "not that of the blocks read"},
		"a lead about something":  {whole(func(x *blocksIndex) { x.Frames[0].About = x.Frames[1].About }), "is not one", "states another block 0"},
		"a block about nothing":   {whole(func(x *blocksIndex) { x.Frames[1].About = nil }), "does not say what block 1 is about", "states another block 1"},
		"a block about a member":  {whole(func(x *blocksIndex) { x.Frames[1].About = json.RawMessage(`{"First":"a","Last":"a","More":1}`) }), `does not say what block 1 is about: json: unknown field "More"`, "states another block 1"},
		"another lead":            {whole(func(x *blocksIndex) { x.Frames[0].Sum = x.Frames[1].Sum }), "the lead of the blocks: it does not match the checksum the index states", "states another block 0"},
		"another block":           {whole(func(x *blocksIndex) { x.Frames[2].Sum = x.Frames[1].Sum }), "", "states another block 2"},
		"an index of two lines":   {framed(lead, one, gzipOf(t, "{}\n{}\n")), "is not one", "not that of the blocks read"},
		"an index of a member":    {framed(lead, one, gzipOf(t, `{"head":{},"frames":[],"more":1}`+"\n")), "is not one", "not that of the blocks read"},
		"an index that is no gz":  {framed(lead, one, []byte("no member")), "the index of the blocks: ", "the index of the blocks: "},
		"an index at another":     {append(whole(nil)[:len(whole(nil))-1], 0), "does not end with an index of blocks", "not where the data says it is"},
		"no index":                {framed(lead, one, two)[:len(framed(lead, one, two))-blocksEnd-frameHead-len(two)], "", "the blocks end before their index"},
		"data after the blocks":   {append(whole(nil), 0), "", "data follows the blocks"},
		"cut short":               {whole(nil)[:len(whole(nil))-3], "", "not where the data says it is"},
		"a frame of another kind": {bytes.Replace(whole(nil), append([]byte{frameBlock}, 0, 0, 0, 0, 0, 0, 0, byte(len(two))), append([]byte{'x'}, 0, 0, 0, 0, 0, 0, 0, byte(len(two))), 1), "", "neither a block nor the index"},
		"no lead":                 {framed(one, two, indexOf(t, nil, one, two))[frameHead+len(one):], "", "does not open as data kept in blocks"},
		"a lead of two lines":     {framed(gzipOf(t, "{}\n{}\n"), one, indexOf(t, nil, gzipOf(t, "{}\n{}\n"), one)), "the lead of the blocks is not one line", "the lead of the blocks is not one line"},
		"a frame of no size":      {append([]byte{frameLead, 0, 0, 0, 0, 0, 0, 0, 0}, whole(nil)...), "", "a frame states a size of 0 bytes"},
		"a frame past its bound":  {append([]byte{frameLead, 0, 0, 0, 0, 0, 0, 0xff, 0xff}, whole(nil)...), "", "a frame states a size of 65535 bytes"},
	} {
		if _, _, _, err := walk(c.kept); err == nil || !strings.Contains(err.Error(), c.walks) || strings.Contains(err.Error(), "\n") {
			t.Errorf("%s: walked with %v, want %q", name, err, c.walks)
		}
		if c.opened == "" {
			continue
		}
		if _, _, err := opened(c.kept); err == nil || !strings.Contains(err.Error(), c.opened) {
			t.Errorf("%s: opened with %v, want %q", name, err, c.opened)
		}
	}
}

// A block that is not what the index states, that expands past its bound,
// that is no member or is followed by more, or whose lines its dataset
// refuses is refused by a read that needs it and by a walk, and a read that
// does not need it reads the others.
func TestBlocksAreHeldToTheIndex(t *testing.T) {
	lead, one, two := gzipOf(t, `{"Format":2}`+"\n"), gzipOf(t, `{"Key":"a"}`+"\n"+`{"First":"a","Last":"a"}`+"\n"), gzipOf(t, `{"Key":"b"}`+"\n"+`{"First":"b","Last":"b"}`+"\n")
	second := func(text string) []byte {
		bad := gzipOf(t, text)
		return framed(lead, one, bad, two, indexOf(t, func(x *blocksIndex) {
			x.Frames[2].About = json.RawMessage(`{"First":"x","Last":"x"}`)
		}, lead, one, bad, two))
	}
	changed := second(`{"Key":"x"}` + "\n" + `{"First":"x","Last":"x"}` + "\n")
	changed[frameHead+len(lead)+frameHead+len(one)+frameHead+12] ^= 1
	for name, c := range map[string]struct {
		kept        []byte
		read, walks string
	}{
		"a block changed":         {changed, "block 2: it does not match the checksum the index states", "block 2: "},
		"about something else":    {second(`{"Key":"x"}` + "\n" + `{"Key":"y"}` + "\n" + `{"First":"x","Last":"y"}` + "\n"), "block 2: it is not about what the index states", "states another block 2"},
		"past its bound":          {second(strings.Repeat(`{"Key":"x"}`+"\n", testExpanded/12+1) + `{"First":"x","Last":"x"}` + "\n"), "block 2: it expands past 1024 bytes", "block 2: it expands past 1024 bytes"},
		"no end of a line":        {second(`{"Key":"x"}` + "\n" + `{"First":"x","Last":"x"}`), "block 2: it does not end with the end of a line", "block 2: it does not end with the end of a line"},
		"no line of its own":      {second(`{"First":"x","Last":"x"}` + "\n"), "block 2: it holds no line ahead of what it is about", "block 2: it holds no line ahead of what it is about"},
		"nothing":                 {second(""), "block 2: it does not end with the end of a line", "block 2: it does not end with the end of a line"},
		"lines its dataset turns": {second(`{"Key":"w"}` + "\n" + `{"First":"x","Last":"x"}` + "\n"), "are not those of a block about {x x}", "block 2: lines"},
		"a line that is no line":  {second(`{"Key":"x","More":1}` + "\n" + `{"First":"x","Last":"x"}` + "\n"), `json: unknown field "More"`, `block 2: json: unknown field "More"`},
	} {
		b, _, err := opened(c.kept)
		if err != nil {
			t.Errorf("%s: opened with %v", name, err)
			continue
		}
		for range 20 {
			if err := ReadBlocks(b, func(testAbout) bool { return true }, keysOf, func([]string) error { return nil }); err == nil || !strings.Contains(err.Error(), c.read) {
				t.Errorf("%s: read with %v, want %q", name, err, c.read)
			}
		}
		var keys []string
		err = ReadBlocks(b, func(a testAbout) bool { return a.First != "x" }, keysOf, func(of []string) error {
			keys = append(keys, of...)
			return nil
		})
		if err != nil || !slices.Equal(keys, []string{"a", "b"}) {
			t.Errorf("%s: the other blocks read as %q, %v", name, keys, err)
		}
		if _, _, _, err := walk(c.kept); err == nil || !strings.Contains(err.Error(), c.walks) || strings.Contains(err.Error(), "\n") {
			t.Errorf("%s: walked with %v, want %q", name, err, c.walks)
		}
	}

	follows := append(slices.Clone(one), 0)
	kept := framed(lead, follows, indexOf(t, func(x *blocksIndex) { x.Frames[1].About = json.RawMessage(`{"First":"a","Last":"a"}`) }, lead, lead))
	if _, _, _, err := walk(kept); err == nil || !strings.Contains(err.Error(), "block 1: data follows its member") {
		t.Errorf("a member with more after it: walked with %v", err)
	}
}

// The place of the index is read from the data's last bytes and refused
// where the data is too short to hold blocks or the place lies outside it.
func TestBlocksIndexAt(t *testing.T) {
	kept := blocksOf(t, threeBlocks...)
	if at, err := BlocksIndexAt(bytes.NewReader(kept), int64(len(kept))); err != nil || kept[at] != frameIndex {
		t.Errorf("the index of data kept in blocks is at %d, %v", at, err)
	}
	end := func(at uint64) []byte { return binary.BigEndian.AppendUint64(nil, at) }
	for name, c := range map[string]struct {
		last []byte
		size int64
		want string
	}{
		"too few last bytes":    {end(0)[1:], 100, "too short"},
		"too short for a frame": {end(0), frameHead + blocksEnd - 1, "too short"},
		"past the data":         {end(100 - frameHead - blocksEnd + 1), 100, "lie outside the data"},
		"before the data":       {end(1 << 63), 100, "lie outside the data"},
		"too large an index":    {end(0), maxBlocksIndex + frameSlack + frameHead + blocksEnd + 1, "larger than one may be"},
	} {
		if _, err := indexPlace(c.last, c.size); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// Data that is not kept in blocks is refused as a walk of it refuses
	// it, whatever its last bytes say: a gzip stream, as a dataset kept in
	// one member is, ends with a checksum and a size.
	other := gzipOf(t, strings.Repeat("a line of a dataset kept in one member\n", 8))
	_, walked := WalkBlocks(bytes.NewReader(other), testExpanded, func([]byte) error { return nil }, keysOf, func([]string) error { return nil })
	if _, err := BlocksIndexAt(bytes.NewReader(other), int64(len(other))); err == nil || walked == nil || err.Error() != walked.Error() {
		t.Errorf("data kept in one member: its index is at %v, and a walk of it gives %v, want one refusal", err, walked)
	}
	at, err := BlocksIndexAt(bytes.NewReader(kept), int64(len(kept)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenBlocks[testAbout](bytes.NewReader(kept), at-1, kept[at:], testExpanded); err == nil || !strings.Contains(err.Error(), "not where the data says it is") {
		t.Errorf("an index opened as lying elsewhere than it says: %v", err)
	}

	// A block larger than any that expands within the bound is refused
	// before it is read.
	var noise []byte
	for sum := sha256.Sum256(nil); len(noise) < 4*testExpanded; sum = sha256.Sum256(sum[:]) {
		noise = append(noise, sum[:]...)
	}
	lead, large := gzipOf(t, "{}\n"), gzipOf(t, hex.EncodeToString(noise)+"\n"+`{"First":"a","Last":"a"}`+"\n")
	if len(large) <= testExpanded+frameSlack {
		t.Fatalf("the block is %d bytes, too few to be past the bound", len(large))
	}
	if _, _, err := opened(framed(lead, large, indexOf(t, func(x *blocksIndex) { x.Frames[1].About = json.RawMessage(`{}`) }, lead, large))); err == nil || !strings.Contains(err.Error(), "states a size no block 1 has") {
		t.Errorf("a block past what one may hold: %v", err)
	}
	if at, err := indexPlace(end(100-frameHead-blocksEnd), 100); err != nil || at != 100-frameHead-blocksEnd {
		t.Errorf("the last place an index can begin: %d, %v", at, err)
	}
}

// A walk holds no block's lines once each has taken what work made of
// them: of 96 blocks that each expand to a mebibyte, far fewer than all are
// held when the last is given.
func TestWalkHoldsNoBlockItHasGiven(t *testing.T) {
	const blocks, expanded = 96, 1 << 20
	var kept bytes.Buffer
	w, err := BeginBlocks(&kept, testLead{Format: 2})
	if err != nil {
		t.Fatal(err)
	}
	for range blocks {
		if err := w.Add(testLine{strings.Repeat("a", expanded-64)}); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(testAbout{"a", "a"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.End(testHead{blocks}); err != nil {
		t.Fatal(err)
	}

	var before, at runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	given := 0
	_, err = WalkBlocks(bytes.NewReader(kept.Bytes()), expanded, func([]byte) error { return nil },
		func(testAbout, [][]byte) (int, error) { return 1, nil },
		func(n int) error {
			if given += n; given == blocks {
				runtime.GC()
				runtime.ReadMemStats(&at)
			}
			return nil
		})
	if err != nil || given != blocks {
		t.Fatalf("walked %d blocks, %v", given, err)
	}
	if held := int64(at.HeapAlloc) - int64(before.HeapAlloc); held > blocks*expanded/3 {
		t.Errorf("%d bytes are held when the last of %d blocks of %d bytes is given", held, blocks, expanded)
	}
}

// A writer says what the lines of the block being written expand to, as
// they are kept and not as they were given, and of that block alone.
func TestBlockWriterSaysWhatABlockExpandsTo(t *testing.T) {
	var kept bytes.Buffer
	w, err := BeginBlocks(&kept, testLead{Format: 2})
	if err != nil || w.Expanded() != 0 {
		t.Fatalf("a block with no line expands to %d bytes, %v", w.Expanded(), err)
	}
	if err := w.Add(testLine{"&"}); err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(testLine{"&"})
	if err != nil {
		t.Fatal(err)
	}
	if want := int64(len(line) + 1); w.Expanded() != want || !strings.Contains(string(line), `\u0026`) {
		t.Errorf("a block of the line %s expands to %d bytes, want %d", line, w.Expanded(), want)
	}
	if err := w.Close(testAbout{"&", "&"}); err != nil || w.Expanded() != 0 {
		t.Errorf("the block after one closed expands to %d bytes, %v", w.Expanded(), err)
	}
}
