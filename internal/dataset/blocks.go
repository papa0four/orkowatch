// internal/dataset/blocks.go

package dataset

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
)

// What is kept in blocks is a run of frames and the place of the last: a
// lead, the blocks, and an index of them. A frame is its kind, the size of
// what follows as eight bytes, and one gzip member of JSON lines. A block's
// last line says what the block is about, and the index says it again with
// the block's size and SHA-256, so a reader that asks for some keys expands
// only the blocks that can hold them, each held to the index, and the index
// is read from the end.
const (
	frameLead  = 'l'
	frameBlock = 'b'
	frameIndex = 'i'

	// frameHead is the bytes ahead of a frame's member, and blocksEnd those
	// after the index that give its place.
	frameHead = 9
	blocksEnd = 8

	// maxBlocksIndex bounds what an index expands to. That of the 8,710
	// blocks kept of Ubuntu's file lists on 2026-12-17 expanded to
	// 2,310,968 bytes.
	maxBlocksIndex = 64 << 20

	// frameSlack is how much larger than what it expands to a member may
	// be: gzip adds a header, a trailer, and five bytes for each 64 KiB it
	// cannot compress.
	frameSlack = 1 << 10
)

// blockFrame is a frame as the index states it: the size and SHA-256 of
// its member, and for a block what it is about.
type blockFrame struct {
	Size  int64           `json:"size"`
	Sum   string          `json:"sum"`
	About json.RawMessage `json:"about,omitempty"`
}

// blocksIndex is the index: what the dataset states of the whole, and each
// frame ahead of the index in order, the lead first.
type blocksIndex struct {
	Head   json.RawMessage `json:"head"`
	Frames []blockFrame    `json:"frames"`
}

// BlockWriter writes what a dataset keeps in blocks. A dataset adds the
// lines of a block and closes it with what it is about, and ends with what
// it states of the whole, which it may not know until then.
type BlockWriter struct {
	w      io.Writer
	member bytes.Buffer
	gz     *gzip.Writer
	text   textCount
	enc    *json.Encoder
	lines  int
	at     int64
	frames []blockFrame
}

// textCount writes to w and counts the bytes written.
type textCount struct {
	w io.Writer
	n int64
}

func (c *textCount) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return c.w.Write(p)
}

// BeginBlocks opens what a dataset keeps in w with lead, what a reader must
// know before it reads a block.
func BeginBlocks(w io.Writer, lead any) (*BlockWriter, error) {
	b := &BlockWriter{w: w}
	b.gz = gzip.NewWriter(&b.member)
	b.text.w = b.gz
	b.enc = json.NewEncoder(&b.text)
	if err := b.enc.Encode(lead); err != nil {
		return nil, err
	}
	return b, b.frame(frameLead, nil)
}

// Add writes line to the block being written.
func (b *BlockWriter) Add(line any) error {
	b.lines++
	return b.enc.Encode(line)
}

// Expanded is the bytes the lines of the block being written expand to, by
// which a dataset closes a block before it holds more than a read expands.
func (b *BlockWriter) Expanded() int64 { return b.text.n }

// Close ends the block being written, which is about about.
func (b *BlockWriter) Close(about any) error {
	if b.lines == 0 {
		return errors.New("a block is closed with no line")
	}
	raw, err := json.Marshal(about)
	if err != nil {
		return err
	}
	if _, err := b.gz.Write(append(raw, '\n')); err != nil {
		return err
	}
	return b.frame(frameBlock, raw)
}

// End writes the index, with head, and its place. Nothing is kept whole
// until it returns.
func (b *BlockWriter) End(head any) error {
	if b.lines > 0 {
		return errors.New("lines are left in no block")
	}
	raw, err := json.Marshal(head)
	if err != nil {
		return err
	}
	at := b.at
	if err := b.enc.Encode(blocksIndex{Head: raw, Frames: b.frames}); err != nil {
		return err
	}
	if err := b.frame(frameIndex, nil); err != nil {
		return err
	}
	_, err = b.w.Write(binary.BigEndian.AppendUint64(nil, uint64(at))) // #nosec G115 -- a count of bytes written
	return err
}

// frame writes the member being written as a frame of kind, notes it for
// the index where it comes ahead of it, and begins the next member.
func (b *BlockWriter) frame(kind byte, about json.RawMessage) error {
	if err := b.gz.Close(); err != nil {
		return err
	}
	member := b.member.Bytes()
	if kind != frameIndex {
		sum := sha256.Sum256(member)
		b.frames = append(b.frames, blockFrame{Size: int64(len(member)), Sum: hex.EncodeToString(sum[:]), About: about})
	}
	head := binary.BigEndian.AppendUint64([]byte{kind}, uint64(len(member)))
	if _, err := b.w.Write(head); err != nil {
		return err
	}
	if _, err := b.w.Write(member); err != nil {
		return err
	}
	b.at += int64(len(head) + len(member))
	b.member.Reset()
	b.gz.Reset(&b.member)
	b.lines, b.text.n = 0, 0
	return nil
}

// Blocks is what a dataset keeps in blocks, opened to read some of them: A
// is what a block is about.
type Blocks[A any] struct {
	data       io.ReaderAt
	expanded   int64
	lead, head []byte
	frames     []blockFrame
	offsets    []int64
	abouts     []A
}

// BlocksIndexAt is where the index begins in data of size bytes, so a store
// can hold the index to the checksum it holds the whole to. Data that does
// not open as WalkBlocks reads it is refused in the words WalkBlocks refuses
// it, and so is a place that leaves the index more bytes than one may hold,
// so what a store holds of it is bounded.
func BlocksIndexAt(data io.ReaderAt, size int64) (int64, error) {
	if size < frameHead+blocksEnd {
		return 0, errors.New("the data is too short to be kept in blocks")
	}
	ends := make([]byte, 1+blocksEnd)
	if _, err := data.ReadAt(ends[:1], 0); err != nil {
		return 0, err
	}
	if ends[0] != frameLead {
		return 0, errNotBlocks
	}
	if _, err := data.ReadAt(ends[1:], size-blocksEnd); err != nil {
		return 0, err
	}
	return indexPlace(ends[1:], size)
}

// errNotBlocks refuses data that does not begin with a lead.
var errNotBlocks = errors.New("the data does not open as data kept in blocks")

// indexPlace is the place last, the final bytes of data of size bytes,
// gives the index.
func indexPlace(last []byte, size int64) (int64, error) {
	if len(last) < blocksEnd || size < frameHead+blocksEnd {
		return 0, errors.New("the data is too short to be kept in blocks")
	}
	at := int64(binary.BigEndian.Uint64(last[len(last)-blocksEnd:])) // #nosec G115 -- judged on the next line
	if at < 0 || at > size-frameHead-blocksEnd {
		return 0, errors.New("the index of the blocks is said to lie outside the data")
	}
	if size-at > frameHead+maxBlocksIndex+frameSlack+blocksEnd {
		return 0, errors.New("the index of the blocks is said to be larger than one may be")
	}
	return at, nil
}

// OpenBlocks opens data whose index, with its place after it, is tail, the
// bytes from at to the end. A block may expand to expanded bytes. The index
// is refused unless its frames, each of a size a member can have, cover the
// bytes ahead of it and no more, so nothing lies in data that it does not
// name, and the lead is read and held to it.
func OpenBlocks[A any](data io.ReaderAt, at int64, tail []byte, expanded int64) (*Blocks[A], error) {
	if len(tail) < frameHead+blocksEnd || tail[0] != frameIndex {
		return nil, errors.New("the data does not end with an index of blocks")
	}
	member := tail[frameHead : len(tail)-blocksEnd]
	if size := binary.BigEndian.Uint64(tail[1:frameHead]); size != uint64(len(member)) {
		return nil, errors.New("the index of the blocks is not of the size it states")
	}
	if stated, err := indexPlace(tail, at+int64(len(tail))); err != nil || stated != at {
		return nil, errors.New("the index of the blocks is not where the data says it is")
	}
	lines, err := expandMember(member, maxBlocksIndex)
	if err != nil {
		return nil, fmt.Errorf("the index of the blocks: %w", err)
	}
	var index blocksIndex
	if len(lines) != 1 || DecodeLine(lines[0], &index) != nil || len(index.Frames) == 0 || len(index.Frames[0].About) > 0 {
		return nil, errors.New("the index of the blocks is not one")
	}

	b := &Blocks[A]{data: data, expanded: expanded, head: index.Head, frames: index.Frames[1:]}
	next := int64(0)
	for i, f := range index.Frames {
		if f.Size <= 0 || f.Size > expanded+frameSlack || f.Size > at-next-frameHead {
			return nil, fmt.Errorf("the index of the blocks states a size no block %d has", i)
		}
		if i > 0 {
			var about A
			if err := DecodeLine(f.About, &about); err != nil {
				return nil, fmt.Errorf("the index of the blocks does not say what block %d is about: %w", i, err)
			}
			b.offsets, b.abouts = append(b.offsets, next+frameHead), append(b.abouts, about)
		}
		next += frameHead + f.Size
	}
	if next != at {
		return nil, errors.New("the index of the blocks does not cover the data ahead of it")
	}
	lead, err := b.member(frameHead, index.Frames[0])
	switch {
	case err != nil:
		return nil, fmt.Errorf("the lead of the blocks: %w", err)
	case len(lead) != 1:
		return nil, errors.New("the lead of the blocks is not one line")
	}
	b.lead = lead[0]
	return b, nil
}

// Lead reads into v what the dataset wrote ahead of the blocks.
func (b *Blocks[A]) Lead(v any) error { return DecodeLine(b.lead, v) }

// Head reads into v what the dataset stated of the whole.
func (b *Blocks[A]) Head(v any) error { return DecodeLine(b.head, v) }

// member reads the member at offset that f states and gives its lines. It
// is held to its SHA-256 before it is expanded.
func (b *Blocks[A]) member(offset int64, f blockFrame) ([][]byte, error) {
	member := make([]byte, f.Size)
	if _, err := b.data.ReadAt(member, offset); err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(member); hex.EncodeToString(sum[:]) != f.Sum {
		return nil, errors.New("it does not match the checksum the index states")
	}
	return expandMember(member, b.expanded)
}

// ReadBlocks gives work, on one of several goroutines, the lines of each
// block of b that need says is needed, with what the block is about, and
// gives what work returns to each in the blocks' order, as InOrder does. A
// block that is not what the index states is refused, and no other block is
// read. A block refused, by the index, by work, or by each, is named by its
// place among the blocks, as WalkBlocks names it.
func ReadBlocks[A, T any](b *Blocks[A], need func(A) bool, work func(about A, lines [][]byte) (T, error), each func(T) error) error {
	needed := func(yield func(int, error) bool) {
		for i, about := range b.abouts {
			if need(about) && !yield(i, nil) {
				return
			}
		}
	}
	return InOrder(needed, func(i int) (placed[T], error) {
		value, err := readBlock(b, i, work)
		if err != nil {
			return placed[T]{}, fmt.Errorf("block %d: %w", i+1, err)
		}
		return placed[T]{i, value}, nil
	}, func(p placed[T]) error {
		if err := each(p.value); err != nil {
			return fmt.Errorf("block %d: %w", p.at+1, err)
		}
		return nil
	})
}

// placed is what work made of the block at a place among the blocks.
type placed[T any] struct {
	at    int
	value T
}

// readBlock is what work makes of the lines of block i of b, held to what
// the index states of it.
func readBlock[A, T any](b *Blocks[A], i int, work func(about A, lines [][]byte) (T, error)) (T, error) {
	var none T
	member, err := b.member(b.offsets[i], b.frames[i])
	if err != nil {
		return none, err
	}
	lines, about, err := blockLines(member)
	switch {
	case err != nil:
		return none, err
	case !bytes.Equal(about, b.frames[i].About):
		return none, errors.New("it is not about what the index states")
	}
	return work(b.abouts[i], lines)
}

// walked is a block as WalkBlocks read it: the frame an index must state
// for it, and what work made of it.
type walked[T any] struct {
	frame blockFrame
	value T
}

// WalkBlocks reads data, kept in blocks, whole and in order, for a dataset
// that judges every line, and holds no block's lines once each has taken
// what work made of them: it gives lead what was written ahead of the
// blocks, then work and each every block as ReadBlocks gives the needed
// ones, and returns what the dataset stated of the whole. A block may
// expand to expanded bytes. The index is held to the frames read, so data
// that passes is data ReadBlocks reads, and data after the index's place is
// refused.
func WalkBlocks[A, T any](data io.Reader, expanded int64, lead func(raw []byte) error, work func(about A, lines [][]byte) (T, error), each func(T) error) ([]byte, error) {
	in := &frameReader{in: bufio.NewReader(data), expanded: expanded}
	if kind, err := in.in.Peek(1); err != nil || kind[0] != frameLead {
		return nil, errNotBlocks
	}
	_, member, err := in.next()
	if err != nil {
		return nil, fmt.Errorf("the lead of the blocks: %w", err)
	}
	read := []blockFrame{frameOf(member, nil)}
	first, err := expandMember(member, expanded)
	switch {
	case err != nil:
		return nil, fmt.Errorf("the lead of the blocks: %w", err)
	case len(first) != 1:
		return nil, errors.New("the lead of the blocks is not one line")
	}
	if err := lead(first[0]); err != nil {
		return nil, err
	}

	err = InOrder(in.blocks(), func(member []byte) (walked[T], error) {
		all, err := expandMember(member, expanded)
		if err != nil {
			return walked[T]{}, err
		}
		lines, raw, err := blockLines(all)
		if err != nil {
			return walked[T]{}, err
		}
		var about A
		if err := DecodeLine(raw, &about); err != nil {
			return walked[T]{}, fmt.Errorf("a block does not say what it is about: %w", err)
		}
		value, err := work(about, lines)
		return walked[T]{frameOf(member, bytes.Clone(raw)), value}, err
	}, func(w walked[T]) error {
		if err := each(w.value); err != nil {
			return err
		}
		read = append(read, w.frame)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("block %d: %w", len(read), err)
	}
	return in.end(read)
}

// blockLines is the lines of a block, as its member expanded to them, and
// the last of them, which says what the block is about. A block of that
// line alone is refused: a writer closes none, and a dataset is given no
// block with nothing in it.
func blockLines(expanded [][]byte) (lines [][]byte, about []byte, err error) {
	if len(expanded) < 2 {
		return nil, nil, errors.New("it holds no line ahead of what it is about")
	}
	return expanded[:len(expanded)-1], expanded[len(expanded)-1], nil
}

// frameOf is the frame an index states for member, a block about about.
func frameOf(member, about []byte) blockFrame {
	sum := sha256.Sum256(member)
	return blockFrame{Size: int64(len(member)), Sum: hex.EncodeToString(sum[:]), About: about}
}

// frameReader reads frames in order from a stream: at is where the next
// begins, and index the member of the index once blocks has met it.
type frameReader struct {
	in       *bufio.Reader
	expanded int64
	at       int64
	index    []byte
}

// next reads the next frame: its kind and its member, within what a member
// of its kind may hold.
func (r *frameReader) next() (byte, []byte, error) {
	head := make([]byte, frameHead)
	if _, err := io.ReadFull(r.in, head); err != nil {
		return 0, nil, err
	}
	most := r.expanded
	if head[0] == frameIndex {
		most = maxBlocksIndex
	}
	size := binary.BigEndian.Uint64(head[1:])
	if size == 0 || size > uint64(most+frameSlack) { // #nosec G115 -- most is a bound owatch sets
		return 0, nil, fmt.Errorf("a frame states a size of %d bytes, which none has", size)
	}
	member := make([]byte, size)
	if _, err := io.ReadFull(r.in, member); err != nil {
		return 0, nil, err
	}
	r.at += frameHead + int64(len(member))
	return head[0], member, nil
}

// blocks is the member of each block up to the index, which it keeps.
func (r *frameReader) blocks() iter.Seq2[[]byte, error] {
	return func(yield func([]byte, error) bool) {
		for {
			at := r.at
			kind, member, err := r.next()
			switch {
			case err != nil:
				yield(nil, fmt.Errorf("the blocks end before their index: %w", err))
				return
			case kind == frameIndex:
				r.index, r.at = member, at
				return
			case kind != frameBlock:
				yield(nil, errors.New("a frame is neither a block nor the index"))
				return
			case !yield(member, nil):
				return
			}
		}
	}
}

// end holds the index to read, the frames read ahead of it, and to its
// place, with nothing after, and gives what it states of the whole.
func (r *frameReader) end(read []blockFrame) ([]byte, error) {
	lines, err := expandMember(r.index, maxBlocksIndex)
	if err != nil {
		return nil, fmt.Errorf("the index of the blocks: %w", err)
	}
	var index blocksIndex
	if len(lines) != 1 || DecodeLine(lines[0], &index) != nil || len(index.Frames) != len(read) {
		return nil, errors.New("the index of the blocks is not that of the blocks read")
	}
	for i, f := range index.Frames {
		if f.Size != read[i].Size || f.Sum != read[i].Sum || !bytes.Equal(f.About, read[i].About) {
			return nil, fmt.Errorf("the index of the blocks states another block %d than the one read", i)
		}
	}
	last := make([]byte, blocksEnd)
	if _, err := io.ReadFull(r.in, last); err != nil || int64(binary.BigEndian.Uint64(last)) != r.at { // #nosec G115 -- compared with a count of bytes read
		return nil, errors.New("the index of the blocks is not where the data says it is")
	}
	if _, err := r.in.ReadByte(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data follows the blocks")
	}
	return index.Head, nil
}

// expandMember is the lines of member, one gzip member that may expand to
// limit bytes and holds a line at least: it is refused when damaged or cut
// short, when it expands past the limit, when more follows it, and when
// what it holds does not end with the end of a line.
func expandMember(member []byte, limit int64) ([][]byte, error) {
	from := bytes.NewReader(member)
	gz, err := gzip.NewReader(from)
	if err != nil {
		return nil, err
	}
	gz.Multistream(false)
	expanded := Limited(gz, limit)
	text, err := io.ReadAll(expanded)
	switch {
	case expanded.Past():
		return nil, fmt.Errorf("it expands past %d bytes", limit)
	case err != nil:
		return nil, err
	case from.Len() > 0:
		return nil, errors.New("data follows its member")
	case len(text) == 0 || text[len(text)-1] != '\n':
		return nil, errors.New("it does not end with the end of a line")
	}
	return bytes.Split(text[:len(text)-1], []byte("\n")), nil
}
