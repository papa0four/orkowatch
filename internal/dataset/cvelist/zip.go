// internal/dataset/cvelist/zip.go

package cvelist

import (
	"archive/zip"
	"bufio"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"path"
	"strings"

	"github.com/papa0four/orkowatch/internal/dataset"
)

const (
	// maxRecord is the most one record may expand to, and maxListExpanded
	// the most the records of one file may expand to together. In late
	// 2026 the largest record of a day's changes held 310 KB, and the
	// 445,440 records of the whole list 3.75 GB.
	maxRecord       = 16 << 20
	maxListExpanded = 16 << 30

	// recordPrefix and recordSuffix are how a file of a record is named,
	// by its CVE. Any other file of a zip, as the list's own account of
	// what changed, is passed over.
	recordPrefix = "CVE-"
	recordSuffix = ".json"

	// wholeEntry is the one file of the zip of the whole list: a zip of
	// its records.
	wholeEntry = "cves.zip"

	// The signatures a zip opens a file's own header and its directory
	// with, and the size of a file's header before its name.
	localSignature   = 0x04034b50
	centralSignature = 0x02014b50
	localHeaderSize  = 30

	// Where a file's header states, after its signature, its flags, its
	// method, the CRC-32 of its data, its sizes, and the lengths of its
	// name and of what follows the name.
	flagsAt      = 6
	methodAt     = 8
	crcAt        = 14
	compressedAt = 18
	expandedAt   = 22
	nameLenAt    = 26
	extraLenAt   = 28

	// encrypted and described are the flags of a file that is encrypted
	// and of one whose sizes follow its data, and inZip64 the size a
	// header states where the size is stated elsewhere.
	encrypted = 1 << 0
	described = 1 << 3
	inZip64   = 0xffffffff

	// streamBuffer is how much of the list's zip is read at once.
	streamBuffer = 1 << 20
)

// isRecord reports whether name, a file of a zip, is a record's.
func isRecord(name string) bool {
	base := path.Base(name)
	return strings.HasPrefix(base, recordPrefix) && strings.HasSuffix(base, recordSuffix)
}

// spent counts what the records of one file expand to, and refuses more
// than they may.
type spent int64

// add counts size more bytes.
func (s *spent) add(size int64) error {
	if *s += spent(size); *s > maxListExpanded {
		return fmt.Errorf("its records expand past %d bytes", int64(maxListExpanded))
	}
	return nil
}

// changedRecords reads a zip of the records that changed, size bytes of
// data, and gives each record to each in the zip's order. A record larger
// than one may be, and records that expand past what a file's may, are
// refused.
func changedRecords(data io.ReaderAt, size int64, each func(raw []byte) error) error {
	z, err := zip.NewReader(data, size)
	if err != nil {
		return fmt.Errorf("not a zip of CVE records: %w", err)
	}
	var total spent
	for _, f := range z.File {
		if f.FileInfo().IsDir() || !isRecord(f.Name) {
			continue
		}
		if f.UncompressedSize64 > maxRecord {
			return fmt.Errorf("the record %s expands past %d bytes", dataset.Printable(f.Name), maxRecord)
		}
		if err := total.add(int64(f.UncompressedSize64)); err != nil { // #nosec G115 -- no more than maxRecord, checked above
			return err
		}
		raw, err := readEntry(f)
		if err != nil {
			return fmt.Errorf("the record %s: %w", dataset.Printable(f.Name), err)
		}
		if err := each(raw); err != nil {
			return err
		}
	}
	return nil
}

// readEntry reads f, a record no larger than one may be, whole. The zip
// reader refuses data that is not what f's CRC-32 states.
func readEntry(f *zip.File) (raw []byte, err error) {
	r, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, r.Close()) }()
	raw, err = io.ReadAll(io.LimitReader(r, maxRecord+1))
	switch {
	case err != nil:
		return nil, err
	case len(raw) > maxRecord:
		return nil, fmt.Errorf("it expands past %d bytes", maxRecord)
	}
	return raw, nil
}

// wholeRecords reads the zip of the whole list, size bytes of data, and
// gives each record to each in the order the zip holds them. The zip holds
// one file, a zip of the records, far larger than is held at once, so it is
// read as a stream, file by file from each file's own header, which states
// its sizes. Anything but that one file, a file whose header does not state
// its sizes, one that is encrypted or compressed by another method than
// deflate, a record larger than one may be or that is not what its CRC-32
// states, and records that expand past what the list's may are refused.
func wholeRecords(data io.ReaderAt, size int64, each func(raw []byte) error) (err error) {
	z, err := zip.NewReader(data, size)
	switch {
	case err != nil:
		return fmt.Errorf("not the zip of the CVE list: %w", err)
	case len(z.File) != 1 || z.File[0].Name != wholeEntry:
		return fmt.Errorf("the zip of the CVE list does not hold %s alone", wholeEntry)
	}
	inner, err := z.File[0].Open()
	if err != nil {
		return fmt.Errorf("the zip of the CVE list: %w", err)
	}
	defer func() { err = errors.Join(err, inner.Close()) }()
	in := bufio.NewReaderSize(inner, streamBuffer)
	s := stream{in: in, inflate: flate.NewReader(nil)}
	for {
		more, err := s.next(each)
		if err != nil {
			return fmt.Errorf("the zip of the CVE list: %w", err)
		}
		if !more {
			break
		}
	}
	// What follows the files is the zip's directory. It is read to its
	// end so the outer zip judges the whole of what it expanded.
	if _, err := io.Copy(io.Discard, in); err != nil {
		return fmt.Errorf("the zip of the CVE list is damaged or cut short: %w", err)
	}
	return nil
}

// stream is a zip read from its start, file by file: what is left of it,
// the one inflater every file is read through, a record's bytes, reused,
// and what the records read have expanded to.
type stream struct {
	in      *bufio.Reader
	inflate io.ReadCloser
	raw     []byte
	total   spent
}

// next reads the next file of s and gives it to each when it is a record,
// and reports whether a file was there to read, which is false at the zip's
// directory.
func (s *stream) next(each func(raw []byte) error) (bool, error) {
	var head [localHeaderSize]byte
	if _, err := io.ReadFull(s.in, head[:]); err != nil {
		return false, fmt.Errorf("it ends before its directory: %w", err)
	}
	switch binary.LittleEndian.Uint32(head[:]) {
	case centralSignature:
		return false, nil
	case localSignature:
	default:
		return false, errors.New("what follows a file is neither a file nor the directory")
	}
	flags := binary.LittleEndian.Uint16(head[flagsAt:])
	method := binary.LittleEndian.Uint16(head[methodAt:])
	sum := binary.LittleEndian.Uint32(head[crcAt:])
	compressed := binary.LittleEndian.Uint32(head[compressedAt:])
	expanded := binary.LittleEndian.Uint32(head[expandedAt:])
	name := make([]byte, binary.LittleEndian.Uint16(head[nameLenAt:]))
	if _, err := io.ReadFull(s.in, name); err != nil {
		return false, fmt.Errorf("it ends within a file's name: %w", err)
	}
	if _, err := s.in.Discard(int(binary.LittleEndian.Uint16(head[extraLenAt:]))); err != nil {
		return false, fmt.Errorf("it ends within the header of %s: %w", dataset.Printable(string(name)), err)
	}
	called := dataset.Printable(string(name))
	switch {
	case flags&described != 0 || compressed == inZip64 || expanded == inZip64:
		return false, fmt.Errorf("the header of %s does not state its sizes", called)
	case flags&encrypted != 0:
		return false, fmt.Errorf("%s is encrypted", called)
	case !isRecord(string(name)):
		// A directory holds nothing, and a file that is no record is
		// passed over as it is stored.
		if _, err := io.CopyN(io.Discard, s.in, int64(compressed)); err != nil {
			return false, fmt.Errorf("it ends within %s: %w", called, err)
		}
		return true, nil
	case method != zip.Store && method != zip.Deflate:
		return false, fmt.Errorf("%s is compressed by method %d, which is neither stored nor deflate", called, method)
	case expanded > maxRecord:
		return false, fmt.Errorf("the record %s expands past %d bytes", called, maxRecord)
	}
	if err := s.total.add(int64(expanded)); err != nil {
		return false, err
	}
	if err := s.read(method, int64(compressed), int(expanded)); err != nil {
		return false, fmt.Errorf("the record %s: %w", called, err)
	}
	if crc32.ChecksumIEEE(s.raw) != sum {
		return false, fmt.Errorf("the record %s is not what its CRC-32 states", called)
	}
	return true, each(s.raw)
}

// read reads the data of a record into s.raw: compressed bytes that expand
// by method to expanded bytes, and to no more, and leaves s after them.
func (s *stream) read(method uint16, compressed int64, expanded int) error {
	stored := &io.LimitedReader{R: s.in, N: compressed}
	body := io.Reader(stored)
	if method == zip.Deflate {
		if err := s.inflate.(flate.Resetter).Reset(stored, nil); err != nil {
			return err
		}
		body = s.inflate
	}
	if cap(s.raw) < expanded {
		s.raw = make([]byte, expanded)
	}
	s.raw = s.raw[:expanded]
	if _, err := io.ReadFull(body, s.raw); err != nil {
		return fmt.Errorf("it holds less than the %d bytes its header states: %w", expanded, err)
	}
	var one [1]byte
	if n, err := body.Read(one[:]); n != 0 || !errors.Is(err, io.EOF) {
		return fmt.Errorf("it holds more than the %d bytes its header states", expanded)
	}
	// What is left of the size its header states is no part of the
	// record, and the next file begins after it.
	if _, err := io.Copy(io.Discard, stored); err != nil {
		return fmt.Errorf("it ends within the size its header states: %w", err)
	}
	return nil
}
