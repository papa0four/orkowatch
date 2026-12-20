// internal/dataset/redhat/keep.go

package redhat

import (
	"archive/tar"
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/klauspost/compress/zstd"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

const (
	// archives is where Red Hat publishes its VEX files, latest the file
	// there that names the newest archive of them all, and sumSuffix what
	// follows an archive's name in the name of the file that states its
	// checksum.
	archives  = "https://security.access.redhat.com/data/csaf/v2/vex/"
	latest    = archives + "archive_latest.txt"
	sumSuffix = ".sha256"

	// maxListing is the most the file that names the newest archive, and
	// the file that states its checksum, may hold. On 2026-12-13 they held
	// 27 and 94 bytes.
	maxListing = 4 << 10

	// maxFetched is the most the archive may hold. On 2026-12-13 it held
	// 473 MB.
	maxFetched = 2 << 30

	// The most an archive may expand to, the most files it may hold, the
	// most one may hold, and the largest window its compression may ask
	// for. On 2026-12-13 it expanded to 27.5 GB in 82,032 files, the
	// largest 188 MB, with a window of 8 MiB.
	maxArchive = 128 << 30
	maxFiles   = 1 << 19
	maxFile    = 1 << 30
	maxWindow  = 64 << 20

	// fileSuffix ends the name of each VEX file of an archive.
	fileSuffix = ".json"

	// license and attribution are the terms every VEX file states in its
	// legal note, which asks that a copy attribute Red Hat and link to the
	// original.
	license     = "CC BY 4.0, https://creativecommons.org/licenses/by/4.0/"
	attribution = "Red Hat VEX data by Red Hat Inc., " + archives + ", under CC BY 4.0, changed by leaving out the sentence that states no mitigation; " +
		"each statement is shown with the address of its original"
)

// bounds are the most an archive may expand to, the most files it may hold,
// and the most one of them may hold.
type bounds struct {
	expanded int64
	files    int
	file     int64
}

// FetchMaxBytes is the most the archive may hold.
func (Statements) FetchMaxBytes() int64 { return maxFetched }

// Origin is the file that names the newest archive. Its one page is the
// file that states that archive's checksum, read as a refresh is planned,
// and the archive itself is fetched only where the copy held is not of it,
// so a refresh that finds nothing new asks for two small files. It is the
// same for every host.
func (Statements) Origin(*osfingerprint.OSInfo) dataset.Origin {
	return dataset.Origin{
		URL: latest,
		Pages: &dataset.Pages{MaxBytes: maxListing, MaxPages: 1, List: listChecksum,
			Then: &dataset.Then{PerPage: 1, Ahead: true, List: listArchive}},
		License:     license,
		Attribution: attribution,
	}
}

// listChecksum names the file that states the checksum of the archive
// listing names.
func listChecksum(listing io.Reader, _ *url.URL) ([]string, error) {
	raw, err := listed(listing)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(raw)
	if !archiveName.MatchString(name) {
		return nil, fmt.Errorf("it names %q, which is not an archive of Red Hat's VEX files", dataset.Printable(name))
	}
	return []string{archives + name + sumSuffix}, nil
}

// listed reads a file that may hold maxListing bytes, and refuses a longer
// one, which would otherwise be judged by the part of it read.
func listed(in io.Reader) (string, error) {
	within := dataset.Limited(in, maxListing)
	raw, err := io.ReadAll(within)
	switch {
	case within.Past():
		return "", fmt.Errorf("it holds more than the %d bytes it may", maxListing)
	case err != nil:
		return "", err
	}
	return string(raw), nil
}

// listArchive names the archive fetched states the checksum of, or nothing
// where held is a copy of it.
func listArchive(fetched io.Reader, held dataset.Held, _ *url.URL) (dataset.Further, error) {
	of, err := readChecksum(fetched)
	switch {
	case err != nil:
		return dataset.Further{}, err
	case holds(held, of):
		return dataset.Further{}, nil
	}
	return dataset.Further{Pages: []string{archives + of.Archive}}, nil
}

// readChecksum reads the file that states an archive's checksum, one line
// of the checksum and the archive's name, as the header of a copy kept from
// that archive.
func readChecksum(in io.Reader) (header, error) {
	raw, err := listed(in)
	if err != nil {
		return header{}, err
	}
	fields := strings.Fields(raw)
	if len(fields) != 2 || !checksum.MatchString(fields[0]) || !archiveName.MatchString(fields[1]) {
		return header{}, errors.New("it is not a SHA-256 checksum and the name of an archive of Red Hat's VEX files")
	}
	return header{Format: keptFormat, Archive: fields[1], SHA256: fields[0]}, nil
}

// holds reports whether held is a copy kept from the archive of names.
func holds(held dataset.Held, of header) bool {
	if held == nil {
		return false
	}
	var over header
	return held(func(data io.Reader) error {
		stored, err := dataset.OpenGzipped(data, maxExpanded, "Red Hat's statements kept")
		if err != nil {
			return err
		}
		over, _, err = readHeader(bufio.NewReader(stored))
		return err
	}) == nil && over == of
}

// Keep reads the checksum fetched for the archive it is of and keeps the
// copy held as it is, where no archive was fetched with it, the copy being
// of that archive; and otherwise what the archive fetched states, once its
// bytes are those the checksum is of, so nothing is read from an archive
// Red Hat did not publish. Data from another place, an archive that is not
// the one the checksum names, and no archive where the copy held is not of
// it, are refused.
func (Statements) Keep(fetched dataset.Fetched, _ *osfingerprint.OSInfo, w io.Writer) error {
	switch {
	case fetched.From.URL != latest:
		return fmt.Errorf("the data came from %s, which is not where Red Hat names its newest archive", dataset.Printable(fetched.From.URL))
	case len(fetched.Parts) == 0:
		return errors.New("nothing was fetched from where Red Hat names its newest archive")
	}
	first := fetched.Parts[0]
	of, err := readChecksum(io.NewSectionReader(fetched.Data, first.Offset, first.Size))
	switch {
	case err != nil:
		return fmt.Errorf("%s: %w", dataset.Printable(first.URL), err)
	case first.URL != archives+of.Archive+sumSuffix:
		return fmt.Errorf("the checksum fetched from %s is of %s", dataset.Printable(first.URL), of.Archive)
	}
	switch rest := fetched.Parts[1:]; {
	case len(rest) == 0 && holds(fetched.Held, of):
		return fetched.Held(func(held io.Reader) error {
			_, err := io.Copy(w, held)
			return err
		})
	case len(rest) != 1 || rest[0].URL != archives+of.Archive:
		return fmt.Errorf("the files fetched are not the archive %s and its checksum", of.Archive)
	default:
		archive := func() io.Reader { return io.NewSectionReader(fetched.Data, rest[0].Offset, rest[0].Size) }
		sum := sha256.New()
		if _, err := io.Copy(sum, archive()); err != nil {
			return err
		}
		if got := hex.EncodeToString(sum.Sum(nil)); got != of.SHA256 {
			return fmt.Errorf("the archive %s has the SHA-256 checksum %s, where Red Hat states %s", of.Archive, got, of.SHA256)
		}
		return keepArchive(archive(), of, w, bounds{expanded: maxArchive, files: maxFiles, file: maxFile})
	}
}

// keepArchive keeps what archive, a tar of VEX files compressed with
// zstd, states, under head: each CVE a file gives a statement of that can
// be kept, in the order of the files. Whatever else the tar holds is passed
// over, and nothing of it is written anywhere by its name. An archive that
// expands past what most allows, holds more files or a larger one than it
// allows, or names a CVE in two files is refused.
func keepArchive(archive io.Reader, head header, w io.Writer, most bounds) error {
	z, err := zstd.NewReader(archive, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true), zstd.WithDecoderMaxWindow(maxWindow))
	if err != nil {
		return err
	}
	defer z.Close()
	expanded := dataset.Limited(z, most.expanded)
	files := tar.NewReader(expanded)
	out, err := dataset.BeginKept(w, head)
	if err != nil {
		return err
	}
	var n counts
	named := map[string]bool{}
	past := fmt.Errorf("the archive %s expands past %d bytes", head.Archive, most.expanded)
	for {
		file, err := files.Next()
		switch {
		case expanded.Past():
			return past
		case errors.Is(err, io.EOF):
			if n.Records == 0 {
				return fmt.Errorf("the archive %s states no mitigation of any CVE", head.Archive)
			}
			if err := out.Add(closing{End: n}); err != nil {
				return err
			}
			return out.End()
		case err != nil:
			return fmt.Errorf("the archive %s: %w", head.Archive, err)
		case file.Typeflag != tar.TypeReg || !strings.HasSuffix(file.Name, fileSuffix):
			continue
		case n.Files == most.files:
			return fmt.Errorf("the archive %s holds more than %d files", head.Archive, most.files)
		case file.Size > most.file:
			return fmt.Errorf("%s holds %d bytes, where a VEX file may hold %d", dataset.Printable(file.Name), file.Size, most.file)
		}
		n.Files++
		err = readFile(files, func(v found) error {
			stated := v.statements(&n)
			switch {
			case len(stated) == 0:
				return nil
			case !dataset.ValidCVE(v.cve):
				return fmt.Errorf("it states a mitigation of %q, which is not a CVE identifier", dataset.Printable(v.cve))
			case named[v.cve]:
				return fmt.Errorf("%s is named by more than one file", v.cve)
			}
			named[v.cve] = true
			n.Records++
			return out.Add(kept{ID: v.cve, Statements: stated})
		})
		switch {
		case expanded.Past():
			return past
		case err != nil:
			return fmt.Errorf("%s: %w", dataset.Printable(file.Name), err)
		}
	}
}
