// internal/dataset/store/refresh.go

package store

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

const (
	// stagingPrefix begins the name of the directory a refresh stages what
	// it fetches in. The dot keeps it from being read as a dataset.
	stagingPrefix = ".staging-"

	// downloadName is the file a fetch is written to before its checksum,
	// which names it, is known, and keptName the file a dataset that keeps
	// less than it fetches writes what it keeps to.
	downloadName = "download" + partialSuffix
	keptName     = "kept" + partialSuffix
)

// Fetch writes the data of d, as its origin serves it, to w, and returns the
// place it was fetched from, whose address and standing the manifest records:
// an origin may name more than one place, or an index of where the data is.
// The place's license and attribution, when it states its own, are recorded
// in place of the origin's. before is the copy held as the refresh begins,
// or nil, for a source asked for no more than what changed since.
// scratch is a directory the fetch may hold its own files in while it runs,
// removed with them when the refresh ends, and by the next refresh when one
// did not end. The store does not know how data is fetched, and what fetches
// it does not know how the store keeps it. A fetch tries its own requests
// again, restarting w before it fetches the data again from its start, and
// the store does not try a fetch again for a failure of the network. A
// failure that says it is Unreachable means no connection could be made at
// all.
type Fetch func(ctx context.Context, d dataset.Dataset, before dataset.Held, scratch string, w dataset.Sink) (from dataset.Place, err error)

// ErrUnreachable means a refresh stopped because no connection could be made,
// as on a host with no network, and fetched none of the datasets after the
// one that could not be reached.
var ErrUnreachable = errors.New("the network could not be reached")

// Refresh fetches each of datasets and brings it into the store, one outcome
// per dataset in name order. What is fetched is staged in the store's own
// layout, with a manifest recording the address it was fetched from and that
// place's standing, that place's terms or its origin's, the time now, and
// its checksum, and then enters the store by the path an imported dataset
// does: checked, installed over the copy held only when it passes, and
// recorded when it does not. A fetch that fails because a file is briefly held is tried again, and
// so is what follows it, from the file fetched, which is not fetched again; a
// dataset that cannot be fetched leaves the copy held in place and is
// recorded beside it. A fetch that could make no connection at all stops the
// refresh there: what was fetched before it is still brought in, its outcomes
// are returned, and the error is ErrUnreachable with the fetch's reason. The
// store is locked for the whole refresh, and staging an earlier refresh left
// behind is removed first.
func (s Store) Refresh(ctx context.Context, fetch Fetch, datasets []dataset.Dataset, host *osfingerprint.OSInfo, now time.Time) (outcomes []Outcome, err error) {
	release, err := s.lock(ctx, lockWait)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, release()) }()

	if err := s.clearStaging(); err != nil {
		return nil, err
	}
	staging, err := os.MkdirTemp(s.root, stagingPrefix)
	if err != nil {
		return nil, fmt.Errorf("stage the refresh: %w", err)
	}
	defer func() { err = errors.Join(err, os.RemoveAll(staging)) }()

	outcomes, unreached, err := s.stageAll(ctx, fetch, datasets, staging, host, now)
	if err != nil {
		return nil, err
	}
	installed, err := s.installStaged(ctx, staging, datasets, host, now)
	if err != nil {
		return nil, err
	}
	outcomes = append(outcomes, installed...)
	slices.SortFunc(outcomes, func(a, b Outcome) int { return strings.Compare(a.ID, b.ID) })
	return outcomes, unreached
}

// stageAll fetches each of datasets into staging and returns the outcome of
// each that could not be fetched. A fetch that fails because a file is
// briefly held, as a virus scanner holds one just written, is tried again;
// staging what it fetched is tried again apart from it, so a file fetched is
// never fetched again for a file held after it. What a failed fetch staged
// is removed, so only whole datasets are left to install. A dataset that
// keeps less than it fetches keeps what host needs. The file one dataset
// downloaded is read by each later one that SharesDownload with it, so one
// file is fetched once, and is removed when none after reads it. A fetch
// that could make no connection at all stops the staging, and unreached is
// ErrUnreachable with its reason.
func (s Store) stageAll(ctx context.Context, fetch Fetch, datasets []dataset.Dataset, staging string, host *osfingerprint.OSInfo, now time.Time) (failed []Outcome, unreached, err error) {
	var held downloads
	defer func() { err = errors.Join(err, held.release(nil, host)) }()
	for i, d := range datasets {
		dir := filepath.Join(staging, d.ID())
		later := datasets[i+1:]
		shared := held.sharedWith(d, host)
		before := s.Held(d, now)
		attempt := 0
		var fetched download
		attempts, ferr := retry(ctx, func() (err error) {
			attempt++
			fetched, err = obtain(ctx, s.report(), attempt, fetch, d, before, dir, shared)
			return err
		})
		var kept *download
		if ferr == nil {
			attempt = 0
			attempts, ferr = retry(ctx, func() (err error) {
				attempt++
				kept, err = stage(s.report(), attempt, d, dir, fetched, before, host, now, shared == nil, shared == nil && sharedBy(d, later, host))
				return err
			})
		}
		if ferr == nil && kept != nil {
			held = append(held, *kept)
		}
		if ferr != nil {
			if err := os.RemoveAll(dir); err != nil {
				return nil, nil, err
			}
			failed = append(failed, s.failed(d.ID(), opRefresh, attempts, ferr, now))
		}
		if held, err = held.unread(later, host); err != nil {
			return nil, nil, err
		}
		var away interface{ Unreachable() bool }
		if errors.As(ferr, &away) && away.Unreachable() {
			return failed, fmt.Errorf("%w: %w", ErrUnreachable, ferr), nil
		}
	}
	return failed, nil, nil
}

// Held is the copy of d the store holds, as a refresh of it is planned and
// as it begins, or nil where it holds none it can read at now.
func (s Store) Held(d dataset.Dataset, now time.Time) dataset.Held {
	if s.Usable(d, now) != nil {
		return nil
	}
	return func(consume func(io.Reader) error) error {
		_, err := s.read(d, now, consume)
		return err
	}
}

// download is a file one dataset of a refresh downloaded that a later one
// reads too: the dataset that downloaded it, where the file is, its checksum
// and size, the place it came from, and the parts it was fetched in.
type download struct {
	of    dataset.Dataset
	path  string
	sum   string
	size  int64
	from  dataset.Place
	parts []dataset.Part
}

// downloads are the downloads a refresh holds for the datasets after.
type downloads []download

// SharesDownload reports whether a and b are fetched for host as one file:
// each keeps less than it fetches, so neither holds the file itself, and each
// origin is one address, found through no index and no pages and with no
// further files, and the same address. A refresh then fetches the file once
// for both.
func SharesDownload(a, b dataset.Dataset, host *osfingerprint.OSInfo) bool {
	_, keepsA := a.(dataset.Keeper)
	_, keepsB := b.(dataset.Keeper)
	from, to := a.Origin(host), b.Origin(host)
	return keepsA && keepsB && from.URL != "" && from.URL == to.URL &&
		len(from.Files) == 0 && len(to.Files) == 0 &&
		from.Index == nil && to.Index == nil && from.Pages == nil && to.Pages == nil
}

// sharedBy reports whether any of later is fetched as the file d is.
func sharedBy(d dataset.Dataset, later []dataset.Dataset, host *osfingerprint.OSInfo) bool {
	return slices.ContainsFunc(later, func(other dataset.Dataset) bool { return SharesDownload(d, other, host) })
}

// sharedWith is the download held that d reads, or nil when it fetches its
// own.
func (h downloads) sharedWith(d dataset.Dataset, host *osfingerprint.OSInfo) *download {
	for i := range h {
		if SharesDownload(h[i].of, d, host) {
			return &h[i]
		}
	}
	return nil
}

// unread removes the downloads none of later reads, and returns those left.
func (h downloads) unread(later []dataset.Dataset, host *osfingerprint.OSInfo) (downloads, error) {
	var left downloads
	for _, d := range h {
		if sharedBy(d.of, later, host) {
			left = append(left, d)
			continue
		}
		if err := os.Remove(d.path); err != nil {
			return nil, err
		}
	}
	return left, nil
}

// release removes every download still held, as a staging that ends early
// leaves them, so no staged dataset holds a file that is not its own.
func (h *downloads) release(later []dataset.Dataset, host *osfingerprint.OSInfo) error {
	left, err := h.unread(later, host)
	*h = left
	return err
}

// installStaged brings what was staged into the store by the path an import
// takes.
func (s Store) installStaged(ctx context.Context, staging string, datasets []dataset.Dataset, host *osfingerprint.OSInfo, now time.Time) ([]Outcome, error) {
	entries, err := readDirBounded(staging)
	if err != nil {
		return nil, err
	}
	var outcomes []Outcome
	for _, o := range s.importEntries(ctx, opRefresh, staging, entries, datasets, host, now) {
		// What was fetched and then refused is a failed refresh of that
		// dataset, to be shown until one succeeds, where a refused entry
		// of an import is only a file the operator offered.
		if o.Result == Refused {
			o = s.failed(o.ID, opRefresh, 1, errors.New(o.Reason), now)
		}
		outcomes = append(outcomes, o)
	}
	return outcomes, nil
}

// clearStaging removes the staging directories in the store, which only a
// refresh that did not finish leaves.
func (s Store) clearStaging() error {
	entries, err := readDirBounded(s.root)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), stagingPrefix) {
			if err := os.RemoveAll(filepath.Join(s.root, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// stage makes of fetched, the file obtained for d, a dataset in dir in the
// store's layout, as the attempt-th try, telling p of what is kept. It
// leaves fetched as it is until its last step, so a try that fails because a
// file is briefly held is made again from the same file. A dataset that
// keeps less than it fetches has what it keeps for host written from fetched,
// and the manifest records the file beside what was kept; fetched is then
// deleted where it is d's own, which own reports, and not retained. With
// retain, it is left for a later dataset that reads it and returned, where
// it came from d's own address.
func stage(p Progress, attempt int, d dataset.Dataset, dir string, fetched download, before dataset.Held, host *osfingerprint.OSInfo, now time.Time, own, retain bool) (*download, error) {
	from, origin := fetched.from, d.Origin(host)
	m := dataset.Manifest{
		Format:      dataset.ManifestFormat,
		ID:          d.ID(),
		Source:      from.URL,
		Standing:    from.Standing,
		Fetched:     now,
		SHA256:      fetched.sum,
		Size:        fetched.size,
		License:     cmp.Or(from.License, origin.License),
		Attribution: cmp.Or(from.Attribution, origin.Attribution),
	}
	data := fetched.path
	k, keeps := d.(dataset.Keeper)
	if keeps {
		m.OriginSHA256, m.OriginSize = fetched.sum, fetched.size
		data = filepath.Join(dir, keptName)
		if err := step(p, d.ID(), StepKeep, attempt, func() (err error) {
			m.SHA256, m.Size, err = keep(k, fetched, before, data, host)
			return err
		}); err != nil {
			return nil, err
		}
	}
	var manifest bytes.Buffer
	if err := m.Encode(&manifest); err != nil {
		return nil, err
	}
	if err := writeReplacing(filepath.Join(dir, manifestName), manifest.Bytes()); err != nil {
		return nil, err
	}
	if err := os.Rename(data, filepath.Join(dir, m.SHA256+dataSuffix)); err != nil {
		return nil, err
	}
	retain = retain && from.URL == origin.URL
	if !keeps || !own {
		return nil, nil
	}
	if retain {
		return &fetched, nil
	}
	return nil, os.Remove(fetched.path)
}

// obtain is the file d keeps from or holds, as the attempt-th try, with dir
// made empty for d whatever an earlier attempt left in it: shared, the
// download another dataset of the refresh made of the same file, held to
// what d's own origin may serve, or with none the download fetch writes into
// dir, counted and hashed as it is written and refused past that limit
// whatever the fetch itself allows, since the limit is the store's to keep.
func obtain(ctx context.Context, p Progress, attempt int, fetch Fetch, d dataset.Dataset, before dataset.Held, dir string, shared *download) (download, error) {
	if err := os.RemoveAll(dir); err != nil {
		return download{}, err
	}
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return download{}, err
	}
	if shared != nil {
		if shared.size > dataset.FetchLimit(d) {
			return download{}, fmt.Errorf("%w: more than %d bytes", errOverLimit, dataset.FetchLimit(d))
		}
		return *shared, nil
	}
	fetched := download{of: d, path: filepath.Join(dir, downloadName)}
	err := step(p, d.ID(), StepDownload, attempt, func() (err error) {
		fetched.sum, fetched.size, fetched.parts, err = writeCounted(fetched.path, dataset.FetchLimit(d), func(out *counted) (err error) {
			fetched.from, err = fetch(ctx, d, before, dir, &receiving{w: out, p: p, id: d.ID(), attempt: attempt})
			return err
		})
		return err
	})
	return fetched, err
}

// writeCounted creates the file at path, which must not exist, and writes it
// with write, refusing the write that would pass limit. It returns the
// checksum of what was written, in lower-case hexadecimal, its size, and the
// parts it was written in.
func writeCounted(path string, limit int64, write func(*counted) error) (string, int64, []dataset.Part, error) {
	c := &counted{hash: sha256.New(), limit: limit}
	if err := writeNew(path, func(f *os.File) error {
		c.f = f
		return write(c)
	}); err != nil {
		return "", 0, nil, err
	}
	return hex.EncodeToString(c.hash.Sum(nil)), c.n, c.parts.Parts(c.n), nil
}

// keep writes to the file at to, in place of what an earlier try left there,
// what k keeps for host from download, held to what k may keep. It returns
// the checksum and size of what was kept.
func keep(k dataset.Keeper, download download, before dataset.Held, to string, host *osfingerprint.OSInfo) (sum string, size int64, err error) {
	if err := os.Remove(to); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", 0, err
	}
	fetched, err := fspath.OpenRegular(download.path)
	if err != nil {
		return "", 0, err
	}
	defer func() { err = errors.Join(err, fetched.Close()) }()
	sum, size, _, err = writeCounted(to, k.MaxBytes(), func(out *counted) error {
		return k.Keep(dataset.Fetched{Data: fetched, Size: download.size, From: download.from, Parts: download.parts, Held: before}, host, out)
	})
	return sum, size, err
}

// writeNew creates the file at path, which must not exist, and writes it
// with write, flushed to disk.
func writeNew(path string, write func(*os.File) error) error {
	f, err := fspath.CreateNew(path, fileMode)
	if err != nil {
		return err
	}
	if err := write(f); err != nil {
		return errors.Join(err, f.Close())
	}
	if err := f.Sync(); err != nil {
		return errors.Join(err, f.Close())
	}
	return f.Close()
}

// errOverLimit means a fetch wrote more than the dataset may hold.
var errOverLimit = errors.New("the data is larger than the dataset may hold")

// counted writes to f, hashing and counting what it writes, and refuses the
// write that would pass limit. As a dataset.Sink it records the parts it is
// written in. Restart empties f, forgets the parts, and starts the hash and
// the count again.
type counted struct {
	f     *os.File
	hash  hash.Hash
	limit int64
	n     int64
	parts dataset.Partition
}

// Part starts a part fetched from address at what has been written so far.
func (c *counted) Part(address string) (io.Writer, error) {
	return c.parts.Start(address, c.n, c), nil
}

func (c *counted) Write(p []byte) (int, error) {
	if c.n+int64(len(p)) > c.limit {
		return 0, fmt.Errorf("%w: more than %d bytes", errOverLimit, c.limit)
	}
	n, err := c.f.Write(p)
	c.hash.Write(p[:n])
	c.n += int64(n)
	return n, err
}

func (c *counted) Restart() error {
	if err := c.f.Truncate(0); err != nil {
		return err
	}
	if _, err := c.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	c.hash.Reset()
	c.n = 0
	c.parts.Reset()
	return nil
}
