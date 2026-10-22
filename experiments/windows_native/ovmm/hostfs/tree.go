// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package hostfs

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// Result mirrors sandbox-protocol ImportResult / ExportResult.
type Result struct {
	Path    string   `json:"path,omitempty"`
	Files   uint64   `json:"files"`
	Bytes   uint64   `json:"bytes"`
	Skipped []string `json:"skipped"`
	// Phases holds SwapIn's wall time per step, in milliseconds.
	Phases map[string]int64 `json:"-"`
	linked int64
}

// ErrTooLarge is returned when a tree exceeds the byte limit.
var ErrTooLarge = errors.New("tree exceeds the byte limit")

// Pack tars root (regular files and directories only, links never followed).
// A missing root packs as an empty archive.
//
// NTFS keeps no executable bit, so on Windows a file is packed executable
// when it starts with "#!"; on other hosts the owner's x bit decides.
//
// The tree is walked first, then files are read in parallel: opening a file
// under a Windows endpoint filter is slow but not CPU-bound. The archive
// lists entries in the walk's order either way.
func Pack(root string, limit uint64) ([]byte, Result, error) {
	res := Result{Skipped: []string{}}
	var entries []packEntry
	meta, err := os.Lstat(root)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, res, err
	case !meta.IsDir():
		res.Skipped = append(res.Skipped, root+" (not a directory)")
	default:
		if err := walkPack(root, "", limit, &res, &entries); err != nil {
			return nil, res, err
		}
	}
	if err := readPack(root, entries); err != nil {
		return nil, res, err
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		h := &tar.Header{Name: e.name + "/", Typeflag: tar.TypeDir, Mode: 0o755}
		if !e.dir {
			h = &tar.Header{Name: e.name, Typeflag: tar.TypeReg, Mode: e.mode, Size: int64(len(e.body))}
		}
		if err := tw.WriteHeader(h); err != nil {
			return nil, res, err
		}
		if _, err := tw.Write(e.body); err != nil {
			return nil, res, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, res, err
	}
	return buf.Bytes(), res, nil
}

type packEntry struct {
	name string
	dir  bool
	size int64
	exec bool // owner x bit (not used on Windows)
	mode int64
	body []byte
}

func walkPack(root, rel string, limit uint64, res *Result, out *[]packEntry) error {
	entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		child := path.Join(rel, entry.Name())
		meta, err := os.Lstat(filepath.Join(root, filepath.FromSlash(child)))
		if err != nil {
			return err
		}
		switch {
		case meta.Mode().IsDir():
			*out = append(*out, packEntry{name: child, dir: true})
			if err := walkPack(root, child, limit, res, out); err != nil {
				return err
			}
		case meta.Mode().IsRegular():
			res.Bytes += uint64(meta.Size())
			if res.Bytes > limit {
				return fmt.Errorf("%w (%d)", ErrTooLarge, limit)
			}
			*out = append(*out, packEntry{name: child, size: meta.Size(), exec: meta.Mode()&0o100 != 0})
			res.Files++
		default:
			res.Skipped = append(res.Skipped, child+" (not a regular file)")
		}
	}
	return nil
}

const packReaders = 8

func readPack(root string, entries []packEntry) error {
	jobs := make(chan int)
	errs := make(chan error, packReaders)
	for w := 0; w < packReaders; w++ {
		go func() {
			var first error
			for i := range jobs {
				if first == nil {
					first = readEntry(root, &entries[i])
				}
			}
			errs <- first
		}()
	}
	for i := range entries {
		if !entries[i].dir {
			jobs <- i
		}
	}
	close(jobs)
	var first error
	for w := 0; w < packReaders; w++ {
		if err := <-errs; err != nil && first == nil {
			first = err
		}
	}
	return first
}

func readEntry(root string, e *packEntry) error {
	body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(e.name)))
	if err != nil {
		return err
	}
	if int64(len(body)) != e.size {
		return fmt.Errorf("%s changed while packing", e.name)
	}
	e.body, e.mode = body, 0o644
	if runtime.GOOS == "windows" {
		if bytes.HasPrefix(body, []byte("#!")) {
			e.mode = 0o755
		}
	} else if e.exec {
		e.mode = 0o755
	}
	return nil
}

// Extract writes an untrusted archive into dest, which must not exist. Only
// regular files and directories are created, never over an existing entry,
// so nothing outside dest is reachable.
func Extract(archive []byte, dest string) (Result, error) {
	return extract(archive, dest, "")
}

// extract is Extract; with reuse set, a file whose bytes (and, off Windows,
// executable bit) equal the regular file at the same path below reuse is
// hard-linked from there instead of written. On Windows, endpoint filters
// make each file creation cost milliseconds, and a sync-back usually changes
// a handful of files out of thousands.
func extract(archive []byte, dest, reuse string) (Result, error) {
	res := Result{Path: dest, Skipped: []string{}}
	if err := os.Mkdir(dest, 0o755); err != nil {
		return res, err
	}
	tr := tar.NewReader(bytes.NewReader(archive))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return res, nil
		}
		if err != nil {
			return res, err
		}
		parts, ok := SplitRelative(h.Name)
		if !ok {
			res.Skipped = append(res.Skipped, h.Name+" (unsafe path)")
			continue
		}
		if len(parts) == 0 || strings.EqualFold(parts[0], "lost+found") {
			continue
		}
		if len(parts) == 1 && parts[0] == ".gas-pack-skipped" {
			body, err := io.ReadAll(tr)
			if err != nil {
				return res, err
			}
			for _, line := range strings.Split(string(body), "\n") {
				if line = strings.TrimSpace(line); line != "" {
					res.Skipped = append(res.Skipped, line+" (symlink)")
				}
			}
			continue
		}
		if Refused(parts) {
			res.Skipped = append(res.Skipped, h.Name+" (refused)")
			continue
		}
		target := filepath.Join(append([]string{dest}, parts...)...)
		switch h.Typeflag {
		case tar.TypeDir:
			err = os.MkdirAll(target, 0o755)
		case tar.TypeReg:
			if refusedFile(parts) {
				res.Skipped = append(res.Skipped, h.Name+" (refused)")
				continue
			}
			if reuse != "" && !crossesLink(reuse, parts) {
				var linked bool
				linked, err = reuseOrWrite(filepath.Join(append([]string{reuse}, parts...)...), target, tr, h)
				if linked {
					res.linked++
				}
			} else {
				err = writeNew(target, tr, h.Mode&0o100 != 0)
			}
			if err == nil {
				res.Files++
				res.Bytes += uint64(h.Size)
			}
		default:
			res.Skipped = append(res.Skipped, h.Name+" (not a regular file)")
			continue
		}
		if err != nil {
			if isConflict(err) {
				res.Skipped = append(res.Skipped, h.Name+" (conflict)")
				continue
			}
			return res, err
		}
	}
}

// reuseOrWrite writes the entry to target, as a hard link to host when host
// is a regular file holding exactly the entry's bytes.
func reuseOrWrite(host, target string, tr *tar.Reader, h *tar.Header) (linked bool, err error) {
	executable := h.Mode&0o100 != 0
	meta, err := os.Lstat(host)
	if err != nil || !meta.Mode().IsRegular() || meta.Size() != h.Size ||
		(runtime.GOOS != "windows" && (meta.Mode()&0o100 != 0) != executable) {
		return false, writeNew(target, tr, executable)
	}
	want, err := io.ReadAll(tr)
	if err != nil {
		return false, err
	}
	if have, err := os.ReadFile(host); err != nil || !bytes.Equal(have, want) {
		return false, writeNew(target, bytes.NewReader(want), executable)
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return false, err
	}
	if os.Link(host, target) == nil {
		return true, nil
	}
	return false, writeNew(target, bytes.NewReader(want), executable)
}

func writeNew(target string, r io.Reader, executable bool) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	mode := fs.FileMode(0o644)
	if executable {
		mode = 0o755
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// isConflict covers what a hostile archive can cause on purpose: a duplicate
// name (on NTFS also one differing only in case) or a file where a directory
// is expected.
func isConflict(err error) bool {
	if errors.Is(err, fs.ErrExist) {
		return true
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		msg := pe.Err.Error()
		return strings.Contains(msg, "not a directory") || strings.Contains(msg, "is a directory") ||
			strings.Contains(msg, "cannot find the path") || strings.Contains(msg, "directory name is invalid")
	}
	return false
}

var syncs atomic.Uint64

// SwapIn replaces source with the archive's tree, as export.rs
// swap_in_archive does: keep entries and the host's own refused entries
// (.git/config, hooks, .envrc, ...) stay the host's. Extraction finishes
// before source is touched, so a corrupt archive leaves source as it was.
//
// After a swap, discard deletes the replaced tree, which nothing refers to
// any more; deleting thousands of files is slow on Windows, so a caller may
// run it after replying. discard is never nil.
func SwapIn(archive []byte, source string, keep []string) (res Result, discard func(), err error) {
	discard = func() {}
	parent, name := filepath.Dir(source), filepath.Base(source)
	tag := fmt.Sprintf("%d-%d", os.Getpid(), syncs.Add(1))
	fresh := filepath.Join(parent, "."+name+".sync-"+tag)
	old := filepath.Join(parent, "."+name+".old-"+tag)
	for _, stale := range []string{fresh, old} {
		if err := os.RemoveAll(stale); err != nil {
			return Result{}, discard, fmt.Errorf("stale sync dir: %w", err)
		}
	}
	phases := map[string]int64{}
	mark := func(name string, since time.Time) { phases[name] = time.Since(since).Milliseconds() }
	t := time.Now()
	res, err = extract(archive, fresh, source)
	res.Phases = phases
	mark("extract", t)
	phases["linked_files"] = res.linked
	if err != nil {
		os.RemoveAll(fresh)
		return res, discard, fmt.Errorf("extract: %w", err)
	}
	var carried []string
	restore := func() {
		for _, entry := range carried {
			os.Rename(filepath.Join(fresh, entry), filepath.Join(source, entry))
		}
		os.RemoveAll(fresh)
	}
	for _, entry := range keep {
		incoming, host := filepath.Join(fresh, entry), filepath.Join(source, entry)
		if err := os.RemoveAll(incoming); err != nil {
			restore()
			return res, discard, fmt.Errorf("keep: %w", err)
		}
		if _, err := os.Lstat(host); err == nil {
			if err := os.Rename(host, incoming); err != nil {
				restore()
				return res, discard, fmt.Errorf("keep: %w", err)
			}
			carried = append(carried, entry)
		}
	}
	t = time.Now()
	var refused []string
	if err := hostRefused(source, nil, &refused); err != nil {
		restore()
		return res, discard, fmt.Errorf("scan host tree: %w", err)
	}
	for _, entry := range refused {
		into := filepath.Join(fresh, entry)
		if meta, err := os.Lstat(filepath.Dir(into)); err != nil || !meta.IsDir() {
			continue
		}
		if _, err := os.Lstat(into); err == nil {
			continue
		}
		if err := os.Rename(filepath.Join(source, entry), into); err != nil {
			restore()
			return res, discard, fmt.Errorf("keep host config: %w", err)
		}
		carried = append(carried, entry)
	}
	mark("keep_host_config", t)
	t = time.Now()
	if err := os.Rename(source, old); err != nil {
		restore()
		return res, discard, fmt.Errorf("swap: %w", err)
	}
	if err := os.Rename(fresh, source); err != nil {
		os.Rename(old, source)
		restore()
		return res, discard, fmt.Errorf("swap: %w", err)
	}
	mark("rename", t)
	res.Path = source
	return res, func() { os.RemoveAll(old) }, nil
}

// hostRefused lists the outermost host entries export refuses, without
// following links.
func hostRefused(root string, rel []string, out *[]string) error {
	entries, err := os.ReadDir(filepath.Join(append([]string{root}, rel...)...))
	if err != nil {
		return err
	}
	for _, entry := range entries {
		parts := append(append([]string{}, rel...), entry.Name())
		meta, err := os.Lstat(filepath.Join(append([]string{root}, parts...)...))
		if err != nil {
			return err
		}
		if Refused(parts) || (meta.Mode().IsRegular() && refusedFile(parts)) {
			*out = append(*out, filepath.Join(parts...))
			continue
		}
		if meta.IsDir() {
			if err := hostRefused(root, parts, out); err != nil {
				return err
			}
		}
	}
	return nil
}
