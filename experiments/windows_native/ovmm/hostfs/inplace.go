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
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type inEntry struct {
	parts      []string
	dir        bool
	executable bool
	body       []byte
}

// SyncInPlace gives source the archive's tree, as SwapIn does, but writes
// only the files that differ and deletes only the ones the archive lacks.
// It is for hosts where every file creation is expensive (Windows with an
// endpoint filter: 1-4 ms per create, link, rename or delete), and a session
// changes few of its files.
//
// What it gives up: SwapIn's readers see the old tree or the new one; here
// each file is replaced atomically (temporary file, then rename) but the
// tree changes file by file. What it keeps: the archive is parsed and
// checked completely before source is touched, so a corrupt transfer still
// changes nothing; host links are never followed (a link where the archive
// has an entry is replaced, as the swap would); keep entries and the host's
// own refused entries stay the host's.
func SyncInPlace(archive []byte, source string, keep []string) (Result, error) {
	res := Result{Path: source, Skipped: []string{}, Phases: map[string]int64{}}
	t := time.Now()
	entries, err := parseUntrusted(archive, &res)
	if err != nil {
		return res, fmt.Errorf("extract: %w", err)
	}
	res.Phases["parse"] = time.Since(t).Milliseconds()

	kept := func(parts []string) bool {
		return len(parts) > 0 && anyFold(keep, parts[0])
	}
	t = time.Now()
	same := compareAll(source, entries)
	res.Phases["compare"] = time.Since(t).Milliseconds()

	want := map[string]*inEntry{}
	dirs := map[string]bool{}
	t = time.Now()
	var written, unchanged int64
	for i, e := range entries {
		if kept(e.parts) {
			continue
		}
		key := pathKey(e.parts)
		conflict := false
		if prev := want[key]; prev != nil {
			// A directory repeated (or implied by an earlier file) is fine.
			conflict = !(prev.dir && e.dir)
		}
		for i := 1; i < len(e.parts) && !conflict; i++ {
			if prev := want[pathKey(e.parts[:i])]; prev != nil && !prev.dir {
				conflict = true
			}
		}
		if conflict {
			res.Skipped = append(res.Skipped, strings.Join(e.parts, "/")+" (conflict)")
			continue
		}
		want[key] = e
		for i := 1; i < len(e.parts); i++ {
			if parent := pathKey(e.parts[:i]); want[parent] == nil {
				want[parent] = &inEntry{parts: e.parts[:i], dir: true}
			}
		}
		target, err := realParent(source, e.parts, dirs)
		if err != nil {
			return res, fmt.Errorf("apply: %w", err)
		}
		if e.dir {
			if err := ensureDir(target, dirs); err != nil {
				return res, fmt.Errorf("apply: %w", err)
			}
			continue
		}
		// same[i] was decided before any write; recheck it against what is
		// there now only when it said "unchanged", so a stale guess can cost
		// a write but never skip one.
		unchangedNow := same[i]
		if unchangedNow {
			var err error
			if unchangedNow, err = sameMeta(target, e); err != nil {
				return res, fmt.Errorf("apply: %w", err)
			}
		}
		if unchangedNow {
			unchanged++
		} else {
			if err := replaceFile(target, e); err != nil {
				return res, fmt.Errorf("apply: %w", err)
			}
			written++
		}
		res.Files++
		res.Bytes += uint64(len(e.body))
	}
	res.Phases["apply"] = time.Since(t).Milliseconds()
	res.Phases["written_files"], res.Phases["unchanged_files"] = written, unchanged

	t = time.Now()
	var removed int64
	if err := removeMissing(source, nil, want, kept, &removed); err != nil {
		return res, fmt.Errorf("remove: %w", err)
	}
	res.Phases["remove"], res.Phases["removed_entries"] = time.Since(t).Milliseconds(), removed
	return res, nil
}

// parseUntrusted applies Extract's rules without writing anything.
func parseUntrusted(archive []byte, res *Result) ([]*inEntry, error) {
	var out []*inEntry
	tr := tar.NewReader(bytes.NewReader(archive))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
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
				return nil, err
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
		switch h.Typeflag {
		case tar.TypeDir:
			out = append(out, &inEntry{parts: parts, dir: true})
		case tar.TypeReg:
			if refusedFile(parts) {
				res.Skipped = append(res.Skipped, h.Name+" (refused)")
				continue
			}
			body, err := io.ReadAll(tr)
			if err != nil {
				return nil, err
			}
			out = append(out, &inEntry{parts: parts, executable: h.Mode&0o100 != 0, body: body})
		default:
			res.Skipped = append(res.Skipped, h.Name+" (not a regular file)")
		}
	}
}

// pathKey folds case where the host file system does.
func pathKey(parts []string) string {
	key := strings.Join(parts, "/")
	if runtime.GOOS == "windows" {
		key = strings.ToLower(key)
	}
	return key
}

// realParent makes every directory above parts a real directory below
// source, replacing whatever non-directory (file, link, junction) is in the
// way, and returns the full path of parts. dirs remembers directories
// already made real during this sync.
func realParent(source string, parts []string, dirs map[string]bool) (string, error) {
	p := source
	for _, part := range parts[:len(parts)-1] {
		p = filepath.Join(p, part)
		if err := ensureDir(p, dirs); err != nil {
			return "", err
		}
	}
	return filepath.Join(p, parts[len(parts)-1]), nil
}

func ensureDir(p string, dirs map[string]bool) error {
	if dirs[p] {
		return nil
	}
	meta, err := os.Lstat(p)
	if err == nil && meta.IsDir() {
		dirs[p] = true
		return nil
	}
	if err == nil {
		// os.Remove drops a link or junction itself, never its target.
		if err := os.Remove(p); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Mkdir(p, 0o755); err != nil {
		return err
	}
	dirs[p] = true
	return nil
}

// compareAll reports, per entry, whether the host already holds that file
// with the same bytes, reading host files in parallel. It only reads: a host
// path that crosses a link or is not a regular file counts as different.
func compareAll(source string, entries []*inEntry) []bool {
	same := make([]bool, len(entries))
	jobs := make(chan int)
	done := make(chan struct{})
	for w := 0; w < packReaders; w++ {
		go func() {
			for i := range jobs {
				e := entries[i]
				same[i] = !crossesLink(source, e.parts) && sameBytes(filepath.Join(append([]string{source}, e.parts...)...), e)
			}
			done <- struct{}{}
		}()
	}
	for i, e := range entries {
		if !e.dir {
			jobs <- i
		}
	}
	close(jobs)
	for w := 0; w < packReaders; w++ {
		<-done
	}
	return same
}

func crossesLink(source string, parts []string) bool {
	p := source
	for _, part := range parts[:len(parts)-1] {
		p = filepath.Join(p, part)
		if meta, err := os.Lstat(p); err != nil || !meta.IsDir() {
			return true
		}
	}
	return false
}

func sameBytes(target string, e *inEntry) bool {
	ok, err := sameMeta(target, e)
	if err != nil || !ok {
		return false
	}
	have, err := os.ReadFile(target)
	return err == nil && bytes.Equal(have, e.body)
}

// sameMeta is the cheap part of the comparison: a regular file of the same
// size (and, off Windows, executable bit).
func sameMeta(target string, e *inEntry) (bool, error) {
	meta, err := os.Lstat(target)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !meta.Mode().IsRegular() || meta.Size() != int64(len(e.body)) {
		return false, nil
	}
	if runtime.GOOS != "windows" && (meta.Mode()&0o100 != 0) != e.executable {
		return false, nil
	}
	return true, nil
}

// replaceFile writes a temporary sibling and renames it over target, which
// replaces a link at target rather than writing through it.
func replaceFile(target string, e *inEntry) error {
	if meta, err := os.Lstat(target); err == nil && meta.IsDir() {
		if err := os.RemoveAll(target); err != nil {
			return err
		}
	}
	mode := fs.FileMode(0o644)
	if e.executable {
		mode = 0o755
	}
	tmp := filepath.Join(filepath.Dir(target), fmt.Sprintf(".%s.gas-%d-%d", filepath.Base(target), os.Getpid(), syncs.Add(1)))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(e.body); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// removeMissing deletes host entries the archive does not have, except keep
// entries and the host's refused entries in a directory the archive kept
// (SwapIn carries those over).
func removeMissing(source string, rel []string, want map[string]*inEntry, kept func([]string) bool, removed *int64) error {
	entries, err := os.ReadDir(filepath.Join(append([]string{source}, rel...)...))
	if err != nil {
		return err
	}
	for _, entry := range entries {
		parts := append(append([]string{}, rel...), entry.Name())
		full := filepath.Join(append([]string{source}, parts...)...)
		if kept(parts) {
			continue
		}
		meta, err := os.Lstat(full)
		if err != nil {
			return err
		}
		if Refused(parts) || (meta.Mode().IsRegular() && refusedFile(parts)) {
			continue
		}
		e := want[pathKey(parts)]
		switch {
		case e == nil:
			if err := os.RemoveAll(full); err != nil {
				return err
			}
			*removed++
		case e.dir && meta.IsDir():
			if err := removeMissing(source, parts, want, kept, removed); err != nil {
				return err
			}
		}
	}
	return nil
}
