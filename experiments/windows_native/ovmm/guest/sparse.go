// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package guest

import (
	"bytes"
	"io"
	"os"
	"sync"
)

const blockSize = 64 << 10

type extent struct {
	off  int64
	data []byte
}

type template struct {
	size    int64
	modTime int64
	extents []extent
}

var (
	templatesMu sync.Mutex
	templates   = map[string]*template{}
)

// copySparse copies src to a new dst writing only src's non-zero blocks. A
// fresh ext4 workspace image is 256 MB of which a few hundred KB are not
// zero, and on Windows every written byte passes the endpoint filter, so a
// dense copy costs over a second per VM. src's block map is kept until src
// changes.
func copySparse(src, dst string) error {
	t, err := loadTemplate(src)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if err := markSparse(out); err != nil {
		out.Close()
		return err
	}
	for _, e := range t.extents {
		if _, err := out.WriteAt(e.data, e.off); err != nil {
			out.Close()
			return err
		}
	}
	if err := out.Truncate(t.size); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func loadTemplate(src string) (*template, error) {
	meta, err := os.Stat(src)
	if err != nil {
		return nil, err
	}
	templatesMu.Lock()
	defer templatesMu.Unlock()
	if t := templates[src]; t != nil && t.size == meta.Size() && t.modTime == meta.ModTime().UnixNano() {
		return t, nil
	}
	f, err := os.Open(src)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	t := &template{size: meta.Size(), modTime: meta.ModTime().UnixNano()}
	zero, block := make([]byte, blockSize), make([]byte, blockSize)
	for off := int64(0); ; off += blockSize {
		n, err := io.ReadFull(f, block)
		if n > 0 && !bytes.Equal(block[:n], zero[:n]) {
			t.extents = append(t.extents, extent{off, bytes.Clone(block[:n])})
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	templates[src] = t
	return t, nil
}

func copyDense(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
