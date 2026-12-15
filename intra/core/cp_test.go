// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package core

import (
	"bytes"
	"io"
	"testing"
)

type hopLimitTestReader struct {
	data []byte
	hop  uint8
	has  bool
	done bool
}

func (r *hopLimitTestReader) Read([]byte) (int, error) { return 0, io.EOF }

func (r *hopLimitTestReader) ReadWithHopLimit(dst []byte) (int, uint8, bool, error) {
	if r.done {
		return 0, 0, false, io.EOF
	}
	r.done = true
	return copy(dst, r.data), r.hop, r.has, nil
}

type hopLimitTestWriter struct {
	data []byte
	hop  uint8
	has  bool
}

func (w *hopLimitTestWriter) Write([]byte) (int, error) { return 0, nil }

func (w *hopLimitTestWriter) WriteWithHopLimit(src []byte, hop uint8, has bool) (int, error) {
	w.data = append(w.data[:0], src...)
	w.hop = hop
	w.has = has
	return len(src), nil
}

func TestPipePreservesDatagramHopLimit(t *testing.T) {
	want := []byte("tracepath probe")
	src := &hopLimitTestReader{data: want, hop: 1, has: true}
	dst := &hopLimitTestWriter{}

	n, err := Pipe(dst, src)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(len(want)) {
		t.Fatalf("Pipe wrote %d bytes, want %d", n, len(want))
	}
	if !bytes.Equal(dst.data, want) {
		t.Fatalf("written datagram = %q, want %q", dst.data, want)
	}
	if dst.hop != 1 || !dst.has {
		t.Fatalf("written hop limit = %d (present %t), want 1 (present)", dst.hop, dst.has)
	}
}
