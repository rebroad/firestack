// Copyright (c) 2025 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package intra

import (
	"io"
	"net"
	"syscall"
	"time"

	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/log"
	"github.com/celzero/firestack/intra/settings"
	"golang.org/x/sys/unix"
)

// rwext wraps MinConn and extends deadline to minimum(min, settings.DialerOpts)
// on every read and write.
type rwext struct {
	net.Conn               // underlying conn
	minidle    uint32      // min idle timeout in secs
	onUDPProbe func(uint8) // called before sending a low-TTL UDP probe
	onClose    func()      // called before closing the wrapped connection
}

// TODO? var _ core.DuplexCloser = (*rwext)(nil)
var _ core.RetrierConn = (*rwext)(nil)
var _ core.ControlConn = (*rwext)(nil)

func (rw rwext) SetTimeout() (secs int, didSet bool) {
	r, w := rw.deadlines()
	secs = max(int(r), int(w))
	if r > 0 {
		// always returns false for udp conns
		didSet = core.SetTimeoutSockOpt(rw.Unwrap(), secs*1000)
	}
	if !didSet {
		if dx, ok := rw.Unwrap().(*demuxconn); ok {
			// udp demuxconn: set on underlying conn
			extendr(dx, time.Second*time.Duration(r))
			extendw(dx, time.Second*time.Duration(w))
			didSet = true
		}
	}
	return
}

func (rw rwext) Unwrap() net.Conn {
	return rw.Conn
}

func (rw rwext) Close() error {
	if rw.onClose != nil {
		rw.onClose()
	}
	return rw.Conn.Close()
}

func (rw rwext) Read(b []byte) (n int, err error) {
	rw.extendr()
	return rw.Conn.Read(b)
}

func (rw rwext) Write(b []byte) (n int, err error) {
	rw.extendw()
	return rw.Conn.Write(b)
}

// WriteWithHopLimit forwards per-datagram hop-limit metadata when supported.
func (rw rwext) WriteWithHopLimit(b []byte, hopLimit uint8, hasHopLimit bool) (int, error) {
	rw.extendw()
	if writer, ok := rw.Conn.(core.HopLimitWriter); ok {
		return writer.WriteWithHopLimit(b, hopLimit, hasHopLimit)
	}
	if c, ok := rw.Conn.(*net.UDPConn); ok && hasHopLimit {
		if hopLimit > 0 && hopLimit < maxTracerouteTTL {
			log.D("udp: traceroute: sending low-TTL probe (ttl %d) on %s => %s", hopLimit, c.LocalAddr(), c.RemoteAddr())
		}
		if err := setUDPConnHopLimit(c, hopLimit); err != nil {
			return 0, err
		}
		if rw.onUDPProbe != nil {
			rw.onUDPProbe(hopLimit)
		}
	}
	return rw.Conn.Write(b)
}

func (rw rwext) SupportsHopLimit() bool {
	if _, ok := rw.Conn.(core.HopLimitWriter); ok {
		return true
	}
	_, ok := rw.Conn.(*net.UDPConn)
	return ok
}

// setUDPConnHopLimit preserves the TUN packet's IP TTL/hop limit on its
// corresponding egress UDP datagram. The connection is flow-scoped, so setting
// the socket option immediately before its serialized write preserves each
// packet's value without changing unrelated flows.
func setUDPConnHopLimit(c *net.UDPConn, hopLimit uint8) error {
	remote, ok := c.RemoteAddr().(*net.UDPAddr)
	if !ok || remote == nil || remote.IP == nil {
		return syscall.EINVAL
	}
	level, option := unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	if remote.IP.To4() != nil {
		level, option = unix.IPPROTO_IP, unix.IP_TTL
	} else if remote.IP.To16() == nil {
		return syscall.EINVAL
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), level, option, int(hopLimit))
	}); err != nil {
		return err
	}
	return sockErr
}

// ReadFrom implements core.RetrierConn.
func (rw rwext) ReadFrom(r io.Reader) (n int64, err error) {
	switch c := rw.Unwrap().(type) {
	case io.ReaderFrom:
		// disable read and write deadlines for rw.Conn as
		// io.ReaderFrom does not support io.Reader+io.Writer
		// semantics which rwext relies on to extend deadlines.
		rw.extendForever()
		return c.ReadFrom(r)
	default:
	}
	// nb: stream rw (which extends deadlines) not rw.Conn
	return core.Stream(rw, r)
}

// WriteTo implements core.RetrierConn.
func (rw rwext) WriteTo(w io.Writer) (n int64, err error) {
	switch c := rw.Unwrap().(type) {
	case io.WriterTo:
		// disable read and write deadlines for rw.Conn as
		// io.WriterTo does not support io.Reader+io.Writer
		// semantics which rwext relies on to extend deadlines.
		rw.extendForever()
		return c.WriteTo(w)
	default:
	}
	// nb: stream rw (which extends deadlines) not rw.Conn
	return core.Stream(w, rw)
}

// SyscallConn implements core.ControlConn.
func (rw rwext) SyscallConn() (syscall.RawConn, error) {
	if sc, ok := rw.Unwrap().(syscall.Conn); ok {
		return sc.SyscallConn()
	}
	return nil, syscall.EINVAL
}

func (rw rwext) deadlines() (r, w uint32) {
	dopt := settings.GetDialerOpts()
	// -ve ints go higher than 2^31 w/ uint: go.dev/play/p/Rrqk_V8a7W0
	return max(rw.minidle, uint32(dopt.ReadTimeoutSec)),
		max(rw.minidle, uint32(dopt.WriteTimeoutSec))
}

func (rw rwext) extendForever() {
	extendc(rw, 0, 0)
}

func (rw rwext) extendw() {
	_, w := rw.deadlines()
	tw := time.Second * time.Duration(w)

	extendw(rw.Conn, tw)
}

func (rw rwext) extendr() {
	r, _ := rw.deadlines()
	tr := time.Second * time.Duration(r)

	extendr(rw.Conn, tr)
}
