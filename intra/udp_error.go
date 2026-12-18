// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package intra

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/log"
	"github.com/celzero/firestack/intra/netstack"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

const maxTracerouteTTL = 64

// Poll faster than the UDP read loop can surface and consume an asynchronous
// ICMP error through SO_ERROR. Traceroute probes can receive that error within
// a few milliseconds, before a 25 ms poller gets its first tick.
const tracerouteErrorPollInterval = time.Millisecond

type udpErrorMonitor struct {
	conn        *net.UDPConn
	gconn       *netstack.GUDPConn
	hop         atomic.Uint32
	mu          sync.Mutex
	started     bool
	closed      bool
	errorEvents atomic.Uint32
	icmpErrors  atomic.Uint32
	ttlExceeded atomic.Uint32
	stop        chan struct{}
	done        chan struct{}
}

func newUDPErrorMonitor(gconn *netstack.GUDPConn, conn *net.UDPConn) *udpErrorMonitor {
	return &udpErrorMonitor{gconn: gconn, conn: conn}
}

// observeProbe arms Linux's UDP error queue only for low-TTL probes. Ordinary
// UDP flows therefore do not create an error-polling goroutine.
func (m *udpErrorMonitor) observeProbe(hopLimit uint8) {
	if hopLimit == 0 || hopLimit >= maxTracerouteTTL {
		return
	}
	m.hop.Store(uint32(hopLimit))
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started || m.closed {
		return
	}
	remote, ok := m.conn.RemoteAddr().(*net.UDPAddr)
	if !ok || remote == nil || remote.IP.To4() == nil {
		return // this forwarding path currently handles IPv4 traceroute only
	}
	raw, err := m.conn.SyscallConn()
	if err != nil {
		log.W("udp: traceroute: cannot access socket error queue: %v", err)
		return
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVERR, 1)
	}); err != nil {
		log.W("udp: traceroute: cannot enable IP_RECVERR: %v", err)
		return
	}
	if sockErr != nil {
		log.W("udp: traceroute: cannot enable IP_RECVERR: %v", sockErr)
		return
	}
	m.stop = make(chan struct{})
	m.done = make(chan struct{})
	m.started = true
	log.D("udp: traceroute: IP_RECVERR monitoring enabled for %s => %s (ttl %d)", m.conn.LocalAddr(), m.conn.RemoteAddr(), hopLimit)
	core.Go("udp.traceroute.errors", m.run)
}

func (m *udpErrorMonitor) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	if !m.started {
		m.mu.Unlock()
		return
	}
	close(m.stop)
	done := m.done
	m.mu.Unlock()
	<-done
	// The forwarding goroutine can exit as soon as UDPConn.Read reports the
	// asynchronous ICMP error. Drain after the polling goroutine stops so a
	// queued ICMP error is not lost when that happens before its
	// next ticker interval.
	m.drainErrorQueue()
	if m.errorEvents.Load() == 0 {
		log.D("udp: traceroute: no socket error-queue events for ttl %d => %s", m.hop.Load(), m.conn.RemoteAddr())
	} else {
		log.D("udp: traceroute: read %d socket error-queue event(s), forwarded ICMP errors %d (TTL exceeded %d) for ttl %d => %s", m.errorEvents.Load(), m.icmpErrors.Load(), m.ttlExceeded.Load(), m.hop.Load(), m.conn.RemoteAddr())
	}
}

func (m *udpErrorMonitor) run() {
	defer close(m.done)
	ticker := time.NewTicker(tracerouteErrorPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-m.stop:
			return
		case <-ticker.C:
			m.drainErrorQueue()
		}
	}
}

// drainErrorQueue forwards any pending TTL-exceeded responses. Close calls it
// after stopping run so errors racing with UDPConn.Read are still delivered.
func (m *udpErrorMonitor) drainErrorQueue() {
	for {
		hop, icmpType, icmpCode, ok, err := m.readICMPError()
		if err != nil {
			if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
				log.W("udp: traceroute: error queue read failed: %v", err)
			}
			return
		}
		if ok {
			if ttl := uint8(m.hop.Load()); ttl > 0 {
				m.icmpErrors.Add(1)
				if icmpType == 11 && icmpCode == 0 {
					m.ttlExceeded.Add(1)
				}
				log.D("udp: traceroute: received ICMP error type=%d code=%d from %s for ttl %d", icmpType, icmpCode, hop, ttl)
				if !m.gconn.ForwardUDPICMPError(hop, ttl, header.ICMPv4Type(icmpType), header.ICMPv4Code(icmpCode)) {
					log.W("udp: traceroute: could not forward ICMP error type=%d code=%d from %s for ttl %d", icmpType, icmpCode, hop, ttl)
				}
			}
		}
	}
}

func (m *udpErrorMonitor) readICMPError() (netip.Addr, uint8, uint8, bool, error) {
	raw, err := m.conn.SyscallConn()
	if err != nil {
		return netip.Addr{}, 0, 0, false, err
	}
	var oob [256]byte
	var payload [1]byte
	var oobn int
	var recvErr error
	if err := raw.Control(func(fd uintptr) {
		_, oobn, _, _, recvErr = unix.Recvmsg(int(fd), payload[:], oob[:], unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
	}); err != nil {
		return netip.Addr{}, 0, 0, false, err
	}
	if recvErr != nil {
		return netip.Addr{}, 0, 0, false, recvErr
	}
	cmsgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return netip.Addr{}, 0, 0, false, err
	}
	if len(cmsgs) > 0 {
		m.errorEvents.Add(1)
	}
	hop, icmpType, icmpCode, ok := ipv4ICMPError(cmsgs)
	if !ok {
		for _, cmsg := range cmsgs {
			if cmsg.Header.Level == unix.IPPROTO_IP && cmsg.Header.Type == unix.IP_RECVERR && len(cmsg.Data) >= 7 {
				data := cmsg.Data
				log.D("udp: traceroute: socket error-queue event origin=%d type=%d code=%d dataLen=%d", data[4], data[5], data[6], len(data))
			}
		}
	}
	return hop, icmpType, icmpCode, ok, nil
}

func ipv4ICMPError(cmsgs []unix.SocketControlMessage) (netip.Addr, uint8, uint8, bool) {
	for _, cmsg := range cmsgs {
		if cmsg.Header.Level != unix.IPPROTO_IP || cmsg.Header.Type != unix.IP_RECVERR || len(cmsg.Data) < 24 {
			continue
		}
		data := cmsg.Data
		if data[4] != unix.SO_EE_ORIGIN_ICMP {
			continue
		}
		// Traceroute needs both intermediate Time Exceeded replies and the
		// destination's Port Unreachable reply to know that it has arrived.
		if !((data[5] == 11 && data[6] == 0) || data[5] == 3) {
			continue
		}
		offender := data[16:] // struct sock_extended_err followed by sockaddr_in
		if len(offender) < 8 || binary.NativeEndian.Uint16(offender[:2]) != unix.AF_INET {
			continue
		}
		var addr [4]byte
		copy(addr[:], offender[4:8])
		return netip.AddrFrom4(addr), data[5], data[6], true
	}
	return netip.Addr{}, 0, 0, false
}
