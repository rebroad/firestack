// Copyright (c) 2024 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package core

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"time"

	"github.com/celzero/firestack/intra/log"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

var (
	errNotICMPEchoReply     = errors.New("ping: expecting echo reply")
	errPacketConnNotNetConn = errors.New("net.PacketConn is neither net.Conn nor syscall.Conn")
	errNotTcpNotUdp         = errors.New("neither net.TCPConn nor net.UDPConn")
	errBufferSmall          = errors.New("buffer size too small")
	errICMPInsufficientData = errors.New("icmp: insufficient reply data")
	errICMPUnexpectedBody   = errors.New("icmp: err reply type")
)

const (
	payloadSize      = 16 // bytes
	padlen           = 0  // bytes
	ttl              = 64
	timeout          = 3 * time.Second
	protocolICMP     = 1
	protocolIPv6ICMP = 58
	probeErrorPoll   = 20 * time.Millisecond
)

// ICMPProbeError describes an ICMP error returned for a low-hop-limit echo
// request. Source is the router that generated the error.
type ICMPProbeError struct {
	Source netip.Addr
	Type   uint8
	Code   uint8
}

func (e *ICMPProbeError) Error() string {
	return fmt.Sprintf("icmp probe error type=%d code=%d from %s", e.Type, e.Code, e.Source)
}

// from: github.com/go-ping/ping/blob/caaf2b72ea5/ping.go
func Ping(pc net.PacketConn, ipp netip.AddrPort) (ok bool, rtt time.Duration, err error) {
	v4 := ipp.Addr().Is4()
	seq := 1 // todo: seq?
	var typ icmp.Type = ipv4.ICMPTypeEcho
	if !v4 {
		typ = ipv6.ICMPTypeEchoRequest
	}
	proto := protocolICMP
	if !v4 {
		proto = protocolIPv6ICMP
	}

	var tslen int
	var data []byte
	data, tslen, err = payload()
	if err != nil {
		return
	}
	msgid := mrand.IntN(65535)
	msg := &icmp.Message{
		Type: typ,
		Code: 0,
		Body: &icmp.Echo{
			ID:   msgid,
			Seq:  seq,
			Data: data,
		},
	}
	var pkt []byte
	pkt, err = msg.Marshal(nil)
	if err != nil {
		return
	}

	pkt, _, err = Echo(pc, pkt, net.UDPAddrFromAddrPort(ipp), v4)

	if err != nil {
		return
	}

	var m *icmp.Message
	if m, err = icmp.ParseMessage(proto, pkt); err != nil {
		return
	}

	if m.Type != ipv4.ICMPTypeEchoReply && m.Type != ipv6.ICMPTypeEchoReply {
		err = errNotICMPEchoReply
		return
	}

	end := time.Now()
	switch reply := m.Body.(type) {
	case *icmp.Echo:
		// IDs will never match for userspace icmp
		// github.com/go-ping/ping/blob/caaf2b72e/utils_linux.go#L13
		// github.com/tailscale/tailscale/blob/43138c7a5c/cmd/stunstamp/stunstamp_linux.go#L77
		// if reply.ID != msgid {
		// return fmt.Errorf("icmp: reply from [%v/%v] id %d; want %d",
		// ipp, from, reply.ID, msgid)
		// }

		if len(reply.Data) < len(data) {
			err = fmt.Errorf("%w; %d != %d", errICMPInsufficientData, len(reply.Data), len(data))
			return
		}

		start := bytesToTime(reply.Data[:tslen])
		// TODO: ref kernel timestamping
		// github.com/tailscale/tailscale/blob/43138c7a5c/cmd/stunstamp/stunstamp_linux.go#L279
		rtt = end.Sub(start)
		ok = true
	default:
		err = fmt.Errorf("%w: '%T' '%v'", errICMPUnexpectedBody, pkt, pkt)
	}
	return
}

func Echo(pc net.PacketConn, pkt []byte, dst net.Addr, v4 bool) (reply []byte, from net.Addr, err error) {
	return EchoWithHopLimit(pc, pkt, dst, v4, ttl)
}

// EchoWithHopLimit sends one ICMP echo request using hopLimit as its outgoing
// IP TTL (IPv4) or hop limit (IPv6). This is required for ICMP traceroute,
// where each echo request uses a different hop limit.
func EchoWithHopLimit(pc net.PacketConn, pkt []byte, dst net.Addr, v4 bool, hopLimit uint8) (reply []byte, from net.Addr, err error) {
	if hopLimit == 0 {
		hopLimit = ttl
	}
	if ttlerr := setttl(pc, v4, hopLimit); ttlerr != nil {
		log.D("core: icmp: setttl failed: %v", ttlerr)
	}
	if hopLimit < ttl {
		if queueErr := enableICMPProbeErrors(pc, v4); queueErr != nil {
			log.D("core: icmp: enable error queue failed: %v", queueErr)
		} else {
			log.D("core: icmp: traceroute error queue enabled for hop limit %d", hopLimit)
		}
	}

	n, err := pc.WriteTo(pkt, dst)
	logev(err)("core: icmp: egress: write(=> %v) ping; done %d/%d; err? %v",
		dst, n, len(pkt), err)
	if err != nil {
		// TODO: unreachable reply?
		return
	}

	deadline := time.Now().Add(timeout)
	defer pc.SetReadDeadline(time.Time{})
	for {
		readDeadline := time.Now().Add(probeErrorPoll)
		if readDeadline.After(deadline) {
			readDeadline = deadline
		}
		if err = pc.SetReadDeadline(readDeadline); err != nil {
			return nil, nil, err
		}
		n, addr, readErr := pc.ReadFrom(pkt)
		if readErr == nil {
			reply, from = pkt[:n], addr // trunc
			log.VV("core: icmp: ingress: read(<= %v / %v) ping done; done %d", dst, from, n)
			return
		}

		if hopLimit < ttl {
			if probeErr, queueErr := readICMPProbeError(pc, v4); queueErr != nil {
				log.D("core: icmp: error queue read failed: %v", queueErr)
			} else if probeErr != nil {
				log.D("core: icmp: traceroute received error type=%d code=%d from %s for hop limit %d", probeErr.Type, probeErr.Code, probeErr.Source, hopLimit)
				return nil, &net.UDPAddr{IP: net.IP(probeErr.Source.AsSlice())}, probeErr
			}
		}

		if ne, ok := readErr.(net.Error); ok && ne.Timeout() && time.Now().Before(deadline) {
			continue
		}
		return nil, addr, readErr
	}
}

func enableICMPProbeErrors(pc net.PacketConn, v4 bool) error {
	conn, ok := pc.(ControlConn)
	if !ok {
		return errPacketConnNotNetConn
	}
	raw, err := conn.SyscallConn()
	if err != nil || raw == nil {
		return OneErr(err, errNotSyscallConn)
	}
	level, option := unix.IPPROTO_IPV6, unix.IPV6_RECVERR
	if v4 {
		level, option = unix.IPPROTO_IP, unix.IP_RECVERR
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), level, option, 1)
	}); err != nil {
		return JoinErr(err, sockErr)
	}
	return sockErr
}

func readICMPProbeError(pc net.PacketConn, v4 bool) (*ICMPProbeError, error) {
	conn, ok := pc.(ControlConn)
	if !ok {
		return nil, errPacketConnNotNetConn
	}
	raw, err := conn.SyscallConn()
	if err != nil || raw == nil {
		return nil, OneErr(err, errNotSyscallConn)
	}
	var oob [256]byte
	var payload [1]byte
	var oobn int
	var recvErr error
	if err := raw.Control(func(fd uintptr) {
		_, oobn, _, _, recvErr = unix.Recvmsg(int(fd), payload[:], oob[:], unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
	}); err != nil {
		return nil, err
	}
	if recvErr != nil {
		if errors.Is(recvErr, unix.EAGAIN) || errors.Is(recvErr, unix.EWOULDBLOCK) || errors.Is(recvErr, unix.EINTR) {
			return nil, nil
		}
		return nil, recvErr
	}
	cmsgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, err
	}
	for _, cmsg := range cmsgs {
		level, option, origin := int32(unix.IPPROTO_IPV6), int32(unix.IPV6_RECVERR), uint8(unix.SO_EE_ORIGIN_ICMP6)
		family, addressOffset, addressLen := uint16(unix.AF_INET6), 24, 16
		if v4 {
			level, option, origin = int32(unix.IPPROTO_IP), int32(unix.IP_RECVERR), uint8(unix.SO_EE_ORIGIN_ICMP)
			family, addressOffset, addressLen = uint16(unix.AF_INET), 20, 4
		}
		data := cmsg.Data
		if cmsg.Header.Level != level || cmsg.Header.Type != option || len(data) < addressOffset+addressLen || data[4] != origin {
			continue
		}
		timeExceeded := (v4 && data[5] == 11 && data[6] == 0) || (!v4 && data[5] == 3 && data[6] == 0)
		destinationUnreachable := (v4 && data[5] == 3) || (!v4 && data[5] == 1)
		if !timeExceeded && !destinationUnreachable {
			continue
		}
		offender := data[16:]
		if len(offender) < addressOffset-16 || binary.NativeEndian.Uint16(offender[:2]) != family {
			continue
		}
		addr, ok := netip.AddrFromSlice(offender[addressOffset-16 : addressOffset-16+addressLen])
		if !ok || addr.IsUnspecified() {
			continue
		}
		return &ICMPProbeError{Source: addr, Type: data[5], Code: data[6]}, nil
	}
	return nil, nil
}

func timeToBytes(t time.Time) []byte {
	nsec := t.UnixNano()
	b := make([]byte, 8)
	for i := range uint8(8) {
		b[i] = byte((nsec >> ((7 - i) * 8)) & 0xff)
	}
	return b
}

func bytesToTime(b []byte) time.Time {
	var nsec int64
	maxiter := uint8(8)
	for i := range maxiter {
		nsec += int64(b[i]) << ((7 - i) * 8)
	}
	return time.Unix(nsec/1000000000, nsec%1000000000)
}

func setttl(c MinConn, v4 bool, hopLimit uint8) (err error) {
	if c, ok := c.(ControlConn); ok {
		raw, ctlErr := c.SyscallConn()
		if ctlErr != nil || raw == nil {
			return OneErr(ctlErr, errNotSyscallConn)
		}
		var ttlErr error
		ctlErr = raw.Control(func(fd uintptr) {
			if v4 {
				// err1 := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVTTL, 1)
				ttlErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, int(hopLimit))
			} else {
				// err1 := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVHOPLIMIT, 1)
				ttlErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, int(hopLimit))
			}
		})
		return JoinErr(ctlErr, ttlErr)
	}

	var raw4 *ipv4.PacketConn
	var raw6 *ipv6.PacketConn
	switch x := c.(type) {
	case *icmp.PacketConn:
		if v4 {
			raw4 = x.IPv4PacketConn()
		} else {
			raw6 = x.IPv6PacketConn()
		}
	case *ipv4.PacketConn:
		raw4 = x
	case *ipv6.PacketConn:
		raw6 = x
	case net.PacketConn:
		if _, ok := x.(net.Conn); ok {
			// ipv[4|6].NewPacketConn panics if the
			// passed net.PacketConn is not net.Conn
			if v4 {
				raw4 = ipv4.NewPacketConn(x)
			} else {
				raw6 = ipv6.NewPacketConn(x)
			}
		} // eventually returns error errPacketConnNotNetConn
	default: // eventually returns error errPacketConnNotNetConn
	}

	if raw4 != nil {
		err1 := raw4.SetControlMessage(ipv4.FlagTTL, true)
		err2 := raw4.SetTTL(int(hopLimit))
		return JoinErr(err1, err2)
	}
	if raw6 != nil {
		err1 := raw6.SetControlMessage(ipv6.FlagHopLimit, true)
		err2 := raw6.SetHopLimit(int(hopLimit))
		return JoinErr(err1, err2)
	}
	return errPacketConnNotNetConn
}

func extend(c MinConn) {
	if c != nil {
		_ = c.SetDeadline(time.Now().Add(timeout))
	}
}

func cleardeadline(c MinConn) {
	if c != nil {
		_ = c.SetDeadline(time.Time{})
	}
}

func payload() (t []byte, tslen int, err error) {
	randomPayload := make([]byte, payloadSize)
	_, err = rand.Read(randomPayload[:])
	if err != nil {
		return
	}
	ts := timeToBytes(time.Now())
	tslen = len(ts)
	t = append(ts, randomPayload...)
	if padlen > 0 {
		t = append(t, bytes.Repeat([]byte{1}, padlen)...)
	}
	return
}
