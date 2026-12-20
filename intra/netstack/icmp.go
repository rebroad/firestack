// Copyright (c) 2023 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package netstack

import (
	"net/netip"

	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/log"
	"github.com/celzero/firestack/intra/settings"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
)

type GICMPHandler interface {
	GBaseConnHandler
	GEchoConnHandler
}

// GICMPHopLimitHandler handles echo requests while preserving the original IP
// hop limit. It is optional so existing echo handlers retain their old API.
type GICMPHopLimitHandler interface {
	PingWithHopLimit(msg []byte, source, target netip.AddrPort, hopLimit uint8, onError func(netip.Addr, uint8, uint8)) bool
}

func pingWithHopLimit(h GICMPHandler, msg []byte, src, dst netip.AddrPort, hopLimit uint8, onError func(netip.Addr, uint8, uint8)) bool {
	if handler, ok := h.(GICMPHopLimitHandler); ok {
		return handler.PingWithHopLimit(msg, src, dst, hopLimit, onError)
	}
	return h.Ping(msg, src, dst)
}

// GDefaultEchoReplyHandler lets a handler defer a local echo request to
// gVisor's built-in responder. gVisor normally sends its own echo reply after
// delivering the packet to the custom handler, so custom replies would be
// duplicated for addresses owned by the stack.
type GDefaultEchoReplyHandler interface {
	UseDefaultEchoReply(src, dst netip.AddrPort) bool
}

// GICMPErrorHandler selects ICMP errors that must be returned to the Android
// network stack instead of being consumed by an internal gVisor UDP endpoint.
type GICMPErrorHandler interface {
	UseICMPErrorForwarding(src, dst netip.AddrPort) bool
}

// GICMPUDPErrorTranslator maps a ZeroTier-translated UDP tuple back to the
// original TUN tuple quoted by an ICMP error.
type GICMPUDPErrorTranslator interface {
	TranslateZeroTierUDPError(src, dst netip.AddrPort) (local, remote netip.AddrPort, ok bool)
}

type icmpForwarder struct {
	o string
	s *stack.Stack
	h GICMPHandler
}

// github.com/google/gvisor/blob/738e1d995f/pkg/tcpip/network/ipv4/icmp.go
// github.com/google/gvisor/blob/738e1d995f/pkg/tcpip/network/ipv6/icmp.go
func OutboundICMP(id string, s *stack.Stack, hdl GICMPHandler) {
	// remove default handlers
	s.SetTransportProtocolHandler(icmp.ProtocolNumber4, nil)
	s.SetTransportProtocolHandler(icmp.ProtocolNumber6, nil)

	if hdl == nil {
		log.E("icmp: %s: no handler", id)
		return
	}

	forwarder := newIcmpForwarder(id, s, hdl)
	s.SetTransportProtocolHandler(icmp.ProtocolNumber4, forwarder.reply4)
	s.SetTransportProtocolHandler(icmp.ProtocolNumber6, forwarder.reply6)
	// TODO: the handler must only be set for the "main" netstack
	setICMPEchoHandler(forwarder)
}

func newIcmpForwarder(owner string, s *stack.Stack, h GICMPHandler) *icmpForwarder {
	return &icmpForwarder{owner, s, h}
}

// ForwardZeroTierICMPErrorFrame forwards selected IPv4 ICMP errors received
// from a ZeroTier NIC to the Android TUN. gVisor consumes time-exceeded and
// other ICMP errors before dispatching them to the registered transport
// handler, so this must run on the Ethernet frame before it enters the stack.
func ForwardZeroTierICMPErrorFrame(s *stack.Stack, h GICMPHandler, nic tcpip.NICID, frame []byte) bool {
	if s == nil || core.IsNil(h) || len(frame) < header.EthernetMinimumSize+header.IPv4MinimumSize+header.ICMPv4MinimumSize {
		return false
	}
	if header.Ethernet(frame).Type() != header.IPv4ProtocolNumber {
		return false
	}

	ip := frame[header.EthernetMinimumSize:]
	if ip[0]>>4 != 4 {
		return false
	}
	ipHdr := header.IPv4(ip)
	ipHeaderLen := int(ipHdr.HeaderLength())
	ipTotalLen := int(ipHdr.TotalLength())
	if ipHdr.TransportProtocol() != header.ICMPv4ProtocolNumber ||
		ipHeaderLen < header.IPv4MinimumSize || ipTotalLen < ipHeaderLen+header.ICMPv4MinimumSize || ipTotalLen > len(ip) ||
		ipHdr.FragmentOffset() != 0 || ipHdr.Flags()&header.IPv4FlagMoreFragments != 0 {
		return false
	}
	ip = ip[:ipTotalLen]
	if checksum.Checksum(ip[:ipHeaderLen], 0) != 0xffff || checksum.Checksum(ip[ipHeaderLen:], 0) != 0xffff {
		return false
	}
	icmpHdr := header.ICMPv4(ip[ipHeaderLen:])
	switch icmpHdr.Type() {
	case header.ICMPv4TimeExceeded, header.ICMPv4DstUnreachable, header.ICMPv4ParamProblem:
	default:
		return false
	}
	sourceAddress := ipHdr.SourceAddress()
	remote, ok := netip.AddrFromSlice(sourceAddress.AsSlice())
	if !ok {
		return false
	}
	destinationAddress := ipHdr.DestinationAddress()
	dst, ok := netip.AddrFromSlice(destinationAddress.AsSlice())
	if !ok {
		return false
	}
	log.D("zerotier: incoming ICMPv4 error type %d from %s to %s on NIC %d", icmpHdr.Type(), remote, dst, nic)
	forwarder, ok := h.(GICMPErrorHandler)
	if !ok {
		log.D("zerotier: no ICMP error forwarder for %s => %s", remote, dst)
		return false
	}
	if !forwarder.UseICMPErrorForwarding(netip.AddrPortFrom(remote, 0), netip.AddrPortFrom(dst, 0)) {
		log.D("zerotier: ICMP error not selected for TUN forwarding: %s => %s", remote, dst)
		return false
	}

	packet := ip
	quote := ip[ipHeaderLen+header.ICMPv4MinimumSize:]
	if translator, ok := h.(GICMPUDPErrorTranslator); ok {
		if local, target, valid := zeroTierUDPErrorTuple(quote); valid {
			if appLocal, appTarget, found := translator.TranslateZeroTierUDPError(local, target); found {
				packet = rewriteZeroTierUDPError(ip, ipHeaderLen, appLocal, appTarget)
				dst = appLocal.Addr()
				log.D("zerotier: rewrote ICMPv4 error tuple %s => %s as %s => %s", local, target, appLocal, appTarget)
			} else {
				log.D("zerotier: no app UDP flow mapping for ICMP quote %s => %s", local, target)
			}
		}
	}
	return forwardICMPv4ErrorToTUN(s, packet, dst)
}

func zeroTierUDPErrorTuple(quote []byte) (local, remote netip.AddrPort, ok bool) {
	if len(quote) < header.IPv4MinimumSize || quote[0]>>4 != 4 {
		return
	}
	ip := header.IPv4(quote)
	ipHeaderLen := int(ip.HeaderLength())
	if ip.TransportProtocol() != header.UDPProtocolNumber || ipHeaderLen < header.IPv4MinimumSize || len(quote) < ipHeaderLen+header.UDPMinimumSize {
		return
	}
	udp := header.UDP(quote[ipHeaderLen:])
	sourceAddress := ip.SourceAddress()
	localAddr, valid := netip.AddrFromSlice(sourceAddress.AsSlice())
	if !valid {
		return
	}
	destinationAddress := ip.DestinationAddress()
	remoteAddr, valid := netip.AddrFromSlice(destinationAddress.AsSlice())
	if !valid {
		return
	}
	return netip.AddrPortFrom(localAddr, udp.SourcePort()), netip.AddrPortFrom(remoteAddr, udp.DestinationPort()), true
}

func rewriteZeroTierUDPError(packet []byte, outerHeaderLen int, local, remote netip.AddrPort) []byte {
	if !local.IsValid() || !remote.IsValid() || !local.Addr().Is4() || !remote.Addr().Is4() {
		return packet
	}
	out := append([]byte(nil), packet...)
	outerIP := header.IPv4(out)
	outerIP.SetDestinationAddress(tcpip.AddrFrom4(local.Addr().As4()))

	quote := out[outerHeaderLen+header.ICMPv4MinimumSize:]
	innerIP := header.IPv4(quote)
	innerHeaderLen := int(innerIP.HeaderLength())
	innerIP.SetSourceAddress(tcpip.AddrFrom4(local.Addr().As4()))
	innerIP.SetDestinationAddress(tcpip.AddrFrom4(remote.Addr().As4()))
	innerIP.SetChecksum(0)
	innerIP.SetChecksum(^innerIP.CalculateChecksum())
	innerUDP := header.UDP(quote[innerHeaderLen:])
	innerUDP.SetSourcePort(local.Port())
	innerUDP.SetDestinationPort(remote.Port())

	icmp := header.ICMPv4(out[outerHeaderLen:])
	icmp.SetChecksum(0)
	icmp.SetChecksum(^checksum.Checksum(out[outerHeaderLen:], 0))
	outerIP.SetChecksum(0)
	outerIP.SetChecksum(^outerIP.CalculateChecksum())
	return out
}

// ForwardUDPTimeExceeded synthesizes an ICMPv4 Time Exceeded response for a
// low-TTL UDP probe and writes it through the Android TUN endpoint.
func (g *GUDPConn) ForwardUDPTimeExceeded(hop netip.Addr, hopLimit uint8) bool {
	return g.ForwardUDPICMPError(hop, hopLimit, header.ICMPv4TimeExceeded, header.ICMPv4TTLExceeded)
}

// ForwardUDPICMPError returns an ICMPv4 error for a proxied low-TTL UDP probe
// through the Android TUN endpoint. Traceroute relies on the destination's
// Port Unreachable response as well as intermediate Time Exceeded responses.
func (g *GUDPConn) ForwardUDPICMPError(hop netip.Addr, hopLimit uint8, icmpType header.ICMPv4Type, icmpCode header.ICMPv4Code) bool {
	if g == nil || g.stack == nil || !hop.IsValid() || !hop.Is4() || hop.IsUnspecified() || hopLimit == 0 {
		return false
	}
	if !((icmpType == header.ICMPv4TimeExceeded && icmpCode == header.ICMPv4TTLExceeded) || icmpType == header.ICMPv4DstUnreachable) {
		return false
	}
	src := g.src.Addr().Unmap()
	dst := g.dst.Addr().Unmap()
	if !src.IsValid() || !src.Is4() || !dst.IsValid() || !dst.Is4() {
		return false
	}

	quoted := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize)
	quotedIP := header.IPv4(quoted)
	quotedIP.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(quoted)),
		TTL:         hopLimit,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(src.As4()),
		DstAddr:     tcpip.AddrFrom4(dst.As4()),
	})
	quotedIP.SetChecksum(^quotedIP.CalculateChecksum())
	quotedUDP := header.UDP(quoted[header.IPv4MinimumSize:])
	quotedUDP.Encode(&header.UDPFields{
		SrcPort: g.src.Port(),
		DstPort: g.dst.Port(),
		Length:  header.UDPMinimumSize,
	})

	packet := make([]byte, header.IPv4MinimumSize+header.ICMPv4MinimumSize+len(quoted))
	outerIP := header.IPv4(packet)
	outerIP.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(hop.As4()),
		DstAddr:     tcpip.AddrFrom4(src.As4()),
	})
	icmp := header.ICMPv4(packet[header.IPv4MinimumSize:])
	icmp.SetType(icmpType)
	icmp.SetCode(icmpCode)
	copy(packet[header.IPv4MinimumSize+header.ICMPv4MinimumSize:], quoted)
	icmp.SetChecksum(^checksum.Checksum(packet[header.IPv4MinimumSize:], 0))
	outerIP.SetChecksum(^outerIP.CalculateChecksum())

	return forwardICMPv4ErrorToTUN(g.stack, packet, src)
}

// forwardICMPProbeError sends a router error received for an external ICMP
// echo probe back through the TUN, quoting the original application packet.
func (f *icmpForwarder) forwardICMPProbeError(pkt *stack.PacketBuffer, hop netip.Addr, icmpType, icmpCode uint8) bool {
	if pkt == nil || pkt.NetworkProtocolNumber != header.IPv4ProtocolNumber || !hop.IsValid() || !hop.Is4() || hop.IsUnspecified() {
		return false
	}
	if !((icmpType == uint8(header.ICMPv4TimeExceeded) && icmpCode == uint8(header.ICMPv4TTLExceeded)) || icmpType == uint8(header.ICMPv4DstUnreachable)) {
		return false
	}
	original, err := l3l4(pkt, int64(pkt.Size()))
	if err != nil {
		log.W("icmp: v4: %s: cannot quote probe for error: %v", f.o, err)
		return false
	}
	quoted := original.Flatten()
	original.Release()
	return f.forwardICMPProbeErrorPacket(quoted, hop, icmpType, icmpCode)
}

func (f *icmpForwarder) forwardICMPProbeErrorPacket(quoted []byte, hop netip.Addr, icmpType, icmpCode uint8) bool {
	if f == nil || f.s == nil || len(quoted) < header.IPv4MinimumSize+header.ICMPv4MinimumSize || !hop.IsValid() || !hop.Is4() || hop.IsUnspecified() {
		return false
	}
	if !((icmpType == uint8(header.ICMPv4TimeExceeded) && icmpCode == uint8(header.ICMPv4TTLExceeded)) || icmpType == uint8(header.ICMPv4DstUnreachable)) {
		return false
	}
	quotedIP := header.IPv4(quoted)
	destination := quotedIP.SourceAddress()
	dst, ok := netip.AddrFromSlice(destination.AsSlice())
	if !ok || !dst.Is4() || dst.IsUnspecified() {
		return false
	}
	packet := make([]byte, header.IPv4MinimumSize+header.ICMPv4MinimumSize+len(quoted))
	outerIP := header.IPv4(packet)
	outerIP.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(hop.As4()),
		DstAddr:     tcpip.AddrFrom4(dst.As4()),
	})
	icmp := header.ICMPv4(packet[header.IPv4MinimumSize:])
	icmp.SetType(header.ICMPv4Type(icmpType))
	icmp.SetCode(header.ICMPv4Code(icmpCode))
	copy(packet[header.IPv4MinimumSize+header.ICMPv4MinimumSize:], quoted)
	icmp.SetChecksum(^checksum.Checksum(packet[header.IPv4MinimumSize:], 0))
	outerIP.SetChecksum(^outerIP.CalculateChecksum())

	return forwardICMPv4ErrorToTUN(f.s, packet, dst)
}

func forwardICMPv4ErrorToTUN(s *stack.Stack, packet []byte, dst netip.Addr) bool {
	source := header.IPv4(packet).SourceAddress()
	remote, ok := netip.AddrFromSlice(source.AsSlice())
	if !ok {
		return false
	}
	destination := tcpip.AddrFrom4([4]byte(dst.As4()))
	route, err := s.FindRoute(settings.NICID, tcpip.Address{}, destination, header.IPv4ProtocolNumber, false)
	if err != nil {
		log.W("icmp: v4: cannot forward ICMP error to TUN: %v", err)
		return false
	}
	defer route.Release()

	// WriteHeaderIncludedPacket expects the entire IP packet in Data. Keep the
	// quoted original datagram inside that packet intact; putting the outer IP
	// and ICMP headers in PacketBuffer header space makes gVisor interpret the
	// quote as the IP packet and rewrite it, invalidating the ICMP checksum.
	out := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: int(route.MaxHeaderLength()),
		Payload:            buffer.MakeWithData(packet),
	})
	out.IncRef()
	defer out.DecRef()
	out.NetworkProtocolNumber = header.IPv4ProtocolNumber
	out.TransportProtocolNumber = header.ICMPv4ProtocolNumber
	if err := route.WriteHeaderIncludedPacket(out); err != nil {
		log.W("icmp: v4: cannot write ICMP error to TUN: %v", err)
		return false
	}
	log.D("icmp: v4: forwarded ICMP error to TUN (%s => %s)", remote, dst)
	return true
}

// sendICMP: github.com/google/gvisor/blob/8035cf9ed/pkg/tcpip/transport/tcp/testing/context/context.go#L404
// parseICMP: github.com/google/gvisor/blob/8035cf9ed/pkg/tcpip/header/parse/parse.go#L194
// makeICMP: github.com/google/gvisor/blob/8035cf9ed/pkg/tcpip/tests/integration/iptables_test.go#L2100
func (f *icmpForwarder) reply4(id stack.TransportEndpointID, pkt *stack.PacketBuffer) (handled bool) {
	var err tcpip.Error

	if settings.Debug {
		log.VV("icmp: v4: %s: packet? %v", f.o, pkt)
	}

	if pkt == nil || pkt.Size() <= 0 {
		log.E("icmp: v4: %s: nil packet (%t) or size 0", f.o, pkt == nil)
		return // not handled
	}

	l4hdr := pkt.TransportHeader().Slice()
	l3hdr := pkt.NetworkHeader().Slice()
	if len(l4hdr) < header.ICMPv4MinimumSize || len(l3hdr) < header.IPv4MinimumSize {
		log.E("icmp: v4: %s: invalid packet size %d; l4hdr: %d / l3hdr:  %d", f.o, pkt.Size(), len(l4hdr), len(l3hdr))
		return // not handled
	}

	// ref: github.com/google/gvisor/blob/acf460d0d735/pkg/tcpip/stack/conntrack.go#L933
	hdr := header.ICMPv4(l4hdr)
	if hdr.Type() != header.ICMPv4Echo {
		if hdr.Type() == header.ICMPv4TimeExceeded || hdr.Type() == header.ICMPv4DstUnreachable || hdr.Type() == header.ICMPv4ParamProblem {
			src, dst := remoteAddrPort(id), localAddrPort(id)
			if handler, ok := f.h.(GICMPErrorHandler); ok && handler.UseICMPErrorForwarding(src, dst) {
				return f.forwardICMPErrorToTUN(pkt)
			}
		}
		// netstack handles other msgs except echo / ping
		log.D("icmp: v4: %s: type %v passthrough", f.o, hdr.Type())
		return // not handled
	}
	src := remoteAddrPort(id)
	dst := localAddrPort(id)
	if h, ok := f.h.(GDefaultEchoReplyHandler); ok && h.UseDefaultEchoReply(src, dst) {
		return false // let gVisor send the sole echo reply
	}
	// consult the stack-wide ICMP rate limiter; see: stackopts.go:SetNetstackOpts
	// github.com/google/gvisor/blob/738e1d995f/pkg/tcpip/network/ipv4/icmp.go
	if !f.s.AllowICMPMessage() {
		log.V("icmp: v4: %s: rate limited; dropping echo %s => %s", f.o, src, dst)
		return true // handled (silently dropped)
	}
	ipHdr := header.IPv4(l3hdr)
	replyData := stack.PayloadSince(pkt.TransportHeader())
	localAddressBroadcast := pkt.NetworkPacketInfo.LocalAddressBroadcast

	// see: github.com/google/gvisor/blob/738e1d995f/pkg/tcpip/network/ipv4/icmp.go#L371
	// As per RFC 1122 section 3.2.1.3, when a host sends any datagram, the IP
	// source address MUST be one of its own IP addresses (but not a broadcast
	// or multicast address).
	localAddr := ipHdr.DestinationAddress()
	if localAddressBroadcast || header.IsV4MulticastAddress(localAddr) {
		localAddr = tcpip.Address{}
	}

	l3 := pkt.Network() // same as ipHdr; l3.Dst == id.LocalAddr and l3.Src == id.RemoteAddr
	route, err := f.s.FindRoute(pkt.NICID, localAddr, l3.SourceAddress(), pkt.NetworkProtocolNumber, false /* multicastLoop */)
	if err != nil {
		log.W("icmp: v4: %s: no route on %v to %s <= %s; err: %v",
			f.o, pkt.NICID, l3.DestinationAddress(), l3.SourceAddress(), err)
		replyData.Release()
		return // not handled
	}

	// Check replyData size after acquiring route
	if replyData.Size() <= 0 {
		log.W("icmp: v4: %s: empty reply data; sz: (l3hdr: %d / l4hdr: %d / payload: %d)",
			f.o, len(l3hdr), len(l4hdr), replyData.Size())
		replyData.Release()
		route.Release()
		return // not handled
	}

	// github.com/google/gvisor/blob/9b4a7aa00/pkg/tcpip/network/ipv6/icmp.go#L1180
	data, derr := l4l7(pkt, route.MTU())
	if derr != nil {
		log.E("icmp: v4: %s: err getting payload: %v", f.o, derr)
		replyData.Release()
		route.Release()
		return // not handled
	}

	if settings.Debug {
		log.D("icmp: v4: %s: type %v/%v sz [%v]; src(%v) => dst(%v)",
			f.o, hdr.Type(), hdr.Code(), len(data), src, dst)
	}

	// always forward in a goroutine to avoid blocking netstack
	// see: netstack/dispatcher.go:newReadvDispatcher
	pkt.IncRef()

	core.Go("icmp4.pinger."+f.o, func() {
		defer replyData.Release()
		defer route.Release()
		defer pkt.DecRef()

		forwardedProbeError := false
		pinged := pingWithHopLimit(f.h, data, src, dst, ipHdr.TTL(), func(hop netip.Addr, typ, code uint8) {
			forwardedProbeError = f.forwardICMPProbeError(pkt, hop, typ, code)
		})
		if forwardedProbeError {
			return // the router's ICMP error has already been forwarded to the TUN
		}
		if !pinged { // unreachable
			err = f.icmpErr4(pkt, header.ICMPv4DstUnreachable, header.ICMPv4HostUnreachable)
		} else { // reachable
			originRef := replyData.AsSlice()
			replyBuf := buffer.NewViewSize(len(originRef))
			replyRef := replyBuf.AsSlice()

			copy(replyRef[4:], originRef[4:])
			replyICMPHdr := header.ICMPv4(replyRef)
			replyICMPHdr.SetType(header.ICMPv4EchoReply)
			replyICMPHdr.SetCode(0) // EchoReply must have Code=0.
			replyICMPHdr.SetChecksum(^checksum.Checksum(replyRef, 0))

			var replyPkt *stack.PacketBuffer = stack.NewPacketBuffer(stack.PacketBufferOptions{
				ReserveHeaderBytes: int(route.MaxHeaderLength()),
				Payload:            buffer.MakeWithView(replyBuf),
			})
			replyPkt.NICID = pkt.NICID
			defer replyPkt.DecRef()

			if settings.Debug {
				log.D("icmp: v4: %s: ok type %v/%v sz[%d] from %v <= %v",
					f.o, replyICMPHdr.Type(), replyICMPHdr.Code(), len(replyICMPHdr), src, dst)
			}
			// github.com/google/gvisor/blob/738e1d995f/pkg/tcpip/network/ipv4/icmp.go#L794
			err = route.WritePacket(stack.NetworkHeaderParams{
				Protocol: header.ICMPv4ProtocolNumber,
				TTL:      route.DefaultTTL(),
			}, replyPkt)
		}
		loge(err)("icmp: v4: %s: wrote reply to tun; err? %v", f.o, err)
	})

	return true // handled
}

// forwardICMPErrorToTUN copies a routed ICMP error from a secondary NIC to the
// Android TUN NIC. The external UDP socket that received the probe is internal
// to gVisor; Android applications (including traceroute) can only observe the
// ICMP error after it is written back through the TUN descriptor.
func (f *icmpForwarder) forwardICMPErrorToTUN(pkt *stack.PacketBuffer) bool {
	if pkt.NICID == settings.NICID {
		return false
	}
	networkHeader := pkt.NetworkHeader().Slice()
	transportHeader := pkt.TransportHeader().Slice()
	if len(networkHeader) < header.IPv4MinimumSize || len(transportHeader) < header.ICMPv4MinimumSize {
		return false
	}
	remote := pkt.Network().DestinationAddress()
	route, err := f.s.FindRoute(settings.NICID, tcpip.Address{}, remote, header.IPv4ProtocolNumber, false)
	if err != nil {
		log.W("icmp: v4: %s: cannot forward ZeroTier error to TUN: %v", f.o, err)
		return false
	}
	defer route.Release()

	raw := make([]byte, 0, len(networkHeader)+len(transportHeader)+pkt.Data().Size())
	raw = append(raw, networkHeader...)
	raw = append(raw, transportHeader...)
	data := pkt.Data().ToBuffer()
	raw = append(raw, data.Flatten()...)
	data.Release()
	out := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
	out.IncRef()
	defer out.DecRef()
	if err := route.WriteHeaderIncludedPacket(out); err != nil {
		log.W("icmp: v4: %s: cannot write ZeroTier error to TUN: %v", f.o, err)
		return false
	}
	log.D("icmp: v4: %s: forwarded ICMP error to TUN (%s => %s)", f.o,
		pkt.Network().SourceAddress(), remote)
	return true
}

func (f *icmpForwarder) reply6(id stack.TransportEndpointID, pkt *stack.PacketBuffer) (handled bool) {
	if settings.Debug {
		log.VV("icmp: v6: %s: packet? %v", f.o, pkt)
	}

	if pkt == nil || pkt.Size() <= 0 {
		log.E("icmp: v6: %s: nil packet (%t) or sz <= 0", f.o, pkt == nil)
		return // not handled
	}

	l4hdr := pkt.TransportHeader().Slice()
	l3hdr := pkt.NetworkHeader().Slice()
	if len(l4hdr) < header.ICMPv6MinimumSize || len(l3hdr) < header.IPv6MinimumSize {
		log.E("icmp: v6: %s: invalid packet size %d; l3hdr: %d / l4hdr: %d", f.o, pkt.Size(), len(l3hdr), len(l4hdr))
		return // not handled
	}

	hdr := header.ICMPv6(l4hdr)
	if hdr.Type() != header.ICMPv6EchoRequest {
		log.D("icmp: v6: %s: type %v/%v passthrough", f.o, hdr.Type(), hdr.Code())
		return // netstack to handle other msgs except echo / ping
	}
	src := remoteAddrPort(id)
	dst := localAddrPort(id)
	if h, ok := f.h.(GDefaultEchoReplyHandler); ok && h.UseDefaultEchoReply(src, dst) {
		return false // let gVisor send the sole echo reply
	}

	l3 := pkt.Network() // l3.Dst == id.LocalAddr and l3.Src == id.RemoteAddr

	// consult the stack-wide ICMP rate limiter before; see: stackopts.go:SetNetstackOpts
	// github.com/google/gvisor/blob/738e1d995f/pkg/tcpip/network/ipv6/icmp.go
	if !f.s.AllowICMPMessage() {
		log.V("icmp: v6: %s: rate limited; dropping echo %s => %s", f.o, l3.DestinationAddress(), l3.SourceAddress())
		return true // handled (silently dropped)
	}

	route, err := f.s.FindRoute(pkt.NICID, l3.DestinationAddress(), l3.SourceAddress(), pkt.NetworkProtocolNumber, false)
	if err != nil {
		log.W("icmp: v6: %s: no route on %v to %s <= %s", f.o, pkt.NICID, l3.DestinationAddress(), l3.SourceAddress())
		return // not handled
	}

	// github.com/google/gvisor/blob/9b4a7aa00/pkg/tcpip/network/ipv6/icmp.go#L1180
	data, derr := l4l7(pkt, route.MTU())
	if derr != nil || len(data) <= 0 {
		log.E("icmp: v6: %s: payload (sz: %d) err: %v", f.o, len(data), derr)
		route.Release()
		return // not handled; route released above, l4l7 cleans up internally
	}

	if settings.Debug {
		log.D("icmp: v6: %s: type %v/%v sz[l4: %d / payload: %d] from src(%v) => dst(%v)",
			f.o, hdr.Type(), hdr.Code(), len(l4hdr), len(data), src, dst)
	}

	// always forward in a goroutine to avoid blocking netstack
	// see: netstack/dispatcher.go:newReadvDispatcher
	pkt.IncRef()

	core.Go("icmp6.pinger."+f.o, func() {
		defer route.Release()
		defer pkt.DecRef()

		var err tcpip.Error
		forwardedProbeError := false
		pinged := pingWithHopLimit(f.h, data, src, dst, header.IPv6(l3hdr).HopLimit(), func(hop netip.Addr, typ, code uint8) {
			forwardedProbeError = f.forwardICMPProbeError(pkt, hop, typ, code)
		})
		if forwardedProbeError {
			return // the router's ICMP error has already been forwarded to the TUN
		}
		if !pinged { // unreachable
			err = f.icmpErr6(id, pkt, header.ICMPv6DstUnreachable, header.ICMPv6NetworkUnreachable)
		} else { // reachable
			// ICMPv6EchoMinimumSize is 8: type(1) + code(1) + checksum(2) + ident(2) + seq(2)
			replyPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				ReserveHeaderBytes: int(route.MaxHeaderLength()) + header.ICMPv6EchoMinimumSize,
				Payload:            pkt.Data().ToBuffer(),
			})
			defer replyPkt.DecRef()
			replyHdr := header.ICMPv6(replyPkt.TransportHeader().Push(header.ICMPv6EchoMinimumSize))
			replyPkt.TransportProtocolNumber = header.ICMPv6ProtocolNumber
			copy(replyHdr, hdr)
			replyHdr.SetType(header.ICMPv6EchoReply)
			replyHdr.SetCode(0) // RFC 4443: Echo Reply must have Code=0
			replyData := replyPkt.Data()
			replyHdr.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
				Header:      replyHdr,
				Src:         route.LocalAddress(),  // or id.LocalAddress
				Dst:         route.RemoteAddress(), // or id.RemoteAddress
				PayloadCsum: replyData.Checksum(),
				PayloadLen:  replyData.Size(),
			}))

			if settings.Debug {
				log.D("icmp: v6: %s: ok type %v/%v sz[%d] from %v <= %v",
					f.o, replyHdr.Type(), replyHdr.Code(), len(replyHdr), src, dst)
			}
			// github.com/google/gvisor/blob/738e1d995f/pkg/tcpip/network/ipv6/icmp.go#L694
			replyclass, _ := l3.TOS()
			err = route.WritePacket(stack.NetworkHeaderParams{
				Protocol: header.ICMPv6ProtocolNumber,
				TTL:      route.DefaultTTL(),
				TOS:      replyclass,
			}, replyPkt)
		}
		loge(err)("icmp: v6: %s: wrote reply to tun; err? %v", f.o, err)
	})

	return true
}

// from: github.com/google/gvisor/blob/19ab27f98/pkg/tcpip/network/ipv4/icmp.go#L609
func (f *icmpForwarder) icmpErr4(pkt *stack.PacketBuffer, icmpType header.ICMPv4Type, icmpCode header.ICMPv4Code) tcpip.Error {
	origIPHdr := header.IPv4(pkt.NetworkHeader().Slice())
	origIPHdrSrc := origIPHdr.SourceAddress()
	origIPHdrDst := origIPHdr.DestinationAddress()

	// TODO(gvisor.dev/issues/4058): Make sure we don't send ICMP errors in
	// response to a non-initial fragment, but it currently can not happen.
	if pkt.NetworkPacketInfo.LocalAddressBroadcast || header.IsV4MulticastAddress(origIPHdrDst) || origIPHdrSrc == header.IPv4Any {
		log.W("icmp: v4: %s: skip broadcast/multicast dst(%s) <= src(%s)", f.o, origIPHdrDst, origIPHdrSrc)
		return &tcpip.ErrAddressFamilyNotSupported{}
	}

	transportHeader := pkt.TransportHeader().Slice()

	// Don't respond to icmp error packets.
	if origIPHdr.Protocol() == uint8(header.ICMPv4ProtocolNumber) {
		// We need to decide to explicitly name the packets we can respond to or
		// the ones we can not respond to. The decision is somewhat arbitrary and
		// if problems arise this could be reversed. It was judged less of a breach
		// of protocol to not respond to unknown non-error packets than to respond
		// to unknown error packets so we take the first approach.
		if len(transportHeader) < header.ICMPv4MinimumSize {
			log.D("icmp: v4: %s: l4 header too small: %d", f.o, len(transportHeader))
			return &tcpip.ErrMalformedHeader{}
		}
		x := header.ICMPv4(transportHeader)
		switch x.Type() {
		case
			header.ICMPv4EchoReply,
			header.ICMPv4Echo,
			header.ICMPv4Timestamp,
			header.ICMPv4TimestampReply,
			header.ICMPv4InfoRequest,
			header.ICMPv4InfoReply:
		default:
			// Assume any type we don't know about may be an error type.
			log.W("icmp: v4: %s: skip ICMP error packet %d", f.o, x.Type())
			return &tcpip.ErrNotSupported{}
		}
	}

	var pointer byte = 0 // only needed for param problem packets
	switch icmpCode {
	case header.ICMPv4NetProhibited:
	case header.ICMPv4HostProhibited:
	case header.ICMPv4AdminProhibited:
	case header.ICMPv4PortUnreachable:
	case header.ICMPv4ProtoUnreachable:
	case header.ICMPv4NetUnreachable: // or:  header.ICMPv4TTLExceeded, header.ICMPv4CodeUnused
	case header.ICMPv4HostUnreachable: // or: header.ICMPv4ReassemblyTimeout
	case header.ICMPv4FragmentationNeeded:
	default:
		log.W("icmp: v4: %s: unsupported code %d", f.o, icmpCode)
		return &tcpip.ErrNotSupported{}
	}

	// origIPDst == id.LocalAddr and origIPSrc == id.RemoteAddr
	route, err := f.s.FindRoute(pkt.NICID, origIPHdrDst, origIPHdrSrc, pkt.NetworkProtocolNumber, false)
	if err != nil {
		log.W("icmp: v4: %s: no route on %v to %s <= %s", f.o, pkt.NICID, origIPHdrDst, origIPHdrSrc)
		return &tcpip.ErrNoNet{}
	}
	defer route.Release()

	// Now work out how much of the triggering packet we should return.
	// As per RFC 1812 Section 4.3.2.3
	//
	//   ICMP datagram SHOULD contain as much of the original
	//   datagram as possible without the length of the ICMP
	//   datagram exceeding 576 bytes.
	//
	// NOTE: The above RFC referenced is different from the original
	// recommendation in RFC 1122 and RFC 792 where it mentioned that at
	// least 8 bytes of the payload must be included. Today linux and other
	// systems implement the RFC 1812 definition and not the original
	// requirement. We treat 8 bytes as the minimum but will try send more.
	mtu := int(route.MTU())
	const maxIPData = header.IPv4MinimumProcessableDatagramSize - header.IPv4MinimumSize
	if mtu > maxIPData {
		mtu = maxIPData
	}
	available := mtu - header.ICMPv4MinimumSize
	needed := len(origIPHdr) + header.ICMPv4MinimumErrorPayloadSize
	payloadLen := len(origIPHdr) + len(transportHeader) + pkt.Data().Size()

	if available < needed {
		log.W("icmp: v4: %s: no space for orig IP header has: %d < want: %d; total %d",
			f.o, available, needed, payloadLen)
		return &tcpip.ErrNoBufferSpace{}
	}

	if payloadLen > available {
		payloadLen = available
	}

	// The buffers used by pkt may be used elsewhere in the system.
	// For example, an AF_RAW or AF_PACKET socket may use what the transport
	// protocol considers an unreachable destination. Thus we deep copy pkt to
	// prevent multiple ownership and SR errors. The new copy is a vectorized
	// view with the entire incoming IP packet reassembled and truncated as
	// required. This is now the payload of the new ICMP packet and no longer
	// considered a packet in its own right.

	payload, perr := l3l4(pkt, int64(payloadLen))
	if perr != nil {
		log.E("icmp: v4: %s: err getting payload: %v", f.o, perr)
		return &tcpip.ErrNoBufferSpace{}
	}

	icmpPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: int(route.MaxHeaderLength()) + header.ICMPv4MinimumSize,
		Payload:            payload,
	})
	// WriteHeaderIncludedPacket consumes one reference; IncRef keeps
	// the deferred DecRef safe.
	icmpPkt.IncRef()
	defer icmpPkt.DecRef()

	icmpPkt.TransportProtocolNumber = header.ICMPv4ProtocolNumber

	icmpHdr := header.ICMPv4(icmpPkt.TransportHeader().Push(header.ICMPv4MinimumSize))
	icmpHdr.SetCode(icmpCode)
	icmpHdr.SetType(icmpType)
	icmpHdr.SetPointer(pointer)
	icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr, icmpPkt.Data().Checksum()))

	werr := route.WriteHeaderIncludedPacket(icmpPkt)

	loge(werr)("icmp: v4: %s: sent %d bytes to tun; err? %v", f.o, icmpPkt.Size(), werr)

	return werr
}

// from: github.com/google/gvisor/blob/19ab27f98/pkg/tcpip/network/ipv6/icmp.go#L1055
func (f *icmpForwarder) icmpErr6(id stack.TransportEndpointID, pkt *stack.PacketBuffer, icmpType header.ICMPv6Type, icmpCode header.ICMPv6Code) tcpip.Error {
	origIPHdr := header.IPv6(pkt.NetworkHeader().Slice())
	origIPHdrSrc := origIPHdr.SourceAddress()
	origIPHdrDst := origIPHdr.DestinationAddress()

	// Only send ICMP error if the address is not a multicast v6
	// address and the source is not the unspecified address.
	//
	// There are exceptions to this rule.
	// See: point e.3) RFC 4443 section-2.4
	//
	//	 (e) An ICMPv6 error message MUST NOT be originated as a result of
	//       receiving the following:
	//
	//       (e.1) An ICMPv6 error message.
	//
	//       (e.2) An ICMPv6 redirect message [IPv6-DISC].
	//
	//       (e.3) A packet destined to an IPv6 multicast address.  (There are
	//             two exceptions to this rule: (1) the Packet Too Big Message
	//             (Section 3.2) to allow Path MTU discovery to work for IPv6
	//             multicast, and (2) the Parameter Problem Message, Code 2
	//             (Section 3.4) reporting an unrecognized IPv6 option (see
	//             Section 4.2 of [IPv6]) that has the Option Type highest-
	//             order two bits set to 10).
	//
	allowResponseToMulticast := false // TODO: reason.respondsToMulticast()
	isOrigDstMulticast := header.IsV6MulticastAddress(origIPHdrDst)
	if (!allowResponseToMulticast && isOrigDstMulticast) || origIPHdrSrc == header.IPv6Any {
		log.W("icmp: v6: %s: skip multicast dst(%s) <= src(%s)", f.o, origIPHdrDst, origIPHdrSrc)
		return &tcpip.ErrAddressFamilyNotSupported{}
	}

	if pkt.TransportProtocolNumber == header.ICMPv6ProtocolNumber {
		if typ := header.ICMPv6(pkt.TransportHeader().Slice()).Type(); typ.IsErrorType() || typ == header.ICMPv6RedirectMsg {
			log.W("icmp: v6: %s: skip ICMP error packet %d", f.o, typ)
			return nil
		}
	}

	var pointer uint32 = 0 // TODO: must be set for param problem packets
	switch icmpCode {
	// TODO: handle ICMPv6ParamProblem; determine reason.code, reason.pointer
	case header.ICMPv6Prohibited: // ICMPv6DstUnreachable
	case header.ICMPv6PortUnreachable: // ICMPv6DstUnreachable
	case header.ICMPv6NetworkUnreachable: // ICMPv6DstUnreachable
		// or: ICMPv6HopLimitExceeded/ICMPv6UnusedCode -> ICMPv6TimeLimitExceeded
		// or: ICMPv6ReassemblyTimeout -> ICMPv6PacketTooBig
	case header.ICMPv6AddressUnreachable: // ICMPv6DstUnreachable
	default:
		log.W("icmp: v6: %s: unsupported code %d", f.o, icmpCode)
		return &tcpip.ErrNotSupported{}
	}

	// origIPDst == id.LocalAddr and origIPSrc == id.RemoteAddr
	route, err := f.s.FindRoute(pkt.NICID, origIPHdrDst, origIPHdrSrc, pkt.NetworkProtocolNumber, false)
	if err != nil {
		log.W("icmp: v6: %s: no route on %v to %s <= %s", f.o, pkt.NICID, origIPHdrDst, origIPHdrSrc)
		return &tcpip.ErrNoNet{}
	}
	defer route.Release()

	network, transport := pkt.NetworkHeader().View(), pkt.TransportHeader().View()
	// Release buffer views when function returns
	defer network.Release()
	defer transport.Release()

	// As per RFC 4443 section 2.4
	//
	//    (c) Every ICMPv6 error message (type < 128) MUST include
	//    as much of the IPv6 offending (invoking) packet (the
	//    packet that caused the error) as possible without making
	//    the error message packet exceed the minimum IPv6 MTU
	//    [IPv6].
	mtu := int(route.MTU())
	const maxIPv6Data = header.IPv6MinimumMTU - header.IPv6FixedHeaderSize
	if mtu > maxIPv6Data {
		mtu = maxIPv6Data
	}
	available := mtu - header.ICMPv6ErrorHeaderSize
	needed := header.IPv6MinimumSize
	payloadLen := network.Size() + transport.Size() + pkt.Data().Size()
	if available < needed {
		log.W("icmp: v6: %s: no space for orig IP header; has: %d < want: %d; total %d",
			f.o, available, needed, payloadLen)
		return &tcpip.ErrNoBufferSpace{}
	}
	if payloadLen > available {
		payloadLen = available
	}

	payload, perr := l3l4(pkt, int64(payloadLen))
	if perr != nil {
		log.E("icmp: v6: %s: err getting payload: %v", f.o, perr)
		return &tcpip.ErrNoBufferSpace{}
	}

	icmpPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: int(route.MaxHeaderLength()) + header.ICMPv6ErrorHeaderSize,
		Payload:            payload,
	})
	icmpPkt.TransportProtocolNumber = header.ICMPv6ProtocolNumber
	// WriteHeaderIncludedPacket consumes one reference; IncRef keeps
	// the deferred DecRef safe.
	icmpPkt.IncRef()
	defer icmpPkt.DecRef()

	icmpHdr := header.ICMPv6(icmpPkt.TransportHeader().Push(header.ICMPv6DstUnreachableMinimumSize))
	icmpHdr.SetType(icmpType)
	icmpHdr.SetCode(icmpCode)
	icmpHdr.SetTypeSpecific(pointer)

	pktData := icmpPkt.Data()
	icmpHdr.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header:      icmpHdr,
		Src:         id.LocalAddress,
		Dst:         id.RemoteAddress,
		PayloadCsum: pktData.Checksum(),
		PayloadLen:  pktData.Size(),
	}))

	werr := route.WriteHeaderIncludedPacket(icmpPkt)

	loge(werr)("icmp: v6: %s: sent %d bytes to tun; err? %v", f.o, icmpPkt.Size(), werr)

	return werr
}

func loge(err tcpip.Error) (f log.LogFn) {
	f = log.E
	if err == nil {
		f = log.V
	}
	return
}

func l4l7(pkt *stack.PacketBuffer, sz uint32) ([]byte, error) {
	r := make([]byte, 0, sz)
	din := buffer.MakeWithData(r)
	l4 := pkt.TransportHeader().View()
	if err := din.Append(l4); err != nil {
		log.E("icmp: l4l7: err appending transport header: %v", err)
		din.Release()
		return nil, err
	}
	l7 := pkt.Data().ToBuffer()
	din.Merge(&l7)       // l4 + l7; din now owns l4's chunks + l7's chunks
	out := din.Flatten() // flatten allocates a new []byte copying the data
	din.Release()        // release buffer chunks; out is the owned copy
	return out, nil
}

func l3l4(pkt *stack.PacketBuffer, sz int64) (b buffer.Buffer, err error) {
	l3 := pkt.NetworkHeader().View()
	l4 := pkt.TransportHeader().View()
	combined := buffer.MakeWithView(l3)
	if err = combined.Append(l4); err != nil {
		combined.Release()
		return
	}
	payload := pkt.Data().ToBuffer()
	combined.Merge(&payload)
	combined.Truncate(sz)
	b = combined // caller takes ownership of the returned buffer
	return
}
