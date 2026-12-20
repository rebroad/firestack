// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package netstack

import (
	"net/netip"
	"testing"

	"github.com/celzero/firestack/intra/settings"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type icmpErrorTestHandler struct{}

func (icmpErrorTestHandler) OpenConns() string                                { return "" }
func (icmpErrorTestHandler) CloseConns([]string) []string                     { return nil }
func (icmpErrorTestHandler) End()                                             {}
func (icmpErrorTestHandler) Reset()                                           {}
func (icmpErrorTestHandler) Ping([]byte, netip.AddrPort, netip.AddrPort) bool { return false }
func (icmpErrorTestHandler) UseICMPErrorForwarding(_, dst netip.AddrPort) bool {
	return dst.Addr() == netip.MustParseAddr("192.168.194.7")
}
func (icmpErrorTestHandler) TranslateZeroTierUDPError(src, dst netip.AddrPort) (netip.AddrPort, netip.AddrPort, bool) {
	if src != netip.MustParseAddrPort("192.168.194.7:40000") || dst != netip.MustParseAddrPort("8.8.8.8:33434") {
		return netip.AddrPort{}, netip.AddrPort{}, false
	}
	return netip.MustParseAddrPort("10.111.222.1:12345"), dst, true
}

func TestZeroTierICMPTimeExceededIsForwardedToTun(t *testing.T) {
	s := NewNetstack()
	defer s.Close()

	tun := channel.New(1, 1500, "")
	if err := s.CreateNIC(settings.NICID, tun); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSpoofing(settings.NICID, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPromiscuousMode(settings.NICID, true); err != nil {
		t.Fatal(err)
	}
	if err := s.AddProtocolAddress(settings.NICID, tcpip.ProtocolAddress{
		Protocol: header.IPv4ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4([4]byte{10, 111, 222, 3}),
			PrefixLen: 32,
		},
	}, stack.AddressProperties{PEB: stack.CanBePrimaryEndpoint}); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable(DefaultRoutes())

	local := tcpip.AddrFrom4([4]byte{192, 168, 194, 7})
	remote := tcpip.AddrFrom4([4]byte{192, 168, 194, 3})
	inner := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize)
	innerIP := header.IPv4(inner)
	innerIP.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(inner)),
		TTL:         1,
		Protocol:    uint8(udp.ProtocolNumber),
		SrcAddr:     local,
		DstAddr:     tcpip.AddrFrom4([4]byte{8, 8, 8, 8}),
	})
	innerIP.SetChecksum(^innerIP.CalculateChecksum())
	innerUDP := header.UDP(inner[header.IPv4MinimumSize:])
	innerUDP.Encode(&header.UDPFields{SrcPort: 40000, DstPort: 33434, Length: header.UDPMinimumSize})

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.IPv4MinimumSize + header.ICMPv4MinimumSize,
		Payload:            buffer.MakeWithData(inner),
	})
	defer pkt.DecRef()
	pkt.NICID = 2
	pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
	pkt.TransportProtocolNumber = header.ICMPv4ProtocolNumber
	ip := header.IPv4(pkt.NetworkHeader().Push(header.IPv4MinimumSize))
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(header.IPv4MinimumSize + header.ICMPv4MinimumSize + len(inner)),
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     remote,
		DstAddr:     local,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	icmpHeader := header.ICMPv4(pkt.TransportHeader().Push(header.ICMPv4MinimumSize))
	icmpHeader.SetType(header.ICMPv4TimeExceeded)
	icmpHeader.SetCode(header.ICMPv4TTLExceeded)
	icmpHeader.SetChecksum(header.ICMPv4Checksum(icmpHeader, pkt.Data().Checksum()))

	raw := append([]byte(nil), pkt.NetworkHeader().Slice()...)
	raw = append(raw, pkt.TransportHeader().Slice()...)
	quoted := pkt.Data().ToBuffer()
	raw = append(raw, quoted.Flatten()...)
	quoted.Release()
	frame := make([]byte, header.EthernetMinimumSize+len(raw))
	header.Ethernet(frame).Encode(&header.EthernetFields{
		SrcAddr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 3}),
		DstAddr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 7}),
		Type:    header.IPv4ProtocolNumber,
	})
	copy(frame[header.EthernetMinimumSize:], raw)
	if !ForwardZeroTierICMPErrorFrame(s, icmpErrorTestHandler{}, pkt.NICID, frame) {
		t.Fatal("ZeroTier ICMP error was not forwarded")
	}

	out := tun.Read()
	if out == nil {
		t.Fatal("no ICMP error reached the TUN NIC")
	}
	defer out.DecRef()
	outIP := header.IPv4(out.NetworkHeader().Slice())
	if got := checksum.Checksum(outIP, 0); got != 0xffff {
		t.Fatalf("outer IPv4 checksum = %#x; want %#x", got, 0xffff)
	}
	if got := outIP.SourceAddress(); got != remote {
		t.Fatalf("ICMP source = %s; want %s", got, remote)
	}
	appLocal := tcpip.AddrFrom4([4]byte{10, 111, 222, 1})
	if got := outIP.DestinationAddress(); got != appLocal {
		t.Fatalf("ICMP destination = %s; want %s", got, appLocal)
	}
	payload, ok := out.Data().PullUp(out.Data().Size())
	if !ok {
		t.Fatal("ICMP packet payload is too short")
	}
	if got := checksum.Checksum(payload, 0); got != 0xffff {
		t.Fatalf("outer ICMP checksum = %#x; want %#x", got, 0xffff)
	}
	outICMP := header.ICMPv4(payload[:header.ICMPv4MinimumSize])
	if got := outICMP.Type(); got != header.ICMPv4TimeExceeded {
		t.Fatalf("ICMP type = %d; want Time Exceeded", got)
	}
	quote := payload[header.ICMPv4MinimumSize:]
	if got := header.IPv4(quote).TotalLength(); got != uint16(len(inner)) {
		t.Fatalf("quoted IPv4 total length = %d; want %d", got, len(inner))
	}
	if got := header.IPv4(quote).SourceAddress(); got != appLocal {
		t.Fatalf("quoted IPv4 source = %s; want %s", got, appLocal)
	}
	if got := header.IPv4(quote).DestinationAddress(); got != tcpip.AddrFrom4([4]byte{8, 8, 8, 8}) {
		t.Fatalf("quoted IPv4 destination = %s; want 8.8.8.8", got)
	}
	if got := header.UDP(quote[header.IPv4MinimumSize:]).SourcePort(); got != 12345 {
		t.Fatalf("quoted UDP source port = %d; want 12345", got)
	}
	if got := header.UDP(quote[header.IPv4MinimumSize:]).DestinationPort(); got != 33434 {
		t.Fatalf("quoted UDP destination port = %d; want 33434", got)
	}
	if got := out.NetworkProtocolNumber; got != header.IPv4ProtocolNumber {
		t.Fatalf("network protocol = %d; want IPv4", got)
	}
}

func TestDirectUDPTimeExceededIsForwardedToTun(t *testing.T) {
	s := NewNetstack()
	defer s.Close()

	tun := channel.New(1, 1500, "")
	if err := s.CreateNIC(settings.NICID, tun); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSpoofing(settings.NICID, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPromiscuousMode(settings.NICID, true); err != nil {
		t.Fatal(err)
	}
	appLocal := netip.MustParseAddrPort("10.111.222.3:40000")
	target := netip.MustParseAddrPort("8.8.8.8:33434")
	if err := s.AddProtocolAddress(settings.NICID, tcpip.ProtocolAddress{
		Protocol: header.IPv4ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4([4]byte{10, 111, 222, 3}),
			PrefixLen: 32,
		},
	}, stack.AddressProperties{PEB: stack.CanBePrimaryEndpoint}); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable(DefaultRoutes())

	gconn := &GUDPConn{stack: s, src: appLocal, dst: target}
	hop := netip.MustParseAddr("10.1.20.1")
	if !gconn.ForwardUDPTimeExceeded(hop, 1) {
		t.Fatal("ICMP Time Exceeded was not forwarded")
	}

	out := tun.Read()
	if out == nil {
		t.Fatal("no ICMP error reached the TUN NIC")
	}
	defer out.DecRef()
	outIP := header.IPv4(out.NetworkHeader().Slice())
	if got := checksum.Checksum(outIP, 0); got != 0xffff {
		t.Fatalf("outer IPv4 checksum = %#x; want %#x", got, 0xffff)
	}
	if got := outIP.SourceAddress(); got != tcpip.AddrFrom4(hop.As4()) {
		t.Fatalf("ICMP source = %s; want %s", got, hop)
	}
	if got := outIP.DestinationAddress(); got != tcpip.AddrFrom4(appLocal.Addr().As4()) {
		t.Fatalf("ICMP destination = %s; want %s", got, appLocal.Addr())
	}
	payload, ok := out.Data().PullUp(out.Data().Size())
	if !ok {
		t.Fatal("ICMP packet payload is too short")
	}
	if got := checksum.Checksum(payload, 0); got != 0xffff {
		t.Fatalf("outer ICMP checksum = %#x; want %#x", got, 0xffff)
	}
	outICMP := header.ICMPv4(payload[:header.ICMPv4MinimumSize])
	if got := outICMP.Type(); got != header.ICMPv4TimeExceeded {
		t.Fatalf("ICMP type = %d; want Time Exceeded", got)
	}
	quote := payload[header.ICMPv4MinimumSize:]
	quotedIP := header.IPv4(quote)
	if got := quotedIP.TTL(); got != 1 {
		t.Fatalf("quoted TTL = %d; want 1", got)
	}
	if got := quotedIP.SourceAddress(); got != tcpip.AddrFrom4(appLocal.Addr().As4()) {
		t.Fatalf("quoted source = %s; want %s", got, appLocal.Addr())
	}
	if got := quotedIP.DestinationAddress(); got != tcpip.AddrFrom4(target.Addr().As4()) {
		t.Fatalf("quoted destination = %s; want %s", got, target.Addr())
	}
	quotedUDP := header.UDP(quote[header.IPv4MinimumSize:])
	if got := quotedUDP.SourcePort(); got != appLocal.Port() {
		t.Fatalf("quoted UDP source port = %d; want %d", got, appLocal.Port())
	}
	if got := quotedUDP.DestinationPort(); got != target.Port() {
		t.Fatalf("quoted UDP destination port = %d; want %d", got, target.Port())
	}
}

func TestICMPEchoTimeExceededIsForwardedToTun(t *testing.T) {
	s := NewNetstack()
	defer s.Close()
	tun := channel.New(1, 1500, "")
	if err := s.CreateNIC(settings.NICID, tun); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSpoofing(settings.NICID, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPromiscuousMode(settings.NICID, true); err != nil {
		t.Fatal(err)
	}
	app := tcpip.AddrFrom4([4]byte{10, 111, 222, 3})
	remote := tcpip.AddrFrom4([4]byte{8, 8, 8, 8})
	if err := s.AddProtocolAddress(settings.NICID, tcpip.ProtocolAddress{
		Protocol: header.IPv4ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   app,
			PrefixLen: 32,
		},
	}, stack.AddressProperties{PEB: stack.CanBePrimaryEndpoint}); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable(DefaultRoutes())

	payload := []byte{0, 0, 0, 0, 0, 1, 0, 1}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.IPv4MinimumSize + header.ICMPv4MinimumSize,
		Payload:            buffer.MakeWithData(payload),
	})
	defer pkt.DecRef()
	pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
	pkt.TransportProtocolNumber = header.ICMPv4ProtocolNumber
	ip := header.IPv4(pkt.NetworkHeader().Push(header.IPv4MinimumSize))
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(header.IPv4MinimumSize + header.ICMPv4MinimumSize + len(payload)),
		TTL:         1,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     app,
		DstAddr:     remote,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	request := header.ICMPv4(pkt.TransportHeader().Push(header.ICMPv4MinimumSize))
	request.SetType(header.ICMPv4Echo)
	request.SetCode(0)
	request.SetChecksum(header.ICMPv4Checksum(request, pkt.Data().Checksum()))

	f := &icmpForwarder{o: "test", s: s}
	hop := netip.MustParseAddr("10.1.20.1")
	if !f.forwardICMPProbeError(pkt, hop, uint8(header.ICMPv4TimeExceeded), uint8(header.ICMPv4TTLExceeded)) {
		t.Fatal("ICMP Time Exceeded was not forwarded")
	}

	out := tun.Read()
	if out == nil {
		t.Fatal("no ICMP error reached the TUN NIC")
	}
	defer out.DecRef()
	outIP := header.IPv4(out.NetworkHeader().Slice())
	if got := outIP.SourceAddress(); got != tcpip.AddrFrom4(hop.As4()) {
		t.Fatalf("ICMP source = %s; want %s", got, hop)
	}
	if got := outIP.DestinationAddress(); got != app {
		t.Fatalf("ICMP destination = %s; want %s", got, app)
	}
	data, ok := out.Data().PullUp(out.Data().Size())
	if !ok {
		t.Fatal("ICMP error payload is too short")
	}
	if got := checksum.Checksum(data, 0); got != 0xffff {
		t.Fatalf("ICMP checksum = %#x; want %#x", got, 0xffff)
	}
	if got := header.ICMPv4(data[:header.ICMPv4MinimumSize]).Type(); got != header.ICMPv4TimeExceeded {
		t.Fatalf("ICMP type = %d; want Time Exceeded", got)
	}
	quote := data[header.ICMPv4MinimumSize:]
	if got := header.IPv4(quote).TTL(); got != 1 {
		t.Fatalf("quoted TTL = %d; want 1", got)
	}
	if got := header.IPv4(quote).Protocol(); got != uint8(header.ICMPv4ProtocolNumber) {
		t.Fatalf("quoted protocol = %d; want ICMPv4", got)
	}
	if got := header.ICMPv4(quote[header.IPv4MinimumSize:]).Type(); got != header.ICMPv4Echo {
		t.Fatalf("quoted ICMP type = %d; want Echo Request", got)
	}
}

func TestDirectUDPDestinationUnreachableIsForwardedToTun(t *testing.T) {
	s := NewNetstack()
	defer s.Close()

	tun := channel.New(1, 1500, "")
	if err := s.CreateNIC(settings.NICID, tun); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSpoofing(settings.NICID, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPromiscuousMode(settings.NICID, true); err != nil {
		t.Fatal(err)
	}
	appLocal := netip.MustParseAddrPort("10.111.222.3:40000")
	target := netip.MustParseAddrPort("8.8.8.8:33434")
	if err := s.AddProtocolAddress(settings.NICID, tcpip.ProtocolAddress{
		Protocol: header.IPv4ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4([4]byte{10, 111, 222, 3}),
			PrefixLen: 32,
		},
	}, stack.AddressProperties{PEB: stack.CanBePrimaryEndpoint}); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable(DefaultRoutes())

	gconn := &GUDPConn{stack: s, src: appLocal, dst: target}
	hop := netip.MustParseAddr("8.8.8.8")
	if !gconn.ForwardUDPICMPError(hop, 8, header.ICMPv4DstUnreachable, header.ICMPv4PortUnreachable) {
		t.Fatal("ICMP Destination Unreachable was not forwarded")
	}

	out := tun.Read()
	if out == nil {
		t.Fatal("no ICMP error reached the TUN NIC")
	}
	defer out.DecRef()
	outIP := header.IPv4(out.NetworkHeader().Slice())
	if got := checksum.Checksum(outIP, 0); got != 0xffff {
		t.Fatalf("outer IPv4 checksum = %#x; want %#x", got, 0xffff)
	}
	payload, ok := out.Data().PullUp(out.Data().Size())
	if !ok {
		t.Fatal("ICMP packet payload is too short")
	}
	if got := checksum.Checksum(payload, 0); got != 0xffff {
		t.Fatalf("outer ICMP checksum = %#x; want %#x", got, 0xffff)
	}
	outICMP := header.ICMPv4(payload[:header.ICMPv4MinimumSize])
	if got := outICMP.Type(); got != header.ICMPv4DstUnreachable {
		t.Fatalf("ICMP type = %d; want Destination Unreachable", got)
	}
	if got := outICMP.Code(); got != header.ICMPv4PortUnreachable {
		t.Fatalf("ICMP code = %d; want Port Unreachable", got)
	}
	quote := payload[header.ICMPv4MinimumSize:]
	quotedIP := header.IPv4(quote)
	if got := quotedIP.SourceAddress(); got != tcpip.AddrFrom4(appLocal.Addr().As4()) {
		t.Fatalf("quoted source = %s; want %s", got, appLocal.Addr())
	}
	if got := quotedIP.DestinationAddress(); got != tcpip.AddrFrom4(target.Addr().As4()) {
		t.Fatalf("quoted destination = %s; want %s", got, target.Addr())
	}
	quotedUDP := header.UDP(quote[header.IPv4MinimumSize:])
	if got := quotedUDP.SourcePort(); got != appLocal.Port() {
		t.Fatalf("quoted UDP source port = %d; want %d", got, appLocal.Port())
	}
	if got := quotedUDP.DestinationPort(); got != target.Port() {
		t.Fatalf("quoted UDP destination port = %d; want %d", got, target.Port())
	}
}
