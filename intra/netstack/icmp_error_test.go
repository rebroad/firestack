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
	id := stack.TransportEndpointID{LocalAddress: local, RemoteAddress: remote}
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

	forwarder := newIcmpForwarder("icmp-error-test", s, icmpErrorTestHandler{})
	if !forwarder.reply4(id, pkt) {
		t.Fatal("ZeroTier ICMP error was not forwarded")
	}

	out := tun.Read()
	if out == nil {
		t.Fatal("no ICMP error reached the TUN NIC")
	}
	defer out.DecRef()
	outIP := header.IPv4(out.NetworkHeader().Slice())
	if got := outIP.SourceAddress(); got != remote {
		t.Fatalf("ICMP source = %s; want %s", got, remote)
	}
	if got := outIP.DestinationAddress(); got != local {
		t.Fatalf("ICMP destination = %s; want %s", got, local)
	}
	outICMP := header.ICMPv4(out.TransportHeader().Slice())
	if got := outICMP.Type(); got != header.ICMPv4TimeExceeded {
		t.Fatalf("ICMP type = %d; want Time Exceeded", got)
	}
	quoteBuffer := out.Data().ToBuffer()
	quote := quoteBuffer.Flatten()
	quoteBuffer.Release()
	if len(quote) < header.IPv4MinimumSize+header.UDPMinimumSize {
		t.Fatalf("ICMP quote is too short: %d bytes", len(quote))
	}
	if got := header.UDP(quote[header.IPv4MinimumSize:]).DestinationPort(); got != 33434 {
		t.Fatalf("quoted UDP destination port = %d; want 33434", got)
	}
	if got := out.NetworkProtocolNumber; got != header.IPv4ProtocolNumber {
		t.Fatalf("network protocol = %d; want IPv4", got)
	}
}
