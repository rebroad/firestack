// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package tunnel

import (
	"bytes"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/netstack"
	"github.com/celzero/firestack/intra/settings"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type frameRecorder struct{ frames chan []byte }

func (r *frameRecorder) WriteFrame(_ string, frame []byte) error {
	r.frames <- append([]byte(nil), frame...)
	return nil
}

type packetRecorder struct {
	protocol tcpip.NetworkProtocolNumber
	called   bool
}

type echoResponder struct{ pingCalls atomic.Int32 }

func (*echoResponder) OpenConns() string            { return "0" }
func (*echoResponder) CloseConns([]string) []string { return nil }
func (*echoResponder) End()                         {}
func (*echoResponder) Reset()                       {}
func (e *echoResponder) Ping([]byte, netip.AddrPort, netip.AddrPort) bool {
	e.pingCalls.Add(1)
	return true
}
func (*echoResponder) UseDefaultEchoReply(netip.AddrPort, netip.AddrPort) bool { return true }
func (*echoResponder) UseICMPErrorForwarding(_, dst netip.AddrPort) bool {
	return dst.Addr() == netip.MustParseAddr("192.168.194.7")
}

func (r *packetRecorder) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, _ *stack.PacketBuffer) {
	r.protocol, r.called = protocol, true
}
func (*packetRecorder) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

func TestInjectZeroTierFrameParsesEthernetProtocol(t *testing.T) {
	ep, err := newZeroTierEndpoint("test", "02:00:00:00:00:02", 1400, &frameRecorder{frames: make(chan []byte, 1)})
	if err != nil {
		t.Fatal(err)
	}
	dispatcher := &packetRecorder{}
	ep.Attach(dispatcher)
	frame := make([]byte, header.EthernetMinimumSize+20)
	header.Ethernet(frame).Encode(&header.EthernetFields{
		SrcAddr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 9}),
		DstAddr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 2}),
		Type:    header.IPv4ProtocolNumber,
	})
	if err := ep.injectFrame(frame); err != nil {
		t.Fatal(err)
	}
	if !dispatcher.called || dispatcher.protocol != ipv4.ProtocolNumber {
		t.Fatalf("injected protocol = %d, called=%t; want IPv4", dispatcher.protocol, dispatcher.called)
	}
	if err := ep.injectFrame(frame[:header.EthernetMinimumSize-1]); err == nil {
		t.Fatal("short Ethernet frame accepted")
	}
}

func TestInjectedZeroTierEchoGetsOneTTL64Reply(t *testing.T) {
	const (
		nic       tcpip.NICID = 2
		localMAC              = "02:00:00:00:00:02"
		remoteMAC             = "02:00:00:00:00:09"
	)
	localIP := tcpip.AddrFrom4([4]byte{192, 168, 192, 7})
	remoteIP := tcpip.AddrFrom4([4]byte{192, 168, 192, 9})
	frames := &frameRecorder{frames: make(chan []byte, 4)}
	s := netstack.NewNetstack()
	defer s.Close()
	netstack.SetNetstackOpts(s)
	responder := &echoResponder{}
	netstack.OutboundICMP("zerotier-test", s, responder)
	ep, err := newZeroTierEndpoint("test", localMAC, 1400, frames)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateNIC(nic, ep); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSpoofing(nic, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPromiscuousMode(nic, true); err != nil {
		t.Fatal(err)
	}
	if err := s.AddProtocolAddress(nic, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: localIP, PrefixLen: 24},
	}, stack.AddressProperties{PEB: stack.CanBePrimaryEndpoint}); err != nil {
		t.Fatal(err)
	}
	remoteMACBytes, err := net.ParseMAC(remoteMAC)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddStaticNeighbor(nic, ipv4.ProtocolNumber, remoteIP, tcpip.LinkAddress(remoteMACBytes)); err != nil {
		t.Fatal(err)
	}
	prefix := netip.MustParsePrefix("192.168.192.0/24")
	s.SetRouteTable([]tcpip.Route{{Destination: tcpipSubnet(prefix), NIC: nic}})
	localMACBytes, _ := net.ParseMAC(localMAC)
	frame := make([]byte, header.EthernetMinimumSize+header.IPv4MinimumSize+header.ICMPv4MinimumSize+8)
	header.Ethernet(frame).Encode(&header.EthernetFields{
		SrcAddr: tcpip.LinkAddress(remoteMACBytes),
		DstAddr: tcpip.LinkAddress(localMACBytes),
		Type:    header.IPv4ProtocolNumber,
	})
	ip := header.IPv4(frame[header.EthernetMinimumSize:])
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(header.IPv4MinimumSize + header.ICMPv4MinimumSize + 8),
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     remoteIP,
		DstAddr:     localIP,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	icmp := header.ICMPv4(frame[header.EthernetMinimumSize+header.IPv4MinimumSize:])
	icmp.SetType(header.ICMPv4Echo)
	icmp.SetCode(header.ICMPv4UnusedCode)
	icmp.SetChecksum(^checksum.Checksum(icmp, 0))
	if err := ep.injectFrame(frame); err != nil {
		t.Fatal(err)
	}

	select {
	case reply := <-frames.frames:
		if got := header.Ethernet(reply).Type(); got != header.IPv4ProtocolNumber {
			t.Fatalf("reply Ethernet type = %#x; want IPv4", got)
		}
		ipReply := header.IPv4(reply[header.EthernetMinimumSize:])
		if got := ipReply.TTL(); got != 64 {
			t.Fatalf("reply TTL = %d; want 64", got)
		}
		icmpReply := header.ICMPv4(reply[header.EthernetMinimumSize+int(ipReply.HeaderLength()):])
		if got := icmpReply.Type(); got != header.ICMPv4EchoReply {
			t.Fatalf("reply ICMP type = %d; want echo reply", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ZeroTier echo request produced no reply")
	}
	select {
	case extra := <-frames.frames:
		t.Fatalf("one ZeroTier echo request produced an extra frame (%d bytes)", len(extra))
	case <-time.After(50 * time.Millisecond):
	}
	if got := responder.pingCalls.Load(); got != 0 {
		t.Fatalf("local ZeroTier echo was forwarded to custom Ping %d times; want 0", got)
	}
}

func TestParseZeroTierRouteSyntax(t *testing.T) {
	routes, err := parseRoutes("10.9.0.0/16=10.8.0.1@42, ::/0@7")
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 2 || routes[0].metric != 42 || routes[0].gateway != netip.MustParseAddr("10.8.0.1") || routes[1].metric != 7 || routes[1].prefix.Bits() != 0 {
		t.Fatalf("parsed routes = %#v", routes)
	}
}

func TestParseZeroTierAddressesPreservesHostBits(t *testing.T) {
	addresses, err := parsePrefixes("192.168.192.7/24, fd00::7/64")
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("192.168.192.7/24"),
		netip.MustParsePrefix("fd00::7/64"),
	}
	if len(addresses) != len(want) {
		t.Fatalf("parsed addresses = %v; want %v", addresses, want)
	}
	for i := range want {
		if addresses[i] != want[i] {
			t.Fatalf("address %d = %v; want assigned host address %v", i, addresses[i], want[i])
		}
	}
}

func TestZeroTierOwnsAddressUsesAssignedHost(t *testing.T) {
	gt := &gtunnel{ztNets: map[string]*zeroTierNetwork{
		"network": {nicID: 2, addresses: []netip.Prefix{netip.MustParsePrefix("192.168.192.7/24")}},
	}}
	if !ZeroTierOwnsAddress(gt, netip.MustParseAddr("192.168.192.7")) {
		t.Fatal("assigned ZeroTier address was not recognized")
	}
	if ZeroTierOwnsAddress(gt, netip.MustParseAddr("192.168.192.5")) {
		t.Fatal("peer address was incorrectly recognized as local")
	}
	if nic, ok := ZeroTierNICForAddress(gt, netip.MustParseAddr("192.168.192.5")); !ok || nic != 2 {
		t.Fatalf("assigned subnet route selected NIC %d, %t; want NIC 2", nic, ok)
	}
}

func TestZeroTierRouteSelectionUsesPrefixMetricAndNetworkID(t *testing.T) {
	gt := &gtunnel{stack: netstack.NewNetstack(), ztNets: map[string]*zeroTierNetwork{}}
	for i, id := range []string{"b-network", "a-network", "specific"} {
		nic := tcpip.NICID(i + 2)
		gt.ztNets[id] = &zeroTierNetwork{nicID: nic, routes: []zeroTierRoute{
			{metric: []uint32{5, 5, 100}[i], networkID: id, prefix: []netip.Prefix{
				netip.MustParsePrefix("10.20.0.0/16"),
				netip.MustParsePrefix("10.20.0.0/16"),
				netip.MustParsePrefix("10.20.4.0/24"),
			}[i]},
		}}
	}
	got, ok := ZeroTierNICForAddress(gt, netip.MustParseAddr("10.20.4.9"))
	if !ok || got != 4 { // longest prefix wins, even with a larger metric
		t.Fatalf("specific-prefix NIC = %d, %t; want 4, true", got, ok)
	}
	got, ok = ZeroTierNICForAddress(gt, netip.MustParseAddr("10.20.9.9"))
	if !ok || got != 3 { // equal prefix and metric: lexical network ID wins
		t.Fatalf("tie-break NIC = %d, %t; want 3, true", got, ok)
	}
}

func TestZeroTierDefaultRouteCoexistsWithTUNDefaults(t *testing.T) {
	base := netstack.DefaultRoutes()
	hasDefault := func(routes []tcpip.Route, subnet tcpip.Subnet) bool {
		for _, route := range routes {
			if route.Destination == subnet {
				return true
			}
		}
		return false
	}

	gt := &gtunnel{ztNets: map[string]*zeroTierNetwork{}}
	if got := gt.zeroTierRoutesLocked(); !hasDefault(got, header.IPv4EmptySubnet) || !hasDefault(got, header.IPv6EmptySubnet) {
		t.Fatalf("without advertised defaults, route table %v should retain base IPv4/IPv6 defaults %v", got, base)
	}

	const networkID = "advertised-default"
	const nic tcpip.NICID = 7
	gt.ztNets[networkID] = &zeroTierNetwork{nicID: nic, routes: []zeroTierRoute{
		{route: tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nic}, networkID: networkID, prefix: netip.MustParsePrefix("0.0.0.0/0")},
	}}
	got := gt.zeroTierRoutesLocked()
	if !hasDefault(got, header.IPv4EmptySubnet) || !hasDefault(got, header.IPv6EmptySubnet) {
		t.Fatalf("advertising IPv4 default should route IPv4 through ZeroTier and preserve IPv6 default: %v", got)
	}
	var ipv4DefaultNICs []tcpip.NICID
	for _, route := range got {
		if route.Destination == header.IPv4EmptySubnet {
			ipv4DefaultNICs = append(ipv4DefaultNICs, route.NIC)
		}
	}
	if len(ipv4DefaultNICs) != 2 || ipv4DefaultNICs[0] != 1 || ipv4DefaultNICs[1] != nic {
		t.Fatalf("IPv4 default NICs = %v; want TUN NIC 1 and ZeroTier NIC %d", ipv4DefaultNICs, nic)
	}
	if selected, ok := ZeroTierNICForAddress(gt, netip.MustParseAddr("8.8.8.8")); !ok || selected != nic {
		t.Fatalf("explicit ZeroTier selection = NIC %d, %t; want advertised NIC %d", selected, ok, nic)
	}
}

func TestZeroTierUDPFlowEmitsRoutedEthernetFrame(t *testing.T) {
	const (
		nwid       = "0123456789abcdef"
		localMAC   = "02:00:00:00:00:02"
		remoteMAC  = "02:00:00:00:00:09"
		remoteAddr = "10.8.0.9:5353"
	)
	s := netstack.NewNetstack()
	defer s.Close()
	bridge := &frameRecorder{frames: make(chan []byte, 4)}
	ep, err := newZeroTierEndpoint(nwid, localMAC, 1400, bridge)
	if err != nil {
		t.Fatal(err)
	}
	const nic tcpip.NICID = 2
	if err := s.CreateNIC(nic, ep); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSpoofing(nic, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPromiscuousMode(nic, true); err != nil {
		t.Fatal(err)
	}
	local := tcpip.AddrFrom4([4]byte{10, 8, 0, 2})
	if err := s.AddProtocolAddress(nic, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: local, PrefixLen: 24},
	}, stack.AddressProperties{PEB: stack.CanBePrimaryEndpoint}); err != nil {
		t.Fatal(err)
	}
	remote := tcpip.AddrFrom4([4]byte{10, 8, 0, 9})
	remoteMACBytes, err := net.ParseMAC(remoteMAC)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddStaticNeighbor(nic, ipv4.ProtocolNumber, remote, tcpip.LinkAddress(remoteMACBytes)); err != nil {
		t.Fatal(err)
	}
	subnet, err := netip.ParsePrefix("10.8.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	gt := &gtunnel{
		stack: s,
		ztNets: map[string]*zeroTierNetwork{nwid: {
			nicID:  nic,
			routes: []zeroTierRoute{{networkID: nwid, prefix: subnet}},
		}},
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: tcpipSubnet(subnet), NIC: nic}})

	conn, err := DialZeroTier(gt, "udp", remoteAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("zerotier-path")); err != nil {
		t.Fatal(err)
	}
	select {
	case frame := <-bridge.frames:
		if len(frame) < header.EthernetMinimumSize+20+8+len("zerotier-path") {
			t.Fatalf("outbound frame too short: %d", len(frame))
		}
		localMACBytes, _ := net.ParseMAC(localMAC)
		if !bytes.Equal(frame[:6], remoteMACBytes) || !bytes.Equal(frame[6:12], localMACBytes) {
			t.Fatalf("Ethernet addresses: dst=%x src=%x", frame[:6], frame[6:12])
		}
		if got := header.Ethernet(frame).Type(); got != header.IPv4ProtocolNumber {
			t.Fatalf("Ethernet type = %#x, want IPv4", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no Ethernet frame emitted by ZeroTier UDP route")
	}
}

func TestInjectZeroTierICMPTimeExceededForwardsToTun(t *testing.T) {
	const (
		nwid      = "0123456789abcdef"
		localMAC  = "02:00:00:00:00:07"
		remoteMAC = "02:00:00:00:00:03"
	)
	s := netstack.NewNetstack()
	defer s.Close()
	tun := channel.New(4, 1500, "")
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
			Address:   tcpip.AddrFrom4([4]byte{10, 111, 222, 1}),
			PrefixLen: 24,
		},
	}, stack.AddressProperties{PEB: stack.CanBePrimaryEndpoint}); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable(netstack.DefaultRoutes())

	gt := &gtunnel{
		stack: s,
		hdl:   netstack.NewGConnHandler(nil, nil, nil, &echoResponder{}),
	}
	bridge := &frameRecorder{frames: make(chan []byte, 1)}
	ztEP, err := newZeroTierEndpoint(nwid, localMAC, 1500, bridge)
	if err != nil {
		t.Fatal(err)
	}
	const ztNIC tcpip.NICID = 2
	if err := s.CreateNIC(ztNIC, ztEP); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSpoofing(ztNIC, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPromiscuousMode(ztNIC, true); err != nil {
		t.Fatal(err)
	}
	ztAddress := netip.MustParsePrefix("192.168.194.7/24")
	if err := s.AddProtocolAddress(ztNIC, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{192, 168, 194, 7}), PrefixLen: 24},
	}, stack.AddressProperties{PEB: stack.CanBePrimaryEndpoint}); err != nil {
		t.Fatal(err)
	}
	ztRoute := tcpip.Route{Destination: tcpipSubnet(ztAddress.Masked()), NIC: ztNIC}
	gt.ztNets = map[string]*zeroTierNetwork{nwid: {
		nicID:     ztNIC,
		ep:        ztEP,
		addresses: []netip.Prefix{ztAddress},
		routes:    []zeroTierRoute{{route: ztRoute, networkID: nwid, prefix: ztAddress.Masked()}},
	}}
	s.SetRouteTable(append(netstack.DefaultRoutes(), ztRoute))

	inner := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize)
	innerIP := header.IPv4(inner)
	innerIP.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(inner)),
		TTL:         1,
		Protocol:    uint8(udp.ProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4([4]byte{192, 168, 194, 7}),
		DstAddr:     tcpip.AddrFrom4([4]byte{8, 8, 8, 8}),
	})
	innerIP.SetChecksum(^innerIP.CalculateChecksum())
	header.UDP(inner[header.IPv4MinimumSize:]).Encode(&header.UDPFields{
		SrcPort: 40000,
		DstPort: 33434,
		Length:  header.UDPMinimumSize,
	})

	ip := make([]byte, header.IPv4MinimumSize+header.ICMPv4MinimumSize+len(inner))
	ipHdr := header.IPv4(ip)
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(ip)),
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4([4]byte{192, 168, 194, 3}),
		DstAddr:     tcpip.AddrFrom4([4]byte{192, 168, 194, 7}),
	})
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	icmpHdr := header.ICMPv4(ip[header.IPv4MinimumSize : header.IPv4MinimumSize+header.ICMPv4MinimumSize])
	icmpHdr.SetType(header.ICMPv4TimeExceeded)
	icmpHdr.SetCode(header.ICMPv4TTLExceeded)
	copy(ip[header.IPv4MinimumSize+header.ICMPv4MinimumSize:], inner)
	icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr, checksum.Checksum(inner, 0)))

	frame := make([]byte, header.EthernetMinimumSize+len(ip))
	remoteMACBytes, _ := net.ParseMAC(remoteMAC)
	localMACBytes, _ := net.ParseMAC(localMAC)
	header.Ethernet(frame).Encode(&header.EthernetFields{
		SrcAddr: tcpip.LinkAddress(remoteMACBytes),
		DstAddr: tcpip.LinkAddress(localMACBytes),
		Type:    header.IPv4ProtocolNumber,
	})
	copy(frame[header.EthernetMinimumSize:], ip)
	if err := gt.injectZeroTierFrame(nwid, frame); err != nil {
		t.Fatal(err)
	}

	out := tun.Read()
	if out == nil {
		t.Fatal("ZeroTier ICMP error did not reach the TUN NIC")
	}
	defer out.DecRef()
	outIP := header.IPv4(out.NetworkHeader().Slice())
	if got := outIP.SourceAddress(); got != tcpip.AddrFrom4([4]byte{192, 168, 194, 3}) {
		t.Fatalf("ICMP source = %s; want 192.168.194.3", got)
	}
	if got := outIP.DestinationAddress(); got != tcpip.AddrFrom4([4]byte{192, 168, 194, 7}) {
		t.Fatalf("ICMP destination = %s; want 192.168.194.7", got)
	}
	payload, ok := out.Data().PullUp(header.ICMPv4MinimumSize + header.IPv4MinimumSize + header.UDPMinimumSize)
	if !ok {
		t.Fatal("ICMP packet payload is too short")
	}
	if got := header.ICMPv4(payload[:header.ICMPv4MinimumSize]).Type(); got != header.ICMPv4TimeExceeded {
		t.Fatalf("ICMP type = %d; want Time Exceeded", got)
	}
	quote := payload[header.ICMPv4MinimumSize:]
	if got := header.UDP(quote[header.IPv4MinimumSize:]).DestinationPort(); got != 33434 {
		t.Fatalf("quoted UDP destination port = %d; want 33434", got)
	}
}

func TestZeroTierDefaultUDPFlowUsesZeroTierNICWithoutReplacingTUNDefault(t *testing.T) {
	const (
		nwid       = "0123456789abcdef"
		localMAC   = "02:00:00:00:00:02"
		gatewayMAC = "02:00:00:00:00:03"
		remoteAddr = "8.8.8.8:443"
		payload    = "zerotier-default-route"
	)
	s := netstack.NewNetstack()
	defer s.Close()
	bridge := &frameRecorder{frames: make(chan []byte, 4)}
	ep, err := newZeroTierEndpoint(nwid, localMAC, 1400, bridge)
	if err != nil {
		t.Fatal(err)
	}
	const nic tcpip.NICID = 2
	if err := s.CreateNIC(nic, ep); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSpoofing(nic, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPromiscuousMode(nic, true); err != nil {
		t.Fatal(err)
	}
	local := tcpip.AddrFrom4([4]byte{192, 168, 194, 7})
	if err := s.AddProtocolAddress(nic, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: local, PrefixLen: 24},
	}, stack.AddressProperties{PEB: stack.CanBePrimaryEndpoint}); err != nil {
		t.Fatal(err)
	}
	gateway := tcpip.AddrFrom4([4]byte{192, 168, 194, 3})
	gatewayMACBytes, err := net.ParseMAC(gatewayMAC)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddStaticNeighbor(nic, ipv4.ProtocolNumber, gateway, tcpip.LinkAddress(gatewayMACBytes)); err != nil {
		t.Fatal(err)
	}
	routes, err := parseRoutes("0.0.0.0/0=192.168.194.3,192.168.194.0/24")
	if err != nil {
		t.Fatal(err)
	}
	ztRoutes, err := routesForNIC(routes, nic)
	if err != nil {
		t.Fatal(err)
	}
	gt := &gtunnel{stack: s, ztNets: map[string]*zeroTierNetwork{nwid: {
		nicID: nic,
		routes: []zeroTierRoute{
			{route: ztRoutes[0], networkID: nwid, prefix: routes[0].prefix},
			{route: ztRoutes[1], networkID: nwid, prefix: routes[1].prefix},
		},
	}}}
	s.SetRouteTable(gt.zeroTierRoutesLocked())

	conn, err := DialZeroTier(gt, "udp", remoteAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	writer, ok := conn.(core.HopLimitWriter)
	if !ok {
		t.Fatal("ZeroTier UDP connection does not preserve hop limits")
	}
	if _, err := writer.WriteWithHopLimit([]byte(payload), 7, true); err != nil {
		t.Fatal(err)
	}
	select {
	case frame := <-bridge.frames:
		if !bytes.Equal(frame[:6], gatewayMACBytes) {
			t.Fatalf("default route Ethernet destination = %x; want gateway %x", frame[:6], gatewayMACBytes)
		}
		if got := header.Ethernet(frame).Type(); got != header.IPv4ProtocolNumber {
			t.Fatalf("Ethernet type = %#x, want IPv4", got)
		}
		ip := header.IPv4(frame[header.EthernetMinimumSize:])
		if got := ip.TTL(); got != 7 {
			t.Fatalf("ZeroTier UDP TTL = %d, want 7", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ZeroTier default UDP flow emitted no Ethernet frame")
	}
}

func tcpipSubnet(p netip.Prefix) tcpip.Subnet {
	addr := tcpip.AddrFrom4(p.Addr().As4())
	mask := tcpip.MaskFromBytes([]byte{255, 255, 255, 0})
	subnet, err := tcpip.NewSubnet(addr, mask)
	if err != nil {
		panic(err)
	}
	return subnet
}
