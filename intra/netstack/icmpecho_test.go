// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package netstack

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/celzero/firestack/intra/core/wire"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
)

type mutatingICMPProbeHandler struct {
	icmpErrorTestHandler
	hopLimit uint8
}

func (h *mutatingICMPProbeHandler) PingWithHopLimit(msg []byte, _, _ netip.AddrPort, hopLimit uint8, _ func(netip.Addr, uint8, uint8)) bool {
	h.hopLimit = hopLimit
	// Simulate the probe socket receiving a reply with its own ICMP ID/sequence.
	if len(msg) >= 8 {
		binary.BigEndian.PutUint16(msg[4:6], 0xbeef)
		binary.BigEndian.PutUint16(msg[6:8], 0x0042)
	}
	return true
}

func TestICMPResponderPreservesAppEchoIdentifier(t *testing.T) {
	src := netip.MustParseAddr("10.111.222.1")
	dst := netip.MustParseAddr("8.8.8.8")
	request := wire.ICMP4Header{
		IP4Header: wire.IP4Header{Src: src, Dst: dst, IPID: 1},
		Type:      wire.ICMP4EchoRequest,
		Code:      wire.ICMP4NoCode,
	}
	payload := []byte{0x12, 0x34, 0x00, 0x07, 't', 'r', 'a', 'c', 'e'}
	packet := wire.Generate(&request, payload)
	packet[8] = 5 // TTL is read from the original IP header by Parsed.

	parsed := wire.Pool.Get()
	parsed.Decode(packet)
	if parsed.HopLimit != 5 {
		t.Fatalf("parsed hop limit = %d; want 5", parsed.HopLimit)
	}

	tun := channel.New(1, 1500, "")
	responder := newICMPResponder(tun)
	handler := &mutatingICMPProbeHandler{}
	forwarder := &icmpForwarder{h: handler}
	responder.process(forwarder, 1, parsed, netip.AddrPortFrom(src, 0), netip.AddrPortFrom(dst, 0))

	got := tun.Read()
	if got == nil {
		t.Fatal("responder did not inject an echo reply into the TUN")
	}
	defer got.DecRef()
	view := got.ToView()
	bytes := view.ToSlice()
	view.Release()

	var reply wire.Parsed
	reply.Decode(bytes)
	if reply.ICMP4Header().Type != wire.ICMP4EchoReply {
		t.Fatalf("reply type = %v; want EchoReply", reply.ICMP4Header().Type)
	}
	replyPayload, truncated := reply.Payload()
	if truncated || len(replyPayload) < 4 {
		t.Fatalf("reply payload too short or truncated: len=%d truncated=%t", len(replyPayload), truncated)
	}
	if id := binary.BigEndian.Uint16(replyPayload[:2]); id != 0x1234 {
		t.Fatalf("reply ICMP identifier = %#x; want %#x", id, 0x1234)
	}
	if seq := binary.BigEndian.Uint16(replyPayload[2:4]); seq != 0x0007 {
		t.Fatalf("reply ICMP sequence = %#x; want %#x", seq, 0x0007)
	}
	if handler.hopLimit != 5 {
		t.Fatalf("probe hop limit = %d; want 5", handler.hopLimit)
	}
	if reply.IPProto != wire.ICMPv4 {
		t.Fatalf("reply protocol = %v; want ICMPv4", reply.IPProto)
	}
}
