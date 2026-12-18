// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package intra

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestIPv4ICMPError(t *testing.T) {
	data := make([]byte, 24) // extended error followed by sockaddr_in
	data[4] = unix.SO_EE_ORIGIN_ICMP
	data[5] = 11 // ICMP time exceeded
	data[6] = 0  // TTL exceeded in transit
	binary.NativeEndian.PutUint16(data[16:18], unix.AF_INET)
	copy(data[20:24], []byte{10, 1, 20, 1})
	cmsgs := []unix.SocketControlMessage{{
		Header: unix.Cmsghdr{Level: unix.IPPROTO_IP, Type: unix.IP_RECVERR},
		Data:   data,
	}}

	hop, icmpType, icmpCode, ok := ipv4ICMPError(cmsgs)
	if !ok || hop != netip.MustParseAddr("10.1.20.1") || icmpType != 11 || icmpCode != 0 {
		t.Fatalf("error = %s type=%d code=%d ok=%t; want 10.1.20.1 type=11 code=0", hop, icmpType, icmpCode, ok)
	}

	data[5], data[6] = 3, 3 // destination port unreachable
	hop, icmpType, icmpCode, ok = ipv4ICMPError(cmsgs)
	if !ok || hop != netip.MustParseAddr("10.1.20.1") || icmpType != 3 || icmpCode != 3 {
		t.Fatalf("error = %s type=%d code=%d ok=%t; want 10.1.20.1 type=3 code=3", hop, icmpType, icmpCode, ok)
	}
}

func TestUDPErrorMonitorPollsAsyncErrorQueue(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	target := listener.LocalAddr().(*net.UDPAddr)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	conn, err := net.DialUDP("udp4", nil, target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	monitor := newUDPErrorMonitor(nil, conn)
	monitor.observeProbe(1)
	defer monitor.Close()

	if _, err := conn.Write([]byte("probe")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(100 * time.Millisecond)
	for monitor.errorEvents.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := monitor.errorEvents.Load(); got == 0 {
		t.Fatal("error monitor did not observe the asynchronous UDP error")
	}
}
