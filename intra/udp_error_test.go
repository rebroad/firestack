// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package intra

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

func TestIPv4TTLExceededHop(t *testing.T) {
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

	hop, ok := ipv4TTLExceededHop(cmsgs)
	if !ok || hop != netip.MustParseAddr("10.1.20.1") {
		t.Fatalf("hop = %s, ok = %t; want 10.1.20.1, true", hop, ok)
	}
}
