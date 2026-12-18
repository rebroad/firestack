// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package intra

import (
	"net"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func TestRWExtWriteWithHopLimitDirectUDP(t *testing.T) {
	for _, tt := range []struct {
		name    string
		network string
		ip      net.IP
		wantV4  bool
	}{
		{name: "IPv4", network: "udp4", ip: net.IPv4(127, 0, 0, 1), wantV4: true},
		{name: "IPv6", network: "udp6", ip: net.IPv6loopback},
	} {
		t.Run(tt.name, func(t *testing.T) {
			listener, err := net.ListenUDP(tt.network, &net.UDPAddr{IP: tt.ip})
			if err != nil {
				t.Skipf("UDP listener unavailable: %v", err)
			}
			defer listener.Close()

			client, err := net.DialUDP(tt.network, nil, listener.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()

			var observedProbe uint8
			rw := rwext{Conn: client, onUDPProbe: func(ttl uint8) { observedProbe = ttl }}
			if !rw.SupportsHopLimit() {
				t.Fatal("direct UDP socket does not report hop-limit support")
			}
			if _, err := rw.WriteWithHopLimit([]byte("probe"), 7, true); err != nil {
				t.Fatalf("write with hop limit: %v", err)
			}
			if tt.wantV4 && observedProbe != 7 {
				t.Fatalf("observed traceroute TTL = %d, want 7", observedProbe)
			}

			if err := listener.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 64)
			if tt.wantV4 {
				pc := ipv4.NewPacketConn(listener)
				if err := pc.SetControlMessage(ipv4.FlagTTL, true); err != nil {
					t.Fatal(err)
				}
				_, cm, _, err := pc.ReadFrom(buf)
				if err != nil {
					t.Fatal(err)
				}
				if cm == nil || cm.TTL != 7 {
					t.Fatalf("received TTL = %v, want 7", cm)
				}
			} else {
				pc := ipv6.NewPacketConn(listener)
				if err := pc.SetControlMessage(ipv6.FlagHopLimit, true); err != nil {
					t.Fatal(err)
				}
				_, cm, _, err := pc.ReadFrom(buf)
				if err != nil {
					t.Fatal(err)
				}
				if cm == nil || cm.HopLimit != 7 {
					t.Fatalf("received hop limit = %v, want 7", cm)
				}
			}
		})
	}
}

type closeHookTestConn struct {
	net.Conn
	closed bool
}

func (c *closeHookTestConn) Close() error {
	c.closed = true
	return nil
}

func TestRWExtCloseRunsHookBeforeUnderlyingClose(t *testing.T) {
	conn := &closeHookTestConn{}
	hookSawOpenConn := false
	rw := rwext{
		Conn: conn,
		onClose: func() {
			hookSawOpenConn = !conn.closed
		},
	}

	if err := rw.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if !hookSawOpenConn {
		t.Fatal("close hook did not run before closing the underlying connection")
	}
	if !conn.closed {
		t.Fatal("underlying connection was not closed")
	}
}
