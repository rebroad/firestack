// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package core

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func TestSetICMPEchoHopLimit(t *testing.T) {
	for _, tt := range []struct {
		name    string
		network string
		ip      net.IP
		v4      bool
	}{
		{name: "IPv4", network: "udp4", ip: net.IPv4(127, 0, 0, 1), v4: true},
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

			if err := setttl(client, tt.v4, 7); err != nil {
				t.Fatalf("set ICMP echo hop limit: %v", err)
			}
			if err := listener.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 32)
			if tt.v4 {
				pc := ipv4.NewPacketConn(listener)
				if err := pc.SetControlMessage(ipv4.FlagTTL, true); err != nil {
					t.Fatal(err)
				}
				if _, err := client.Write([]byte("probe")); err != nil {
					t.Fatal(err)
				}
				_, cm, _, err := pc.ReadFrom(buf)
				if err != nil {
					t.Fatal(err)
				}
				if cm == nil || cm.TTL != 7 {
					t.Fatalf("received TTL = %v, want 7", cm)
				}
				return
			}

			pc := ipv6.NewPacketConn(listener)
			if err := pc.SetControlMessage(ipv6.FlagHopLimit, true); err != nil {
				t.Fatal(err)
			}
			if _, err := client.Write([]byte("probe")); err != nil {
				t.Fatal(err)
			}
			_, cm, _, err := pc.ReadFrom(buf)
			if err != nil {
				t.Fatal(err)
			}
			if cm == nil || cm.HopLimit != 7 {
				t.Fatalf("received hop limit = %v, want 7", cm)
			}
		})
	}
}

func TestReadICMPProbeErrorQueue(t *testing.T) {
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
	if err := enableICMPProbeErrors(conn, true); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("probe")); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		probeErr, err := readICMPProbeError(conn, true)
		if err != nil {
			t.Fatal(err)
		}
		if probeErr != nil {
			if probeErr.Source != netip.MustParseAddr("127.0.0.1") || probeErr.Type != 3 || probeErr.Code != 3 {
				t.Fatalf("probe error = %+v; want loopback destination port unreachable", probeErr)
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("ICMP probe error queue did not report the closed UDP port")
}
