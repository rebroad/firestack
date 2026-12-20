// Copyright (c) 2023 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package intra

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"

	"github.com/celzero/firestack/intra/dnsx"
	"github.com/celzero/firestack/intra/log"

	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/ipn"
	"github.com/celzero/firestack/intra/netstack"
)

type icmpHandler struct {
	*baseHandler
	staller *core.ExpMap[netip.AddrPort, string] // src(addr:port) -> stallSecs
	ztFlow  *zeroTierFlowPath
}

var _ netstack.GICMPHandler = (*icmpHandler)(nil)

// pings allowed per source within icmpFloodTrackTTL, after
// which each ping is stalled for up to icmptarpitMaxSecs.
const (
	icmpFloodHits     = 10 // pings allowed per source per window
	icmptarpitMaxSecs = 5  // max stall per ping
	icmpFloodTrackTTL = 10 * time.Second
	icmpDefaultTTL    = 64
)

func NewICMPHandler(pctx context.Context, resolver dnsx.Resolver, prox ipn.ProxyProvider, listener Listener) netstack.GICMPHandler {
	h := &icmpHandler{
		baseHandler: newBaseHandler(pctx, "icmp", resolver, prox, listener),
		staller:     core.NewExpiringMapLifetime[netip.AddrPort, string](pctx, "icmp.staller", icmpFloodTrackTTL),
	}

	core.Gx("icmp.ps", h.processSummaries)

	log.I("icmp: new handler created")
	return h
}

func (h *icmpHandler) maybeStall(src netip.AddrPort) (secs uint32) {
	if n := h.staller.Get(src); n > icmpFloodHits {
		secs = icmptarpitMaxSecs
	}
	h.staller.SetMin(src) // track for icmpFloodTrackTTL
	return
}

// UseDefaultEchoReply leaves locally assigned ZeroTier addresses to gVisor's
// built-in responder. Remote ZeroTier destinations pass through Ping's normal
// firewall and proxy selection before using the selected ZeroTier NIC.
func (h *icmpHandler) UseDefaultEchoReply(_src, dst netip.AddrPort) bool {
	return h.ztFlow != nil && dst.IsValid() && h.ztFlow.owns(dst.Addr())
}

// UseICMPErrorForwarding returns ICMP errors for addresses assigned to a
// ZeroTier NIC to Android through the TUN. gVisor otherwise consumes these
// errors on the internal UDP endpoint that sent the packet, hiding them from
// applications such as traceroute.
func (h *icmpHandler) UseICMPErrorForwarding(_src, dst netip.AddrPort) bool {
	return h.ztFlow != nil && dst.IsValid() && h.ztFlow.owns(dst.Addr())
}

func (h *icmpHandler) TranslateZeroTierUDPError(src, dst netip.AddrPort) (local, remote netip.AddrPort, ok bool) {
	if h.ztFlow == nil {
		return
	}
	return h.ztFlow.appUDPFlow(src, dst)
}

// Ping implements netstack.GICMPHandler. Takes ownership of msg.
// Nb: to send icmp pings, root access is required; and so,
// send "unprivileged" icmp pings via udp reqs; which do
// work on Vanilla Android, because ping_group_range is
// set to 0 2147483647
// ref: cs.android.com/android/platform/superproject/+/master:system/core/rootdir/init.rc;drc=eef0f563fd2d16343aa1ac01eebe98126f26e352;l=297
// ref: androidxref.com/9.0.0_r3/xref/libcore/luni/src/test/java/libcore/java/net/InetAddressTest.java#265
// see: sturmflut.github.io/linux/ubuntu/2015/01/17/unprivileged-icmp-sockets-on-linux/
// ex: github.com/prometheus-community/pro-bing/blob/0bacb2d5e/ping.go#L703
func (h *icmpHandler) Ping(msg []byte, source, target netip.AddrPort) (echoed bool) {
	return h.PingWithHopLimit(msg, source, target, icmpDefaultTTL, nil)
}

// PingWithHopLimit proxies an ICMP echo request while preserving its original
// IP TTL/hop limit. This allows ICMP-based traceroute clients to receive the
// expected time-exceeded responses from intermediate routers.
func (h *icmpHandler) PingWithHopLimit(msg []byte, source, target netip.AddrPort, hopLimit uint8, onError func(netip.Addr, uint8, uint8)) (echoed bool) {
	var px ipn.Proxy = nil
	var err error
	var tx, rx int
	var rtt time.Duration

	// flow is alg/nat-aware, do not change target or any addrs
	res, undidAlg, realips, doms := h.onFlow(source, target)

	h.maybeReplaceDest(res, &target)

	preferred, _, _ := filterFamilyForDialing(h.resolver, realips)
	dst := h.oneRealIPPort(preferred, target, !undidAlg)
	// on Android, uid is always "unknown" for icmp
	cid, uid, _, pids := h.judge(res)
	smm := icmpSummary(cid, uid)

	defer func() {
		smm.PID = pidstr(px)
		smm.RPID = ipn.ViaID(px)
		smm.Target = dst.Addr().String()
		smm.Tx = int64(tx)
		smm.Rx = int64(rx)
		smm.Rtt = rtt.Milliseconds()
		h.queueSummary(smm.done(err)) // err may be nil
	}()
	log.D("icmp: incoming echo request to %s with hop limit %d", target, hopLimit)
	if hopLimit > 0 && hopLimit < icmpDefaultTTL {
		log.I4(cid, "t.icmp: traceroute: probing %s with hop limit %d", target, hopLimit)
	}

	if h.status.Load() == HDLEND {
		err = log.EE4(cid, "t.icmp: handler ended (%s => %s)", source, target)
		return false // not handled
	}

	if isAnyBlockPid(pids) {
		smm.PID = ipn.Block
		if undidAlg && len(realips) <= 0 && len(doms) > 0 {
			err = errNoIPsForDomain
		} else {
			err = errIcmpFirewalled
		}
		log.I4(cid, "t.icmp: egress: firewalled %s => %s", source, target)
		// sleep for a while to avoid busy conns? will also block netstack
		// see: netstack/dispatcher.go:newReadvDispatcher
		// time.Sleep(blocktime)
		return false // denied
	}

	// Do not tarpit low-TTL traceroute probes: a normal route trace sends more
	// than icmpFloodHits probes from the same source, and delaying each probe
	// past the caller's timeout hides every hop.
	if hopLimit >= icmpDefaultTTL {
		// delay flooders; this fn is async, so stalling doesn't block dispatchers
		if secs := h.maybeStall(source); secs > 0 {
			log.I4(cid, "t.icmp: flood: stalled %s => %s for %ds", source, target, secs)
			time.Sleep(time.Duration(secs) * time.Second)
		}
	}

	if px, err = h.prox.ProxyTo(cid, dst, "icmp", uid, pids); err != nil || px == nil {
		err = log.EE4(cid, "t.icmp: egress: no proxy(%s); err %v", pids, err)
		return false // denied
	}

	smm.PID = pidstr(px)
	smm.RPID = ipn.ViaID(px)
	smm.Target = dst.Addr().String()

	if h.loopDetected(smm) {
		log.I4(cid, "t.icmp: loop: break %s: %s => %s via %s for %s; exiting...", cid, source, dst, pidstr(px), uid)
		px, err = h.prox.ProxyTo(cid, dst, "icmp", uid, onlyExitPid)
		smm.PID = ipn.Exit
		smm.RPID = ""
	}

	if px == nil || err != nil {
		return false // unhandled
	}

	h.loopAssoc(smm)
	defer h.loopUnassoc(smm)

	rttstart := time.Now()
	proto, anyaddr := anyaddrFor(dst)

	var uc net.PacketConn
	if h.ztFlow != nil && zeroTierDirectProxy(px, smm.RPID) {
		var selected bool
		uc, selected, err = h.ztFlow.openPacketConn(dst.Addr())
		if !selected {
			uc, err = px.Dialer().Probe(proto, anyaddr)
		}
	} else {
		uc, err = px.Dialer().Probe(proto, anyaddr)
	}
	defer core.Close(uc)
	ucnil := uc == nil || core.IsNil(uc)

	// nilaway: tx.socks5 returns nil conn even if err == nil
	if err != nil || ucnil {
		err = core.OneErr(err, unix.ENETUNREACH)
		err = log.EE4(cid, "t.icmp: egress: dial(%s); hasConn? %s(%t); err %v",
			dst, pids, !ucnil, err)
		return false // unhandled
	}

	h.conntracker.Track(cid, uid, pidstr(px), uc)
	defer h.conntracker.Untrack(cid)

	awaited := core.Await(func() {
		h.flowing(smm)
	}, onFlowTimeout)

	tx = len(msg)
	// todo: construct ICMP header? github.com/prometheus-community/pro-bing/blob/0bacb2d5e7/ping.go#L717
	reply, from, err := core.EchoWithHopLimit(uc, msg, net.UDPAddrFromAddrPort(dst), target.Addr().Is4(), hopLimit)
	rx = len(reply)
	rtt = time.Since(rttstart)
	// todo: ignore non-ICMP replies in b: github.com/prometheus-community/pro-bing/blob/0bacb2d5e7/ping.go#L630
	logev4(cid, err)("t.icmp: ingress: read(%v <= %v / %v) ping done (send: %d, recv: %d, rtt: %s); postflow? %t; err? %v",
		source, from, dst, tx, rx, core.FmtPeriod(rtt), awaited, err)
	var probeErr *core.ICMPProbeError
	if errors.As(err, &probeErr) {
		log.I4(cid, "t.icmp: traceroute: received ICMP error type=%d code=%d from %s for hop limit %d", probeErr.Type, probeErr.Code, probeErr.Source, hopLimit)
		if onError != nil {
			onError(probeErr.Source, probeErr.Type, probeErr.Code)
		}
		return false
	}

	// TODO: on timeout errs, return false?
	return true // echoed
}
