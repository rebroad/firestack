package intra

import (
	"context"
	"net/netip"
	"testing"
)

func TestZeroTierLocalServiceTarget(t *testing.T) {
	tests := []struct {
		name   string
		target netip.AddrPort
		want   netip.AddrPort
		ok     bool
	}{
		{
			name:   "IPv4 preserves service port",
			target: netip.MustParseAddrPort("192.168.192.7:8022"),
			want:   netip.MustParseAddrPort("127.0.0.1:8022"),
			ok:     true,
		},
		{
			name:   "IPv6 preserves service port",
			target: netip.MustParseAddrPort("[fd00::7]:8022"),
			want:   netip.MustParseAddrPort("[::1]:8022"),
			ok:     true,
		},
		{
			name: "invalid target is unchanged",
			want: netip.AddrPort{},
			ok:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := zeroTierLocalServiceTarget(tt.target)
			if got != tt.want || ok != tt.ok {
				t.Fatalf("zeroTierLocalServiceTarget(%v) = (%v, %t), want (%v, %t)",
					tt.target, got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestZeroTierUDPErrorFlowMapsTranslatedTuple(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	flow := newZeroTierFlowPath(ctx)
	egressLocal := netip.MustParseAddrPort("192.168.194.7:31362")
	egressRemote := netip.MustParseAddrPort("8.8.8.8:33434")
	appLocal := netip.MustParseAddrPort("10.111.222.1:57623")
	flow.trackUDPFlow(egressLocal, egressRemote, appLocal, egressRemote)

	gotLocal, gotRemote, ok := flow.appUDPFlow(egressLocal, egressRemote)
	if !ok || gotLocal != appLocal || gotRemote != egressRemote {
		t.Fatalf("appUDPFlow(%s, %s) = (%s, %s, %t), want (%s, %s, true)",
			egressLocal, egressRemote, gotLocal, gotRemote, ok, appLocal, egressRemote)
	}
	if _, _, ok := flow.appUDPFlow(netip.MustParseAddrPort("192.168.194.7:31363"), egressRemote); ok {
		t.Fatal("appUDPFlow matched a different egress source port")
	}

}
