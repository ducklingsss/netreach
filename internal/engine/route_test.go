package engine

import (
	"net/netip"
	"testing"

	"github.com/ducklingsss/netreach/internal/model"
)

func TestSelectRoute_LongestPrefix(t *testing.T) {
	routes := []model.Route{
		{Destination: netip.MustParsePrefix("10.0.0.0/8"), NextHop: netip.MustParseAddr("1.1.1.1")},
		{Destination: netip.MustParsePrefix("10.0.1.0/24"), NextHop: netip.MustParseAddr("2.2.2.2")},
		{Destination: netip.MustParsePrefix("10.0.1.128/25"), NextHop: netip.MustParseAddr("3.3.3.3")},
		{Destination: netip.MustParsePrefix("192.168.0.0/16"), NextHop: netip.MustParseAddr("4.4.4.4")},
	}

	cases := []struct {
		name     string
		dst      string
		wantNext string
		wantOK   bool
	}{
		{"matches /25 over /24 and /8", "10.0.1.200", "3.3.3.3", true},
		{"matches /24 when /25 not applicable", "10.0.1.10", "2.2.2.2", true},
		{"falls to /8", "10.9.9.9", "1.1.1.1", true},
		{"other network", "192.168.5.5", "4.4.4.4", true},
		{"no match", "8.8.8.8", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, ok := selectRoute(routes, netip.MustParseAddr(tc.dst))
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if r.NextHop.String() != tc.wantNext {
				t.Fatalf("next-hop = %v, want %v", r.NextHop, tc.wantNext)
			}
		})
	}
}

func TestSelectRoute_Empty(t *testing.T) {
	_, ok := selectRoute(nil, netip.MustParseAddr("10.0.0.1"))
	if ok {
		t.Fatalf("expected no match on empty routes")
	}
}

func TestSelectRoute_Slash32(t *testing.T) {
	routes := []model.Route{
		{Destination: netip.MustParsePrefix("10.0.0.0/24"), NextHop: netip.MustParseAddr("1.1.1.1")},
		{Destination: netip.MustParsePrefix("10.0.0.5/32"), NextHop: netip.MustParseAddr("2.2.2.2")},
	}
	r, ok := selectRoute(routes, netip.MustParseAddr("10.0.0.5"))
	if !ok || r.NextHop.String() != "2.2.2.2" {
		t.Fatalf("want /32 next-hop 2.2.2.2, got %v ok=%v", r.NextHop, ok)
	}
	r, ok = selectRoute(routes, netip.MustParseAddr("10.0.0.6"))
	if !ok || r.NextHop.String() != "1.1.1.1" {
		t.Fatalf("want /24 next-hop 1.1.1.1, got %v ok=%v", r.NextHop, ok)
	}
}

func TestDirectMatch(t *testing.T) {
	dev := &model.Device{
		Name: "R1",
		Interfaces: []model.Interface{
			{Name: "eth0", Addr: netip.MustParsePrefix("10.0.1.1/24")},
			{Name: "eth1", Addr: netip.MustParsePrefix("10.0.2.1/24")},
		},
	}

	cases := []struct {
		name   string
		addr   string
		wantOK bool
		wantIf string
	}{
		{"in eth0", "10.0.1.10", true, "10.0.1.1/24"},
		{"in eth1", "10.0.2.99", true, "10.0.2.1/24"},
		{"outside", "10.0.3.10", false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := directMatch(dev, netip.MustParseAddr(tc.addr))
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if ok && p.String() != tc.wantIf {
				t.Fatalf("prefix = %v, want %v", p, tc.wantIf)
			}
		})
	}
}

func TestDirectMatch_Empty(t *testing.T) {
	dev := &model.Device{Name: "X"}
	if _, ok := directMatch(dev, netip.MustParseAddr("10.0.0.1")); ok {
		t.Fatalf("expected no match on device without interfaces")
	}
}
