package engine

import (
	"net/netip"
	"testing"

	"github.com/ducklingsss/netreach/internal/model"
)

// Test network:
//
//	R1:  eth0 10.0.1.1/24, eth1 10.0.2.1/24, route 10.0.3.0/24 via 10.0.2.2
//	FW1: eth0 10.0.2.2/24, eth1 10.0.3.1/24
//	     acl: deny tcp 10.0.1.0/24 -> 10.0.3.0/24 port 22
//	     acl: allow ip any -> any
func exampleNet() *model.Network {
	r1 := &model.Device{
		Name: "R1",
		Interfaces: []model.Interface{
			{Name: "eth0", Addr: netip.MustParsePrefix("10.0.1.1/24")},
			{Name: "eth1", Addr: netip.MustParsePrefix("10.0.2.1/24")},
		},
		Routes: []model.Route{
			{Destination: netip.MustParsePrefix("10.0.3.0/24"), NextHop: netip.MustParseAddr("10.0.2.2")},
		},
	}
	fw1 := &model.Device{
		Name: "FW1",
		Interfaces: []model.Interface{
			{Name: "eth0", Addr: netip.MustParsePrefix("10.0.2.2/24")},
			{Name: "eth1", Addr: netip.MustParsePrefix("10.0.3.1/24")},
		},
		ACLs: []model.ACLRule{
			{
				Action:  model.ActionDeny,
				Proto:   model.ProtoTCP,
				Src:     netip.MustParsePrefix("10.0.1.0/24"),
				Dst:     netip.MustParsePrefix("10.0.3.0/24"),
				DstPort: 22,
			},
			{
				Action: model.ActionAllow,
				Proto:  model.ProtoAny,
				SrcAny: true,
				DstAny: true,
			},
		},
	}
	return model.NewNetwork([]*model.Device{r1, fw1})
}

func q(src, dst, proto string, port uint16) Packet {
	return Packet{
		Src:   netip.MustParseAddr(src),
		Dst:   netip.MustParseAddr(dst),
		Proto: model.Protocol(proto),
		Port:  port,
	}
}

func assertResult(t *testing.T, got Result, wantStatus Status, wantPath []string, wantReasonSub string) {
	t.Helper()
	if got.Status != wantStatus {
		t.Fatalf("status = %v, want %v (reason: %s)", got.Status, wantStatus, got.Reason)
	}
	if len(got.Path) != len(wantPath) {
		t.Fatalf("path = %v, want %v", got.Path, wantPath)
	}
	for i := range wantPath {
		if got.Path[i] != wantPath[i] {
			t.Fatalf("path = %v, want %v", got.Path, wantPath)
		}
	}
	if wantReasonSub != "" && !contains(got.Reason, wantReasonSub) {
		t.Fatalf("reason %q does not contain %q", got.Reason, wantReasonSub)
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestRun_Allowed(t *testing.T) {
	net := exampleNet()
	got := Run(net, q("10.0.1.10", "10.0.3.20", "tcp", 80))
	assertResult(t, got, StatusAllowed, []string{"R1", "FW1"}, "FW1")
}

func TestRun_DeniedExplicit(t *testing.T) {
	net := exampleNet()
	got := Run(net, q("10.0.1.10", "10.0.3.20", "tcp", 22))
	assertResult(t, got, StatusDenied, []string{"R1", "FW1"}, "deny")
}

func TestRun_DeniedImplicit(t *testing.T) {
	// FW1 allows only tcp/22. udp/53 matches nothing → implicit deny.
	r1 := &model.Device{
		Name: "R1",
		Interfaces: []model.Interface{
			{Name: "eth0", Addr: netip.MustParsePrefix("10.0.1.1/24")},
			{Name: "eth1", Addr: netip.MustParsePrefix("10.0.2.1/24")},
		},
		Routes: []model.Route{
			{Destination: netip.MustParsePrefix("10.0.3.0/24"), NextHop: netip.MustParseAddr("10.0.2.2")},
		},
	}
	fw1 := &model.Device{
		Name: "FW1",
		Interfaces: []model.Interface{
			{Name: "eth0", Addr: netip.MustParsePrefix("10.0.2.2/24")},
			{Name: "eth1", Addr: netip.MustParsePrefix("10.0.3.1/24")},
		},
		ACLs: []model.ACLRule{
			{
				Action:  model.ActionAllow,
				Proto:   model.ProtoTCP,
				Src:     netip.MustParsePrefix("10.0.1.0/24"),
				Dst:     netip.MustParsePrefix("10.0.3.0/24"),
				DstPort: 22,
			},
		},
	}
	net := model.NewNetwork([]*model.Device{r1, fw1})

	got := Run(net, q("10.0.1.10", "10.0.3.20", "udp", 53))
	assertResult(t, got, StatusDenied, []string{"R1", "FW1"}, "implicit-deny")
}

func TestRun_UnreachableNoRoute(t *testing.T) {
	net := exampleNet()
	got := Run(net, q("10.0.1.10", "192.168.1.1", "tcp", 80))
	assertResult(t, got, StatusUnreachable, []string{"R1"}, "no route")
}

func TestRun_UnreachableNoRouteAtEntry(t *testing.T) {
	// R1 itself has no route to 172.16/16 and no direct subnet for it.
	net := exampleNet()
	got := Run(net, q("10.0.1.10", "172.16.0.5", "tcp", 80))
	assertResult(t, got, StatusUnreachable, []string{"R1"}, "no route")
}

func TestRun_UnreachableNoRouteAtIntermediate(t *testing.T) {
	// R1 has a default-ish route to FW1, but FW1 has no route to 172.16/16
	// and no directly connected subnet for it.
	r1 := &model.Device{
		Name: "R1",
		Interfaces: []model.Interface{
			{Name: "eth0", Addr: netip.MustParsePrefix("10.0.1.1/24")},
			{Name: "eth1", Addr: netip.MustParsePrefix("10.0.2.1/24")},
		},
		Routes: []model.Route{
			// /0 via FW1, so R1 forwards anything not directly connected.
			{Destination: netip.MustParsePrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("10.0.2.2")},
		},
	}
	fw1 := &model.Device{
		Name: "FW1",
		Interfaces: []model.Interface{
			{Name: "eth0", Addr: netip.MustParsePrefix("10.0.2.2/24")},
		},
		// No routes at all, no subnet covering 172.16.0.5.
	}
	net := model.NewNetwork([]*model.Device{r1, fw1})
	got := Run(net, q("10.0.1.10", "172.16.0.5", "tcp", 80))
	assertResult(t, got, StatusUnreachable, []string{"R1", "FW1"}, "no route")
}

func TestRun_UnreachableNextHopNotConnected(t *testing.T) {
	r1 := &model.Device{
		Name: "R1",
		Interfaces: []model.Interface{
			{Name: "eth0", Addr: netip.MustParsePrefix("10.0.1.1/24")},
		},
		Routes: []model.Route{
			// Next-hop does not belong to any device in the model.
			{Destination: netip.MustParsePrefix("10.0.3.0/24"), NextHop: netip.MustParseAddr("10.0.99.99")},
		},
	}
	net := model.NewNetwork([]*model.Device{r1})
	got := Run(net, q("10.0.1.10", "10.0.3.20", "tcp", 80))
	assertResult(t, got, StatusUnreachable, []string{"R1"}, "not connected")
}

func TestRun_UnreachableLoop(t *testing.T) {
	// R1 ⇄ R2 point at each other for 10.0.9.0/24.
	r1 := &model.Device{
		Name: "R1",
		Interfaces: []model.Interface{
			{Name: "eth0", Addr: netip.MustParsePrefix("10.0.1.1/24")},
			{Name: "eth1", Addr: netip.MustParsePrefix("10.0.2.1/24")},
		},
		Routes: []model.Route{
			{Destination: netip.MustParsePrefix("10.0.9.0/24"), NextHop: netip.MustParseAddr("10.0.2.2")},
		},
	}
	r2 := &model.Device{
		Name: "R2",
		Interfaces: []model.Interface{
			{Name: "eth0", Addr: netip.MustParsePrefix("10.0.2.2/24")},
			{Name: "eth1", Addr: netip.MustParsePrefix("10.0.8.1/24")},
		},
		Routes: []model.Route{
			{Destination: netip.MustParsePrefix("10.0.9.0/24"), NextHop: netip.MustParseAddr("10.0.2.1")},
		},
	}
	net := model.NewNetwork([]*model.Device{r1, r2})
	got := Run(net, q("10.0.1.10", "10.0.9.10", "ip", 0))
	assertResult(t, got, StatusUnreachable, []string{"R1", "R2", "R1"}, "loop")
}

func TestRun_UnreachableSourceNotConnected(t *testing.T) {
	net := exampleNet()
	got := Run(net, q("192.168.1.1", "10.0.3.20", "tcp", 80))
	if got.Status != StatusUnreachable {
		t.Fatalf("status = %v, want UNREACHABLE", got.Status)
	}
	if len(got.Path) != 0 {
		t.Fatalf("path = %v, want empty", got.Path)
	}
	if !contains(got.Reason, "source") {
		t.Fatalf("reason %q should mention source", got.Reason)
	}
}

func TestRun_SameSubnetAllowed(t *testing.T) {
	// src and dst on the same directly connected subnet of R1.
	net := exampleNet()
	got := Run(net, q("10.0.1.10", "10.0.1.50", "tcp", 80))
	assertResult(t, got, StatusAllowed, []string{"R1"}, "R1")
}

func TestRun_ThreeHops(t *testing.T) {
	r1 := &model.Device{
		Name: "R1",
		Interfaces: []model.Interface{
			{Name: "eth0", Addr: netip.MustParsePrefix("10.0.1.1/24")},
			{Name: "eth1", Addr: netip.MustParsePrefix("10.0.2.1/24")},
		},
		Routes: []model.Route{
			{Destination: netip.MustParsePrefix("10.0.4.0/24"), NextHop: netip.MustParseAddr("10.0.2.2")},
		},
	}
	r2 := &model.Device{
		Name: "R2",
		Interfaces: []model.Interface{
			{Name: "eth0", Addr: netip.MustParsePrefix("10.0.2.2/24")},
			{Name: "eth1", Addr: netip.MustParsePrefix("10.0.3.1/24")},
		},
		Routes: []model.Route{
			{Destination: netip.MustParsePrefix("10.0.4.0/24"), NextHop: netip.MustParseAddr("10.0.3.2")},
		},
	}
	r3 := &model.Device{
		Name: "R3",
		Interfaces: []model.Interface{
			{Name: "eth0", Addr: netip.MustParsePrefix("10.0.3.2/24")},
			{Name: "eth1", Addr: netip.MustParsePrefix("10.0.4.1/24")},
		},
	}
	net := model.NewNetwork([]*model.Device{r1, r2, r3})
	got := Run(net, q("10.0.1.10", "10.0.4.20", "tcp", 80))
	assertResult(t, got, StatusAllowed, []string{"R1", "R2", "R3"}, "R3")
}

func TestRun_IntermediateDenies(t *testing.T) {
	r1 := &model.Device{
		Name: "R1",
		Interfaces: []model.Interface{
			{Name: "eth0", Addr: netip.MustParsePrefix("10.0.1.1/24")},
			{Name: "eth1", Addr: netip.MustParsePrefix("10.0.2.1/24")},
		},
		Routes: []model.Route{
			{Destination: netip.MustParsePrefix("10.0.4.0/24"), NextHop: netip.MustParseAddr("10.0.2.2")},
		},
	}
	r2 := &model.Device{
		Name: "R2",
		Interfaces: []model.Interface{
			{Name: "eth0", Addr: netip.MustParsePrefix("10.0.2.2/24")},
			{Name: "eth1", Addr: netip.MustParsePrefix("10.0.3.1/24")},
		},
		Routes: []model.Route{
			{Destination: netip.MustParsePrefix("10.0.4.0/24"), NextHop: netip.MustParseAddr("10.0.3.2")},
		},
		ACLs: []model.ACLRule{
			{Action: model.ActionDeny, Proto: model.ProtoAny, SrcAny: true, DstAny: true},
		},
	}
	r3 := &model.Device{
		Name: "R3",
		Interfaces: []model.Interface{
			{Name: "eth0", Addr: netip.MustParsePrefix("10.0.3.2/24")},
			{Name: "eth1", Addr: netip.MustParsePrefix("10.0.4.1/24")},
		},
	}
	net := model.NewNetwork([]*model.Device{r1, r2, r3})
	got := Run(net, q("10.0.1.10", "10.0.4.20", "tcp", 80))
	assertResult(t, got, StatusDenied, []string{"R1", "R2"}, "R2")
}

func TestResult_PathString(t *testing.T) {
	r := Result{Path: []string{"R1", "FW1"}}
	if got := r.PathString(); got != "R1 → FW1" {
		t.Fatalf("PathString = %q", got)
	}
	if got := (Result{}).PathString(); got != "" {
		t.Fatalf("empty PathString = %q", got)
	}
}
