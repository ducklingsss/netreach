package engine

import (
	"net/netip"
	"testing"

	"github.com/ducklingsss/netreach/internal/model"
)

func mkPkt(src, dst, proto string, port uint16) Packet {
	return Packet{
		Src:   netip.MustParseAddr(src),
		Dst:   netip.MustParseAddr(dst),
		Proto: model.Protocol(proto),
		Port:  port,
	}
}

func TestCheckACL_NoRulesAllow(t *testing.T) {
	dev := &model.Device{Name: "FW"}
	pkt := mkPkt("10.0.0.1", "10.0.0.2", "tcp", 22)
	if got := checkACL(dev, pkt); got != ACLAllow {
		t.Fatalf("got %v, want allow (device without ACLs must not filter)", got)
	}
}

func TestCheckACL_FirstMatchDeny(t *testing.T) {
	dev := &model.Device{
		Name: "FW",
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

	pkt := mkPkt("10.0.1.10", "10.0.3.20", "tcp", 22)
	if got := checkACL(dev, pkt); got != ACLExplicitDeny {
		t.Fatalf("tcp/22: got %v, want explicit deny", got)
	}

	pkt = mkPkt("10.0.1.10", "10.0.3.20", "tcp", 80)
	if got := checkACL(dev, pkt); got != ACLAllow {
		t.Fatalf("tcp/80: got %v, want allow", got)
	}

	pkt = mkPkt("10.0.1.10", "10.0.3.20", "udp", 22)
	if got := checkACL(dev, pkt); got != ACLAllow {
		t.Fatalf("udp/22: got %v, want allow (proto mismatch)", got)
	}
}

func TestCheckACL_ImplicitDenyAfterNoMatch(t *testing.T) {
	dev := &model.Device{
		Name: "FW",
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
	pkt := mkPkt("10.0.1.10", "10.0.3.20", "tcp", 80)
	if got := checkACL(dev, pkt); got != ACLImplicitDeny {
		t.Fatalf("got %v, want implicit deny", got)
	}
}

func TestCheckACL_AnyFields(t *testing.T) {
	dev := &model.Device{
		Name: "FW",
		ACLs: []model.ACLRule{
			{
				Action: model.ActionAllow,
				Proto:  model.ProtoAny,
				SrcAny: true,
				DstAny: true,
			},
		},
	}
	pkt := mkPkt("1.2.3.4", "5.6.7.8", "tcp", 443)
	if got := checkACL(dev, pkt); got != ACLAllow {
		t.Fatalf("got %v, want allow", got)
	}
}

func TestACLRuleMatches_Proto(t *testing.T) {
	rule := model.ACLRule{
		Action: model.ActionAllow,
		Proto:  model.ProtoUDP,
		SrcAny: true,
		DstAny: true,
	}
	if aclRuleMatches(rule, mkPkt("1.1.1.1", "2.2.2.2", "tcp", 0)) {
		t.Fatalf("udp rule must not match tcp packet")
	}
	if !aclRuleMatches(rule, mkPkt("1.1.1.1", "2.2.2.2", "udp", 0)) {
		t.Fatalf("udp rule must match udp packet")
	}
}

func TestACLRuleMatches_Port(t *testing.T) {
	rule := model.ACLRule{
		Action:  model.ActionDeny,
		Proto:   model.ProtoTCP,
		SrcAny:  true,
		DstAny:  true,
		DstPort: 22,
	}
	if aclRuleMatches(rule, mkPkt("1.1.1.1", "2.2.2.2", "tcp", 80)) {
		t.Fatalf("port 22 rule must not match port 80")
	}
	if !aclRuleMatches(rule, mkPkt("1.1.1.1", "2.2.2.2", "tcp", 22)) {
		t.Fatalf("port 22 rule must match port 22")
	}
}

func TestACLRuleMatches_PortWildcard(t *testing.T) {
	rule := model.ACLRule{
		Action:  model.ActionAllow,
		Proto:   model.ProtoTCP,
		SrcAny:  true,
		DstAny:  true,
		DstPort: 0, // any port
	}
	if !aclRuleMatches(rule, mkPkt("1.1.1.1", "2.2.2.2", "tcp", 12345)) {
		t.Fatalf("wildcard port must match any tcp port")
	}
}

func TestACLRuleMatches_SrcDstPrefix(t *testing.T) {
	rule := model.ACLRule{
		Action: model.ActionAllow,
		Proto:  model.ProtoAny,
		Src:    netip.MustParsePrefix("10.0.1.0/24"),
		Dst:    netip.MustParsePrefix("10.0.3.0/24"),
	}
	if !aclRuleMatches(rule, mkPkt("10.0.1.5", "10.0.3.7", "ip", 0)) {
		t.Fatalf("in-range src/dst must match")
	}
	if aclRuleMatches(rule, mkPkt("10.0.2.5", "10.0.3.7", "ip", 0)) {
		t.Fatalf("out-of-range src must not match")
	}
	if aclRuleMatches(rule, mkPkt("10.0.1.5", "10.0.4.7", "ip", 0)) {
		t.Fatalf("out-of-range dst must not match")
	}
}

func TestACLDecision_String(t *testing.T) {
	cases := map[ACLDecision]string{
		ACLAllow:        "allow",
		ACLExplicitDeny: "deny",
		ACLImplicitDeny: "implicit-deny",
		ACLDecision(99): "unknown",
	}
	for d, want := range cases {
		if got := d.String(); got != want {
			t.Fatalf("%d: got %q, want %q", int(d), got, want)
		}
	}
}
