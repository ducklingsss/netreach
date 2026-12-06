package engine

import (
	"github.com/ducklingsss/netreach/internal/model"
)

// ACLDecision is the outcome of evaluating a device's ACL against a packet.
type ACLDecision int

const (
	// ACLImplicitDeny means no rule matched; traffic is denied by default.
	ACLImplicitDeny ACLDecision = iota
	// ACLExplicitDeny means a deny rule matched.
	ACLExplicitDeny
	// ACLAllow means an allow rule matched.
	ACLAllow
)

func (d ACLDecision) String() string {
	switch d {
	case ACLAllow:
		return "allow"
	case ACLExplicitDeny:
		return "deny"
	case ACLImplicitDeny:
		return "implicit-deny"
	default:
		return "unknown"
	}
}

// checkACL evaluates dev's ACL rules against pkt using first-match semantics.
// A device without any ACL rules does not filter traffic (like a plain router).
// If rules exist and none match, implicit deny applies.
func checkACL(dev *model.Device, pkt Packet) ACLDecision {
	if len(dev.ACLs) == 0 {
		return ACLAllow
	}
	for _, r := range dev.ACLs {
		if !aclRuleMatches(r, pkt) {
			continue
		}
		if r.Action == model.ActionAllow {
			return ACLAllow
		}
		return ACLExplicitDeny
	}
	return ACLImplicitDeny
}

// aclRuleMatches reports whether a single ACL rule applies to pkt.
func aclRuleMatches(r model.ACLRule, pkt Packet) bool {
	if r.Proto != model.ProtoAny && r.Proto != pkt.Proto {
		return false
	}
	if !r.SrcAny && !r.Src.Contains(pkt.Src) {
		return false
	}
	if !r.DstAny && !r.Dst.Contains(pkt.Dst) {
		return false
	}
	if r.DstPort != 0 && r.DstPort != pkt.Port {
		return false
	}
	return true
}
