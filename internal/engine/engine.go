package engine

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/ducklingsss/netreach/internal/model"
)

// Packet describes a single reachability query.
type Packet struct {
	Src   netip.Addr
	Dst   netip.Addr
	Proto model.Protocol
	Port  uint16
}

// Status is the top-level outcome of a reachability query.
type Status string

const (
	StatusAllowed     Status = "ALLOWED"
	StatusDenied      Status = "DENIED"
	StatusUnreachable Status = "UNREACHABLE"
)

// Result is the outcome of Run, including the packet's path across devices.
type Result struct {
	Status Status
	Path   []string // device names in traversal order
	Reason string   // human-readable explanation of the outcome
}

// PathString formats the path using arrow separators.
func (r Result) PathString() string {
	return strings.Join(r.Path, " → ")
}

// Run evaluates reachability of pkt across net and returns the result.
//
// Algorithm:
//  1. Entry device is the device whose direct subnet contains pkt.Src.
//  2. On each device, check its ACL first. If denied — stop.
//  3. If pkt.Dst is on a directly connected subnet — ALLOWED.
//  4. Otherwise pick a route by longest prefix match. If none — UNREACHABLE.
//  5. Follow the next-hop to the device that owns that IP.
//  6. Revisiting a device means a routing loop — UNREACHABLE.
//
// Run does not mutate net, so it is safe for concurrent use.
func Run(net *model.Network, pkt Packet) Result {
	entry, ok := net.DeviceByDirectAddr(pkt.Src)
	if !ok {
		return Result{
			Status: StatusUnreachable,
			Reason: fmt.Sprintf("source %s is not on any known subnet", pkt.Src),
		}
	}

	var (
		path    []string
		visited = make(map[string]bool)
		cur     = entry
	)

	for {
		if visited[cur.Name] {
			return Result{
				Status: StatusUnreachable,
				Path:   append(path, cur.Name),
				Reason: fmt.Sprintf("routing loop detected at %s", cur.Name),
			}
		}
		visited[cur.Name] = true
		path = append(path, cur.Name)

		if dec := checkACL(cur, pkt); dec != ACLAllow {
			return Result{
				Status: StatusDenied,
				Path:   path,
				Reason: fmt.Sprintf("denied by %s (%s)", cur.Name, dec),
			}
		}

		if _, ok := directMatch(cur, pkt.Dst); ok {
			return Result{
				Status: StatusAllowed,
				Path:   path,
				Reason: fmt.Sprintf("destination directly connected to %s", cur.Name),
			}
		}

		route, ok := selectRoute(cur.Routes, pkt.Dst)
		if !ok {
			return Result{
				Status: StatusUnreachable,
				Path:   path,
				Reason: fmt.Sprintf("no route to %s on %s", pkt.Dst, cur.Name),
			}
		}

		next, ok := net.DeviceByInterfaceAddr(route.NextHop)
		if !ok {
			return Result{
				Status: StatusUnreachable,
				Path:   path,
				Reason: fmt.Sprintf("next-hop %s from %s is not connected to any device", route.NextHop, cur.Name),
			}
		}
		cur = next
	}
}
