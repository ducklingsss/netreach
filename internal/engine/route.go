package engine

import (
	"net/netip"

	"github.com/ducklingsss/netreach/internal/model"
)

// selectRoute picks the static route whose destination prefix contains dst
// and has the longest prefix. Returns false if no route matches.
func selectRoute(routes []model.Route, dst netip.Addr) (model.Route, bool) {
	var (
		best  model.Route
		found bool
		bestB int
	)
	for _, r := range routes {
		if !r.Destination.Contains(dst) {
			continue
		}
		if b := r.Destination.Bits(); !found || b > bestB {
			best = r
			bestB = b
			found = true
		}
	}
	return best, found
}

// directMatch returns the interface prefix of dev that contains addr,
// i.e. addr is directly connected to dev. Returns false if none matches.
func directMatch(dev *model.Device, addr netip.Addr) (netip.Prefix, bool) {
	for _, iface := range dev.Interfaces {
		if iface.Addr.Contains(addr) {
			return iface.Addr, true
		}
	}
	return netip.Prefix{}, false
}
