package model

import "net/netip"

// Protocol matches the simplified ACL grammar. "ip" means any protocol.
type Protocol string

const (
	ProtoAny Protocol = "ip"
	ProtoTCP Protocol = "tcp"
	ProtoUDP Protocol = "udp"
)

// Action is the outcome of a single ACL rule.
type Action string

const (
	ActionAllow Action = "allow"
	ActionDeny  Action = "deny"
)

// Interface is a network interface on a device.
// Addr carries both the interface IP and the directly connected
// subnet in CIDR form, e.g. "10.0.1.1/24".
type Interface struct {
	Name string
	Addr netip.Prefix
}

// Route is a static route: traffic destined to Destination
// is sent to NextHop.
type Route struct {
	Destination netip.Prefix
	NextHop     netip.Addr
}

// ACLRule is a single first-match rule from device config.
// SrcAny / DstAny are true when config contains "any" instead of a CIDR.
// DstPort == 0 means "any port".
type ACLRule struct {
	Action  Action
	Proto   Protocol
	Src     netip.Prefix
	SrcAny  bool
	Dst     netip.Prefix
	DstAny  bool
	DstPort uint16
}

// Device is a parsed network device.
type Device struct {
	Name       string
	Interfaces []Interface
	Routes     []Route
	ACLs       []ACLRule
}

// Network is a read-only view over devices with precomputed indexes.
// It is treated as immutable after construction.
type Network struct {
	devices    []*Device
	byName     map[string]*Device
	byAddr     map[netip.Addr]*Device
	directNets []directNet
}

type directNet struct {
	prefix netip.Prefix
	device *Device
}

// NewNetwork builds a Network from devices and fills in its indexes.
// It does not mutate the input devices.
func NewNetwork(devices []*Device) *Network {
	n := &Network{
		devices: devices,
		byName:  make(map[string]*Device, len(devices)),
		byAddr:  make(map[netip.Addr]*Device, len(devices)),
	}
	for _, d := range devices {
		n.byName[d.Name] = d
		for _, iface := range d.Interfaces {
			n.byAddr[iface.Addr.Addr()] = d
			n.directNets = append(n.directNets, directNet{
				prefix: iface.Addr,
				device: d,
			})
		}
	}
	return n
}

// Devices returns the underlying devices slice.
func (n *Network) Devices() []*Device {
	return n.devices
}

// DeviceByName looks up a device by its name.
func (n *Network) DeviceByName(name string) (*Device, bool) {
	d, ok := n.byName[name]
	return d, ok
}

// DeviceByInterfaceAddr returns the device that owns the given
// interface IP. Used to resolve a next-hop address to a device.
func (n *Network) DeviceByInterfaceAddr(addr netip.Addr) (*Device, bool) {
	d, ok := n.byAddr[addr]
	return d, ok
}

// DeviceByDirectAddr returns a device that has an interface whose
// subnet contains addr. Used to detect that the destination is
// directly connected to that device.
func (n *Network) DeviceByDirectAddr(addr netip.Addr) (*Device, bool) {
	for _, dn := range n.directNets {
		if dn.prefix.Contains(addr) {
			return dn.device, true
		}
	}
	return nil, false
}
