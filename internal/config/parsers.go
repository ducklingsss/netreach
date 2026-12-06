package config

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ducklingsss/netreach/internal/model"
)

// LoadDir reads all *.conf files under dir and returns parsed devices.
// Non-.conf files are ignored. Duplicate device names cause an error.
func LoadDir(dir string) ([]*model.Device, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read dir %q: %w", dir, err)
	}

	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		files = append(files, filepath.Join(dir, e.Name()))
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no *.conf files found in %q", dir)
	}

	var devices []*model.Device
	seen := make(map[string]string, len(files))
	for _, path := range files {
		ds, err := loadFile(path)
		if err != nil {
			return nil, err
		}
		for _, d := range ds {
			if prev, ok := seen[d.Name]; ok {
				return nil, fmt.Errorf("duplicate device %q: defined in %s and %s", d.Name, prev, path)
			}
			seen[d.Name] = path
			devices = append(devices, d)
		}
	}
	if len(devices) == 0 {
		return nil, fmt.Errorf("no devices parsed from %q", dir)
	}
	return devices, nil
}

// loadFile parses a single config file into devices. A file may contain
// several device blocks separated by blank lines.
func loadFile(path string) ([]*model.Device, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", path, err)
	}
	defer f.Close()

	var devices []*model.Device
	var cur *model.Device
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		key, rest, ok := splitKey(line)
		if !ok {
			return nil, fmt.Errorf("%s:%d: malformed line: %q", path, lineNo, raw)
		}

		switch key {
		case "device":
			if rest == "" {
				return nil, fmt.Errorf("%s:%d: device name is empty", path, lineNo)
			}
			cur = &model.Device{Name: rest}
			devices = append(devices, cur)
		case "interface":
			if cur == nil {
				return nil, fmt.Errorf("%s:%d: interface without device", path, lineNo)
			}
			iface, err := parseInterface(rest)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			cur.Interfaces = append(cur.Interfaces, iface)
		case "route":
			if cur == nil {
				return nil, fmt.Errorf("%s:%d: route without device", path, lineNo)
			}
			r, err := parseRoute(rest)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			cur.Routes = append(cur.Routes, r)
		case "acl":
			if cur == nil {
				return nil, fmt.Errorf("%s:%d: acl without device", path, lineNo)
			}
			r, err := parseACL(rest)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			cur.ACLs = append(cur.ACLs, r)
		default:
			return nil, fmt.Errorf("%s:%d: unknown directive %q", path, lineNo, key)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan %q: %w", path, err)
	}
	return devices, nil
}

// splitKey splits "<key>: <rest>" and trims spaces.
func splitKey(line string) (key, rest string, ok bool) {
	i := strings.IndexByte(line, ':')
	if i < 0 {
		return "", "", false
	}
	key = strings.TrimSpace(line[:i])
	rest = strings.TrimSpace(line[i+1:])
	if key == "" {
		return "", "", false
	}
	return key, rest, true
}

func parseInterface(s string) (model.Interface, error) {
	fields := strings.Fields(s)
	if len(fields) != 2 {
		return model.Interface{}, fmt.Errorf("interface expects <name> <cidr>, got %q", s)
	}
	prefix, err := netip.ParsePrefix(fields[1])
	if err != nil {
		return model.Interface{}, fmt.Errorf("invalid interface cidr %q: %w", fields[1], err)
	}
	if prefix.Addr().Is4In6() {
		return model.Interface{}, fmt.Errorf("ipv4-mapped ipv6 not supported: %q", fields[1])
	}
	return model.Interface{Name: fields[0], Addr: prefix}, nil
}

func parseRoute(s string) (model.Route, error) {
	// <cidr> via <ip>
	fields := strings.Fields(s)
	if len(fields) != 3 || fields[1] != "via" {
		return model.Route{}, fmt.Errorf("route expects <cidr> via <ip>, got %q", s)
	}
	prefix, err := netip.ParsePrefix(fields[0])
	if err != nil {
		return model.Route{}, fmt.Errorf("invalid route cidr %q: %w", fields[0], err)
	}
	nh, err := netip.ParseAddr(fields[2])
	if err != nil {
		return model.Route{}, fmt.Errorf("invalid next-hop %q: %w", fields[2], err)
	}
	return model.Route{Destination: prefix, NextHop: nh}, nil
}

func parseACL(s string) (model.ACLRule, error) {
	// <action> <proto> <src> -> <dst> [port <port>]
	fields := strings.Fields(s)
	if len(fields) < 5 {
		return model.ACLRule{}, fmt.Errorf("acl expects <action> <proto> <src> -> <dst> [port <port>], got %q", s)
	}

	rule := model.ACLRule{}

	switch fields[0] {
	case string(model.ActionAllow):
		rule.Action = model.ActionAllow
	case string(model.ActionDeny):
		rule.Action = model.ActionDeny
	default:
		return model.ACLRule{}, fmt.Errorf("invalid acl action %q", fields[0])
	}

	switch fields[1] {
	case string(model.ProtoAny), string(model.ProtoTCP), string(model.ProtoUDP):
		rule.Proto = model.Protocol(fields[1])
	default:
		return model.ACLRule{}, fmt.Errorf("invalid acl protocol %q", fields[1])
	}

	if fields[3] != "->" {
		return model.ACLRule{}, fmt.Errorf("acl expects '->' between src and dst, got %q", fields[3])
	}

	src, err := parseAddrOrAny(fields[2])
	if err != nil {
		return model.ACLRule{}, fmt.Errorf("invalid acl src: %w", err)
	}
	rule.Src = src.prefix
	rule.SrcAny = src.any

	dst, err := parseAddrOrAny(fields[4])
	if err != nil {
		return model.ACLRule{}, fmt.Errorf("invalid acl dst: %w", err)
	}
	rule.Dst = dst.prefix
	rule.DstAny = dst.any

	if len(fields) > 5 {
		if len(fields) != 7 || fields[5] != "port" {
			return model.ACLRule{}, fmt.Errorf("acl trailing tokens: %q", strings.Join(fields[5:], " "))
		}
		port, err := strconv.ParseUint(fields[6], 10, 16)
		if err != nil || port == 0 {
			return model.ACLRule{}, fmt.Errorf("invalid acl port %q", fields[6])
		}
		rule.DstPort = uint16(port)
	}

	return rule, nil
}

type addrOrAny struct {
	prefix netip.Prefix
	any    bool
}

func parseAddrOrAny(s string) (addrOrAny, error) {
	if s == "any" {
		return addrOrAny{any: true}, nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return addrOrAny{}, err
	}
	return addrOrAny{prefix: p}, nil
}
