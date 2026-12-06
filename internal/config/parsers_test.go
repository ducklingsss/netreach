package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ducklingsss/netreach/internal/model"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func TestLoadDir_Happy(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "r1.conf", `device: R1
interface: eth0 10.0.1.1/24
interface: eth1 10.0.2.1/24
route: 10.0.3.0/24 via 10.0.2.2
`)
	writeFile(t, dir, "fw1.conf", `device: FW1
interface: eth0 10.0.2.2/24
interface: eth1 10.0.3.1/24
acl: deny tcp 10.0.1.0/24 -> 10.0.3.0/24 port 22
acl: allow ip any -> any
`)

	devices, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if len(devices) != 2 {
		t.Fatalf("want 2 devices, got %d", len(devices))
	}

	var r1, fw1 *model.Device
	for _, d := range devices {
		switch d.Name {
		case "R1":
			r1 = d
		case "FW1":
			fw1 = d
		}
	}
	if r1 == nil || fw1 == nil {
		t.Fatalf("missing devices: r1=%v fw1=%v", r1, fw1)
	}

	if len(r1.Interfaces) != 2 {
		t.Fatalf("R1 interfaces: want 2, got %d", len(r1.Interfaces))
	}
	if r1.Interfaces[0].Name != "eth0" {
		t.Fatalf("R1.iface[0].Name = %q", r1.Interfaces[0].Name)
	}
	if r1.Interfaces[0].Addr != netip.MustParsePrefix("10.0.1.1/24") {
		t.Fatalf("R1.iface[0].Addr = %v", r1.Interfaces[0].Addr)
	}
	if len(r1.Routes) != 1 {
		t.Fatalf("R1 routes: want 1, got %d", len(r1.Routes))
	}
	if r1.Routes[0].Destination != netip.MustParsePrefix("10.0.3.0/24") {
		t.Fatalf("R1.route.dst = %v", r1.Routes[0].Destination)
	}
	if r1.Routes[0].NextHop != netip.MustParseAddr("10.0.2.2") {
		t.Fatalf("R1.route.next = %v", r1.Routes[0].NextHop)
	}

	if len(fw1.ACLs) != 2 {
		t.Fatalf("FW1 ACLs: want 2, got %d", len(fw1.ACLs))
	}
	a := fw1.ACLs[0]
	if a.Action != model.ActionDeny {
		t.Fatalf("FW1.acl[0].Action = %q", a.Action)
	}
	if a.Proto != model.ProtoTCP {
		t.Fatalf("FW1.acl[0].Proto = %q", a.Proto)
	}
	if a.Src != netip.MustParsePrefix("10.0.1.0/24") {
		t.Fatalf("FW1.acl[0].Src = %v", a.Src)
	}
	if a.Dst != netip.MustParsePrefix("10.0.3.0/24") {
		t.Fatalf("FW1.acl[0].Dst = %v", a.Dst)
	}
	if a.DstPort != 22 {
		t.Fatalf("FW1.acl[0].DstPort = %d", a.DstPort)
	}
	if a.SrcAny || a.DstAny {
		t.Fatalf("FW1.acl[0] should not be any/any")
	}

	b := fw1.ACLs[1]
	if b.Action != model.ActionAllow || b.Proto != model.ProtoAny {
		t.Fatalf("FW1.acl[1] = %+v", b)
	}
	if !b.SrcAny || !b.DstAny {
		t.Fatalf("FW1.acl[1] should be any/any")
	}
	if b.DstPort != 0 {
		t.Fatalf("FW1.acl[1].DstPort = %d, want 0", b.DstPort)
	}
}

func TestLoadDir_CommentsAndBlanks(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.conf", `# leading comment
device: A

# inner comment
interface: eth0 10.0.0.1/24

`)
	devices, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if len(devices) != 1 || len(devices[0].Interfaces) != 1 {
		t.Fatalf("unexpected result: %+v", devices)
	}
}

func TestLoadDir_NoConfFiles(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "notes.txt", "device: X\ninterface: eth0 10.0.0.1/24\n")
	_, err := LoadDir(dir)
	if err == nil || !strings.Contains(err.Error(), "no *.conf files") {
		t.Fatalf("want no *.conf files error, got %v", err)
	}
}

func TestLoadDir_IgnoresNonConfFiles(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "notes.txt", "this is not a config\n")
	writeFile(t, dir, "a.conf", "device: A\ninterface: eth0 10.0.0.1/24\n")
	devices, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if len(devices) != 1 || devices[0].Name != "A" {
		t.Fatalf("unexpected result: %+v", devices)
	}
}

func TestLoadDir_DuplicateDevice(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.conf", "device: R1\ninterface: eth0 10.0.0.1/24\n")
	writeFile(t, dir, "b.conf", "device: R1\ninterface: eth0 10.0.1.1/24\n")
	_, err := LoadDir(dir)
	if err == nil || !strings.Contains(err.Error(), "duplicate device") {
		t.Fatalf("want duplicate device error, got %v", err)
	}
}

func TestLoadDir_NoDevicesParsed(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.conf", "# only comments\n\n")
	_, err := LoadDir(dir)
	if err == nil || !strings.Contains(err.Error(), "no devices parsed") {
		t.Fatalf("want no devices parsed error, got %v", err)
	}
}

func TestLoadDir_Errors(t *testing.T) {
	cases := []struct {
		name    string
		content string
		wantSub string
	}{
		{
			name:    "unknown directive",
			content: "device: A\nfoo: bar\n",
			wantSub: "unknown directive",
		},
		{
			name:    "malformed line",
			content: "device: A\nthis line has no colon\n",
			wantSub: "malformed line",
		},
		{
			name:    "interface before device",
			content: "interface: eth0 10.0.0.1/24\n",
			wantSub: "interface without device",
		},
		{
			name:    "empty device name",
			content: "device:\n",
			wantSub: "device name is empty",
		},
		{
			name:    "bad interface cidr",
			content: "device: A\ninterface: eth0 not-a-cidr\n",
			wantSub: "invalid interface cidr",
		},
		{
			name:    "bad route",
			content: "device: A\nroute: 10.0.0.0/24 foo 10.0.0.1\n",
			wantSub: "route expects",
		},
		{
			name:    "bad next-hop",
			content: "device: A\nroute: 10.0.0.0/24 via not-an-ip\n",
			wantSub: "invalid next-hop",
		},
		{
			name:    "acl bad action",
			content: "device: A\nacl: permit ip any -> any\n",
			wantSub: "invalid acl action",
		},
		{
			name:    "acl bad proto",
			content: "device: A\nacl: allow icmp any -> any\n",
			wantSub: "invalid acl protocol",
		},
		{
			name:    "acl too few fields",
			content: "device: A\nacl: allow ip any any\n",
			wantSub: "acl expects <action>",
		},
		{
			name:    "acl missing arrow",
			content: "device: A\nacl: allow ip any foo 10.0.0.0/24\n",
			wantSub: "acl expects '->'",
		},
		{
			name:    "acl bad port",
			content: "device: A\nacl: allow tcp any -> any port abc\n",
			wantSub: "invalid acl port",
		},
		{
			name:    "acl zero port",
			content: "device: A\nacl: allow tcp any -> any port 0\n",
			wantSub: "invalid acl port",
		},
		{
			name:    "acl trailing garbage",
			content: "device: A\nacl: allow ip any -> any extra\n",
			wantSub: "acl trailing tokens",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "a.conf", tc.content)
			_, err := LoadDir(dir)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantSub)
			}
		})
	}
}
