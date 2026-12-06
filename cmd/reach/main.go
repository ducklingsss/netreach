package main

import (
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"

	"github.com/ducklingsss/netreach/internal/config"
	"github.com/ducklingsss/netreach/internal/engine"
	"github.com/ducklingsss/netreach/internal/model"
)

const (
	exitAllowed     = 0
	exitDenied      = 1
	exitUnreachable = 2
	exitError       = 3
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reach", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: reach --configs <dir> --src <ip> --dst <ip> [--proto ip|tcp|udp] [--port N] [-v]")
	}

	configsDir := fs.String("configs", "", "directory with device configs (*.conf)")
	srcStr := fs.String("src", "", "source IP")
	dstStr := fs.String("dst", "", "destination IP")
	protoStr := fs.String("proto", string(model.ProtoAny), "protocol: ip|tcp|udp")
	portStr := fs.String("port", "", "destination port (required for tcp/udp ACL port rules)")
	verbose := fs.Bool("v", false, "print reason on stderr")

	if err := fs.Parse(args); err != nil {
		return exitError
	}

	if *configsDir == "" || *srcStr == "" || *dstStr == "" {
		fs.Usage()
		return exitError
	}

	src, err := netip.ParseAddr(*srcStr)
	if err != nil {
		fmt.Fprintf(stderr, "invalid --src %q: %v\n", *srcStr, err)
		return exitError
	}
	dst, err := netip.ParseAddr(*dstStr)
	if err != nil {
		fmt.Fprintf(stderr, "invalid --dst %q: %v\n", *dstStr, err)
		return exitError
	}

	proto := model.Protocol(*protoStr)
	switch proto {
	case model.ProtoAny, model.ProtoTCP, model.ProtoUDP:
	default:
		fmt.Fprintf(stderr, "invalid --proto %q: must be ip, tcp or udp\n", *protoStr)
		return exitError
	}

	var port uint16
	if *portStr != "" {
		p, err := strconv.ParseUint(*portStr, 10, 16)
		if err != nil || p == 0 {
			fmt.Fprintf(stderr, "invalid --port %q: must be 1..65535\n", *portStr)
			return exitError
		}
		port = uint16(p)
	}

	if proto != model.ProtoAny && port == 0 {
		fmt.Fprintln(stderr, "warning: --proto tcp/udp without --port; ACL rules with explicit ports will not match")
	}

	devices, err := config.LoadDir(*configsDir)
	if err != nil {
		fmt.Fprintf(stderr, "load configs: %v\n", err)
		return exitError
	}
	net := model.NewNetwork(devices)

	res := engine.Run(net, engine.Packet{
		Src:   src,
		Dst:   dst,
		Proto: proto,
		Port:  port,
	})

	fmt.Fprintln(stdout, res.Status)
	if len(res.Path) > 0 {
		fmt.Fprintf(stdout, "path: %s\n", res.PathString())
	}
	if *verbose && res.Reason != "" {
		fmt.Fprintf(stderr, "reason: %s\n", res.Reason)
	}

	switch res.Status {
	case engine.StatusAllowed:
		return exitAllowed
	case engine.StatusDenied:
		return exitDenied
	case engine.StatusUnreachable:
		return exitUnreachable
	default:
		return exitError
	}
}
