package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const confR1 = `device: R1
interface: eth0 10.0.1.1/24
interface: eth1 10.0.2.1/24
route: 10.0.3.0/24 via 10.0.2.2
`

const confFW1 = `device: FW1
interface: eth0 10.0.2.2/24
interface: eth1 10.0.3.1/24
acl: deny tcp 10.0.1.0/24 -> 10.0.3.0/24 port 22
acl: allow ip any -> any
`

func writeConfs(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

func TestRun_Allowed(t *testing.T) {
	dir := writeConfs(t, map[string]string{"r1.conf": confR1, "fw1.conf": confFW1})
	var stdout, stderr bytes.Buffer

	code := run([]string{
		"--configs", dir,
		"--src", "10.0.1.10",
		"--dst", "10.0.3.20",
		"--proto", "tcp",
		"--port", "80",
	}, &stdout, &stderr)

	if code != exitAllowed {
		t.Fatalf("code = %d, want %d (stderr=%q)", code, exitAllowed, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "ALLOWED") {
		t.Fatalf("stdout missing ALLOWED: %q", out)
	}
	if !strings.Contains(out, "R1 → FW1") {
		t.Fatalf("stdout missing path: %q", out)
	}
}

func TestRun_Denied(t *testing.T) {
	dir := writeConfs(t, map[string]string{"r1.conf": confR1, "fw1.conf": confFW1})
	var stdout, stderr bytes.Buffer

	code := run([]string{
		"--configs", dir,
		"--src", "10.0.1.10",
		"--dst", "10.0.3.20",
		"--proto", "tcp",
		"--port", "22",
	}, &stdout, &stderr)

	if code != exitDenied {
		t.Fatalf("code = %d, want %d", code, exitDenied)
	}
	if !strings.Contains(stdout.String(), "DENIED") {
		t.Fatalf("stdout missing DENIED: %q", stdout.String())
	}
}

func TestRun_Unreachable(t *testing.T) {
	dir := writeConfs(t, map[string]string{"r1.conf": confR1, "fw1.conf": confFW1})
	var stdout, stderr bytes.Buffer

	code := run([]string{
		"--configs", dir,
		"--src", "10.0.1.10",
		"--dst", "192.168.1.1",
		"--proto", "tcp",
		"--port", "80",
	}, &stdout, &stderr)

	if code != exitUnreachable {
		t.Fatalf("code = %d, want %d", code, exitUnreachable)
	}
	if !strings.Contains(stdout.String(), "UNREACHABLE") {
		t.Fatalf("stdout missing UNREACHABLE: %q", stdout.String())
	}
}

func TestRun_MissingFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(nil, &stdout, &stderr)
	if code != exitError {
		t.Fatalf("code = %d, want %d", code, exitError)
	}
	if !strings.Contains(stderr.String(), "usage:") {
		t.Fatalf("stderr should mention usage: %q", stderr.String())
	}
}

func TestRun_BadSrc(t *testing.T) {
	dir := writeConfs(t, map[string]string{"r1.conf": confR1})
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--configs", dir,
		"--src", "not-an-ip",
		"--dst", "10.0.3.20",
	}, &stdout, &stderr)
	if code != exitError {
		t.Fatalf("code = %d, want %d", code, exitError)
	}
	if !strings.Contains(stderr.String(), "--src") {
		t.Fatalf("stderr should mention --src: %q", stderr.String())
	}
}

func TestRun_BadProto(t *testing.T) {
	dir := writeConfs(t, map[string]string{"r1.conf": confR1})
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--configs", dir,
		"--src", "10.0.1.10",
		"--dst", "10.0.3.20",
		"--proto", "icmp",
	}, &stdout, &stderr)
	if code != exitError {
		t.Fatalf("code = %d, want %d", code, exitError)
	}
}

func TestRun_BadPort(t *testing.T) {
	dir := writeConfs(t, map[string]string{"r1.conf": confR1})
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--configs", dir,
		"--src", "10.0.1.10",
		"--dst", "10.0.3.20",
		"--proto", "tcp",
		"--port", "0",
	}, &stdout, &stderr)
	if code != exitError {
		t.Fatalf("code = %d, want %d", code, exitError)
	}
}

func TestRun_VerboseReason(t *testing.T) {
	dir := writeConfs(t, map[string]string{"r1.conf": confR1, "fw1.conf": confFW1})
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--configs", dir,
		"--src", "10.0.1.10",
		"--dst", "10.0.3.20",
		"--proto", "tcp",
		"--port", "22",
		"-v",
	}, &stdout, &stderr)
	if code != exitDenied {
		t.Fatalf("code = %d, want %d", code, exitDenied)
	}
	if !strings.Contains(stderr.String(), "reason:") {
		t.Fatalf("stderr should contain reason: %q", stderr.String())
	}
}

func TestRun_ConfigsDirMissing(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--configs", "/nonexistent/path/for/sure",
		"--src", "10.0.1.10",
		"--dst", "10.0.3.20",
	}, &stdout, &stderr)
	if code != exitError {
		t.Fatalf("code = %d, want %d", code, exitError)
	}
	if !strings.Contains(stderr.String(), "load configs") {
		t.Fatalf("stderr should mention load configs: %q", stderr.String())
	}
}
