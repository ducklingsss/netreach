# NetReach

[![Go](https://img.shields.io/badge/Go-1.22+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](#license)
[![Tests](https://img.shields.io/badge/tests-passing-brightgreen.svg)](#testing)

**English** · [Русский](README.ru.md)

A CLI tool that statically analyzes simplified network device configurations
(routers and firewalls) to determine whether a packet from a source IP to a
destination IP would be **ALLOWED**, **DENIED**, or **UNREACHABLE** — without
sending a single packet over the live network.

It builds a network model from device configs, picks routes using longest-prefix
match, evaluates ACLs with first-match + implicit-deny semantics, traces the
packet path device by device, and detects routing loops.

---

## Why

Checking reachability by actually sending traffic is slow, risky, and often
impossible: the source or destination may belong to a customer, a production
database, or a subnet that doesn't exist yet. Static analysis answers the same
question — *"will this packet get through, and if not, where and why?"* — by
reasoning over the configs instead of the wire.

Typical use cases:

- **Security audit** — verify that SSH from the internet does not reach the
  database, across hundreds of devices.
- **Change validation** — before rolling out a new ACL on a firewall, check
  that all critical paths are still reachable.
- **Incident analysis** — given a report "the user cannot reach the service",
  find the exact device and rule that blocks the traffic.

If you know Terraform `plan`, this is `plan` for ACLs and routes.

---

## Features

- Parses `*.conf` files with strict validation and `file:line` error reporting.
- Resolves the entry device from the source IP, then follows static routes
  using **longest-prefix match** (with `0.0.0.0/0` as a valid default route).
- Evaluates ACLs with **first-match**, wildcard `any` and `port`, and
  distinguishes explicit deny from **implicit deny** in the diagnostic output.
- Detects **routing loops** and reports them as `UNREACHABLE` instead of hanging.
- Prints the full **packet path** across devices (`R1 → R2 → R3`).
- Sane **exit codes** for scripting and CI: `0` ALLOWED, `1` DENIED,
  `2` UNREACHABLE, `3` error.
- Zero external dependencies — Go standard library only.
- Read-only engine: `Run` does not mutate the network model, so it is safe for
  concurrent use.

---

## Requirements

- Go 1.22+
- Linux / macOS / Windows

---

## Build

```bash
git clone https://github.com/ducklingsss/netreach.git
cd netreach
go build -o reach ./cmd/reach
```

---

## Usage

```bash
./reach --configs <dir> --src <ip> --dst <ip> [--proto ip|tcp|udp] [--port N] [-v]
```

### Allowed

```bash
./reach --configs testdata/configs --src 10.0.1.10 --dst 10.0.4.20 --proto tcp --port 80
```

```
ALLOWED
path: R1 → R2 → R3
```

### Denied (explicit deny)

```bash
./reach --configs testdata/configs --src 10.0.1.10 --dst 10.0.5.20 --proto tcp --port 22 -v
```

```
DENIED
path: R1 → FW1
reason: denied by FW1 (deny)
```

### Denied (implicit deny)

```bash
./reach --configs testdata/configs --src 10.0.1.10 --dst 10.0.6.20 --proto tcp --port 80 -v
```

```
DENIED
path: R1 → R2 → EDGE1
reason: denied by EDGE1 (implicit-deny)
```

### Unreachable (no route)

```bash
./reach --configs testdata/configs --src 10.0.1.10 --dst 192.168.1.1 --proto tcp --port 80 -v
```

```
UNREACHABLE
path: R1
reason: no route to 192.168.1.1 on R1
```

### Unreachable (routing loop)

```bash
./reach --configs testdata/configs --src 10.0.10.10 --dst 10.0.12.10 --proto tcp --port 80 -v
```

```
UNREACHABLE
path: LR1 → LR2 → LR1
reason: routing loop detected at LR1
```

---

## CLI flags

| Flag        | Required | Description                                          |
|-------------|----------|------------------------------------------------------|
| `--configs` | yes      | Directory containing `*.conf` device configs         |
| `--src`     | yes      | Source IP address                                    |
| `--dst`     | yes      | Destination IP address                               |
| `--proto`   | no       | `ip` (default), `tcp`, or `udp`                      |
| `--port`    | no       | Destination port, 1..65535                           |
| `-v`        | no       | Print the `reason` field to stderr                   |

---

## Exit codes

| Code | Meaning                                        |
|------|------------------------------------------------|
| 0    | ALLOWED                                        |
| 1    | DENIED                                         |
| 2    | UNREACHABLE                                    |
| 3    | Error (bad flags, config parse failure, etc.)  |

The distinct codes let scripts and CI pipelines react to the *reason* of a
failure without parsing text.

---

## Config format

Place `*.conf` files in the directory passed to `--configs`. Lines starting
with `#` and blank lines are ignored. A single file may contain several
`device` blocks.

```text
device: R1
interface: eth0 10.0.1.1/24
interface: eth1 10.0.2.1/24
route: 10.0.3.0/24 via 10.0.2.2

device: FW1
interface: eth0 10.0.2.2/24
interface: eth1 10.0.3.1/24
acl: deny tcp 10.0.1.0/24 -> 10.0.3.0/24 port 22
acl: allow ip any -> any
```

| Directive                        | Meaning                                                    |
|----------------------------------|------------------------------------------------------------|
| `device: <name>`                 | Start of a new device block                                |
| `interface: <name> <cidr>`       | Interface and its directly connected subnet                |
| `route: <cidr> via <next-hop>`   | Static route                                               |
| `acl: <allow\|deny> <ip\|tcp\|udp> <src> -> <dst> [port <N>]` | ACL rule (see semantics below) |

---

## Semantics

### Routing

On every device the packet passes through:

1. **ACL check** — first-match; stop if denied.
2. **Direct-subnet check** — if the destination is directly connected to this
   device, the packet is delivered → `ALLOWED`.
3. **Route lookup** — the route with the **longest prefix** that contains the
   destination wins. If no route matches → `UNREACHABLE`.
4. **Next-hop resolution** — find the device that owns the next-hop IP.
   If none → `UNREACHABLE`.

### ACL

- **First-match**: rules are evaluated top-down; the first matching rule
  decides.
- `ip` matches any protocol; `any` matches any address; omitting `port`
  matches any port.
- **Implicit deny**: if a device has ACL rules and none match, the packet is
  denied. If a device has **no** ACL rules at all, it does not filter traffic
  (like a plain router).

### Loops

Revisiting a device within a single `Run` is treated as a routing loop and
reported as `UNREACHABLE` — the engine never hangs.

### Entry device

The entry device is whichever device has an interface on a subnet that
contains the source IP. If no such device exists → `UNREACHABLE`.

---

## Project structure

```
.
├── cmd/reach/            # CLI: flags, output, exit codes
├── internal/
│   ├── model/            # Network model + precomputed indexes
│   ├── config/           # Parser for *.conf
│   └── engine/           # Routing, ACL, Run
├── testdata/configs/     # Example configs (R1-R3, FW1, EDGE1, LR1, LR2)
├── go.mod
└── README.md
```

- `model` knows nothing about I/O — pure types plus `Network` with indexes.
- `config` knows nothing about routing — parser and validator only.
- `engine` knows nothing about files — pure functions over `*model.Network`.

---

## Testing

```bash
go test ./...
go test -race ./...
```

Covered by unit tests:

- **Parser** — valid configs, every error path (`file:line`), comments,
  duplicate devices, non-`*.conf` files.
- **Routing** — longest-prefix match, `/0` default route, `/32` host routes,
  direct-subnet detection.
- **ACL** — first-match, explicit vs implicit deny, wildcard protocol and
  port, `any`/`any`.
- **Engine** — all three statuses, three-hop paths, blocking on an
  intermediate device, routing loops, missing routes, unconnected next-hops.
- **CLI** — all three statuses, exit codes, flag validation, `-v` output,
  missing `--configs` directory.

---

## Limitations and assumptions

- Only `*.conf` files are read; other files in the directory are ignored.
- An IP cannot belong to two interfaces in the model; overlapping subnets are
  allowed but `DeviceByInterfaceAddr` / `DeviceByDirectAddr` return the first
  match. This is a model limitation, not an engine limitation.
- IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is not supported.
- The path lists **devices**, not interfaces.
- No NAT, no dynamic routing protocols (OSPF/BGP), no stateful ACLs, no
  policy-based routing. The task only requires static routes and stateless
  first-match ACLs.
- `Run` does not mutate the `Network`, so concurrent calls are safe — but
  rebuilding the network model itself is not synchronized in this CLI.

---

## License

MIT — see [LICENSE](LICENSE).