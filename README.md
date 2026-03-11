# WaterWave

> Discover what's on your network — right from the terminal.

WaterWave (`ww`) is a zero-configuration network scanner with an interactive
terminal UI. It finds every device on your local network, identifies what they
are, and presents them in a navigable list or topology graph.

- **25 built-in plugins** — ARP, ICMP, mDNS, SSDP, SNMP, NetBIOS, port scan, OS detection, and more
- **Three TUI views** — sortable device list, network topology graph, and per-device detail
- **mDNS instance names** — sees "Jean's iPhone" instead of just an IP
- **Re-detect on demand** — press `d` to re-identify any device with a spinner
- **Interface switching** — press `i` to jump between networks without restarting
- **JSON output** — `ww --json` for scripting and piping to `jq`

## Quick Start

```bash
# Install
make install        # or: go install ./cmd/ww

# Run
sudo ww             # scan the default interface
sudo ww -s 10.0.0.0/24   # scan a specific subnet
```

> `sudo` is required for raw-socket protocols (ARP, ICMP, LLDP).

## TUI

### List View

```text
 WaterWave ─ 192.168.1.0/24 ─ Found 7 devices in 3.1s

  IP                MAC                 Hostname       Vendor       ms
  ──────────────────────────────────────────────────────────────────────
> 192.168.1.1       aa:bb:cc:dd:ee:01   -              ExampleCo..  7 (gw)
  192.168.1.42      aa:bb:cc:dd:ee:02   my-laptop      -            0 (you)
  192.168.1.100     aa:bb:cc:dd:ee:03   -              -            103
  192.168.1.129     aa:bb:cc:dd:ee:04   -              Apple, Inc.  35
  192.168.1.165     aa:bb:cc:dd:ee:05   Alice's iPad   -            33
  192.168.1.179     -                   bedroom-hub    -            13
  192.168.1.193     aa:bb:cc:dd:ee:06   -              SomeVendo..  13

 ↑↓/jk navigate  Enter detail  d detect  t topology  i switch  r rescan  R keep  q quit
```

### Topology View

Press `t` to switch to the topology graph:

```text
 WaterWave ─ Topology ─ 192.168.1.0/24 ─ Found 7 devices in 3.1s

                              ┌──────────┐
                              │ -        │
                              │ .1       │
                              │ [GW]     │
                              └────┬─────┘
                                   │
        ├──────────┬───────────┬───┴───┬──────────┬──────────┤
        │          │           │       │          │          │
   ┌──────────┐┌──────────┐┌──────────┐┌──────────┐┌──────────┐┌──────────┐
   │my-laptop ││ .100     ││ .129     ││Alice's i.││bedroom-h.││ .193     │
   │ .42      ││ .100     ││ .129     ││ .165     ││ .179     ││ .193     │
   │ [you]    ││ -        ││Apple, In.││ -        ││ -        ││SomeVendo │
   └──────────┘└──────────┘└──────────┘└──────────┘└──────────┘└──────────┘

 ←→/h navigate  Enter detail  d detect  l/Esc list  i switch  r rescan  R keep  q quit
```

### Detail View

Select a device and press `Enter`:

```text
 Device Detail

  IP              192.168.1.165
  MAC             aa:bb:cc:dd:ee:05
  Hostnames       Alice's iPad
  Latency         33ms
  First Seen      2026-01-15 10:15:42
  Found By        arp, mdns

  ── Plugin Details ──────────────────────────────────────────
  mdns.name       Alice's iPad
  mdns.services   _airplay._tcp, _companion-link._tcp

 Esc/b back  d detect  q quit
```

## Usage

```text
ww [flags]
```

| Flag                       | Description                                     |
| -------------------------- | ----------------------------------------------- |
| `-s`, `--subnet` CIDR      | Subnet to scan (default: auto-detect)           |
| `-i`, `--interface` NAME   | Network interface to use (default: auto-detect) |
| `-T`, `--timeout` DURATION | Per-host timeout (default: `2s`)                |
| `--json`                   | Output JSON instead of TUI                      |
| `--plugins`                | List all registered plugins with metadata       |
| `--disable` PLUGINS        | Comma-separated plugins to skip                 |
| `--only` PLUGINS           | Run only these plugins (disables all others)    |
| `-v`                       | Verbose logging (`-v` info, `-vv` debug)        |
| `-V`, `--version`          | Show version and commit hash                    |

### Examples

```bash
sudo ww                              # scan default network
sudo ww -s 10.0.0.0/24               # scan a specific subnet
sudo ww -i en0                       # use a specific interface
sudo ww --json                       # pipe JSON to jq, scripts, etc.
sudo ww --json | jq '.[] | .IP'      # extract all IPs
sudo ww --disable portscan,snmp      # skip slow detectors
sudo ww --only arp,icmp,oui          # minimal fast scan
sudo ww -vv                          # debug logging to stderr
```

## Key Bindings

### List Keys

| Key              | Action                                   |
| ---------------- | ---------------------------------------- |
| `↑`/`k`, `↓`/`j` | Navigate up / down                       |
| `Enter`          | Open device detail                       |
| `d`              | Re-run detectors on selected device      |
| `t`              | Switch to topology view                  |
| `i`              | Switch network interface / subnet        |
| `r`              | Clear and rescan                         |
| `R`              | Rescan and merge (keep existing devices) |
| `q` / `Ctrl+C`   | Quit                                     |

### Topology Keys

| Key          | Action                              |
| ------------ | ----------------------------------- |
| `←`/`h`, `→` | Navigate left / right               |
| `Enter`      | Open device detail                  |
| `d`          | Re-run detectors on selected device |
| `l` / `Esc`  | Return to list view                 |
| `i`          | Switch network interface / subnet   |
| `r` / `R`    | Rescan / merge rescan               |
| `q`          | Quit                                |

### Detail Keys

| Key         | Action                          |
| ----------- | ------------------------------- |
| `Esc` / `b` | Back to previous view           |
| `d`         | Re-run detectors on this device |
| `q`         | Quit                            |

## Architecture

WaterWave is built on a plugin architecture. The core engine knows nothing about
network protocols — all scanning and device enrichment is done by plugins.

```text
                        ┌───────────────────────────┐
                        │         Engine            │
                        │                           │
  ┌─────────────┐       │  ┌──────┐    ┌──────────┐ │        ┌─────────┐
  │ Discoverers ├──────►│  │Merge │───►│Detectors │─├───────►│ TUI /   │
  │ (concurrent)│       │  │by IP │    │(pipeline)│ │        │ JSON    │
  └─────────────┘       │  └──────┘    └──────────┘ │        └─────────┘
                        └───────────────────────────┘
```

**Discoverers** run concurrently to find devices on the network. Results are
merged by IP into a unified device record. **Detectors** then run as an ordered
pipeline (by priority) to enrich each device with hostnames, vendor, OS, open
ports, and protocol-specific metadata.

## Plugins

### Discoverers

| Plugin       | Priority | Provides          | Description                                  |
| ------------ | -------- | ----------------- | -------------------------------------------- |
| `arp`        | 10       | ip, mac           | ARP sweep — fast, reliable on local segment  |
| `icmp`       | 20       | ip                | ICMP echo (ping)                             |
| `lldp`       | 20       | ip, hostname      | Passive LLDP / CDP listener                  |
| `ssdp`       | 25       | ip, hostname      | SSDP multicast discovery (UPnP)              |
| `wsd`        | 26       | ip, hostname      | WS-Discovery (printers, Windows devices)     |
| `mdns`       | 30       | ip, hostname      | mDNS / Bonjour with instance name extraction |
| `ndp`        | 35       | ip                | IPv6 Neighbor Discovery Protocol             |
| `dhcp-lease` | 40       | ip, mac, hostname | Parse DHCP lease files                       |

### Detectors

| Plugin          | Priority | Requires | Provides           | Description                          |
| --------------- | -------- | -------- | ------------------ | ------------------------------------ |
| `oui`           | 10       | —        | vendor             | MAC vendor lookup (IEEE OUI)         |
| `dns`           | 20       | —        | hostname           | Reverse DNS (PTR)                    |
| `netbios`       | 25       | ip       | hostname           | NetBIOS name query                   |
| `llmnr`         | 26       | ip       | hostname           | LLMNR name resolution                |
| `mdns-services` | 30       | ip       | services, hostname | mDNS unicast service probe           |
| `snmp`          | 30       | ip       | hostname           | SNMP sysName query                   |
| `portscan`      | 40       | ip       | ports              | TCP connect scan (common ports)      |
| `os-detect`     | 45       | ports    | os                 | OS fingerprinting from open ports    |
| `ssh-banner`    | 45       | ip       | ssh-banner         | SSH version banner                   |
| `ftp-banner`    | 46       | ip       | ftp-banner         | FTP greeting banner                  |
| `telnet-banner` | 46       | ip       | telnet-banner      | Telnet greeting banner               |
| `smb`           | 48       | ip       | smb                | SMB negotiate (hostname, OS, domain) |
| `http-title`    | 50       | ip       | title              | HTTP `<title>` extraction            |
| `tls-cert`      | 50       | ip       | tls-cert           | TLS certificate subject/issuer       |
| `ipp`           | 55       | ip       | ipp                | IPP printer attributes               |
| `upnp`          | 55       | ip       | upnp               | UPnP device description (XML)        |
| `vendor-hint`   | 90       | ip       | vendor             | Vendor inference from banners/ports  |

### Writing a Plugin

Implement the `Discoverer` or `Detector` interface, self-register via `init()`,
and add an import in `cmd/ww/main.go`. No changes to the engine are needed.

```go
// Discoverer finds devices on the network.
type Discoverer interface {
    Metadata() Meta
    Scan(ctx context.Context, subnet net.IPNet, results chan<- device.Device) error
}

// Detector enriches a single device with additional information.
type Detector interface {
    Metadata() Meta
    Detect(ctx context.Context, d *device.Device) error
}
```

## Building

```bash
make build      # build to bin/ww
make install    # install to $GOPATH/bin
make test       # run all tests
make run        # build and run
```

Version is injected at build time from git tags:

```bash
ww --version
# v0.1.1 (50fb0e63)
```

## Requirements

- Go 1.26+
- Root / sudo (for raw sockets: ARP, ICMP, LLDP)
- macOS or Linux

## DDD (Dream-Driven Development)

This project follows the DDD (Dream-Driven Development) methodology, which means the project
is driven by what I envision.

All features are based on my needs and my dreams.
