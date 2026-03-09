# Echo

> Discover what's on your network — right from the terminal.

Echo scans your local network, finds every device, and shows them in an interactive TUI.
No config needed — just run `echo` and see what's out there.

```text
 ┌─ Echo ─ 192.168.1.0/24 ─ Found 12 devices in 3.2s ─────────────────┐
 │                                                                    │
 │  IP              MAC                Hostname      Vendor       ms  │
 │  ─────────────── ────────────────── ──────────── ────────────  ──  │
 │▶ 192.168.1.1     aa:bb:cc:dd:ee:01  gateway       Ubiquiti      1  │
 │  192.168.1.10    aa:bb:cc:dd:ee:02  macbook       Apple         2  │
 │  192.168.1.42    aa:bb:cc:dd:ee:03  pi.local      Raspberry     5  │
 │  192.168.1.100   aa:bb:cc:dd:ee:04  —             Samsung       3  │
 │  ...                                                               │
 │                                                                    │
 │  ↑↓/jk navigate  Enter detail  t topology  r rescan  q quit        │
 └────────────────────────────────────────────────────────────────────┘
```

Press `t` to switch to the topology graph view:

```text
 ┌─ Echo ─ Topology ─ 192.168.1.0/24 ───────────────────────────────┐
 │                                                                  │
 │                        ┌──────────┐                              │
 │                        │ gateway  │                              │
 │                        │ .1       │                              │
 │                        │ Ubiquiti │                              │
 │                        └────┬─────┘                              │
 │              ┌──────────┬───┴───┬──────────┐                     │
 │              │          │       │          │                     │
 │         ┌────┴───┐ ┌────┴───┐ ┌─┴──────┐ ┌┴───────┐              │
 │         │macbook │ │pi.local│ │ .100   │ │ .155   │              │
 │         │ .10    │ │ .42    │ │Samsung │ │ Apple  │              │
 │         │ Apple  │ │Raspbry │ │        │ │        │              │
 │         └────────┘ └────────┘ └────────┘ └────────┘              │
 │                                                                  │
 │  ↑↓←→ navigate  Enter detail  l list  r rescan  q quit           │
 └──────────────────────────────────────────────────────────────────┘
```

Select any device and press `Enter` to zoom in:

```text
 ┌─ Device Detail ────────────────────────────────────────────────────┐
 │                                                                    │
 │  IP           192.168.1.42                                         │
 │  MAC          aa:bb:cc:dd:ee:03                                    │
 │  Vendor       Raspberry Pi Foundation                              │
 │  Hostnames    pi.local, raspberrypi                                │
 │  Latency      5ms                                                  │
 │  First Seen   2026-03-09 14:32:01                                  │
 │  Found By     arp, mdns                                            │
 │                                                                    │
 │  ── Plugin Details ────────────────────────────────────────────    │
 │  mdns.services    _ssh._tcp, _http._tcp                            │
 │                                                                    │
 │  Esc back  q quit                                                  │
 └────────────────────────────────────────────────────────────────────┘
```

## Usage

```text
echo                          # scan current local network
echo --subnet 10.0.0.0/24    # scan specific subnet
echo --interface en0          # use specific network interface
echo --timeout 3s             # per-host timeout (default 2s)
echo --json                   # JSON output instead of TUI
echo --plugins                # list registered plugins
echo --disable arp            # skip specific plugin
echo --only icmp,mdns         # run only these discoverers
```

## How It Works

Echo is built on a plugin architecture. The core knows nothing about
network protocols — all scanning and device enrichment is done by plugins.

```text
 ┌─────────────────────────────────────────────────────────────────┐
 │                           Engine                                │
 │                                                                 │
 │   Discover              Merge              Detect               │
 │   ─────────────         ───────────        ──────────────       │
 │   ARP  ──┐              deduplicate        OUI  ──┐             │
 │   ICMP ──┼──▶ Devices ──▶ by IP ──▶ Device ──▶ DNS  ──┼──▶ TUI  │
 │   mDNS ──┘              merge fields       ...  ──┘    or JSON  │
 │                                                                 │
 └─────────────────────────────────────────────────────────────────┘
```

There are two plugin types:

- **Discoverer** — finds devices using a network protocol (ARP, ICMP, mDNS, ...).
- **Detector** — enriches a discovered device (vendor lookup, hostname resolution, ...).

Discoverers run concurrently. Their results are merged by IP into a single
device record. Detectors then run as an ordered pipeline to fill in the details.

### Built-in Plugins

```text
 Plugin   Type          Provides
 ──────   ────────────  ──────────────────────
 arp      Discoverer    ip, mac
 icmp     Discoverer    ip
 mdns     Discoverer    ip, hostname, services
 oui      Detector      vendor
 dns      Detector      hostname
```

### Adding a Plugin

Implement the `Discoverer` or `Detector` interface, self-register in `init()`,
and import the package. No changes to the core needed.

## DDD (Dream-Driven Development)

This project follows the DDD (Dream-Driven Development) methodology, which means the project
is driven by what I envision.

All features are based on my needs and my dreams.
