package icmp

import (
	"context"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"

	"github.com/xrspace/echo/internal/device"
	"github.com/xrspace/echo/internal/engine"
	"github.com/xrspace/echo/internal/plugin"
)

// Discoverer implements ICMP echo (ping) based device discovery.
type Discoverer struct {
	Timeout time.Duration
}

// Metadata returns the plugin metadata.
func (d *Discoverer) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "icmp",
		Priority: 20,
		Requires: []string{"none"},
		Provides: []string{"ip"},
	}
}

// Scan sends ICMP echo requests to all hosts in the subnet concurrently and
// emits a Device for every host that replies.
func (d *Discoverer) Scan(ctx context.Context, subnet net.IPNet, results chan<- device.Device) error {
	hosts := engine.HostsInSubnet(subnet)
	if len(hosts) == 0 {
		return nil
	}

	timeout := d.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}

	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	// Enable TTL capture via control messages for OS fingerprinting.
	rawConn := ipv4.NewPacketConn(conn)
	_ = rawConn.SetControlMessage(ipv4.FlagTTL, true)

	// Use a worker pool to send pings concurrently.
	const workers = 64

	type work struct {
		ip  net.IP
		seq int
	}

	jobs := make(chan work, len(hosts))
	for i, ip := range hosts {
		jobs <- work{ip: ip, seq: i}
	}
	close(jobs)

	// Track send times so we can compute per-host latency.
	mu := sync.Mutex{}
	sentTimes := make(map[string]time.Time, len(hosts))

	pid := os.Getpid() & 0xffff

	// Send goroutines.
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				msg := icmp.Message{
					Type: ipv4.ICMPTypeEcho,
					Code: 0,
					Body: &icmp.Echo{
						ID:   pid,
						Seq:  j.seq,
						Data: []byte("echo"),
					},
				}
				b, err := msg.Marshal(nil)
				if err != nil {
					continue
				}
				dst := &net.IPAddr{IP: j.ip}

				mu.Lock()
				sentTimes[j.ip.String()] = time.Now()
				mu.Unlock()

				// Best-effort send; ignore errors (host unreachable, etc.).
				_, _ = conn.WriteTo(b, dst)
			}
		}()
	}

	// Wait for all sends to finish, then set a read deadline so the
	// receive loop terminates.
	go func() {
		wg.Wait()
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
	}()

	// Receive loop — read until deadline or context cancellation.
	buf := make([]byte, 1500)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		n, cm, peer, err := rawConn.ReadFrom(buf)
		if err != nil {
			// Timeout or closed connection — we are done.
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				return nil
			}
			return nil
		}

		msg, err := icmp.ParseMessage(ipv4.ICMPTypeEchoReply.Protocol(), buf[:n])
		if err != nil {
			continue
		}
		if msg.Type != ipv4.ICMPTypeEchoReply {
			continue
		}

		echo, ok := msg.Body.(*icmp.Echo)
		if !ok || echo.ID != pid {
			continue
		}

		peerIP := net.ParseIP(peer.String()).To4()
		if peerIP == nil {
			continue
		}
		if !subnet.Contains(peerIP) {
			continue
		}

		mu.Lock()
		sent, found := sentTimes[peerIP.String()]
		mu.Unlock()

		var latency time.Duration
		if found {
			latency = time.Since(sent)
		}

		dev := device.Device{
			IP:           engine.DupIP(peerIP),
			Latency:      latency,
			DiscoveredBy: []string{"icmp"},
		}

		// Store TTL for OS fingerprinting.
		if cm != nil && cm.TTL > 0 {
			dev.Extras = map[string]any{"ttl": cm.TTL}
		}

		results <- dev
	}
}
