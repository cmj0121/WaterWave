package ndp

import (
	"context"
	"net"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/engine"
	"github.com/xrspace/waterwave/internal/plugin"
)

// packetConn abstracts *icmp.PacketConn so Scan can be tested without raw sockets.
type packetConn interface {
	WriteTo(b []byte, dst net.Addr) (int, error)
	ReadFrom(b []byte) (int, net.Addr, error)
	Close() error
	SetReadDeadline(t time.Time) error
}

// listenPacket opens an ICMPv6 packet connection. It is a variable so tests
// can replace it with a mock.
var listenPacket = func(network, address string) (packetConn, error) {
	return icmp.ListenPacket(network, address)
}

// Discoverer implements IPv6 NDP (Neighbor Discovery Protocol) based device discovery.
type Discoverer struct {
	Timeout time.Duration
}

// Metadata returns the plugin metadata.
func (d *Discoverer) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "ndp",
		Priority: 35,
		Requires: []string{"none"},
		Provides: []string{"ip"},
	}
}

// Scan sends ICMPv6 Router Solicitation to ff02::2 (all-routers) and Neighbor
// Solicitation to ff02::1 (all-nodes) on the local link, then listens for
// Neighbor Advertisement responses. Discovered devices are emitted on results.
//
// This is a best-effort discoverer. On many systems, raw IPv6 sockets require
// root privileges; the returned error will be converted to a friendly message
// by the engine.
func (d *Discoverer) Scan(ctx context.Context, subnet net.IPNet, results chan<- device.Device) error {
	timeout := d.Timeout
	if timeout == 0 {
		timeout = 3 * time.Second
	}

	conn, err := listenPacket("ip6:ipv6-icmp", "::")
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	// Send Router Solicitation to ff02::2 (all-routers).
	rsMsg := icmp.Message{
		Type: ipv6.ICMPTypeRouterSolicitation,
		Code: 0,
		Body: &icmp.RawBody{},
	}
	rsBytes, err := rsMsg.Marshal(nil)
	if err != nil {
		return err
	}

	allRouters := &net.IPAddr{IP: net.ParseIP("ff02::2")}
	_, _ = conn.WriteTo(rsBytes, allRouters)

	// Send Neighbor Solicitation to ff02::1 (all-nodes).
	// The NS message body is 4 bytes reserved + 16 bytes target address.
	// We use the unspecified address as target for a general solicitation.
	nsBody := make([]byte, 20) // 4 reserved + 16 target (all zeros = unspecified)
	nsMsg := icmp.Message{
		Type: ipv6.ICMPTypeNeighborSolicitation,
		Code: 0,
		Body: &icmp.RawBody{Data: nsBody},
	}
	nsBytes, err := nsMsg.Marshal(nil)
	if err != nil {
		return err
	}

	allNodes := &net.IPAddr{IP: net.ParseIP("ff02::1")}
	_, _ = conn.WriteTo(nsBytes, allNodes)

	// Set read deadline so the receive loop terminates.
	_ = conn.SetReadDeadline(time.Now().Add(timeout))

	// Receive loop — read until deadline or context cancellation.
	buf := make([]byte, 1500)
	seen := make(map[string]bool)

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				return nil
			}
			return nil
		}

		msg, err := icmp.ParseMessage(ipv6.ICMPTypeNeighborAdvertisement.Protocol(), buf[:n])
		if err != nil {
			continue
		}

		// Accept Neighbor Advertisement and Router Advertisement responses.
		if msg.Type != ipv6.ICMPTypeNeighborAdvertisement && msg.Type != ipv6.ICMPTypeRouterAdvertisement {
			continue
		}

		peerIP := net.ParseIP(peer.String())
		if peerIP == nil {
			continue
		}

		ipStr := peerIP.String()

		if seen[ipStr] {
			continue
		}
		seen[ipStr] = true

		// Determine the IP to emit. If the IPv6 address is an IPv4-mapped
		// address (::ffff:x.x.x.x), extract the IPv4 portion.
		var emitIP net.IP
		if v4 := peerIP.To4(); v4 != nil {
			emitIP = v4
		} else {
			emitIP = engine.DupIP(peerIP)
		}

		results <- device.Device{
			IP:           emitIP,
			DiscoveredBy: []string{"ndp"},
		}
	}
}
