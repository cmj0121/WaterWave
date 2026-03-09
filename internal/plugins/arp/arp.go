package arp

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/xrspace/echo/internal/device"
	"github.com/xrspace/echo/internal/engine"
	"github.com/xrspace/echo/internal/plugin"
)

// Discoverer implements ARP-based device discovery.
type Discoverer struct {
	Timeout time.Duration
	Iface   *net.Interface
}

// Metadata returns the plugin metadata.
func (d *Discoverer) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "arp",
		Priority: 10,
		Requires: []string{"raw_socket"},
		Provides: []string{"ip", "mac"},
	}
}

// Scan sends ARP requests to all hosts in the subnet and collects replies.
func (d *Discoverer) Scan(ctx context.Context, subnet net.IPNet, results chan<- device.Device) error {
	if d.Iface == nil {
		return fmt.Errorf("arp: network interface not set")
	}

	timeout := d.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}

	// Open pcap handle — 128 bytes is enough for ARP frames (~42 bytes).
	handle, err := pcap.OpenLive(d.Iface.Name, 128, false, timeout)
	if err != nil {
		return fmt.Errorf("arp: open pcap on %s: %w", d.Iface.Name, err)
	}
	defer handle.Close()

	if err := handle.SetBPFFilter("arp"); err != nil {
		return fmt.Errorf("arp: set bpf filter: %w", err)
	}

	srcMAC := d.Iface.HardwareAddr
	srcIP, err := engine.IPv4(d.Iface)
	if err != nil {
		return fmt.Errorf("arp: %w", err)
	}

	// Start reading replies concurrently before sending requests,
	// so we don't miss early replies.
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	packets := packetSource.Packets()

	sendStart := time.Now()

	// Send ARP requests with pacing (~1ms between packets).
	hosts := engine.HostsInSubnet(subnet)
	go func() {
		for _, targetIP := range hosts {
			if ctx.Err() != nil {
				return
			}
			if err := sendARP(handle, srcMAC, srcIP, targetIP); err != nil {
				continue
			}
			time.Sleep(1 * time.Millisecond)
		}
	}()

	// Read replies until timeout or context cancellation.
	deadline := time.After(timeout)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline:
			return nil
		case pkt, ok := <-packets:
			if !ok {
				return nil
			}
			arpLayer := pkt.Layer(layers.LayerTypeARP)
			if arpLayer == nil {
				continue
			}
			arpPkt := arpLayer.(*layers.ARP)

			if arpPkt.Operation != layers.ARPReply {
				continue
			}

			ip := net.IP(arpPkt.SourceProtAddress)
			if !subnet.Contains(ip) {
				continue
			}

			mac := net.HardwareAddr(arpPkt.SourceHwAddress)

			results <- device.Device{
				IP:           engine.DupIP(ip),
				MAC:          dupMAC(mac),
				Latency:      time.Since(sendStart),
				DiscoveredBy: []string{"arp"},
			}
		}
	}
}

// Reusable serialize buffer and options — allocated once.
var serializeOpts = gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}

func sendARP(handle *pcap.Handle, srcMAC net.HardwareAddr, srcIP, dstIP net.IP) error {
	eth := layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		EthernetType: layers.EthernetTypeARP,
	}
	arp := layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         layers.ARPRequest,
		SourceHwAddress:   srcMAC,
		SourceProtAddress: srcIP.To4(),
		DstHwAddress:      []byte{0, 0, 0, 0, 0, 0},
		DstProtAddress:    dstIP.To4(),
	}

	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, serializeOpts, &eth, &arp); err != nil {
		return err
	}
	return handle.WritePacketData(buf.Bytes())
}

func dupMAC(mac net.HardwareAddr) net.HardwareAddr {
	dup := make(net.HardwareAddr, len(mac))
	copy(dup, mac)
	return dup
}
