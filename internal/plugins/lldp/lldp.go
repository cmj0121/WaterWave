package lldp

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/engine"
	"github.com/xrspace/waterwave/internal/plugin"
)

// packetSource abstracts the packet reading side for testability.
type packetSource interface {
	Packets() chan gopacket.Packet
}

// handleCloser abstracts the pcap handle close operation.
type handleCloser interface {
	Close()
}

// openHandleFunc creates a packetSource and handleCloser for the given interface.
type openHandleFunc func(ifaceName string, timeout time.Duration) (handleCloser, packetSource, error)

// defaultOpenHandle uses pcap.OpenLive with an LLDP BPF filter — the production path.
func defaultOpenHandle(ifaceName string, timeout time.Duration) (handleCloser, packetSource, error) {
	handle, err := pcap.OpenLive(ifaceName, 1600, true, timeout)
	if err != nil {
		return nil, nil, err
	}
	if err := handle.SetBPFFilter("ether proto 0x88cc"); err != nil {
		handle.Close()
		return nil, nil, err
	}
	src := gopacket.NewPacketSource(handle, handle.LinkType())
	return handle, src, nil
}

// Discoverer passively sniffs LLDP frames to discover network devices.
type Discoverer struct {
	Timeout    time.Duration
	Iface      *net.Interface
	openHandle openHandleFunc
}

// Metadata returns the plugin metadata.
func (d *Discoverer) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "lldp",
		Priority: 20,
		Requires: []string{"none"},
		Provides: []string{"ip", "hostname"},
	}
}

// Scan passively listens for LLDP frames on the interface and emits
// discovered devices until the timeout expires or the context is cancelled.
func (d *Discoverer) Scan(ctx context.Context, _ net.IPNet, results chan<- device.Device) error {
	if d.Iface == nil {
		return fmt.Errorf("lldp: network interface not set")
	}

	timeout := d.Timeout
	if timeout == 0 {
		timeout = 60 * time.Second
	}

	openFn := d.openHandle
	if openFn == nil {
		openFn = defaultOpenHandle
	}

	pcapTimeout := 100 * time.Millisecond
	handle, src, err := openFn(d.Iface.Name, pcapTimeout)
	if err != nil {
		return fmt.Errorf("lldp: open pcap on %s: %w", d.Iface.Name, err)
	}
	defer handle.Close()

	packets := src.Packets()
	deadline := time.After(timeout)
	seen := make(map[string]struct{})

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
			dev := processPacket(pkt)
			if dev == nil {
				continue
			}

			// Deduplicate by IP within this scan.
			key := dev.IP.String()
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}

			results <- *dev
		}
	}
}

// processPacket extracts device information from a single LLDP packet.
// Returns nil if the packet does not contain usable LLDP data.
func processPacket(pkt gopacket.Packet) *device.Device {
	lldpLayer := pkt.Layer(layers.LayerTypeLinkLayerDiscovery)
	if lldpLayer == nil {
		return nil
	}
	lldpPkt, ok := lldpLayer.(*layers.LinkLayerDiscovery)
	if !ok {
		return nil
	}

	dev := &device.Device{
		DiscoveredBy: []string{"lldp"},
	}

	// Extract Chassis ID — if subtype is MAC, use it as the device MAC.
	if lldpPkt.ChassisID.Subtype == layers.LLDPChassisIDSubTypeMACAddr &&
		len(lldpPkt.ChassisID.ID) == 6 {
		mac := make(net.HardwareAddr, 6)
		copy(mac, lldpPkt.ChassisID.ID)
		dev.MAC = mac
	}

	// Extract Port ID as extra.
	if len(lldpPkt.PortID.ID) > 0 {
		dev.SetExtra("port_id", string(lldpPkt.PortID.ID))
	}

	// Parse the extended LLDP info TLVs.
	infoLayer := pkt.Layer(layers.LayerTypeLinkLayerDiscoveryInfo)
	if infoLayer != nil {
		info, ok := infoLayer.(*layers.LinkLayerDiscoveryInfo)
		if ok {
			if info.SysName != "" {
				dev.AddHostname(info.SysName)
			}
			if info.SysDescription != "" {
				dev.SetExtra("sys_description", info.SysDescription)
			}
			if info.MgmtAddress.Address != nil {
				dev.IP = engine.DupIP(net.IP(info.MgmtAddress.Address))
			}
		}
	}

	// If no management address was found, the device is not useful.
	if dev.IP == nil {
		return nil
	}

	return dev
}
