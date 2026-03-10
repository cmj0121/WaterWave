package engine

import (
	"fmt"
	"net"
)

// InterfaceInfo holds the detected network interface and its subnet.
type InterfaceInfo struct {
	Interface net.Interface
	IP        net.IP
	Network   net.IPNet
}

// IPv4 returns the first IPv4 address of the given interface.
// This is exported so plugins (e.g. ARP) can reuse it without duplicating logic.
func IPv4(iface *net.Interface) (net.IP, error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("get addrs for %s: %w", iface.Name, err)
	}
	for _, addr := range addrs {
		if ipNet, ok := addr.(*net.IPNet); ok {
			if ip4 := ipNet.IP.To4(); ip4 != nil {
				return ip4, nil
			}
		}
	}
	return nil, fmt.Errorf("no IPv4 address on interface %s", iface.Name)
}

// DetectInterface finds the first active, non-loopback interface with an IPv4 address.
// If ifaceName is non-empty, it selects that specific interface.
func DetectInterface(ifaceName string) (*InterfaceInfo, error) {
	if ifaceName != "" {
		return getInterface(ifaceName)
	}
	return findActiveInterface()
}

func getInterface(name string) (*InterfaceInfo, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", name, err)
	}
	return extractIPv4(iface)
}

func findActiveInterface() (*InterfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}

	for i := range ifaces {
		iface := &ifaces[i]
		// Skip loopback, down, and point-to-point interfaces.
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if iface.Flags&net.FlagUp == 0 {
			continue
		}

		info, err := extractIPv4(iface)
		if err == nil {
			return info, nil
		}
	}

	return nil, fmt.Errorf("no active network interface found")
}

// ListInterfaces returns all active, non-loopback interfaces with IPv4 addresses.
func ListInterfaces() []InterfaceInfo {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var result []InterfaceInfo
	for i := range ifaces {
		iface := &ifaces[i]
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		info, err := extractIPv4(iface)
		if err == nil {
			result = append(result, *info)
		}
	}
	return result
}

func extractIPv4(iface *net.Interface) (*InterfaceInfo, error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}

	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := ipNet.IP.To4()
		if ip4 == nil {
			continue
		}

		// Compute the network address (mask the IP).
		networkIP := ip4.Mask(ipNet.Mask)

		return &InterfaceInfo{
			Interface: *iface,
			IP:        ip4,
			Network: net.IPNet{
				IP:   networkIP,
				Mask: ipNet.Mask,
			},
		}, nil
	}

	return nil, fmt.Errorf("no IPv4 address on interface %s", iface.Name)
}
