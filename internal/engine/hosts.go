package engine

import (
	"encoding/binary"
	"net"
)

// HostsInSubnet returns all usable host IPs in a subnet (excludes network and broadcast).
func HostsInSubnet(subnet net.IPNet) []net.IP {
	ip := subnet.IP.To4()
	mask := subnet.Mask
	if ip == nil || len(mask) != 4 {
		return nil
	}

	// Number of addresses in the range.
	ones, bits := mask.Size()
	if ones == bits {
		// /32 — single host.
		return []net.IP{DupIP(ip)}
	}

	count := uint32(1) << (bits - ones)
	if count <= 2 {
		// /31 point-to-point — return both.
		hosts := make([]net.IP, 0, count)
		base := binary.BigEndian.Uint32(ip)
		for i := uint32(0); i < count; i++ {
			hosts = append(hosts, uint32ToIP(base+i))
		}
		return hosts
	}

	// Normal subnet — skip network (first) and broadcast (last).
	hosts := make([]net.IP, 0, count-2)
	base := binary.BigEndian.Uint32(ip)
	for i := uint32(1); i < count-1; i++ {
		hosts = append(hosts, uint32ToIP(base+i))
	}
	return hosts
}

func uint32ToIP(n uint32) net.IP {
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, n)
	return ip
}

// DupIP returns a copy of the given IP address.
func DupIP(ip net.IP) net.IP {
	dup := make(net.IP, len(ip))
	copy(dup, ip)
	return dup
}
