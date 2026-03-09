package engine

import (
	"bufio"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"strings"
)

// DetectGateway returns the default gateway IP address from the OS routing table.
func DetectGateway() (net.IP, error) {
	switch runtime.GOOS {
	case "darwin":
		return detectGatewayDarwin()
	case "linux":
		return detectGatewayLinux()
	default:
		return nil, fmt.Errorf("unsupported OS: %s", runtime.GOOS)
	}
}

func detectGatewayDarwin() (net.IP, error) {
	out, err := exec.Command("route", "-n", "get", "default").Output()
	if err != nil {
		return nil, fmt.Errorf("route command: %w", err)
	}
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "gateway:") {
			ipStr := strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
			ip := net.ParseIP(ipStr)
			if ip == nil {
				return nil, fmt.Errorf("invalid gateway IP: %s", ipStr)
			}
			return ip.To4(), nil
		}
	}
	return nil, fmt.Errorf("gateway not found in route output")
}

func detectGatewayLinux() (net.IP, error) {
	out, err := exec.Command("ip", "route", "show", "default").Output()
	if err != nil {
		return nil, fmt.Errorf("ip route command: %w", err)
	}
	// Format: "default via 192.168.1.1 dev eth0 ..."
	fields := strings.Fields(string(out))
	for i, f := range fields {
		if f == "via" && i+1 < len(fields) {
			ip := net.ParseIP(fields[i+1])
			if ip == nil {
				return nil, fmt.Errorf("invalid gateway IP: %s", fields[i+1])
			}
			return ip.To4(), nil
		}
	}
	return nil, fmt.Errorf("gateway not found in ip route output")
}
