package plugin

import (
	"context"
	"net"

	"github.com/xrspace/waterwave/internal/device"
)

// Discoverer finds devices on a network using a specific protocol.
type Discoverer interface {
	Metadata() Meta
	Scan(ctx context.Context, subnet net.IPNet, results chan<- device.Device) error
}
