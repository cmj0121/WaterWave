package plugin

import (
	"context"

	"github.com/xrspace/echo/internal/device"
)

// Detector enriches or classifies a discovered device.
type Detector interface {
	Metadata() Meta
	Detect(ctx context.Context, d *device.Device) error
}
