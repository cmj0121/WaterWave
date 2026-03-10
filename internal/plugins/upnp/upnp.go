package upnp

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/plugin"
)

// maxResponseBody limits the device description response to 64 KB.
const maxResponseBody = 64 * 1024

// Detector fetches the UPnP XML device description from the SSDP location URL
// and extracts manufacturer, model, serial number, and friendly name.
type Detector struct {
	Timeout time.Duration
}

// Metadata returns the plugin metadata.
func (d *Detector) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "upnp",
		Priority: 55,
		Requires: []string{"ip"},
		Provides: []string{"upnp"},
	}
}

// httpGet is a function variable for testability.
var httpGet = func(ctx context.Context, url string, timeout time.Duration) ([]byte, error) {
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching device description: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}
	return body, nil
}

// deviceDesc maps the UPnP device description XML.
type deviceDesc struct {
	Device struct {
		FriendlyName     string `xml:"friendlyName"`
		Manufacturer     string `xml:"manufacturer"`
		ModelName        string `xml:"modelName"`
		ModelDescription string `xml:"modelDescription"`
		SerialNumber     string `xml:"serialNumber"`
	} `xml:"device"`
}

// Detect fetches and parses the UPnP device description, storing results in Extras.
func (d *Detector) Detect(ctx context.Context, dev *device.Device) error {
	if dev.IP == nil {
		return nil
	}

	if dev.HasExtra("upnp.model") {
		return nil
	}

	loc, ok := dev.Extras["ssdp.location"]
	if !ok {
		return nil
	}
	locStr, ok := loc.(string)
	if !ok || locStr == "" {
		return nil
	}

	timeout := d.Timeout
	if timeout == 0 {
		timeout = 3 * time.Second
	}

	body, err := httpGet(ctx, locStr, timeout)
	if err != nil {
		return nil
	}

	desc, err := parseDeviceDescription(body)
	if err != nil {
		return nil
	}

	if name := strings.TrimSpace(desc.Device.FriendlyName); name != "" {
		dev.SetExtra("upnp.name", name)
		if looksLikeHostname(name) {
			dev.AddHostname(name)
		}
	}
	if v := strings.TrimSpace(desc.Device.Manufacturer); v != "" {
		dev.SetExtra("upnp.manufacturer", v)
	}
	if v := strings.TrimSpace(desc.Device.ModelName); v != "" {
		dev.SetExtra("upnp.model", v)
	}
	if v := strings.TrimSpace(desc.Device.SerialNumber); v != "" {
		dev.SetExtra("upnp.serial", v)
	}

	return nil
}

// parseDeviceDescription unmarshals UPnP XML into a deviceDesc.
func parseDeviceDescription(data []byte) (*deviceDesc, error) {
	var desc deviceDesc
	if err := xml.Unmarshal(data, &desc); err != nil {
		return nil, fmt.Errorf("parsing device description: %w", err)
	}
	return &desc, nil
}

// looksLikeHostname returns true if the friendly name looks like a useful
// hostname rather than a bare model number or generic label.
func looksLikeHostname(name string) bool {
	if name == "" {
		return false
	}
	// Reject names that are all digits (serial-like) or very short generic labels.
	if len(name) < 2 {
		return false
	}
	// A name containing a space is more likely a label ("Living Room TV")
	// which is still useful as a hostname hint.
	// Reject names that are purely numeric.
	allDigits := true
	for _, r := range name {
		if r < '0' || r > '9' {
			allDigits = false
			break
		}
	}
	return !allDigits
}
