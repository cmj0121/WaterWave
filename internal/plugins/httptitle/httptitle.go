package httptitle

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/plugin"
)

// Detector fetches HTTP/HTTPS page titles from devices with open web ports.
type Detector struct {
	Timeout time.Duration
}

// Metadata returns the plugin metadata.
func (d *Detector) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "http-title",
		Priority: 50,
		Requires: []string{"ip"},
		Provides: []string{"title"},
	}
}

// httpClient is a function variable for testability.
var httpGet = func(ctx context.Context, url string, timeout time.Duration) (string, error) {
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // scanning local network devices
			DisableKeepAlives: true,
			DialContext: (&net.Dialer{Timeout: timeout}).DialContext,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse // don't follow redirects
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "echo/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	// Read only first 4KB to find title — don't download entire page.
	body := make([]byte, 4096)
	n, _ := io.ReadFull(resp.Body, body)
	return extractTitle(string(body[:n])), nil
}

// ports to probe for HTTP/HTTPS.
var probePorts = []struct {
	port   int
	scheme string
}{
	{443, "https"},
	{8443, "https"},
	{80, "http"},
	{8080, "http"},
}

// Detect tries to fetch an HTTP title from the device.
func (d *Detector) Detect(ctx context.Context, dev *device.Device) error {
	if dev.IP == nil {
		return nil
	}

	timeout := d.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}

	// Don't overwrite existing title.
	if dev.Extras != nil {
		if _, ok := dev.Extras["http.title"]; ok {
			return nil
		}
	}

	ip := dev.IP.String()

	for _, p := range probePorts {
		if ctx.Err() != nil {
			return nil
		}

		url := fmt.Sprintf("%s://%s:%d/", p.scheme, ip, p.port)
		title, err := httpGet(ctx, url, timeout)
		if err != nil || title == "" {
			continue
		}

		if dev.Extras == nil {
			dev.Extras = make(map[string]any)
		}
		dev.Extras["http.title"] = title
		return nil
	}
	return nil
}

// extractTitle pulls the content of <title>...</title> from HTML.
func extractTitle(html string) string {
	lower := strings.ToLower(html)

	start := strings.Index(lower, "<title")
	if start < 0 {
		return ""
	}
	// Skip past the closing > of the <title> tag.
	closeTag := strings.Index(lower[start:], ">")
	if closeTag < 0 {
		return ""
	}
	start += closeTag + 1

	end := strings.Index(lower[start:], "</title>")
	if end < 0 {
		return ""
	}

	title := strings.TrimSpace(html[start : start+end])
	// Collapse whitespace.
	title = strings.Join(strings.Fields(title), " ")

	if len(title) > 80 {
		title = title[:80]
	}
	return title
}
