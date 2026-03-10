package httptitle

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/xrspace/waterwave/internal/device"
)

func TestDetectorMetadata(t *testing.T) {
	d := &Detector{}
	meta := d.Metadata()

	if meta.Name != "http-title" {
		t.Errorf("name = %q, want %q", meta.Name, "http-title")
	}
	if meta.Priority != 50 {
		t.Errorf("priority = %d, want %d", meta.Priority, 50)
	}
}

func TestDetectFindsTitle(t *testing.T) {
	original := httpGet
	httpGet = func(_ context.Context, url string, _ time.Duration) (string, error) {
		if url == "https://192.168.1.1:443/" {
			return "My Router Admin", nil
		}
		return "", fmt.Errorf("connection refused")
	}
	defer func() { httpGet = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	title, ok := dev.Extras["http.title"]
	if !ok {
		t.Fatal("expected http.title in Extras")
	}
	if title != "My Router Admin" {
		t.Errorf("title = %q, want %q", title, "My Router Admin")
	}
}

func TestDetectTriesMultiplePorts(t *testing.T) {
	original := httpGet
	calls := make(map[string]bool)
	httpGet = func(_ context.Context, url string, _ time.Duration) (string, error) {
		calls[url] = true
		if url == "http://192.168.1.1:8080/" {
			return "Found on 8080", nil
		}
		return "", fmt.Errorf("connection refused")
	}
	defer func() { httpGet = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.Extras["http.title"] != "Found on 8080" {
		t.Errorf("expected title from port 8080, got %v", dev.Extras["http.title"])
	}
	// Should have tried 443 and 8443 and 80 before 8080.
	if !calls["https://192.168.1.1:443/"] {
		t.Error("should have tried port 443")
	}
}

func TestDetectNoTitle(t *testing.T) {
	original := httpGet
	httpGet = func(_ context.Context, _ string, _ time.Duration) (string, error) {
		return "", fmt.Errorf("connection refused")
	}
	defer func() { httpGet = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.Extras != nil {
		t.Error("expected nil Extras when no title found")
	}
}

func TestDetectNilIP(t *testing.T) {
	d := &Detector{}
	dev := &device.Device{}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}
}

func TestDetectDoesNotOverwrite(t *testing.T) {
	original := httpGet
	httpGet = func(_ context.Context, _ string, _ time.Duration) (string, error) {
		return "New Title", nil
	}
	defer func() { httpGet = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{"http.title": "Existing Title"},
	}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.Extras["http.title"] != "Existing Title" {
		t.Error("should not overwrite existing http.title")
	}
}

func TestExtractTitle(t *testing.T) {
	tests := []struct {
		html string
		want string
	}{
		{`<html><head><title>My Router</title></head></html>`, "My Router"},
		{`<html><head><TITLE>Admin Panel</TITLE></head></html>`, "Admin Panel"},
		{`<html><head><title>  Spaces  Here  </title></head></html>`, "Spaces Here"},
		{`<html><head><title lang="en">With Attr</title></head></html>`, "With Attr"},
		{`<html><body>No title here</body></html>`, ""},
		{``, ""},
		{`<html><head><title>` + strings.Repeat("A", 100) + `</title></head></html>`, strings.Repeat("A", 80)},
		{`<html><title>Short</title>`, "Short"},
	}

	for _, tt := range tests {
		got := extractTitle(tt.html)
		if got != tt.want {
			t.Errorf("extractTitle(%q...) = %q, want %q", tt.html[:min(len(tt.html), 40)], got, tt.want)
		}
	}
}
