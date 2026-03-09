package device

import (
	"net"
	"sync"
)

// Store is a thread-safe collection of devices keyed by IP.
type Store struct {
	mu      sync.RWMutex
	devices map[string]*Device // keyed by IP string
}

// NewStore creates an empty device store.
func NewStore() *Store {
	return &Store{
		devices: make(map[string]*Device),
	}
}

// Merge adds or merges a device into the store.
// Non-empty fields in the incoming device fill empty fields in the existing one.
func (s *Store) Merge(d Device) {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := d.IP.String()
	existing, ok := s.devices[key]
	if !ok {
		dev := d
		s.devices[key] = &dev
		return
	}

	if existing.MAC == nil && d.MAC != nil {
		existing.MAC = d.MAC
	}
	if existing.Vendor == "" && d.Vendor != "" {
		existing.Vendor = d.Vendor
	}
	if d.Latency > 0 && (existing.Latency == 0 || d.Latency < existing.Latency) {
		existing.Latency = d.Latency
	}

	// Append and deduplicate hostnames.
	seen := make(map[string]bool, len(existing.Hostnames))
	for _, h := range existing.Hostnames {
		seen[h] = true
	}
	for _, h := range d.Hostnames {
		if !seen[h] {
			existing.Hostnames = append(existing.Hostnames, h)
			seen[h] = true
		}
	}

	// Append and deduplicate discovered-by sources.
	srcSeen := make(map[string]bool, len(existing.DiscoveredBy))
	for _, src := range existing.DiscoveredBy {
		srcSeen[src] = true
	}
	for _, src := range d.DiscoveredBy {
		if !srcSeen[src] {
			existing.DiscoveredBy = append(existing.DiscoveredBy, src)
			srcSeen[src] = true
		}
	}

	// Merge extras without overwriting.
	if d.Extras != nil {
		if existing.Extras == nil {
			existing.Extras = make(map[string]any)
		}
		for k, v := range d.Extras {
			if _, exists := existing.Extras[k]; !exists {
				existing.Extras[k] = v
			}
		}
	}
}

// Get returns a pointer to the device with the given IP, or nil if not found.
func (s *Store) Get(ip net.IP) *Device {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.devices[ip.String()]
}

// All returns a snapshot of all devices.
func (s *Store) All() []Device {
	s.mu.RLock()
	defer s.mu.RUnlock()

	result := make([]Device, 0, len(s.devices))
	for _, d := range s.devices {
		result = append(result, *d)
	}
	return result
}
