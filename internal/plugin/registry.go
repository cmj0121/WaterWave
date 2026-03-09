package plugin

import "sort"

// Meta describes a plugin's identity and capabilities.
type Meta struct {
	Name     string
	Priority int
	Requires []string
	Provides []string
}

// Registry holds all registered discoverers and detectors.
type Registry struct {
	discoverers []Discoverer
	detectors   []Detector
}

// NewRegistry creates an empty plugin registry.
func NewRegistry() *Registry {
	return &Registry{}
}

// RegisterDiscoverer adds a discoverer to the registry.
func (r *Registry) RegisterDiscoverer(d Discoverer) {
	r.discoverers = append(r.discoverers, d)
}

// RegisterDetector adds a detector to the registry.
func (r *Registry) RegisterDetector(d Detector) {
	r.detectors = append(r.detectors, d)
}

// Discoverers returns all registered discoverers sorted by priority.
func (r *Registry) Discoverers() []Discoverer {
	sort.Slice(r.discoverers, func(i, j int) bool {
		return r.discoverers[i].Metadata().Priority < r.discoverers[j].Metadata().Priority
	})
	return r.discoverers
}

// Detectors returns all registered detectors sorted by priority.
func (r *Registry) Detectors() []Detector {
	sort.Slice(r.detectors, func(i, j int) bool {
		return r.detectors[i].Metadata().Priority < r.detectors[j].Metadata().Priority
	})
	return r.detectors
}
