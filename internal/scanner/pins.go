package scanner

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sync"
)

// pinsJSON is the release manifest: the exact upstream versions osprey runs and
// the digests of the executables it will accept. It is data rather than Go
// source because the digests are produced by scripts/pin-tools.sh from the real
// release assets — a digest written by hand would be fiction.
//
//go:embed pins.json
var pinsJSON []byte

// pinFile is the manifest's on-disk shape.
type pinFile struct {
	Tools map[string]ToolSpec `json:"tools"`
}

// loadPins parses the embedded manifest once. A malformed manifest is a build
// defect, not a runtime condition, but it is still reported rather than
// panicked on so `osprey tools` can print it.
var loadPins = sync.OnceValues(func() (map[string]ToolSpec, error) {
	var file pinFile
	if err := json.Unmarshal(pinsJSON, &file); err != nil {
		return nil, fmt.Errorf("scanner: parse pinned tool manifest: %w", err)
	}
	if len(file.Tools) == 0 {
		return nil, fmt.Errorf("scanner: pinned tool manifest is empty")
	}
	for name, spec := range file.Tools {
		spec.Name = name
		if spec.Source == "" {
			spec.Source = SourceRelease
		}
		if spec.Version == "" {
			return nil, fmt.Errorf("scanner: pinned tool %q has no version", name)
		}
		file.Tools[name] = spec
	}
	return file.Tools, nil
})

// Pins returns every pinned tool, keyed by name. The map is a copy: a caller
// that adjusts a spec — an operator overriding a version for a one-off run —
// must not mutate what every other caller sees.
func Pins() (map[string]ToolSpec, error) {
	pins, err := loadPins()
	if err != nil {
		return nil, err
	}
	return maps.Clone(pins), nil
}

// PinNames lists the pinned tools in a stable order, for help text and
// `osprey tools`.
func PinNames() []string {
	pins, err := loadPins()
	if err != nil {
		return nil
	}
	return slices.Sorted(maps.Keys(pins))
}

// Pin returns one pinned tool spec by name.
func Pin(name string) (ToolSpec, error) {
	pins, err := loadPins()
	if err != nil {
		return ToolSpec{}, err
	}
	spec, ok := pins[name]
	if !ok {
		return ToolSpec{}, fmt.Errorf("scanner: no pinned tool named %q", name)
	}
	return spec, nil
}
