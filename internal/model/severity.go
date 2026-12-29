package model

import (
	"fmt"
	"strings"
)

// Severity is the normalized finding severity. Values are ordered: a higher
// value is more urgent, so severities can be compared and sorted directly.
// The zero value is SeverityUnknown.
type Severity uint8

const (
	SeverityUnknown Severity = iota
	SeverityInfo
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = [...]string{
	SeverityUnknown:  "unknown",
	SeverityInfo:     "info",
	SeverityLow:      "low",
	SeverityMedium:   "medium",
	SeverityHigh:     "high",
	SeverityCritical: "critical",
}

func (s Severity) String() string {
	if int(s) >= len(severityNames) {
		return severityNames[SeverityUnknown]
	}
	return severityNames[s]
}

// Valid reports whether s is a known severity level.
func (s Severity) Valid() bool { return s >= SeverityInfo && s <= SeverityCritical }

// ParseSeverity maps the severity vocabularies used by the supported scanners
// onto the normalized scale. Unrecognized input yields SeverityUnknown, which
// callers treat as "rank last" rather than as an error.
func ParseSeverity(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "fatal":
		return SeverityCritical
	case "high", "important":
		return SeverityHigh
	case "medium", "moderate", "warning":
		return SeverityMedium
	case "low", "minor":
		return SeverityLow
	case "info", "informational", "information", "none", "negligible":
		return SeverityInfo
	default:
		return SeverityUnknown
	}
}

// MarshalText renders the severity as its lowercase name. encoding/json honors
// TextMarshaler, so findings serialize with readable severities.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText accepts any spelling ParseSeverity understands.
func (s *Severity) UnmarshalText(b []byte) error {
	name := strings.ToLower(strings.TrimSpace(string(b)))
	if name == "" || name == "unknown" {
		*s = SeverityUnknown
		return nil
	}
	parsed := ParseSeverity(name)
	if parsed == SeverityUnknown {
		return fmt.Errorf("model: unknown severity %q", string(b))
	}
	*s = parsed
	return nil
}
