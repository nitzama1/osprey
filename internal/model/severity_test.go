package model

import (
	"encoding/json"
	"slices"
	"testing"
)

// allSeverities is the ascending order the type documents.
var allSeverities = []Severity{
	SeverityUnknown,
	SeverityInfo,
	SeverityLow,
	SeverityMedium,
	SeverityHigh,
	SeverityCritical,
}

// TestSeverityOrdering pins the comparison contract: reports and the LLM ranker
// sort findings by raw severity value, so the numeric order must stay
// Critical > High > Medium > Low > Info > Unknown.
func TestSeverityOrdering(t *testing.T) {
	if !(SeverityCritical > SeverityHigh &&
		SeverityHigh > SeverityMedium &&
		SeverityMedium > SeverityLow &&
		SeverityLow > SeverityInfo &&
		SeverityInfo > SeverityUnknown) {
		t.Fatalf("severity constants are not strictly ascending: %v", allSeverities)
	}

	// The zero value must be Unknown so an unset field ranks last.
	var zero Severity
	if zero != SeverityUnknown {
		t.Fatalf("zero Severity = %v, want SeverityUnknown", zero)
	}

	// Sorting descending must put Critical first and Unknown last.
	got := slices.Clone(allSeverities)
	slices.Sort(got)
	slices.Reverse(got)
	want := []Severity{
		SeverityCritical, SeverityHigh, SeverityMedium,
		SeverityLow, SeverityInfo, SeverityUnknown,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("descending sort = %v, want %v", got, want)
	}
}

func TestSeverityString(t *testing.T) {
	tests := []struct {
		sev  Severity
		want string
	}{
		{SeverityUnknown, "unknown"},
		{SeverityInfo, "info"},
		{SeverityLow, "low"},
		{SeverityMedium, "medium"},
		{SeverityHigh, "high"},
		{SeverityCritical, "critical"},
		// Out-of-range values must degrade to "unknown", never panic.
		{Severity(6), "unknown"},
		{Severity(200), "unknown"},
		{Severity(255), "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := tt.sev.String(); got != tt.want {
				t.Fatalf("Severity(%d).String() = %q, want %q", tt.sev, got, tt.want)
			}
		})
	}
}

func TestSeverityValid(t *testing.T) {
	tests := []struct {
		sev  Severity
		want bool
	}{
		{SeverityUnknown, false},
		{SeverityInfo, true},
		{SeverityLow, true},
		{SeverityMedium, true},
		{SeverityHigh, true},
		{SeverityCritical, true},
		{Severity(6), false},
		{Severity(255), false},
	}

	for _, tt := range tests {
		t.Run(tt.sev.String(), func(t *testing.T) {
			if got := tt.sev.Valid(); got != tt.want {
				t.Fatalf("Severity(%d).Valid() = %v, want %v", tt.sev, got, tt.want)
			}
		})
	}
}

// TestParseSeverity covers every vocabulary the supported scanners emit. A
// dropped alias silently demotes real findings to "unknown", which is exactly
// the bug this table exists to catch.
func TestParseSeverity(t *testing.T) {
	tests := []struct {
		in   string
		want Severity
	}{
		{"critical", SeverityCritical},
		{"CRITICAL", SeverityCritical},
		{"Critical", SeverityCritical},
		{"fatal", SeverityCritical},
		{"FATAL", SeverityCritical},

		{"high", SeverityHigh},
		{"HIGH", SeverityHigh},
		{"important", SeverityHigh},

		{"medium", SeverityMedium},
		{"Medium", SeverityMedium},
		{"moderate", SeverityMedium},
		{"warning", SeverityMedium},

		{"low", SeverityLow},
		{"LOW", SeverityLow},
		{"minor", SeverityLow},

		{"info", SeverityInfo},
		{"informational", SeverityInfo},
		{"information", SeverityInfo},
		{"none", SeverityInfo},
		{"negligible", SeverityInfo},
		{"NEGLIGIBLE", SeverityInfo},

		// Surrounding whitespace is trimmed.
		{"  high  ", SeverityHigh},
		{"\tCRITICAL\n", SeverityCritical},

		// Unrecognized input ranks last rather than erroring.
		{"", SeverityUnknown},
		{"   ", SeverityUnknown},
		{"unknown", SeverityUnknown},
		{"bogus", SeverityUnknown},
		{"criticall", SeverityUnknown},
		{"hi", SeverityUnknown},
		{"9.8", SeverityUnknown},
		{"high risk", SeverityUnknown},
	}

	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := ParseSeverity(tt.in); got != tt.want {
				t.Fatalf("ParseSeverity(%q) = %v (%d), want %v (%d)", tt.in, got, got, tt.want, tt.want)
			}
		})
	}
}

func TestSeverityTextRoundTrip(t *testing.T) {
	for _, sev := range allSeverities {
		t.Run(sev.String(), func(t *testing.T) {
			text, err := sev.MarshalText()
			if err != nil {
				t.Fatalf("MarshalText: %v", err)
			}
			if string(text) != sev.String() {
				t.Fatalf("MarshalText = %q, want %q", text, sev.String())
			}
			var back Severity
			if err := back.UnmarshalText(text); err != nil {
				t.Fatalf("UnmarshalText(%q): %v", text, err)
			}
			if back != sev {
				t.Fatalf("round trip of %v produced %v", sev, back)
			}
		})
	}
}

func TestSeverityUnmarshalText(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    Severity
		wantErr bool
	}{
		{name: "empty is unknown, not an error", in: "", want: SeverityUnknown},
		{name: "blank is unknown, not an error", in: "   ", want: SeverityUnknown},
		{name: "literal unknown", in: "unknown", want: SeverityUnknown},
		{name: "literal unknown uppercase", in: "UNKNOWN", want: SeverityUnknown},
		{name: "canonical name", in: "high", want: SeverityHigh},
		{name: "alias", in: "fatal", want: SeverityCritical},
		{name: "alias with padding", in: " Moderate ", want: SeverityMedium},
		{name: "garbage is rejected", in: "bogus", wantErr: true},
		{name: "near miss is rejected", in: "criticall", wantErr: true},
		{name: "numeric is rejected", in: "3", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Seed with a non-zero value so a silent no-op is detectable.
			got := SeverityCritical
			err := got.UnmarshalText([]byte(tt.in))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("UnmarshalText(%q) = nil error, want an error", tt.in)
				}
				return
			}
			if err != nil {
				t.Fatalf("UnmarshalText(%q): %v", tt.in, err)
			}
			if got != tt.want {
				t.Fatalf("UnmarshalText(%q) set %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestSeverityJSON(t *testing.T) {
	type wrapper struct {
		Severity Severity `json:"severity"`
	}

	t.Run("marshal uses the lowercase name", func(t *testing.T) {
		for _, sev := range allSeverities {
			b, err := json.Marshal(wrapper{Severity: sev})
			if err != nil {
				t.Fatalf("json.Marshal(%v): %v", sev, err)
			}
			want := `{"severity":"` + sev.String() + `"}`
			if string(b) != want {
				t.Fatalf("json.Marshal(%v) = %s, want %s", sev, b, want)
			}
		}
	})

	t.Run("unmarshal accepts names and aliases", func(t *testing.T) {
		tests := []struct {
			in   string
			want Severity
		}{
			{`{"severity":"critical"}`, SeverityCritical},
			{`{"severity":"high"}`, SeverityHigh},
			{`{"severity":"WARNING"}`, SeverityMedium},
			{`{"severity":"negligible"}`, SeverityInfo},
			{`{"severity":"unknown"}`, SeverityUnknown},
			{`{"severity":""}`, SeverityUnknown},
			{`{}`, SeverityUnknown},
		}
		for _, tt := range tests {
			var got wrapper
			if err := json.Unmarshal([]byte(tt.in), &got); err != nil {
				t.Fatalf("json.Unmarshal(%s): %v", tt.in, err)
			}
			if got.Severity != tt.want {
				t.Fatalf("json.Unmarshal(%s) = %v, want %v", tt.in, got.Severity, tt.want)
			}
		}
	})

	t.Run("unmarshal rejects garbage", func(t *testing.T) {
		var got wrapper
		if err := json.Unmarshal([]byte(`{"severity":"bogus"}`), &got); err == nil {
			t.Fatal(`json.Unmarshal of "bogus" severity = nil error, want an error`)
		}
	})

	t.Run("round trip through JSON", func(t *testing.T) {
		for _, sev := range allSeverities {
			b, err := json.Marshal(wrapper{Severity: sev})
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			var back wrapper
			if err := json.Unmarshal(b, &back); err != nil {
				t.Fatalf("json.Unmarshal(%s): %v", b, err)
			}
			if back.Severity != sev {
				t.Fatalf("JSON round trip of %v produced %v", sev, back.Severity)
			}
		}
	})
}
