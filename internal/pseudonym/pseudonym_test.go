package pseudonym

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func TestPseudonymIsDeterministicPerSalt(t *testing.T) {
	values := []string{
		"arn:aws:s3:::acme-customer-exports",
		"arn:aws:iam::123456789012:role/AdminAccess",
		"", // an unset ARN must still produce a usable token
	}

	a1, a2 := New([]byte("salt-a")), New([]byte("salt-a"))
	b := New([]byte("salt-b"))

	for _, v := range values {
		first := a1.Pseudonym(v)
		if again := a1.Pseudonym(v); again != first {
			t.Errorf("Pseudonym(%q) not stable within a mapper: %q then %q", v, first, again)
		}
		if fresh := a2.Pseudonym(v); fresh != first {
			t.Errorf("Pseudonym(%q) differs across mappers with the same salt: %q vs %q", v, first, fresh)
		}
		if other := b.Pseudonym(v); other == first {
			t.Errorf("Pseudonym(%q) identical under a different salt: %q", v, other)
		}
	}
}

func TestTokensRevealNothing(t *testing.T) {
	m := New([]byte("salt"))
	cases := []struct {
		name  string
		value string
		token string
		want  *regexp.Regexp
	}{
		{"resource", "arn:aws:s3:::acme-secret-bucket", m.Pseudonym("arn:aws:s3:::acme-secret-bucket"), regexp.MustCompile(`^res-[0-9a-f]{12}$`)},
		{"account", "123456789012", m.MaskAccountID("123456789012"), regexp.MustCompile(`^acct-[0-9a-f]{6}$`)},
		{"ipv4", "10.0.0.5", m.MaskIP("10.0.0.5"), regexp.MustCompile(`^ip-[0-9a-f]{6}$`)},
		{"ipv6", "2001:db8::1", m.MaskIP("2001:db8::1"), regexp.MustCompile(`^ip-[0-9a-f]{6}$`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.want.MatchString(tc.token) {
				t.Errorf("token %q does not match %v", tc.token, tc.want)
			}
			if strings.Contains(tc.token, tc.value) {
				t.Errorf("token %q leaks the original value %q", tc.token, tc.value)
			}
			// Distinct token spaces: the same text masked as two kinds must not
			// collapse, or the LLM could correlate them.
			if other := m.Pseudonym(tc.value); other == tc.token && tc.name != "resource" {
				t.Errorf("resource and %s token collide: %q", tc.name, other)
			}
		})
	}
}

func TestRedact(t *testing.T) {
	// want is a format string; masks name the values the placeholders resolve
	// to, so the test asserts exact output without hard-coding digests.
	tests := []struct {
		name  string
		in    string
		want  string
		masks []string
	}{
		{
			name:  "account id inside an arn",
			in:    "arn:aws:iam::123456789012:role/AdminAccess is over-privileged",
			want:  "arn:aws:iam::%s:role/AdminAccess is over-privileged",
			masks: []string{"acct:123456789012"},
		},
		{
			name:  "ipv4 in a sentence",
			in:    "Instance i-0abc is reachable at 203.0.113.9 from the internet.",
			want:  "Instance i-0abc is reachable at %s from the internet.",
			masks: []string{"ip:203.0.113.9"},
		},
		{
			name:  "ipv4 followed by a full stop",
			in:    "The bastion answers on 10.0.0.5.",
			want:  "The bastion answers on %s.",
			masks: []string{"ip:10.0.0.5"},
		},
		{
			name:  "ipv6 in a sentence",
			in:    "Peer 2001:db8::1 completed the handshake",
			want:  "Peer %s completed the handshake",
			masks: []string{"ip:2001:db8::1"},
		},
		{
			name:  "cidr keeps its prefix length",
			in:    "sg-0f1e2d allows 0.0.0.0/0 on port 22",
			want:  "sg-0f1e2d allows %s/0 on port 22",
			masks: []string{"ip:0.0.0.0"},
		},
		{
			name:  "host:port keeps the port",
			in:    "dial tcp 10.0.0.1:8080: connection refused",
			want:  "dial tcp %s:8080: connection refused",
			masks: []string{"ip:10.0.0.1"},
		},
		{
			name:  "address range masks both ends",
			in:    "ingress 10.0.0.0-10.0.0.255 permitted",
			want:  "ingress %s-%s permitted",
			masks: []string{"ip:10.0.0.0", "ip:10.0.0.255"},
		},
		{
			name:  "account id and address in one arn",
			in:    "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc exposed to 0.0.0.0/0",
			want:  "arn:aws:ec2:us-east-1:%s:instance/i-0abc exposed to %s/0",
			masks: []string{"acct:123456789012", "ip:0.0.0.0"},
		},
		{
			name:  "two accounts in a trust policy sentence",
			in:    "role trusts 123456789012 and 210987654321",
			want:  "role trusts %s and %s",
			masks: []string{"acct:123456789012", "acct:210987654321"},
		},
		{
			name: "digit runs that are not account ids survive",
			in:   "42 of 900 checks failed after 1234567890123456 events in 20260828T120000Z (11 digits: 12345678901, 13: 1234567890123)",
			want: "42 of 900 checks failed after 1234567890123456 events in 20260828T120000Z (11 digits: 12345678901, 13: 1234567890123)",
		},
		{
			name: "arn colon runs are not ipv6",
			in:   "arn:aws:kms:eu-west-1::alias/aws/s3 and arn:aws:s3:::acme-bucket",
			want: "arn:aws:kms:eu-west-1::alias/aws/s3 and arn:aws:s3:::acme-bucket",
		},
		{
			name: "resource ids and versions survive",
			in:   "vol-0123456789abcdef0 attached, trivy 1.2.3, ami-0a1b2c3d4e5f6a7b8",
			want: "vol-0123456789abcdef0 attached, trivy 1.2.3, ami-0a1b2c3d4e5f6a7b8",
		},
		{
			name: "dotted quad glued to a hostname is left intact",
			in:   "reverse lookup 127.0.0.1.in-addr.arpa",
			want: "reverse lookup 127.0.0.1.in-addr.arpa",
		},
		{
			name: "near-miss addresses survive",
			in:   "build 10.0.0.1234 and 1.2.3 and 999.1.1.1",
			want: "build 10.0.0.1234 and 1.2.3 and 999.1.1.1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := New([]byte("test-salt"))
			args := make([]any, len(tt.masks))
			for i, spec := range tt.masks {
				kind, value, ok := strings.Cut(spec, ":")
				if !ok {
					t.Fatalf("bad mask spec %q", spec)
				}
				switch kind {
				case "acct":
					args[i] = m.MaskAccountID(value)
				case "ip":
					args[i] = m.MaskIP(value)
				default:
					t.Fatalf("bad mask kind %q", kind)
				}
			}
			want := fmt.Sprintf(tt.want, args...)

			got := m.Redact(tt.in)
			if got != want {
				t.Errorf("Redact(%q)\n got %q\nwant %q", tt.in, got, want)
			}
			for _, spec := range tt.masks {
				_, value, _ := strings.Cut(spec, ":")
				if strings.Contains(got, value) {
					t.Errorf("Redact(%q) leaked %q", tt.in, value)
				}
			}
		})
	}
}

func TestRedactCanonicalizesAddressSpelling(t *testing.T) {
	m := New([]byte("test-salt"))
	// The same host written two ways must land on one token, otherwise the
	// model sees two hosts where there is one.
	upper := m.Redact("peer 2001:DB8:0:0:0:0:0:1 up")
	lower := m.Redact("peer 2001:db8::1 up")
	if upper != lower {
		t.Errorf("spellings of one address diverge:\n %q\n %q", upper, lower)
	}
}

func TestEntriesRecordsTheReverseMapping(t *testing.T) {
	m := New([]byte("test-salt"))
	want := map[string]string{
		m.Pseudonym("arn:aws:s3:::acme"): "arn:aws:s3:::acme",
		m.MaskAccountID("123456789012"):  "123456789012",
		m.MaskIP("10.0.0.5"):             "10.0.0.5",
	}
	m.Redact("arn:aws:iam::210987654321:role/X at 203.0.113.9")
	want[m.MaskAccountID("210987654321")] = "210987654321"
	want[m.MaskIP("203.0.113.9")] = "203.0.113.9"

	got := make(map[string]string)
	for token, original := range m.Entries() {
		// The snapshot contract: pseudonymizing while iterating must not
		// deadlock, and must not disturb the walk.
		m.Pseudonym("side-effect-" + token)
		got[token] = original
	}
	if len(got) != len(want) {
		t.Fatalf("Entries returned %d entries, want %d: %v", len(got), len(want), got)
	}
	for token, original := range want {
		if got[token] != original {
			t.Errorf("Entries()[%q] = %q, want %q", token, got[token], original)
		}
	}
}

func TestNewRejectsEmptySalt(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("New(nil) returned a mapper; an unsalted mapper must not exist")
		}
	}()
	New(nil)
}
