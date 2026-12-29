package policy

import (
	"path"
	"strings"
	"testing"
	"time"
)

func TestMatch(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		value   string
		want    bool
	}{
		// Exact literals.
		{"exact", "iam:PassRole", "iam:PassRole", true},
		{"exact mismatch", "iam:PassRole", "iam:GetRole", false},
		{"value is a prefix of pattern", "iam:PassRole", "iam:Pass", false},
		{"value is longer than pattern", "iam:Pass", "iam:PassRole", false},

		// Case-insensitivity must hold in both directions and for mixtures.
		{"pattern upper value lower", "IAM:PASSROLE", "iam:passrole", true},
		{"pattern lower value upper", "iam:passrole", "IAM:PASSROLE", true},
		{"mixed both sides", "Iam:PassRole", "iAM:passROLE", true},
		{"case folding does not corrupt punctuation", "ARN:AWS:S3:::Bucket", "arn:aws:s3:::bucket", true},
		{"folding must not equate different letters", "iam:PassRolf", "iam:PassRole", false},

		// '*' alone.
		{"star matches nonempty", "*", "iam:PassRole", true},
		{"star matches empty", "*", "", true},
		{"star matches a literal star value", "*", "*", true},

		// Empty pattern / empty value in both directions.
		{"empty pattern empty value", "", "", true},
		{"empty pattern nonempty value", "", "iam:PassRole", false},
		{"literal pattern empty value", "a", "", false},
		{"question pattern empty value", "?", "", false},
		{"leading star pattern empty value", "*a", "", false},
		{"trailing star pattern empty value", "a*", "", false},
		{"only stars empty value", "***", "", true},

		// Leading '*' — requires genuine backtracking.
		{"leading star suffix hit", "*:PassRole", "iam:PassRole", true},
		{"leading star suffix miss", "*:PassRole", "iam:GetRole", false},
		{"leading star absorbs nothing", "*Role", "Role", true},
		{"leading star repeated suffix", "*Role", "RoleRole", true},
		{"leading star no suffix anywhere", "*b", "aaaa", false},
		{"leading star single char overlap", "*a", "aa", true},
		{"leading star two char overlap", "*ab", "aab", true},

		// Trailing '*'.
		{"trailing star hit", "s3:Get*", "s3:GetObject", true},
		{"trailing star wrong verb", "s3:Get*", "s3:PutObject", false},
		{"trailing star absorbs nothing", "s3:Get*", "s3:Get", true},
		{"trailing star needs full prefix", "s3:Get*", "s3:Ge", false},
		{"iam namespace wildcard hit", "iam:*", "iam:PassRole", true},
		{"iam namespace wildcard other service", "iam:*", "s3:GetObject", false},
		{"iam namespace wildcard empty action", "iam:*", "iam:", true},

		// Interior '*', ARN shapes.
		{"bucket object glob", "arn:aws:s3:::bucket/*", "arn:aws:s3:::bucket/key.txt", true},
		{"bucket object glob empty key", "arn:aws:s3:::bucket/*", "arn:aws:s3:::bucket/", true},
		{"bucket object glob nested key", "arn:aws:s3:::bucket/*", "arn:aws:s3:::bucket/a/b/c", true},
		{"bucket object glob wrong bucket", "arn:aws:s3:::bucket/*", "arn:aws:s3:::other/key.txt", false},
		{"bucket object glob needs the slash", "arn:aws:s3:::bucket/*", "arn:aws:s3:::bucket", false},
		{"two stars in an arn", "arn:aws:s3:::*/secrets/*", "arn:aws:s3:::vault/secrets/db.json", true},
		{"two stars in an arn miss", "arn:aws:s3:::*/secrets/*", "arn:aws:s3:::vault/public/db.json", false},
		{"region wildcard", "arn:aws:ec2:*:111122223333:instance/*", "arn:aws:ec2:us-east-1:111122223333:instance/i-0abc", true},
		{"region wildcard wrong account", "arn:aws:ec2:*:111122223333:instance/*", "arn:aws:ec2:us-east-1:999999999999:instance/i-0abc", false},

		// Multiple '*' — backtracking across several segments.
		{"a star b star c hit", "a*b*c", "axxbxxc", true},
		{"a star b star c missing suffix", "a*b*c", "axxbxx", false},
		{"a star b star c all stars empty", "a*b*c", "abc", true},
		{"a star b star c out of order", "a*b*c", "acb", false},
		{"star must not skip a required literal", "a*a", "a", false},
		{"star between duplicated literals", "a*a", "aa", true},
		{"star before final literal", "a*bc", "abc", true},

		// Consecutive '**' must behave exactly like a single '*'.
		{"double star absorbs nothing", "a**b", "ab", true},
		{"double star absorbs a run", "a**b", "axyzb", true},
		{"double star trailing", "a**", "a", true},
		{"double star only", "**", "anything", true},
		{"triple star interior", "a***b", "axb", true},

		// '?' matches exactly one character and never the empty string.
		{"question one char", "?", "a", true},
		{"question rejects two chars", "?", "ab", false},
		{"question does not match empty at end", "a?", "a", false},
		{"question does not match empty interior", "a?c", "ac", false},
		{"question interior hit", "a?c", "abc", true},
		{"question matches punctuation", "a?c", "a:c", true},
		{"two questions", "??", "ab", true},
		{"two questions too few chars", "??", "a", false},
		{"question inside an action", "iam:?etRole", "iam:GetRole", true},
		{"question is case-insensitive too", "iam:?etrole", "iam:GETROLE", true},
		{"question then star", "?*", "a", true},
		{"question then star empty value", "?*", "", false},
		{"star then question", "*?", "a", true},
		{"star then question longer", "*?", "ab", true},
		{"star then question empty value", "*?", "", false},
		{"star question literal hit", "a*?c", "abc", true},
		{"star question literal needs the extra char", "a*?c", "ac", false},

		// Realistic negative: a broad grant pattern vs an unrelated action.
		{"wildcard service prefix", "s3:*", "s3:PutObject", true},
		{"wildcard service prefix miss", "s3:*", "sqs:SendMessage", false},
		{"cross-service star", "*:RunInstances", "ec2:RunInstances", true},
		{"cross-service star miss", "*:RunInstances", "ec2:RunInstance", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Match(tt.pattern, tt.value); got != tt.want {
				t.Fatalf("Match(%q, %q) = %v, want %v", tt.pattern, tt.value, got, tt.want)
			}
		})
	}
}

// TestMatchPathologicalTerminates pins the cost profile of the backtracking
// loop. A naive recursive matcher explodes exponentially on this shape; the
// iterative single-star-resume algorithm must answer immediately.
func TestMatchPathologicalTerminates(t *testing.T) {
	const pattern = "a*a*a*a*a*a*b"
	value := strings.Repeat("a", 4096)

	done := make(chan bool, 1)
	go func() { done <- Match(pattern, value) }()

	select {
	case got := <-done:
		if got {
			t.Fatalf("Match(%q, 4096 a's) = true, want false", pattern)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("Match(%q, 4096 a's) did not terminate within 5s", pattern)
	}
}

// TestMatchAgreesWithPathMatch is a differential test: over every pattern of
// length <=4 drawn from {a, b, *, ?} and every value of length <=4 drawn from
// {a, b}, our matcher must agree with the standard library. path.Match uses the
// same '*'/'?' semantics when neither side contains a separator or a character
// class, and case folding is a no-op on this alphabet — so any disagreement is
// a bug in Match's backtracking, not a semantic difference.
func TestMatchAgreesWithPathMatch(t *testing.T) {
	patterns := expand([]rune{'a', 'b', '*', '?'}, 4)
	values := expand([]rune{'a', 'b'}, 4)

	checked := 0
	for _, pattern := range patterns {
		for _, value := range values {
			want, err := path.Match(pattern, value)
			if err != nil {
				t.Fatalf("path.Match(%q, %q): %v", pattern, value, err)
			}
			if got := Match(pattern, value); got != want {
				t.Errorf("Match(%q, %q) = %v, path.Match = %v", pattern, value, got, want)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("differential test checked no pairs")
	}
}

// expand returns every string of length 0..maxLen over the alphabet.
func expand(alphabet []rune, maxLen int) []string {
	out := []string{""}
	frontier := []string{""}
	for range maxLen {
		var next []string
		for _, prefix := range frontier {
			for _, c := range alphabet {
				next = append(next, prefix+string(c))
			}
		}
		out = append(out, next...)
		frontier = next
	}
	return out
}

func TestMatchAny(t *testing.T) {
	tests := []struct {
		name     string
		patterns []string
		value    string
		want     bool
	}{
		{"nil patterns", nil, "iam:PassRole", false},
		{"empty patterns", []string{}, "iam:PassRole", false},
		{"single exact hit", []string{"iam:PassRole"}, "iam:PassRole", true},
		{"single miss", []string{"iam:PassRole"}, "ec2:RunInstances", false},
		{"hit on the last pattern", []string{"s3:Get*", "sqs:*", "iam:PassRole"}, "iam:PassRole", true},
		{"hit on the first pattern", []string{"iam:*", "s3:Get*"}, "iam:PassRole", true},
		{"none match", []string{"s3:Get*", "sqs:*"}, "ec2:RunInstances", false},
		{"full wildcard matches anything", []string{"*"}, "ec2:RunInstances", true},
		{"case-insensitive across the set", []string{"IAM:PASS*"}, "iam:passrole", true},
		{"empty pattern in the set does not match", []string{""}, "iam:PassRole", false},
		{"empty pattern matches empty value", []string{""}, "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := MatchAny(tt.patterns, tt.value); got != tt.want {
				t.Fatalf("MatchAny(%q, %q) = %v, want %v", tt.patterns, tt.value, got, tt.want)
			}
		})
	}
}

func TestMatchAll(t *testing.T) {
	tests := []struct {
		name     string
		patterns []string
		wanted   []string
		want     bool
	}{
		{
			name:     "escalation pair satisfied by two exact patterns",
			patterns: []string{"iam:PassRole", "ec2:RunInstances"},
			wanted:   []string{"iam:PassRole", "ec2:RunInstances"},
			want:     true,
		},
		{
			name:     "escalation pair satisfied by wildcards",
			patterns: []string{"iam:*", "ec2:Run*"},
			wanted:   []string{"iam:PassRole", "ec2:RunInstances"},
			want:     true,
		},
		{
			name:     "one wanted action missing",
			patterns: []string{"iam:PassRole"},
			wanted:   []string{"iam:PassRole", "ec2:RunInstances"},
			want:     false,
		},
		{
			name:     "full wildcard satisfies every wanted action",
			patterns: []string{"*"},
			wanted:   []string{"iam:PassRole", "lambda:CreateFunction", "sts:AssumeRole"},
			want:     true,
		},
		{
			// Documented behavior: an empty wanted list is vacuously satisfied,
			// so callers must never hand MatchAll an empty technique action set
			// and read the result as "this principal can escalate".
			name:     "empty wanted list is vacuously true",
			patterns: []string{"s3:GetObject"},
			wanted:   nil,
			want:     true,
		},
		{
			name:     "empty wanted list is vacuously true even with no patterns",
			patterns: nil,
			wanted:   nil,
			want:     true,
		},
		{
			name:     "no patterns cannot satisfy a nonempty wanted list",
			patterns: nil,
			wanted:   []string{"iam:PassRole"},
			want:     false,
		},
		{
			name:     "case-insensitive matching applies per wanted action",
			patterns: []string{"IAM:PASSROLE", "EC2:RUNINSTANCES"},
			wanted:   []string{"iam:passrole", "ec2:runinstances"},
			want:     true,
		},
		{
			name:     "later wanted action fails the whole set",
			patterns: []string{"iam:*"},
			wanted:   []string{"iam:PassRole", "iam:CreatePolicyVersion", "ec2:RunInstances"},
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := MatchAll(tt.patterns, tt.wanted); got != tt.want {
				t.Fatalf("MatchAll(%q, %q) = %v, want %v", tt.patterns, tt.wanted, got, tt.want)
			}
		})
	}
}

func TestIsWildcard(t *testing.T) {
	tests := []struct {
		pattern string
		want    bool
	}{
		{"*", true},
		{"", false},
		{"iam:*", false},
		{"**", false},
		{" *", false},
		{"* ", false},
		{"?", false},
		{"iam:PassRole", false},
	}

	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			if got := IsWildcard(tt.pattern); got != tt.want {
				t.Fatalf("IsWildcard(%q) = %v, want %v", tt.pattern, got, tt.want)
			}
		})
	}
}
