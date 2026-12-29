// Package policy implements the IAM matching semantics shared by the
// privilege-escalation detectors and the toxic-combination rule engine:
// case-insensitive glob matching over action names and ARNs.
package policy

// Match reports whether an IAM pattern matches a literal value. IAM wildcards
// are '*' (any run of characters, including none) and '?' (exactly one), and
// matching is case-insensitive. The matcher is iterative and allocation-free.
func Match(pattern, value string) bool {
	var (
		p, v       int
		star       = -1
		resumeFrom int
	)
	for v < len(value) {
		switch {
		case p < len(pattern) && (pattern[p] == '?' || lower(pattern[p]) == lower(value[v])):
			p++
			v++
		case p < len(pattern) && pattern[p] == '*':
			star = p
			p++
			resumeFrom = v
		case star >= 0:
			// Backtrack: let the last '*' absorb one more character.
			p = star + 1
			resumeFrom++
			v = resumeFrom
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// MatchAny reports whether any pattern matches the value. Used for "does this
// grant include iam:PassRole?" style questions.
func MatchAny(patterns []string, value string) bool {
	for _, pattern := range patterns {
		if Match(pattern, value) {
			return true
		}
	}
	return false
}

// MatchAll reports whether every wanted value is matched by at least one
// pattern. This is the primitive behind multi-action escalation techniques such
// as iam:PassRole combined with ec2:RunInstances.
func MatchAll(patterns []string, wanted []string) bool {
	for _, want := range wanted {
		if !MatchAny(patterns, want) {
			return false
		}
	}
	return true
}

// IsWildcard reports whether a pattern grants unrestricted breadth ("*"), the
// shape that turns an ordinary grant into a privilege-escalation edge.
func IsWildcard(pattern string) bool { return pattern == "*" }

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}
