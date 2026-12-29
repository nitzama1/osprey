// Package pseudonym implements the privacy guarantee that makes the AI layer
// acceptable at all: nothing that identifies a customer, an account, or a host
// may reach an LLM endpoint. Every identifier crossing that boundary is first
// replaced by an HMAC-SHA256 token keyed by a salt that never leaves the local
// machine, so tokens are stable within one installation and meaningless
// everywhere else. The reverse mapping stays in the local database, which is
// why Mapper accumulates it (see Entries).
//
// See docs/03-ai-llm-strategy.md §2 step 3.
package pseudonym

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"iter"
	"maps"
	"net/netip"
	"strings"
	"sync"
)

// Domain tags keep the three token spaces independent: without them a resource
// ARN and an account ID that happen to be the same text would collapse onto the
// same digest, leaking the fact that they are related.
const (
	domainResource  = 'r'
	domainAccountID = 'a'
	domainIP        = 'i'
)

// Token widths, in hex characters. Resources dominate the prompt and need to
// survive collisions across a large account, so they get 48 bits; masks only
// need to be distinguishable inside one attack-surface unit.
const (
	resourceHexLen = 12
	maskHexLen     = 6

	// accountIDLen is the fixed width of an AWS account ID. A maximal digit run
	// of exactly this length is what Redact treats as an account ID.
	accountIDLen = 12

	// maxAddrTextLen bounds the descending prefix search in Redact. The longest
	// textual IP address is the 45-byte IPv4-in-IPv6 form; anything longer
	// cannot be an address, so the search need never look past it.
	maxAddrTextLen = 45
)

// Mapper derives pseudonyms for one installation and remembers what it derived.
// It is safe for concurrent use: the LLM pipeline serializes attack-surface
// units in parallel, and they all share one Mapper so that a resource appearing
// in two units gets one token.
type Mapper struct {
	mu     sync.Mutex
	mac    hash.Hash // keyed once in New and reused; Reset restores the key
	in     []byte    // scratch: domain tag + value
	out    []byte    // scratch: prefix + hex digest
	digest [sha256.Size]byte
	seen   map[string]string // token -> original
}

// New returns a Mapper keyed by salt. The salt is generated and persisted by
// internal/store; this package only consumes it and does not retain the slice,
// so the caller may reuse it.
//
// An empty salt is a programmer error, not a runtime condition: it would make
// every pseudonym a plain unsalted digest, correlatable across installations
// and reversible by dictionary attack, silently voiding the privacy contract.
func New(salt []byte) *Mapper {
	if len(salt) == 0 {
		panic("pseudonym: empty salt would make pseudonyms globally correlatable")
	}
	return &Mapper{
		mac:  hmac.New(sha256.New, salt),
		seen: make(map[string]string),
	}
}

// Pseudonym returns the stable token for a resource identifier, of the form
// res-<12 hex>. The same salt and value always yield the same token; different
// salts yield different tokens; the original value never appears in the result.
func (m *Mapper) Pseudonym(value string) string {
	return m.token(domainResource, "res-", value, resourceHexLen)
}

// MaskAccountID returns the token for an AWS account ID, of the form
// acct-<6 hex>.
func (m *Mapper) MaskAccountID(id string) string {
	return m.token(domainAccountID, "acct-", id, maskHexLen)
}

// MaskIP returns the token for an IP address, of the form ip-<6 hex>. Every
// address is masked, including 0.0.0.0 and RFC 1918 ranges: "internet exposed"
// is a fact the deterministic rule engine already establishes and states in the
// unit it sends, so the literal buys the model nothing and a blanket rule is
// the only one that can be audited.
func (m *Mapper) MaskIP(ip string) string {
	return m.token(domainIP, "ip-", ip, maskHexLen)
}

// token derives one pseudonym and records it. Everything but the returned
// string reuses Mapper scratch space, so a scan-sized batch of calls allocates
// once per distinct token rather than once per hash.
func (m *Mapper) token(domain byte, prefix, value string, hexLen int) string {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.mac.Reset()
	m.in = append(append(m.in[:0], domain), value...)
	m.mac.Write(m.in)
	sum := m.mac.Sum(m.digest[:0])

	m.out = append(m.out[:0], prefix...)
	m.out = hex.AppendEncode(m.out, sum[:hexLen/2])
	tok := string(m.out)

	if _, ok := m.seen[tok]; !ok {
		m.seen[tok] = value
	}
	return tok
}

// Redact rewrites free text — finding descriptions, ARNs, scanner stderr — so
// it can be included in a prompt: AWS account IDs and IP addresses are replaced
// by their masks and everything else is preserved byte for byte.
//
// Two deliberately narrow rules keep it from corrupting the text around a
// match. An account ID is a maximal run of exactly 12 digits, so digit runs of
// any other length (finding counts, ports, timestamps, 17-hex resource ids) are
// untouched. An address literal must not abut an identifier character, so the
// "1::a" hiding inside "arn:aws:kms:eu-west-1::alias/aws/s3" is not mistaken
// for IPv6; the cost is that an address glued to a hostname, as in
// "127.0.0.1.in-addr.arpa", is left alone.
func (m *Mapper) Redact(s string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		c := s[i]
		// Only a run start can begin an address literal; positions inside a run
		// are covered by the candidate that starts it.
		if isAddrByte(c) && (i == 0 || !isAddrByte(s[i-1])) {
			if addr, n := addrAt(s, i); n > 0 {
				if b.Len() == 0 {
					b.Grow(len(s))
				}
				b.WriteString(s[last:i])
				b.WriteString(m.MaskIP(addr.String()))
				i += n
				last = i
				continue
			}
		}
		if isDigit(c) {
			j := i
			for j < len(s) && isDigit(s[j]) {
				j++
			}
			// i is never inside a digit run: every branch below advances past
			// whole runs, and an accepted address never ends before a digit.
			if j-i == accountIDLen {
				if b.Len() == 0 {
					b.Grow(len(s))
				}
				b.WriteString(s[last:i])
				b.WriteString(m.MaskAccountID(s[i:j]))
				last = j
			}
			i = j
			continue
		}
		i++
	}
	if b.Len() == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// Entries returns the token -> original mapping accumulated so far, for the
// store to persist. Iteration order is unspecified: it comes from a map.
//
// The mapping is snapshotted before iteration, so the consumer may pseudonymize
// further values inside the loop without deadlocking, and the snapshot will
// simply not contain them.
func (m *Mapper) Entries() iter.Seq2[string, string] {
	m.mu.Lock()
	snapshot := maps.Clone(m.seen)
	m.mu.Unlock()
	return maps.All(snapshot)
}

// addrAt reports the address literal starting at i, if any, and how many bytes
// of s it spans. It returns the longest prefix of the candidate run that parses
// as an address and does not cut a hex component in half, which is what lets
// "10.0.0.1:8080" mask the host and keep the port.
func addrAt(s string, i int) (netip.Addr, int) {
	var none netip.Addr
	if i > 0 && isWordByte(s[i-1]) {
		return none, 0
	}
	end, sep := i, false
	for end < len(s) && isAddrByte(s[end]) {
		if s[end] == '.' || s[end] == ':' {
			sep = true
		}
		end++
	}
	if !sep {
		return none, 0 // bare hex: a resource id, not an address
	}
	if end < len(s) && isWordByte(s[end]) {
		return none, 0
	}
	if end-i > maxAddrTextLen {
		end = i + maxAddrTextLen
	}
	for j := end; j > i; j-- {
		if j < len(s) && isHexDigit(s[j]) {
			continue // would truncate a component, e.g. "10.0.0.1" out of "10.0.0.1234"
		}
		if addr, err := netip.ParseAddr(s[i:j]); err == nil {
			return addr, j - i
		}
	}
	return none, 0
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isHexDigit(c byte) bool {
	return isDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// isAddrByte reports the bytes an IPv4 or IPv6 literal can be built from.
func isAddrByte(c byte) bool { return isHexDigit(c) || c == '.' || c == ':' }

// isWordByte reports the bytes that may not abut an address literal, because
// their presence means the run is part of a longer identifier. '-' is
// deliberately absent: it separates rather than joins in both prose and AWS
// identifiers, so "10.0.0.0-10.0.0.255" masks both ends while the "1::a" inside
// "eu-west-1::alias" is still rejected by the letter that follows it.
func isWordByte(c byte) bool {
	return isHexDigit(c) || c >= 'g' && c <= 'z' || c >= 'G' && c <= 'Z' || c == '_'
}
