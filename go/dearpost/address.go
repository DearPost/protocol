package dearpost

import (
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
)

// Address errors.
var (
	ErrAddressSyntax   = errors.New("dearpost: invalid address")
	ErrAddressReserved = errors.New("dearpost: address is reserved")
)

// RequiredReservedNames must be reserved on every domain (RFC 2142, RFC 5321).
var RequiredReservedNames = []string{"postmaster", "abuse", "hostmaster", "webmaster", "security", "noc"}

// ServiceNames are the local parts of a post office's service addresses
// (section 5.4), where people write to the post office itself.
var ServiceNames = []string{"postmaster", "abuse", "hostmaster", "webmaster", "security", "noc", "privacy", "support", "help", "info", "contact"}

// IsServiceName reports whether a normalized address has a service name.
// Only for such an address may a client follow the service_address of the
// domain's descriptor.
func IsServiceName(normalized string) bool {
	local, domain := SplitAddress(normalized)
	return domain != "" && slices.Contains(ServiceNames, local)
}

// NormalizeAddress lowercases an address and checks its syntax:
// local part of 3 to 32 characters from [a-z0-9._-], starting and ending
// with a letter or digit, without two dots in a row; ASCII domain.
func NormalizeAddress(addr string) (string, error) {
	addr = lowerASCII(addr)
	at := strings.LastIndexByte(addr, '@')
	if at < 0 {
		return "", ErrAddressSyntax
	}
	local, domain := addr[:at], addr[at+1:]
	if err := checkLocal(local); err != nil {
		return "", err
	}
	if err := checkDomain(domain); err != nil {
		return "", err
	}
	return local + "@" + domain, nil
}

// lowerASCII trims and lowercases s by the rules of ASCII alone. Those of
// Unicode would read other characters as plain ones, such as the Kelvin
// sign as "k", and so make one address out of two (section 4.1).
func lowerASCII(s string) string {
	b := []byte(strings.Trim(s, " \t\n\v\f\r"))
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// SplitAddress returns the local part and domain of a normalized address.
func SplitAddress(addr string) (local, domain string) {
	at := strings.LastIndexByte(addr, '@')
	if at < 0 {
		return addr, ""
	}
	return addr[:at], addr[at+1:]
}

// AddressHash is SHA-256 of the normalized address, used for the
// permanent no-reuse set and for block lists.
func AddressHash(normalized string) []byte {
	h := sha256.Sum256([]byte(normalized))
	return h[:]
}

// NameSkeleton returns the form of a normalized local part that two names
// share when they look alike (section 4.3): separators are removed, "0"
// becomes "o", "1" becomes "l", and "rn" becomes "m". A post office issues
// at most one name per skeleton on a domain, so "anna.k", "anna_k" and
// "annak" cannot belong to different people.
func NameSkeleton(local string) string {
	b := make([]byte, 0, len(local))
	for i := 0; i < len(local); i++ {
		switch c := local[i]; c {
		case '.', '-', '_':
		case '0':
			b = append(b, 'o')
		case '1':
			b = append(b, 'l')
		case 'n':
			if len(b) > 0 && b[len(b)-1] == 'r' {
				b[len(b)-1] = 'm'
			} else {
				b = append(b, 'n')
			}
		default:
			b = append(b, c)
		}
	}
	return string(b)
}

// SkeletonHash is SHA-256 of the skeleton of a normalized address
// (skeleton of the local part, "@", domain), kept permanently by a post
// office next to the hashes of issued addresses.
func SkeletonHash(normalized string) []byte {
	local, domain := SplitAddress(normalized)
	h := sha256.Sum256([]byte(NameSkeleton(local) + "@" + domain))
	return h[:]
}

func isAlnum(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') }

func checkLocal(local string) error {
	if len(local) < 3 || len(local) > 32 {
		return ErrAddressSyntax
	}
	if !isAlnum(local[0]) || !isAlnum(local[len(local)-1]) {
		return ErrAddressSyntax
	}
	for i := 0; i < len(local); i++ {
		c := local[i]
		switch {
		case isAlnum(c), c == '-', c == '_':
		case c == '.':
			if local[i-1] == '.' {
				return ErrAddressSyntax
			}
		default:
			return ErrAddressSyntax
		}
	}
	return nil
}

func checkDomain(domain string) error {
	if len(domain) < 3 || len(domain) > 253 || !strings.Contains(domain, ".") {
		return ErrAddressSyntax
	}
	// No top level domain is a number: this is an IP address.
	if strings.Trim(domain[strings.LastIndexByte(domain, '.')+1:], "0123456789") == "" {
		return ErrAddressSyntax
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ErrAddressSyntax
		}
		for i := 0; i < len(label); i++ {
			if !isAlnum(label[i]) && label[i] != '-' {
				return ErrAddressSyntax
			}
		}
	}
	return nil
}
