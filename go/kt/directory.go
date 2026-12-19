package kt

import (
	"strings"

	"github.com/DearPost/protocol/go/dearpost"
)

// DirectoryOf returns what a verified directory requires for key
// transparency (PROTOCOL.md, sections 15 and 16.9): for each domain of a
// listed post office, its domain key fingerprint and the witnesses listed
// for it, with their keys. A nil directory lists nobody.
//
// The requirements of the newest verified directory apply until a newer
// verified one replaces them, also after it expired: pass it here whether
// or not it is still valid for the registration list.
func DirectoryOf(d *dearpost.Directory) Directory {
	l := listed{}
	if d == nil {
		return l
	}
	for _, o := range d.Offices {
		ws := make(map[string]dearpost.HybridPublicKey, len(o.Witnesses))
		for _, name := range o.Witnesses {
			if w, ok := d.Witness(name); ok {
				ws[name] = w.Key
			}
		}
		e := DirectoryOffice{DomainKeyFingerprint: clone(o.DomainKeyFingerprint), Witnesses: ws}
		for _, domain := range o.Domains {
			l[domain] = e
		}
	}
	return l
}

// listed is a Directory by domain.
type listed map[string]DirectoryOffice

func (l listed) Office(domain string) (DirectoryOffice, bool) {
	o, ok := l[strings.ToLower(domain)]
	return o, ok
}
