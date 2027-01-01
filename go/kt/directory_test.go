package kt

import (
	"errors"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// A verified directory sets what clients require of the post offices it
// lists (sections 15 and 16.9): their domain key, and cosignatures of a
// strict majority of the witnesses listed for each. Other domains are
// trusted on first use.
func TestDirectoryOf(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t))
	f.tick()
	var dirKeys []*dearpost.SigningKey
	var shipped []dearpost.HybridPublicKey
	for range 3 {
		k, _ := dearpost.NewSigningKey()
		dirKeys, shipped = append(dirKeys, k), append(shipped, k.Public())
	}
	other, _ := dearpost.NewSigningKey()
	w1, _ := dearpost.NewSigningKey()
	w2, _ := dearpost.NewSigningKey()
	office := func(domains []string, fp []byte, witnesses ...string) dearpost.DirectoryOffice {
		o := dearpost.DirectoryOffice{Domains: domains, DomainKeyFingerprint: fp, Country: "SK", Operator: "Example",
			PrivacyPolicy: "https://example.org/privacy/", Limits: "https://example.org/limits/", Witnesses: witnesses}
		for _, d := range domains {
			o.AbuseContacts = append(o.AbuseContacts, "abuse@"+d)
		}
		return o
	}
	data, err := dearpost.BuildDirectory(dearpost.Directory{
		V: dearpost.Version, Issued: uint64(f.now.Unix()), ValidUntil: uint64(f.now.Add(24 * time.Hour).Unix()),
		Offices: []dearpost.DirectoryOffice{
			office([]string{"mail.example.org", "example.org"}, f.key.Public().Fingerprint(), "w1.org"),
			office([]string{"example.net"}, other.Public().Fingerprint(), "w1.org", "w2.org"),
		},
		Witnesses: []dearpost.DirectoryWitness{
			{Domain: "w1.org", Operator: "One", Key: w1.Public()},
			{Domain: "w2.org", Operator: "Two", Key: w2.Public()},
		},
		ConfirmedBy: []string{"w1.org"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range dirKeys[:2] {
		if data, err = dearpost.SignDirectory(data, k); err != nil {
			t.Fatal(err)
		}
	}
	dir, err := dearpost.ParseDirectory(data)
	if err == nil {
		err = dir.VerifySignatures(shipped)
	}
	if err != nil {
		t.Fatal(err)
	}
	pol := DirectoryPolicy(DirectoryOf(dir))
	if p := pol("Example.NET"); p.Witnesses.Quorum != 2 || len(p.Witnesses.Keys) != 2 || p.DomainKeyFingerprint == nil {
		t.Fatalf("policy of a listed office: %+v", p)
	}
	if p := pol("example.com"); p.DomainKeyFingerprint != nil || p.Witnesses.Quorum != 0 {
		t.Fatalf("policy of an office not listed: %+v", p)
	}
	if _, ok := DirectoryOf(nil).Office("example.org"); ok {
		t.Fatal("no directory lists nobody")
	}

	// example.org is listed with one witness: its heads need that
	// witness's cosignature, and only its.
	v := f.verifier()
	v.Policy = pol
	rec, p := f.log.lookup(anna.address, 0)
	if _, err := v.VerifyLookup(anna.address, rec, p); !errors.Is(err, ErrWitnesses) {
		t.Fatalf("head without the listed witness: %v", err)
	}
	cp := p.Head.Head.Checkpoint()
	c2, _ := dearpost.Cosign(w2, "w2.org", cp)
	p.Head.Cosigs = []dearpost.Cosignature{c2}
	if _, err := v.VerifyLookup(anna.address, rec, p); !errors.Is(err, ErrWitnesses) {
		t.Fatalf("a witness listed for another office counted: %v", err)
	}
	c1, _ := dearpost.Cosign(w1, "w1.org", cp)
	p.Head.Cosigs = append(p.Head.Cosigs, c1)
	if _, err := v.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatal(err)
	}

	// A post office that is not listed needs no cosignatures, and one that
	// does not verify, say of a witness that changed its key after the
	// directory was signed, does not hold up letters to it.
	u := f.verifier()
	u.Policy = DirectoryPolicy(notListed{DirectoryOf(dir), "example.org"})
	p.Head.Cosigs = []dearpost.Cosignature{{Witness: "w1.org", Sig: c2.Sig}}
	if _, err := u.VerifyLookup(anna.address, rec, p); err != nil {
		t.Fatalf("a post office that is not listed: %v", err)
	}
	if _, err := v.VerifyLookup(anna.address, rec, p); err == nil {
		t.Fatal("a listed post office without its witness")
	}
}

// notListed is a directory that lacks one domain.
type notListed struct {
	Directory
	domain string
}

func (d notListed) Office(domain string) (DirectoryOffice, bool) {
	if domain == d.domain {
		return DirectoryOffice{}, false
	}
	return d.Directory.Office(domain)
}
