package dearpost

import (
	"testing"
	"time"
)

// The api of a descriptor is an origin (section 5.1): requests are signed
// over their path, and whoever calls it calls that post office and nothing
// else on its host.
func TestDescriptorAPI(t *testing.T) {
	k, err := NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, c := range []struct {
		api       string
		ok, plain bool
	}{
		{"https://b.test", true, false},
		{"https://post.b.test:8443", true, false},
		{"https://203.0.113.7", true, false},
		{"https://[2001:db8::7]:8443", true, false},
		{"http://127.0.0.1:18091", true, false}, // tests on one computer
		{"http://localhost:18091", true, false},
		{"http://office-b:8080", true, true}, // a private network whose operators name each other
		{"", false, false},
		{"https://", false, false},
		{"https://:443", false, false},
		{"b.test", false, false},
		{"//b.test", false, false},
		{"https:b.test", false, false},
		{"ftp://b.test", false, false},
		{"https://b.test/", false, false},
		{"https://b.test/office", false, false},
		{"https://b.test?", false, false},
		{"https://b.test?a=b", false, false},
		{"https://b.test#a", false, false},
		{"https://b.test#", false, false},
		{"https://user@b.test", false, false},
		{"https://user:word@b.test", false, false},
		{"https://b.test:port", false, false},
		{"https://b.test\n", false, false},
	} {
		d := OfficeDescriptor{V: Version, Domain: "b.test", API: c.api, Registration: RegistrationOpen, ValidUntil: uint64(now.Add(time.Hour).Unix())}
		if err := d.Sign(k); err != nil {
			t.Fatal(err)
		}
		if err := d.Verify(now); (err == nil) != c.ok {
			t.Errorf("api %q: %v", c.api, err)
		}
		// What the domain key signed stays provable, whatever it says.
		if err := d.VerifySignature(); err != nil {
			t.Errorf("api %q: signature: %v", c.api, err)
		}
		if c.ok && d.PlainAPI() != c.plain {
			t.Errorf("api %q: plain %v", c.api, d.PlainAPI())
		}
	}
}
