package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// world is a source folder of two post offices of one operator that
// witness each other, with throwaway keys, and the tool's environment.
type world struct {
	t       *testing.T
	dir     string
	src     string
	now     time.Time
	offices map[string]*dearpost.SigningKey
	out     bytes.Buffer
	errOut  bytes.Buffer
	net     online
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, dir: t.TempDir(), now: time.Unix(1_900_000_000, 0), offices: map[string]*dearpost.SigningKey{}}
	w.src = filepath.Join(w.dir, "source")
	for _, d := range []string{"offices", "witnesses"} {
		if err := os.MkdirAll(filepath.Join(w.src, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"a.test", "b.test"} {
		w.offices[d], _ = dearpost.NewSigningKey()
	}
	w.office("a.test", map[string]any{"domains": []string{"a.test", "a2.test"}, "witnesses": []string{"b.test"}})
	w.office("b.test", map[string]any{"witnesses": []string{"a.test"}})
	w.witness("a.test", "Example Mail", w.offices["a.test"].Public())
	w.witness("b.test", "Example Mail", w.offices["b.test"].Public())
	w.net = online{
		describe: func(_ context.Context, domain string) (dearpost.OfficeDescriptor, error) {
			primary := domain
			if domain == "a2.test" {
				primary = "a.test"
			}
			k, ok := w.offices[primary]
			if !ok {
				return dearpost.OfficeDescriptor{}, errors.New("no post office")
			}
			return dearpost.OfficeDescriptor{Domain: domain, DomainKey: k.Public(), KTLog: primary}, nil
		},
		status: func(context.Context, string) (int, error) { return 200, nil },
	}
	return w
}

// office writes the source file of a post office: the defaults, changed
// by fields.
func (w *world) office(primary string, fields map[string]any) {
	w.t.Helper()
	f := map[string]any{
		"domains":                []string{primary},
		"domain_key_fingerprint": hex.EncodeToString(w.offices[primary].Public().Fingerprint()),
		"country":                "SK",
		"operator":               "Example Mail",
		"privacy_policy":         "https://" + primary + "/privacy/",
		"limits":                 "https://" + primary + "/limits/",
		"note":                   "A post office for tests.",
	}
	for k, v := range fields {
		f[k] = v
	}
	if _, ok := fields["abuse_contacts"]; !ok {
		var abuse []string
		for _, d := range f["domains"].([]string) {
			abuse = append(abuse, "abuse@"+d)
		}
		f["abuse_contacts"] = abuse
	}
	w.write(filepath.Join("offices", primary+".json"), f)
}

func (w *world) witness(domain, operator string, key dearpost.HybridPublicKey) {
	w.write(filepath.Join("witnesses", domain+".json"), map[string]any{"domain": domain, "operator": operator, "key": dearpost.B64(dearpost.MustMarshal(key)), "confirms": w.offices[domain] != nil})
}

func (w *world) write(name string, v any) {
	w.t.Helper()
	data, _ := json.MarshalIndent(v, "", "  ")
	if err := os.WriteFile(filepath.Join(w.src, name), data, 0o644); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) path(name string) string { return filepath.Join(w.dir, name) }

// run runs the tool and returns its exit status; its output is in w.out
// and w.errOut.
func (w *world) run(args ...string) int {
	w.out.Reset()
	w.errOut.Reset()
	e := env{stdout: &w.out, stderr: &w.errOut, now: func() time.Time { return w.now }, net: w.net}
	return e.run(args)
}

func (w *world) must(args ...string) string {
	w.t.Helper()
	if code := w.run(args...); code != 0 {
		w.t.Fatalf("%v: exit %d: %s%s", args, code, w.out.String(), w.errOut.String())
	}
	return w.out.String()
}

func TestKeygen(t *testing.T) {
	w := newWorld(t)
	line := w.must("keygen", "-out", w.path("one.seed"))
	seed, err := os.ReadFile(w.path("one.seed"))
	if err != nil || len(seed) != 64 {
		t.Fatalf("seed file: %v", err)
	}
	if info, _ := os.Stat(w.path("one.seed")); info.Mode().Perm() != 0o600 {
		t.Fatalf("seed file mode %v", info.Mode())
	}
	k, _ := dearpost.SigningKeyFromSeed(seed)
	if strings.TrimSpace(line) != keyLine("one", k.Public()) {
		t.Fatalf("key line %q", line)
	}
	if !strings.Contains(w.errOut.String(), hex.EncodeToString(k.Public().Fingerprint())) {
		t.Fatal("no fingerprint")
	}
	for _, s := range []string{hex.EncodeToString(seed), dearpost.B64(seed), string(seed[:16])} {
		if strings.Contains(line+w.errOut.String(), s) {
			t.Fatal("the seed was printed")
		}
	}
	if w.run("keygen", "-out", w.path("one.seed")) != 1 {
		t.Fatal("keygen overwrote a seed file")
	}
	if again, _ := os.ReadFile(w.path("one.seed")); !bytes.Equal(again, seed) {
		t.Fatal("seed file changed")
	}
	if w.run("keygen", "-out", w.path("two.seed"), "-name", "two keys") != 2 {
		t.Fatal("a name with a space")
	}
}

func TestBuildSignVerify(t *testing.T) {
	w := newWorld(t)
	var lines []string
	for _, n := range []string{"k1", "k2", "k3"} {
		lines = append(lines, strings.TrimSpace(w.must("keygen", "-out", w.path(n+".seed"))))
	}
	keys := w.path("keys")
	os.WriteFile(keys, []byte("# The directory keys\n\n"+strings.Join(lines, "\n")+"\n"), 0o644)

	w.must("build", w.src, "-out", w.path("dir.cbor"), "-days", "14")
	data, _ := os.ReadFile(w.path("dir.cbor"))
	d, err := dearpost.ParseDirectory(data)
	if err != nil || d.Issued != uint64(w.now.Unix()) || d.ValidUntil != d.Issued+14*86400 || len(d.Offices) != 2 || len(d.Sigs) != 0 {
		t.Fatalf("built %v %+v", err, d)
	}
	if w.run("verify", "-keys", keys, w.path("dir.cbor")) != 1 || !strings.Contains(w.out.String(), "not enough") {
		t.Fatalf("unsigned directory verified: %s", w.out.String())
	}
	w.must("sign", "-key", w.path("k1.seed"), w.path("dir.cbor"), "-out", w.path("dir1.cbor"))
	if w.run("sign", "-key", w.path("k1.seed"), w.path("dir1.cbor"), "-out", w.path("dir2.cbor")) != 1 || !strings.Contains(w.errOut.String(), "signed the directory already") {
		t.Fatalf("signed twice with one key: %s", w.errOut.String())
	}
	if w.run("verify", "-keys", keys, w.path("dir1.cbor")) != 1 {
		t.Fatal("one signature is enough")
	}
	w.must("sign", "-key", w.path("k3.seed"), "-out", w.path("dir2.cbor"), w.path("dir1.cbor"))
	out := w.must("verify", "-keys", keys, w.path("dir2.cbor"))
	if !strings.Contains(out, "k1: valid") || !strings.Contains(out, "k3: valid") || !strings.Contains(out, "(k1, k3): enough") {
		t.Fatalf("verify: %s", out)
	}
	out = w.must("show", w.path("dir2.cbor"))
	for _, s := range []string{"a.test, a2.test", "abuse@a2.test", "a head needs 1 of 1", "Example Mail"} {
		if !strings.Contains(out, s) {
			t.Fatalf("show lacks %q:\n%s", s, out)
		}
	}
	// An expired directory is not signed, and does not verify.
	w.now = w.now.Add(15 * 24 * time.Hour)
	if w.run("sign", "-key", w.path("k2.seed"), w.path("dir2.cbor"), "-out", w.path("dir3.cbor")) != 1 {
		t.Fatal("signed an expired directory")
	}
	if w.run("verify", "-keys", keys, w.path("dir2.cbor")) != 1 || !strings.Contains(w.out.String(), "expired") {
		t.Fatalf("expired directory verified: %s", w.out.String())
	}
	if w.run("build", w.src, "-out", w.path("x.cbor"), "-days", "401") != 2 {
		t.Fatal("valid for 401 days")
	}
	os.WriteFile(w.path("bad.seed"), make([]byte, 32), 0o600)
	if w.run("sign", "-key", w.path("bad.seed"), w.path("dir.cbor"), "-out", w.path("x.cbor")) != 1 {
		t.Fatal("signed with a short seed")
	}
}

// verify and show read a directory with the confirmations of its post
// offices too, and say until when apps offer its list.
func TestVerifyConfirmed(t *testing.T) {
	w := newWorld(t)
	var lines []string
	for _, n := range []string{"k1", "k2"} {
		lines = append(lines, strings.TrimSpace(w.must("keygen", "-out", w.path(n+".seed"))))
	}
	os.WriteFile(w.path("keys"), []byte(strings.Join(lines, "\n")+"\n"), 0o644)
	w.must("build", w.src, "-out", w.path("d.cbor"))
	for _, n := range []string{"k1", "k2"} {
		w.must("sign", "-key", w.path(n+".seed"), w.path("d.cbor"), "-out", w.path("d.cbor"))
	}
	data, _ := os.ReadFile(w.path("d.cbor"))
	d, err := dearpost.ParseDirectory(data)
	if err != nil || strings.Join(d.ConfirmedBy, " ") != "a.test b.test" || d.ValidUntil != d.Issued+365*86400 {
		t.Fatalf("built %v %+v", err, d)
	}
	w.now = w.now.Add(40 * 24 * time.Hour)
	if out := w.must("verify", "-keys", w.path("keys"), w.path("d.cbor")); !strings.Contains(out, "no list from it until it is confirmed") {
		t.Fatalf("40 days old, not confirmed:\n%s", out)
	}
	var cs []dearpost.DirectoryConfirmation
	for _, o := range []string{"a.test", "b.test"} {
		c, err := dearpost.ConfirmDirectory(d, w.offices[o], w.now)
		if err != nil {
			t.Fatal(err)
		}
		cs = append(cs, c)
	}
	confirmed, err := d.WithConfirmations(cs...)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(w.path("answer.cbor"), confirmed.Answer(), 0o644)
	for _, out := range []string{w.must("verify", "-keys", w.path("keys"), w.path("answer.cbor")), w.must("show", w.path("answer.cbor"))} {
		for _, s := range []string{"confirmed by a.test on ", "confirmed by b.test on ", "apps offer its list until then"} {
			if !strings.Contains(out, s) {
				t.Fatalf("no %q in:\n%s", s, out)
			}
		}
	}
}

func TestCheckSource(t *testing.T) {
	w := newWorld(t)
	out := w.must("check", w.src)
	if !strings.Contains(out, "ok: 2 post offices, 2 witnesses") || !strings.Contains(out, "1 witnesses; with fewer than 3") {
		t.Fatalf("check: %s", out)
	}
	for name, change := range map[string]func(){
		"witness is the office": func() { w.office("b.test", map[string]any{"witnesses": []string{"b.test"}}) },
		"witness with another's key": func() {
			w.witness("c.test", "Other", w.offices["b.test"].Public())
			w.office("b.test", map[string]any{"witnesses": []string{"c.test"}})
		},
		"fields missing": func() {
			w.write(filepath.Join("offices", "b.test.json"), map[string]any{"domains": []string{"b.test"}})
		},
		"file name": func() {
			w.office("b.test", map[string]any{"domains": []string{"c.test"}, "witnesses": []string{"a.test"}})
		},
		"unknown field": func() { w.office("b.test", map[string]any{"witnesses": []string{"a.test"}, "colour": "blue"}) },
		"abuse contact": func() {
			w.office("a.test", map[string]any{"domains": []string{"a.test", "a2.test"}, "witnesses": []string{"b.test"}, "abuse_contacts": []string{"abuse@a.test"}})
		},
		"fingerprint": func() {
			w.office("b.test", map[string]any{"witnesses": []string{"a.test"}, "domain_key_fingerprint": "AB"})
		},
		"witness key": func() {
			w.write(filepath.Join("witnesses", "c.test.json"), map[string]any{"domain": "c.test", "operator": "Other", "key": "AAAA"})
		},
		"witness file name": func() {
			w.write(filepath.Join("witnesses", "c.test.json"), map[string]any{"domain": "d.test", "operator": "Other", "key": "AAAA"})
		},
		"http privacy": func() {
			w.office("b.test", map[string]any{"witnesses": []string{"a.test"}, "privacy_policy": "http://b.test/"})
		},
		"empty operator": func() { w.office("b.test", map[string]any{"witnesses": []string{"a.test"}, "operator": ""}) },
	} {
		w2 := newWorld(t)
		w = w2
		change()
		if w.run("check", w.src) != 1 {
			t.Errorf("%s: check passed", name)
		}
	}
}

func TestCheckOnline(t *testing.T) {
	w := newWorld(t)
	out := w.must("check", "-online", w.src)
	if strings.Contains(out, "problem") {
		t.Fatalf("online: %s", out)
	}
	// A post office that shows another domain key, a page that is gone, and
	// a witness whose key changed.
	describe := w.net.describe
	other, _ := dearpost.NewSigningKey()
	w.net.describe = func(ctx context.Context, domain string) (dearpost.OfficeDescriptor, error) {
		d, err := describe(ctx, domain)
		if domain == "a2.test" {
			d.DomainKey = other.Public()
		}
		return d, err
	}
	w.net.status = func(_ context.Context, url string) (int, error) {
		if strings.Contains(url, "limits") {
			return 404, nil
		}
		return 200, nil
	}
	if w.run("check", "-online", w.src) != 1 {
		t.Fatal("online problems passed")
	}
	for _, s := range []string{"a2.test: the domain key is", "limits https://a.test/limits/ answers 404"} {
		if !strings.Contains(w.out.String(), s) {
			t.Fatalf("no %q in:\n%s", s, w.out.String())
		}
	}
	// A key the listed one signed counts for clients: a warning only.
	change, _ := dearpost.NewKeyChange(w.offices["b.test"], other.Public())
	w.net.status = func(context.Context, string) (int, error) { return 200, nil }
	w.net.describe = func(ctx context.Context, domain string) (dearpost.OfficeDescriptor, error) {
		d, err := describe(ctx, domain)
		if domain == "b.test" {
			d.DomainKey, d.KeyChange = other.Public(), &change
		}
		return d, err
	}
	if w.run("check", "-online", w.src) != 1 || !strings.Contains(w.out.String(), "warning: b.test: the post office replaced its domain key") ||
		!strings.Contains(w.out.String(), "problem: witness b.test replaced its domain key") {
		t.Fatalf("key change:\n%s", w.out.String())
	}
}

func TestDomainKey(t *testing.T) {
	w := newWorld(t)
	k := w.offices["a.test"]
	d := dearpost.OfficeDescriptor{V: dearpost.Version, Domain: "a.test", API: "https://a.test", KT: true, KTLog: "a.test", ValidUntil: uint64(w.now.Add(time.Hour).Unix())}
	if err := d.Sign(k); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(w.path("a.cbor"), dearpost.MustMarshal(d), 0o644)
	out := w.must("domain-key", "a.test", "-descriptor", w.path("a.cbor"))
	want := fmt.Sprintf("domain_key_fingerprint %x\nkey %s\n", k.Public().Fingerprint(), dearpost.B64(dearpost.MustMarshal(k.Public())))
	if out != want {
		t.Fatalf("domain-key:\n%s", out)
	}
	if w.run("domain-key", "b.test", "-descriptor", w.path("a.cbor")) != 1 {
		t.Fatal("a descriptor of another domain")
	}
	w.now = w.now.Add(2 * time.Hour)
	if w.run("domain-key", "a.test", "-descriptor", w.path("a.cbor")) != 1 {
		t.Fatal("an expired descriptor")
	}
}

// The source in this repository builds a valid directory.
func TestRepositorySource(t *testing.T) {
	if _, _, err := loadSource(filepath.Join("..", "..", "..", "directory")); err != nil {
		t.Fatal(err)
	}
}
