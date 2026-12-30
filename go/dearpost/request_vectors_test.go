package dearpost

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"
)

// TestRequestVectors checks testvectors/request-v0.1.json against this
// implementation (PROTOCOL.md, section 9.2).
func TestRequestVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testvectors/request-v0.1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Device      string              `json:"device_public_cbor"`
		Identity    string              `json:"identity_public_cbor"`
		Hosts       []map[string]string `json:"hosts"`
		RefusedURLs []string            `json:"refused_urls"`
		Requests    []map[string]string `json:"requests"`
		OldRequest  map[string]string   `json:"old_request"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	h := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatalf("hex %q: %v", s, err)
		}
		return b
	}
	hostOf := func(s string) (string, error) {
		u, err := url.Parse(s)
		if err != nil {
			return "", err
		}
		return RequestHost(u)
	}
	if len(v.Hosts) == 0 || len(v.RefusedURLs) == 0 || len(v.Requests) == 0 {
		t.Fatal("vectors are missing")
	}
	for _, c := range v.Hosts {
		if got, err := hostOf(c["url"]); err != nil || got != c["host"] {
			t.Errorf("host of %s: %q, %v; want %q", c["url"], got, err, c["host"])
		}
	}
	for _, u := range v.RefusedURLs {
		if got, err := hostOf(u); err == nil {
			t.Errorf("host of %s: %q", u, got)
		}
	}

	keys := map[string]HybridPublicKey{}
	for name, s := range map[string]string{HeaderDevice: v.Device, HeaderIdentity: v.Identity} {
		var k HybridPublicKey
		if err := Unmarshal(h(s), &k); err != nil {
			t.Fatal(err)
		}
		keys[name] = k
	}
	// check returns the parsed request, as a post office gets it.
	check := func(c map[string]string) (*ParsedRequestAuth, HybridPublicKey) {
		t.Helper()
		body := h(c["body"])
		sum := sha256.Sum256(body)
		ts, _ := strconv.ParseUint(c["time"], 10, 64)
		obj := RequestToSign{Host: c["host"], Method: c["method"], Path: c["path"], Time: ts, Nonce: h(c["nonce"]), BodySHA256: sum[:], Signer: c["signer"]}
		if !bytes.Equal(MustMarshal(obj), h(c["cbor"])) {
			t.Fatalf("%s: the request encodes to other bytes", c["url"])
		}
		signed, err := SignedBytesOf(TypeRequest, obj)
		if err != nil || !bytes.Equal(signed, h(c["signed"])) {
			t.Fatalf("%s: other signed bytes: %v", c["url"], err)
		}
		req, err := http.NewRequest(c["method"], c["url"], bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(c["signer_header"], c["signer"])
		req.Header.Set(HeaderTime, c["time"])
		req.Header.Set(HeaderNonce, B64(h(c["nonce"])))
		req.Header.Set(HeaderSignature, B64(h(c["signature"])))
		req.Header.Set(HeaderBodySHA256, B64(sum[:]))
		p, err := ParseRequestAuth(req, body, c["signer_header"], time.Unix(int64(ts), 0))
		if err != nil {
			t.Fatal(err)
		}
		return p, keys[c["signer_header"]]
	}
	for _, c := range v.Requests {
		if got, err := hostOf(c["url"]); err != nil || got != c["host"] {
			t.Errorf("host of %s: %q, %v; want %q", c["url"], got, err, c["host"])
		}
		p, key := check(c)
		if err := p.VerifyFor(c["host"], key); err != nil {
			t.Errorf("%s: %v", c["url"], err)
		}
		if p.VerifyFor("other.test", key) == nil || p.Verify(key) == nil {
			t.Errorf("%s: verified at another post office or without its host", c["url"])
		}
	}
	p, key := check(v.OldRequest)
	if err := p.Verify(key); err != nil {
		t.Errorf("the old form: %v", err)
	}
	if p.VerifyFor("b.test", key) == nil {
		t.Error("the old form verified for a host")
	}
}
