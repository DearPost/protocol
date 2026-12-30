package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"

	"github.com/DearPost/protocol/go/dearpost"
)

// Request vectors (testvectors/request-v0.1.json): the host a request is
// signed for, requests of Bob's device and of his identity key signed for
// it, and one in the old form without a host (PROTOCOL.md, section 9.2).

const requestTime = created + 1200

func genRequest() {
	bob := makeParty(recipient, "bob")

	hosts := []map[string]string{}
	for _, u := range []string{
		"https://b.test", "https://Post.B.Test", "https://b.test.", "https://b.test:443", "https://b.test:8443",
		"https://b.test.:8443", "https://xn--bcher-kva.test", "https://[2001:DB8::1]", "http://b.test", "http://127.0.0.1:8080",
	} {
		hosts = append(hosts, map[string]string{"url": u, "host": hostOf(u)})
	}

	request := func(label, method, u, signerHeader, signer string, key *dearpost.SigningKey, body []byte, named bool) map[string]string {
		p, err := url.Parse(u)
		must(err)
		obj := dearpost.RequestToSign{Method: method, Path: p.EscapedPath(), Time: requestTime, Nonce: seed("request nonce "+label, 16), BodySHA256: sha(body), Signer: signer}
		if named {
			obj.Host = hostOf(u)
		}
		signed := signedBytes(dearpost.TypeRequest, obj)
		sig, err := key.SignRaw(signed)
		must(err)
		v := map[string]string{
			"url":           u,
			"method":        method,
			"path":          obj.Path,
			"time":          fmt.Sprint(obj.Time),
			"nonce":         hx(obj.Nonce),
			"body":          hx(body),
			"body_sha256":   hx(obj.BodySHA256),
			"signer_header": signerHeader,
			"signer":        signer,
			"cbor":          hx(dearpost.MustMarshal(obj)),
			"signed":        hx(signed),
			"signature":     hx(dearpost.MustMarshal(sig)),
		}
		if named {
			v["host"] = obj.Host
		}
		return v
	}
	device := dearpost.B64(bob.deviceID)
	body := dearpost.MustMarshal(map[string]string{"example": "body"})

	v := map[string]any{
		"description":          "DearPost v0.1 request signature vectors (PROTOCOL.md, section 9.2). Bob's keys are those of v0.1.json. All byte strings are hex. Signatures with ML-DSA are randomized, so check them by verifying, not by comparing bytes.",
		"device_public_cbor":   hx(dearpost.MustMarshal(bob.device.Public())),
		"identity_public_cbor": hx(dearpost.MustMarshal(bob.identity.Public())),
		"hosts":                hosts,
		"refused_urls":         []string{"/v0/inbox", "https://", "https://b.test:70000"},
		"requests": []map[string]string{
			request("inbox", http.MethodGet, "https://b.test/v0/inbox?wait=1", dearpost.HeaderDevice, device, bob.device, nil, true),
			request("post", http.MethodPost, "https://Post.B.Test:8443/v0/envelopes", dearpost.HeaderDevice, device, bob.device, body, true),
			request("identity", http.MethodGet, "https://b.test/v0/address/bob@b.test", dearpost.HeaderIdentity, recipient, bob.identity, nil, true),
		},
		"old_request": request("old", http.MethodGet, "https://b.test/v0/inbox", dearpost.HeaderDevice, device, bob.device, nil, false),
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	must(enc.Encode(v))
}

func hostOf(u string) string {
	p, err := url.Parse(u)
	must(err)
	h, err := dearpost.RequestHost(p)
	must(err)
	return h
}
