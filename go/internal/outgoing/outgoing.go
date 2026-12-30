// Package outgoing makes the HTTP clients of this module. Whoever answers
// them is not trusted: a post office, a witness or a web page may be run by
// anyone, so what an answer can cost is bounded here, for all of them at
// once.
package outgoing

import (
	"net"
	"net/http"
	"time"
)

// MaxHeader bounds the header section of an answer. The standard library
// takes up to 10 MiB, which unpacks to many times that in memory; honest
// answers have a few hundred bytes.
const MaxHeader = 64 << 10

// Transport returns a transport of its own that gives up on a host that
// does not accept a connection within 10 seconds, does not finish the TLS
// handshake within 10 seconds, or sends no answer headers within answer of
// the request.
func Transport(answer time.Duration) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	t.TLSHandshakeTimeout = 10 * time.Second
	t.ResponseHeaderTimeout = answer
	t.MaxResponseHeaderBytes = MaxHeader
	return t
}

// Client returns an HTTP client with a Transport, without an overall
// timeout: bodies take as long as the context of their request allows.
func Client(answer time.Duration) *http.Client {
	return &http.Client{Transport: Transport(answer)}
}
