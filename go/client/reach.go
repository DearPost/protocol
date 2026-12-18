package client

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
)

// A failed check of the device's own address counts toward the overdue
// alarm only if it reached a host, the post office or a witness (PROTOCOL.md,
// section 16.8): a device without a network has watched nothing. A host
// is reached when it answers, or when a connection to it completes: the
// TLS handshake, which verifies the host's certificate, or for plain HTTP
// the TCP connection. A captive portal that accepts connections but has no
// certificate for the host reaches nothing.

// reach records whether the requests of a context reached their hosts.
// A reach made inside another marks that one too.
type reach struct {
	parent *reach
	host   atomic.Bool // a connection completed or an answer came
}

type reachKey struct{}

// withReach returns a context whose requests record in the returned reach,
// and in any reach of ctx, whether they reached their hosts.
func withReach(ctx context.Context) (context.Context, *reach) {
	r := &reach{}
	r.parent, _ = ctx.Value(reachKey{}).(*reach)
	return context.WithValue(ctx, reachKey{}, r), r
}

func (r *reach) connected() {
	for ; r != nil; r = r.parent {
		r.host.Store(true)
	}
}

// reached reports whether a request reached its host.
func (r *reach) reached() bool { return r.host.Load() }

// traceReach returns req set to record in the reach of its context when
// it reaches its host.
func traceReach(req *http.Request) *http.Request {
	r, ok := req.Context().Value(reachKey{}).(*reach)
	if !ok {
		return req
	}
	plain := req.URL.Scheme == "http"
	trace := &httptrace.ClientTrace{
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				r.connected()
			}
		},
		ConnectDone: func(_, _ string, err error) {
			if err == nil && plain {
				r.connected()
			}
		},
	}
	return req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
}

// noteAnswer records in the reach of ctx that a host answered.
func noteAnswer(ctx context.Context) {
	if r, ok := ctx.Value(reachKey{}).(*reach); ok {
		r.connected()
	}
}

// errTimedOut is the cause of the client's own request timeouts, to tell
// them from the caller stopping a check.
var errTimedOut = errors.New("dearpost: request timed out")

// stopped reports whether ctx is done for another reason than the
// client's own timeouts: the caller stopped the check.
func stopped(ctx context.Context) bool {
	return ctx.Err() != nil && !errors.Is(context.Cause(ctx), errTimedOut)
}
