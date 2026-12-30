package client

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// dnsServer answers DNS queries over UDP on 127.0.0.1 from a table of
// names: an rcode, and for SRV queries the target and port of one record.
// A name it does not know gets NXDOMAIN; a name marked silent gets no
// answer at all.
type dnsAnswer struct {
	rcode  uint16 // 0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN, 5 REFUSED
	target string
	port   uint16
	silent bool
}

func dnsServer(t *testing.T, names map[string]dnsAnswer) *net.Resolver {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			// The question: labels from byte 12 to a zero byte, then the
			// type and the class.
			i, labels := 12, []string{}
			for i < len(q) && q[i] != 0 {
				l := int(q[i])
				if i+1+l > len(q) {
					break
				}
				labels = append(labels, string(q[i+1:i+1+l]))
				i += 1 + l
			}
			if i+5 > len(q) {
				continue
			}
			question := q[12 : i+5]
			qtype := binary.BigEndian.Uint16(q[i+1:])
			name := strings.ToLower(strings.Join(labels, "."))
			a, ok := names[name]
			if !ok {
				a = dnsAnswer{rcode: 3}
			}
			if a.silent {
				continue
			}
			answers := 0
			var rr []byte
			if a.rcode == 0 && a.target != "" && qtype == 33 {
				var target []byte
				for _, l := range strings.Split(strings.TrimSuffix(a.target, "."), ".") {
					if l != "" {
						target = append(append(target, byte(len(l))), l...)
					}
				}
				target = append(target, 0)
				rr = append(rr, 0xc0, 12, 0, 33, 0, 1, 0, 0, 0, 60)
				rr = binary.BigEndian.AppendUint16(rr, uint16(6+len(target)))
				rr = append(rr, 0, 10, 0, 10)
				rr = binary.BigEndian.AppendUint16(rr, a.port)
				rr = append(rr, target...)
				answers = 1
			}
			flags := 0x8000 | 0x0400 | 0x0080 | binary.BigEndian.Uint16(q[2:])&0x0100 | a.rcode
			msg := append([]byte{}, q[0], q[1])
			msg = binary.BigEndian.AppendUint16(msg, flags)
			msg = append(msg, 0, 1, 0, byte(answers), 0, 0, 0, 0)
			msg = append(append(msg, question...), rr...)
			pc.WriteTo(msg, addr)
		}
	}()
	server := pc.LocalAddr().String()
	return &net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", server)
	}}
}

// dials records the hosts an HTTP client tried to connect to, and refuses
// every connection.
type dials struct {
	mu    sync.Mutex
	hosts []string
}

func (d *dials) client() *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
		d.mu.Lock()
		d.hosts = append(d.hosts, addr)
		d.mu.Unlock()
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	}}}
}

// The domain itself is asked for its descriptor only when the DNS says
// it has no SRV record (NXDOMAIN, or NODATA); a SERVFAIL, a refusal or no
// answer is no answer of the domain: nothing is asked in its place, and
// the witness is not taken as having answered (section 5.1). A record
// whose target is "." says there is no post office.
func TestDiscoverSRVFailure(t *testing.T) {
	r := dnsServer(t, map[string]dnsAnswer{
		"_dearpost._tcp.servfail.test": {rcode: 2},
		"_dearpost._tcp.refused.test":  {rcode: 5},
		"_dearpost._tcp.silent.test":   {silent: true},
		"_dearpost._tcp.nodata.test":   {rcode: 0},
		"_dearpost._tcp.srv.test":      {target: "office.example.net.", port: 8443},
		"_dearpost._tcp.none.test":     {target: ".", port: 0},
	})
	key, _ := dearpost.NewSigningKey()
	for _, tc := range []struct {
		domain   string
		dial     string // the host the client connects to, "" if none
		answered bool
	}{
		{"servfail.test", "", false},
		{"refused.test", "", false},
		{"silent.test", "", false},
		{"nxdomain.test", "nxdomain.test:443", false},
		{"nodata.test", "nodata.test:443", false},
		{"srv.test", "office.example.net:8443", false},
		{"none.test", "", true},
	} {
		var d dials
		c := &Client{HTTP: d.client(), Resolver: r, Now: time.Now}
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_, answered, err := c.witnessReport(ctx, tc.domain, key.Public(), "log")
		cancel()
		if err == nil {
			t.Fatalf("%s: no error", tc.domain)
		}
		want := []string(nil)
		if tc.dial != "" {
			want = []string{tc.dial}
		}
		if strings.Join(d.hosts, ",") != strings.Join(want, ",") || answered != tc.answered {
			t.Errorf("%s: connected to %v, answered %v (%v); want %v, %v", tc.domain, d.hosts, answered, err, want, tc.answered)
		}
	}
}

// A page of another type is a web page, whatever it says: no post office
// and no witness (section 5.1).
func TestGetTakesOnlyTheMediaTypeOfTheProtocol(t *testing.T) {
	kind := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", kind)
		w.Write(dearpost.MustMarshal(map[string]any{"v": dearpost.Version}))
	}))
	defer srv.Close()
	c := newTestClient(t, srv.URL)
	for k, ok := range map[string]bool{dearpost.ContentType: true, "text/html; charset=utf-8": false, "application/octet-stream": false} {
		kind = k
		if _, err := c.get(context.Background(), srv.URL); (err == nil) != ok || err != nil && !isAnswer(err) {
			t.Errorf("%s: %v", k, err)
		}
	}
}
