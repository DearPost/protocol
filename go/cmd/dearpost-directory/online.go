package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/internal/outgoing"
)

// online is what check -online and domain-key ask of the network: read-only
// HTTPS requests.
type online struct {
	// describe finds and verifies the descriptor of a domain as clients do.
	describe func(ctx context.Context, domain string) (dearpost.OfficeDescriptor, error)
	// status fetches a page and returns the status of its final answer.
	status func(ctx context.Context, url string) (int, error)
}

func defaultOnline() online {
	c := client.New("", nil)
	pages := outgoing.Client(30 * time.Second)
	pages.Timeout = 30 * time.Second
	return online{
		describe: func(ctx context.Context, domain string) (dearpost.OfficeDescriptor, error) {
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			return c.Descriptor(ctx, domain)
		},
		status: func(ctx context.Context, url string) (int, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			if err != nil {
				return 0, err
			}
			req.Header.Set("User-Agent", "dearpost-directory")
			resp, err := pages.Do(req)
			if err != nil {
				return 0, err
			}
			defer resp.Body.Close()
			io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			return resp.StatusCode, nil
		},
	}
}

// check compares the directory a source makes with what the post offices
// and witnesses publish: the domain key of every domain of a post office,
// one log for all of them, the key of every witness, and the pages of its
// privacy policy and limits.
func (n online) check(ctx context.Context, d dearpost.Directory) (problems, warnings []string) {
	problem := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	warn := func(format string, args ...any) { warnings = append(warnings, fmt.Sprintf(format, args...)) }
	for _, o := range d.Offices {
		name := o.Domains[0]
		logs := map[string]bool{}
		for _, domain := range o.Domains {
			desc, err := n.describe(ctx, domain)
			if err != nil {
				problem("%s: no valid descriptor: %v", domain, err)
				continue
			}
			logs[desc.KTLog] = true
			switch fp := desc.DomainKey.Fingerprint(); {
			case bytes.Equal(fp, o.DomainKeyFingerprint):
			case desc.Follows(o.DomainKeyFingerprint):
				warn("%s: the post office replaced its domain key with a signature of the listed one; list %x", domain, fp)
			default:
				problem("%s: the domain key is %x, not the listed one", domain, fp)
			}
		}
		if len(logs) > 1 {
			problem("%s: its domains name %d different logs", name, len(logs))
		}
		for _, page := range [][2]string{{"privacy policy", o.PrivacyPolicy}, {"limits", o.Limits}} {
			switch code, err := n.status(ctx, page[1]); {
			case err != nil:
				problem("%s: %s %s: %v", name, page[0], page[1], err)
			case code != http.StatusOK:
				problem("%s: %s %s answers %d", name, page[0], page[1], code)
			}
		}
	}
	for _, w := range d.Witnesses {
		desc, err := n.describe(ctx, w.Domain)
		if err != nil {
			problem("witness %s: no valid descriptor: %v", w.Domain, err)
			continue
		}
		switch {
		case desc.DomainKey.Equal(w.Key):
		case desc.Follows(w.Key.Fingerprint()):
			problem("witness %s replaced its domain key with a signature of the listed one: its cosignatures count once the directory lists its new key", w.Domain)
		default:
			problem("witness %s: its domain key is %x, not the listed one", w.Domain, desc.DomainKey.Fingerprint())
		}
	}
	return problems, warnings
}
