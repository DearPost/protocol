// Command dearpost-conformance checks a DearPost post office against the
// protocol (PROTOCOL.md, section 17).
//
// By default it only reads, and creates nothing at the post office:
//
//	dearpost-conformance -domain example.org
//
// With -write it registers two test addresses, with the operator's grants
// or on a post office with open registration, exchanges letters, with a
// reference post office too if one is named, and asks for the deletion of
// every address it created:
//
//	dearpost-conformance -domain example.org -write \
//	    -grant-a 'test-a@example.org=CODE' -grant-b 'test-b@example.org=CODE' \
//	    -reference dearpost.org -reference-grant 'https://dearpost.app/register#name=...&grant=...'
//
// It exits with status 1 if any check fails and 2 if the options are wrong.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/DearPost/protocol/go/conformance"
)

func main() {
	os.Exit(run())
}

func run() int {
	fs := flag.NewFlagSet("dearpost-conformance", flag.ContinueOnError)
	domain := fs.String("domain", "", "a domain the post office serves (required)")
	api := fs.String("api", "", "API base URL to check in place of the one the descriptor names; for -write one the post office is configured with, as requests are signed for its host")
	asJSON := fs.Bool("json", false, "write the report as JSON")
	write := fs.Bool("write", false, "register test addresses and exchange letters; without it only GET requests are sent")
	grantA := fs.String("grant-a", "", "operator's grant of the first test address: ADDRESS=CODE or the registration link")
	grantB := fs.String("grant-b", "", "operator's grant of the second test address")
	reference := fs.String("reference", "", "domain of a post office to exchange letters with across post offices")
	referenceAPI := fs.String("reference-api", "", "API base URL of the reference post office")
	referenceGrant := fs.String("reference-grant", "", "grant of a test address at the reference post office")
	timeout := fs.Duration("timeout", conformance.DefaultTimeout, "time limit of each request")
	wait := fs.Duration("wait", conformance.DefaultWait, "how long a letter may take to arrive")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: dearpost-conformance -domain DOMAIN [-write [-grant-a G -grant-b G] [-reference DOMAIN]] [-json]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(os.Args[1:]); err != nil {
		return 2
	}
	if *domain == "" || fs.NArg() > 0 {
		fs.Usage()
		return 2
	}
	opt := conformance.Options{
		Domain:       *domain,
		API:          *api,
		Write:        *write,
		Reference:    *reference,
		ReferenceAPI: *referenceAPI,
		Timeout:      *timeout,
		Wait:         *wait,
	}
	for _, g := range []struct {
		flag, value string
		to          **conformance.Grant
	}{{"-grant-a", *grantA, &opt.GrantA}, {"-grant-b", *grantB, &opt.GrantB}, {"-reference-grant", *referenceGrant, &opt.ReferenceGrant}} {
		if g.value == "" {
			continue
		}
		parsed, err := conformance.ParseGrant(g.value)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", g.flag, err)
			return 2
		}
		*g.to = &parsed
	}
	if !*asJSON {
		// Results as they come: a run with letters takes a while.
		fmt.Printf("DearPost conformance of %s\n\n", *domain)
		opt.Progress = func(r conformance.Result) { fmt.Println(r) }
	}

	// An interrupted run still asks for the deletion of what it created.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	report, err := conformance.Run(ctx, opt)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(report)
	} else {
		err = report.WriteSummary(os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if report.Failed() {
		return 1
	}
	return 0
}
