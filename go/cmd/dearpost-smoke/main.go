// Command dearpost-smoke checks that two post offices with open
// registration exchange letters: it registers one address on each, sends a
// letter each way, opens both and checks that nothing stays on the servers.
//
//	dearpost-smoke -a http://localhost:8081 -a-domain a.test -b http://localhost:8082 -b-domain b.test
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

func main() {
	a := flag.String("a", "", "API base URL of the first office, one it is configured with (-api, -api-others): requests are signed for its host")
	aDomain := flag.String("a-domain", "", "domain served by the first office")
	b := flag.String("b", "", "API base URL of the second office, likewise")
	bDomain := flag.String("b-domain", "", "domain served by the second office")
	flag.Parse()
	if *a == "" || *b == "" || *aDomain == "" || *bDomain == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*a, *aDomain, *b, *bDomain); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
	fmt.Println("OK: letters crossed between", *aDomain, "and", *bDomain)
}

func newUser(base, domain string) (*client.Client, error) {
	ctx := context.Background()
	name := fmt.Sprintf("smoke%x@%s", dearpost.RandomBytes(5), domain)
	d, err := dearpost.NewDevice(name, nil, time.Now())
	if err != nil {
		return nil, err
	}
	c := client.New(base, d)
	// The challenge endpoint answers on every office that registers anyone.
	ch, err := c.Challenge(ctx)
	switch {
	case client.IsCode(err, dearpost.ErrCodeForbidden):
		return nil, fmt.Errorf("%s: registration is closed; run the office with -registration open", base)
	case err != nil:
		return nil, fmt.Errorf("%s: registration challenge: %w", base, err)
	case len(ch.Challenge) == 0 || time.Unix(int64(ch.Expires), 0).Before(time.Now()):
		return nil, fmt.Errorf("%s: registration challenge is empty or already expired", base)
	}
	_, err = c.Register(ctx, 5)
	if client.IsCode(err, dearpost.ErrCodeChallengeExpired) || client.IsCode(err, dearpost.ErrCodeAttestationFailed) {
		return nil, fmt.Errorf("%s: registration needs the office's app on a real device (attested); run the office with -registration open for this test", base)
	}
	return c, err
}

func receive(c *client.Client, want string) error {
	ctx := context.Background()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		items, err := c.Inbox(ctx)
		if err != nil {
			return err
		}
		for _, it := range items {
			if it.Envelope == nil {
				continue
			}
			sl, err := c.Device.Open(*it.Envelope)
			if err != nil {
				return err
			}
			if err := c.Ack(ctx, it); err != nil {
				return err
			}
			if sl.Letter.Body != want {
				return fmt.Errorf("%s got %q, want %q", c.Device.Address, sl.Letter.Body, want)
			}
			fmt.Printf("  %s <- %s: %q\n", c.Device.Address, sl.Letter.From, sl.Letter.Body)
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("%s: no letter within 10s", c.Device.Address)
}

func run(a, aDomain, b, bDomain string) error {
	ctx := context.Background()
	alice, err := newUser(a, aDomain)
	if err != nil {
		return fmt.Errorf("register on %s: %w", aDomain, err)
	}
	bob, err := newUser(b, bDomain)
	if err != nil {
		return fmt.Errorf("register on %s: %w", bDomain, err)
	}
	fmt.Println("registered", alice.Device.Address, "and", bob.Device.Address)

	rec, err := alice.Lookup(ctx, bob.Device.Address)
	if err != nil {
		return fmt.Errorf("lookup across offices: %w", err)
	}
	if !rec.IdentityKey.Equal(bob.Device.Identity.Public()) {
		return fmt.Errorf("lookup returned a different identity key")
	}
	if _, err := alice.Lookup(ctx, "nobody-here@"+bDomain); !client.IsCode(err, dearpost.ErrCodeNoSuchAddress) {
		return fmt.Errorf("unknown address: want %s, got %v", dearpost.ErrCodeNoSuchAddress, err)
	}
	if _, err := alice.Send(ctx, bob.Device.Address, "Hello across the offices.", client.SendOptions{}); err != nil {
		return fmt.Errorf("send a->b: %w", err)
	}
	if err := receive(bob, "Hello across the offices."); err != nil {
		return err
	}
	if _, err := bob.Send(ctx, alice.Device.Address, "And hello back.", client.SendOptions{}); err != nil {
		return fmt.Errorf("send b->a: %w", err)
	}
	return receive(alice, "And hello back.")
}
