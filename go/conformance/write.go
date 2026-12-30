package conformance

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// writeChecks are the checks that need test addresses, in the order they
// run. Each needs the ones before it that it uses.
var writeChecks = []struct{ id, section string }{
	{"register.a", "9.1"},
	{"register.b", "9.1"},
	{"auth.host", "9.2"},
	{"prekeys.upload", "9.7"},
	{"kt.log", "16.5"},
	{"lookup.a", "16.7"},
	{"lookup.b", "16.7"},
	{"lookup.missing", "16.7"},
	{"prekeys.claim", "9.4"},
	{"letter.send", "9.5"},
	{"letter.receive", "9.6"},
	{"letter.reply", "13.2"},
	{"register.reference", "9.1"},
	{"federation.lookup", "10.3"},
	{"federation.send", "10.2"},
	{"federation.receive", "10.2"},
	{"delete.a", "6.9"},
	{"delete.b", "6.9"},
	{"delete.reference", "6.9"},
}

// deletions are the checks deleteCreated makes: once a test address
// exists, they are left to it.
var deletions = []string{"delete.a", "delete.b", "delete.reference"}

// prekeyUpload is how many one-time prekeys the run adds to the second
// test address beyond those of its registration, so that a claim by a
// stranger can get one past the reserve kept for people the owner wrote
// to (section 13.5).
const prekeyUpload = 30

// writer runs the write checks.
type writer struct {
	r    *runner
	done map[string]bool
	// created are the test addresses the run created, to be deleted.
	created []created
}

type created struct {
	id string // of the deletion check
	c  *client.Client
}

func (w *writer) add(id string, st Status, format string, args ...any) {
	w.done[id] = true
	for _, c := range writeChecks {
		if c.id == id {
			w.r.add(id, c.section, st, format, args...)
			return
		}
	}
	panic("conformance: unknown write check " + id)
}

// skipRest skips every write check not done yet, except those in keep.
func (w *writer) skipRest(reason string, keep ...string) {
	for _, c := range writeChecks {
		if w.done[c.id] {
			continue
		}
		skip := true
		for _, k := range keep {
			if k == c.id {
				skip = false
			}
		}
		if skip {
			w.add(c.id, Skip, "%s", reason)
		}
	}
}

// skipWrites records the write checks as skipped for a run that only reads.
func (r *runner) skipWrites() {
	w := &writer{r: r, done: map[string]bool{}}
	w.skipRest("needs test addresses: lookups, proofs (section 16.7) and prekeys answer only a signed-in device (section 9.2); run with -write and the operator's grants, or on a post office with open registration")
}

// registrable tells whether a tool can register at a post office with
// the descriptor, and why not.
func registrable(d dearpost.OfficeDescriptor, grants bool) (bool, string) {
	switch d.Registration {
	case dearpost.RegistrationOpen:
		return true, ""
	case dearpost.RegistrationClosed:
		if grants {
			return true, ""
		}
		return false, fmt.Sprintf("%s registers no new addresses (closed) and no grants were given", d.Domain)
	default:
		return false, fmt.Sprintf("registration at %s is attested (section 9.1): only its app on a real device, signed in with Apple or Google, registers an address, which a tool cannot do; run the write checks on a post office of the same build with open registration", d.Domain)
	}
}

// write runs the write checks and deletes what it created.
func (r *runner) write(ctx context.Context) {
	w := &writer{r: r, done: map[string]bool{}}
	defer w.deleteCreated(ctx)
	if r.desc == nil || r.apiDown != "" {
		reason := r.apiDown
		if reason == "" {
			reason = "no descriptor was found"
		}
		w.skipRest(reason)
		return
	}
	d := *r.desc
	if ok, why := registrable(d, r.opt.GrantA != nil); !ok {
		w.skipRest(why)
		return
	}
	a, err := w.register(ctx, "register.a", r.api, d, r.opt.GrantA)
	if err != nil {
		w.skipRest("needs register.a")
		return
	}
	b, err := w.register(ctx, "register.b", r.api, d, r.opt.GrantB)
	if err != nil {
		w.skipRest("needs register.b", deletions...)
		return
	}

	w.step(ctx, "auth.host", func(ctx context.Context) (string, error) { return r.checkSignedHost(ctx, a) })
	w.step(ctx, "prekeys.upload", func(ctx context.Context) (string, error) {
		left, err := b.UploadPrekeys(ctx, prekeyUpload, false)
		if err != nil {
			return "", err
		}
		if left < prekeyUpload {
			return "", fmt.Errorf("the post office holds %d one-time prekeys after %d were added", left, prekeyUpload)
		}
		return fmt.Sprintf("%d one-time prekeys added; the post office holds %d", prekeyUpload, left), nil
	})
	w.step(ctx, "kt.log", func(ctx context.Context) (string, error) { return r.checkHead(ctx, a, d) })
	w.step(ctx, "lookup.a", func(ctx context.Context) (string, error) { return lookup(ctx, b, a) })
	w.step(ctx, "lookup.b", func(ctx context.Context) (string, error) { return lookup(ctx, a, b) })
	w.step(ctx, "lookup.missing", func(ctx context.Context) (string, error) {
		missing := madeUpAddress("conformance-missing", d.Domain)
		_, err := a.Lookup(ctx, missing)
		var ae *client.APIError
		switch {
		case err == nil:
			return "", fmt.Errorf("%s, which nobody holds, was found", missing)
		case errors.Is(err, client.ErrKTDown):
			return "", fmt.Errorf("no valid proof that %s does not exist: %w", missing, err)
		case !errors.As(err, &ae) || ae.Status != http.StatusNotFound || ae.Code != dearpost.ErrCodeNoSuchAddress:
			return "", fmt.Errorf("%s: %w; want 404 no-such-address", missing, err)
		}
		return "404 no-such-address with a valid proof that the index is empty", nil
	})
	w.step(ctx, "prekeys.claim", func(ctx context.Context) (string, error) { return claim(ctx, a, b, r.opt.Now()) })

	body := fmt.Sprintf("A letter from the DearPost conformance check, %x.", dearpost.RandomBytes(6))
	var held []dearpost.Acceptance
	sent := w.step(ctx, "letter.send", func(ctx context.Context) (string, error) {
		env, err := a.Send(ctx, b.Device.Address, body, client.SendOptions{ExpectedIdentity: ptr(b.Device.Identity.Public())})
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%s -> %s accepted, %d bytes", a.Device.Address, b.Device.Address, len(dearpost.MustMarshal(env))), nil
	})
	got := sent && w.step(ctx, "letter.receive", func(ctx context.Context) (string, error) {
		var err error
		held, err = r.receive(ctx, b, a.Device.Address, body)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%s opened the letter from %s", b.Device.Address, a.Device.Address), nil
	})
	if got {
		reply := "And a reply to it, " + body
		w.step(ctx, "letter.reply", func(ctx context.Context) (string, error) {
			if _, err := b.Send(ctx, a.Device.Address, reply, client.SendOptions{Acceptances: held}); err != nil {
				return "", err
			}
			if _, err := r.receive(ctx, a, b.Device.Address, reply); err != nil {
				return "", err
			}
			return fmt.Sprintf("%s -> %s, a reply with the acceptances of the letter (%d), arrived and opened", b.Device.Address, a.Device.Address, len(held)), nil
		})
	}
	w.skipRest("needs letter.send and letter.receive", append([]string{"register.reference", "federation.lookup", "federation.send", "federation.receive"}, deletions...)...)

	w.federation(ctx, a)
}

// federation exchanges letters with the reference post office (section
// 10): a lookup through the post office under test, a letter there and
// one back.
func (w *writer) federation(ctx context.Context, a *client.Client) {
	r := w.r
	keep := deletions
	if r.opt.Reference == "" {
		w.skipRest("no reference post office was given (-reference)", keep...)
		return
	}
	d, api, err := r.findOffice(ctx, r.opt.Reference, r.opt.ReferenceAPI)
	if err != nil {
		w.skipRest("the reference post office cannot be used: "+err.Error(), keep...)
		return
	}
	if ok, why := registrable(d, r.opt.ReferenceGrant != nil); !ok {
		w.skipRest("the reference post office: "+why, keep...)
		return
	}
	ref, err := w.register(ctx, "register.reference", api, d, r.opt.ReferenceGrant)
	if err != nil {
		w.skipRest("needs register.reference", keep...)
		return
	}
	if !w.step(ctx, "federation.lookup", func(ctx context.Context) (string, error) { return lookup(ctx, a, ref) }) {
		w.skipRest("needs federation.lookup", keep...)
		return
	}
	body := fmt.Sprintf("A letter across post offices from the DearPost conformance check, %x.", dearpost.RandomBytes(6))
	var held []dearpost.Acceptance
	if !w.step(ctx, "federation.send", func(ctx context.Context) (string, error) {
		if _, err := a.Send(ctx, ref.Device.Address, body, client.SendOptions{ExpectedIdentity: ptr(ref.Device.Identity.Public())}); err != nil {
			return "", err
		}
		var err error
		if held, err = r.receive(ctx, ref, a.Device.Address, body); err != nil {
			return "", err
		}
		return fmt.Sprintf("%s -> %s arrived and opened", a.Device.Address, ref.Device.Address), nil
	}) {
		w.skipRest("needs federation.send", keep...)
		return
	}
	reply := "And a reply across post offices, " + body
	w.step(ctx, "federation.receive", func(ctx context.Context) (string, error) {
		if _, err := ref.Send(ctx, a.Device.Address, reply, client.SendOptions{Acceptances: held}); err != nil {
			return "", err
		}
		if _, err := r.receive(ctx, a, ref.Device.Address, reply); err != nil {
			return "", err
		}
		return fmt.Sprintf("%s -> %s arrived and opened", ref.Device.Address, a.Device.Address), nil
	})
}

// step runs one check within a time bound and records it. It reports
// whether the check passed.
func (w *writer) step(ctx context.Context, id string, f func(context.Context) (string, error)) bool {
	if w.done[id] {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, w.r.opt.Wait+4*w.r.opt.Timeout)
	defer cancel()
	detail, err := f(ctx)
	if err != nil {
		w.add(id, Fail, "%v", err)
		return false
	}
	w.add(id, Pass, "%s", detail)
	return true
}

// register creates a test address at a post office: the granted one, or
// a made-up one at a post office with open registration.
func (w *writer) register(ctx context.Context, id, api string, d dearpost.OfficeDescriptor, g *Grant) (*client.Client, error) {
	r := w.r
	addr := madeUpAddress("conformance", d.Domain)
	var code []byte
	if g != nil {
		addr, code = g.Address, g.Code
	}
	dev, err := dearpost.NewDevice(addr, nil, r.opt.Now())
	if err != nil {
		w.add(id, Fail, "%v", err)
		return nil, err
	}
	c := client.New(api, dev)
	c.HTTP, c.Now, c.Timeout = r.http, r.opt.Now, r.opt.Timeout
	opt := client.RegisterOptions{Prekeys: dearpost.MaxFirstPrekeys, Grant: code}
	register := func() error {
		ctx, cancel := context.WithTimeout(ctx, 3*r.opt.Timeout)
		defer cancel()
		_, err := c.RegisterWith(ctx, opt)
		return err
	}
	err = register()
	var ae *client.APIError
	if err != nil && !errors.As(err, &ae) && c.PendingRegistration != nil {
		// No answer: the same bytes again, which the post office answers
		// with the address if the first request created it (section 9.1).
		err = register()
	}
	switch {
	case err == nil:
		w.created = append(w.created, created{id: "delete" + id[len("register"):], c: c})
		how := "under a made-up name"
		if g != nil {
			how = "with the operator's grant"
		}
		w.add(id, Pass, "%s registered %s; the record and its pending binding verify (section 16.6)", addr, how)
		return c, nil
	case d.Registration == dearpost.RegistrationClosed && client.IsCode(err, dearpost.ErrCodeForbidden):
		w.add(id, Skip, "%s registers no new addresses (closed) and refused the grant for %s: %v", d.Domain, addr, err)
	case client.IsCode(err, dearpost.ErrCodeChallengeExpired) || client.IsCode(err, dearpost.ErrCodeAttestationFailed):
		w.add(id, Fail, "%s: %v: the descriptor says %q, but the post office asks for an attestation", addr, err, d.Registration)
	case c.PendingRegistration != nil:
		w.add(id, Fail, "%s: %v; the address may exist and stays if it does", addr, err)
	default:
		w.add(id, Fail, "%s: %v", addr, err)
	}
	return nil, err
}

// lookup has one test address look another one up and checks the record
// against the key transparency log (section 16.7).
func lookup(ctx context.Context, from, of *client.Client) (string, error) {
	rec, err := from.Lookup(ctx, of.Device.Address)
	if err != nil {
		return "", err
	}
	if !rec.IdentityKey.Equal(of.Device.Identity.Public()) {
		return "", fmt.Errorf("the record of %s has another identity key", of.Device.Address)
	}
	return fmt.Sprintf("%s looked %s up: record version %d, the proof verifies", from.Device.Address, of.Device.Address, rec.Version), nil
}

// claim has one test address claim the prekeys of another and checks each
// prekey (sections 9.4 and 16.7).
func claim(ctx context.Context, from, of *client.Client, now time.Time) (string, error) {
	b, err := from.Claim(ctx, of.Device.Address)
	if err != nil {
		return "", err
	}
	if !b.Record.IdentityKey.Equal(of.Device.Identity.Public()) {
		return "", fmt.Errorf("the bundle of %s has another identity key", of.Device.Address)
	}
	active := b.Record.ActiveDevices(now)
	if len(b.Prekeys) == 0 || len(b.Prekeys) > len(active) {
		return "", fmt.Errorf("%d prekeys for %d active devices", len(b.Prekeys), len(active))
	}
	kinds := ""
	for _, p := range b.Prekeys {
		ok := false
		for _, dev := range active {
			if string(dev.DeviceID) == string(p.DeviceID) {
				if err := p.Verify(dev.DeviceKey); err != nil {
					return "", fmt.Errorf("prekey %d: %w", p.PrekeyID, err)
				}
				ok = true
			}
		}
		if !ok {
			return "", fmt.Errorf("prekey %d belongs to no active device", p.PrekeyID)
		}
		kinds += " " + p.Kind
	}
	return fmt.Sprintf("%d prekey (%s) for %d active device; the record and its proof verify", len(b.Prekeys), kinds[1:], len(active)), nil
}

// checkSignedHost sends a request signed for another post office, as that
// one could pass it on: the post office must refuse it, whatever the Host
// header says.
func (r *runner) checkSignedHost(ctx context.Context, c *client.Client) (string, error) {
	const other = "conformance.invalid"
	signed, err := http.NewRequest(http.MethodGet, "https://"+other+"/v0/inbox", nil)
	if err != nil {
		return "", err
	}
	if err := dearpost.SignRequest(signed, nil, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, r.opt.Now()); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.api+"/v0/inbox", nil)
	if err != nil {
		return "", err
	}
	req.Header = signed.Header
	resp, err := r.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		return "", fmt.Errorf("a request signed for the post office at %s was answered %d, not 401: whoever gets a request of a device could use it here", other, resp.StatusCode)
	}
	return "a request signed for another post office is refused with 401", nil
}

// receive waits for the letter with the body from the sender in the inbox
// of c, opens and acknowledges it, and returns its acceptances (section
// 13.2). Other letters it finds are acknowledged too.
func (r *runner) receive(ctx context.Context, c *client.Client, from, body string) ([]dearpost.Acceptance, error) {
	deadline := r.opt.Now().Add(r.opt.Wait)
	for {
		ictx, cancel := context.WithTimeout(ctx, r.opt.Timeout)
		items, err := c.Inbox(ictx)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("inbox of %s: %w", c.Device.Address, err)
		}
		for _, it := range items {
			if it.Kind != dearpost.ItemEnvelope || it.Envelope == nil {
				continue
			}
			sl, held, err := c.OpenLetter(it, nil)
			if err != nil {
				return nil, fmt.Errorf("%s cannot open a letter: %w", c.Device.Address, err)
			}
			actx, cancel := context.WithTimeout(ctx, r.opt.Timeout)
			err = c.Ack(actx, it)
			cancel()
			if err != nil {
				return nil, fmt.Errorf("acknowledging a letter: %w", err)
			}
			if sl.Letter.From == from && sl.Letter.Body == body {
				return held, nil
			}
		}
		if r.opt.Now().After(deadline) {
			return nil, fmt.Errorf("the letter from %s did not reach %s within %v", from, c.Device.Address, r.opt.Wait)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// deleteCreated asks for the deletion of every test address the run
// created (section 6.9), even if the run was stopped.
func (w *writer) deleteCreated(ctx context.Context) {
	ctx = context.WithoutCancel(ctx)
	for _, cr := range w.created {
		dctx, cancel := context.WithTimeout(ctx, w.r.opt.Timeout)
		del, err := cr.c.DeleteAddress(dctx)
		cancel()
		addr := cr.c.Device.Address
		switch {
		case err == nil && !del.PlaceAt.IsZero() && del.PlaceAt.Before(del.At):
			w.add(cr.id, Fail, "place_at %s is before the deletion at %s", del.PlaceAt.UTC().Format(time.RFC3339), del.At.UTC().Format(time.RFC3339))
		case err == nil:
			w.add(cr.id, Pass, "deletion of %s requested; the post office deletes it at %s", addr, del.At.UTC().Format(time.RFC3339))
		case cr.id == "delete.reference":
			w.add(cr.id, Skip, "%s stays at the reference post office, which refused its deletion: %v", addr, err)
		default:
			w.add(cr.id, Fail, "%s stays: its deletion was refused: %v", addr, err)
		}
	}
	w.skipRest("no test address of this kind was created")
}

func ptr[T any](v T) *T { return &v }

// checkHead fetches the latest head of the post office's log as a device
// and checks it as a client does before it trusts a proof (sections 16.5
// and 16.7): signed by the domain key, of the log, generation and VRF key
// the descriptor names, and fresh.
func (r *runner) checkHead(ctx context.Context, c *client.Client, d dearpost.OfficeDescriptor) (string, error) {
	resp, err := c.KTLog(ctx, d.KTLog)
	if err != nil {
		return "", err
	}
	h := resp.Head.Head
	now := r.opt.Now()
	switch t := time.Unix(int64(h.Time), 0); {
	case !resp.Descriptor.DomainKey.Equal(d.DomainKey):
		return "", errors.New("the answer carries a descriptor with another domain key")
	case resp.Head.Verify(d.DomainKey) != nil:
		return "", fmt.Errorf("the head does not verify under the domain key: %v", resp.Head.Verify(d.DomainKey))
	case h.Log != d.KTLog:
		return "", fmt.Errorf("the head is of the log %q, not %q", h.Log, d.KTLog)
	case h.Gen != d.KTGeneration:
		return "", fmt.Errorf("the head is of generation %d; the descriptor names %d", h.Gen, d.KTGeneration)
	case string(h.VRFKey) != string(d.VRFKey):
		return "", errors.New("the head names another VRF key than the descriptor")
	case t.After(now.Add(kt.MaxHeadFuture)):
		return "", fmt.Errorf("the head is made at %s, in the future", unixTime(h.Time))
	case t.Before(now.Add(-kt.MaxHeadAge)):
		return "", fmt.Errorf("the head is made at %s, older than clients accept (%v)", unixTime(h.Time), kt.MaxHeadAge)
	}
	return fmt.Sprintf("head of epoch %d, generation %d, %d addresses, made %s", h.Epoch, h.Gen, h.Size, unixTime(h.Time)), nil
}
