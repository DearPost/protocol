package client

import (
	"context"
	"errors"

	"github.com/DearPost/protocol/go/dearpost"
)

// errNoForwarderKeys says that the client has no verified descriptor of the
// post office that forwarded role mail, or one that does not name this
// address as its service address.
var errNoForwarderKeys = errors.New("client: no verified descriptor of the forwarding post office")

// OpenOldEmail opens old email from the inbox (section 12.5): mail that
// the device's own post office received, verified with its keys
// (OfficeKeys), and role mail that another post office received for one
// of its role addresses and forwarded to this address, its service
// address (section 12.10). Forwarded mail is verified with the domain key
// of that post office as key transparency verified it: the descriptor
// from the newest proof of that domain the client accepted, which must
// name this address as the service address of the role address written
// to. Without one, or when it does not verify the mail, the client looks
// the role address up once, which answers no-such-address with a fresh
// proof, and tries again.
func (c *Client) OpenOldEmail(ctx context.Context, env dearpost.Envelope) (dearpost.OldEmail, error) {
	own, err := c.OfficeKeys(ctx)
	if err != nil {
		return dearpost.OldEmail{}, err
	}
	var forwarded *dearpost.OldEmail
	open := func() (dearpost.OldEmail, error) {
		return c.Device.OpenOldEmailWith(env, func(m dearpost.OldEmail) ([]dearpost.HybridPublicKey, error) {
			if m.WrittenTo == "" {
				return own, nil
			}
			forwarded = &dearpost.OldEmail{To: m.To, Office: m.Office, WrittenTo: m.WrittenTo}
			return c.forwarderKeys(m)
		})
	}
	m, err := open()
	if err == nil || forwarded == nil {
		return m, err
	}
	// A new key, a new service address, or a domain not verified yet.
	if _, lerr := c.Lookup(ctx, forwarded.WrittenTo); !IsCode(lerr, dearpost.ErrCodeNoSuchAddress) {
		if lerr == nil {
			lerr = errors.New("client: the role address of forwarded mail is a person's address")
		}
		return dearpost.OldEmail{}, errors.Join(err, lerr)
	}
	return open()
}

// forwarderKeys returns the keys that may have signed role mail forwarded
// by the post office of m.Office: the domain key of its verified
// descriptor and, after a change that the key before it signed, that key.
func (c *Client) forwarderKeys(m dearpost.OldEmail) ([]dearpost.HybridPublicKey, error) {
	d, ok := c.verifier().Descriptor(m.Office)
	if !ok {
		return nil, errNoForwarderKeys
	}
	if to, ok := d.ServiceAddressOf(m.WrittenTo); !ok || to != m.To {
		return nil, errNoForwarderKeys
	}
	keys := []dearpost.HybridPublicKey{d.DomainKey}
	if kc := d.KeyChange; kc != nil && kc.Verify(d.DomainKey) == nil {
		keys = append(keys, kc.Previous)
	}
	return keys, nil
}
