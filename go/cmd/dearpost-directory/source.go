package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/DearPost/protocol/go/dearpost"
)

// The source of the directory is a folder with one JSON file per post
// office, offices/<first domain>.json, and one per witness,
// witnesses/<domain>.json (directory/README.md).

// sourceOffice is a file of offices/.
type sourceOffice struct {
	Domains              []string `json:"domains"`
	DomainKeyFingerprint string   `json:"domain_key_fingerprint"` // 64 lowercase hex digits
	Country              string   `json:"country"`
	Operator             string   `json:"operator"`
	PrivacyPolicy        string   `json:"privacy_policy"`
	Limits               string   `json:"limits"`
	AbuseContacts        []string `json:"abuse_contacts"`
	Witnesses            []string `json:"witnesses"`
	IndependentWitnesses *bool    `json:"independent_witnesses"`
	// Note is for the people who read the source; the directory leaves it
	// out.
	Note string `json:"note,omitempty"`
}

// sourceWitness is a file of witnesses/.
type sourceWitness struct {
	Domain   string `json:"domain"`
	Operator string `json:"operator"`
	Key      string `json:"key"` // base64url of the CBOR hybrid public key
	Note     string `json:"note,omitempty"`
}

// loadSource reads the source of a directory and checks it: each file as
// written, the directory it makes (without its times) by the rules of
// section 15.1, and that the maintainers call witnesses independent only
// where the operators agree. It returns warnings about what is allowed but
// unusual.
func loadSource(dir string) (dearpost.Directory, []string, error) {
	d := dearpost.Directory{V: dearpost.Version}
	var warnings []string
	err := readFiles(filepath.Join(dir, "witnesses"), func(name string, data []byte) error {
		var s sourceWitness
		if err := decodeJSON(data, &s); err != nil {
			return err
		}
		if name != s.Domain+".json" {
			return fmt.Errorf("the file of the witness %s must be named %s.json", s.Domain, s.Domain)
		}
		k, err := decodePublicKey(s.Key)
		if err != nil {
			return err
		}
		d.Witnesses = append(d.Witnesses, dearpost.DirectoryWitness{Domain: s.Domain, Operator: s.Operator, Key: k})
		return nil
	})
	if err != nil {
		return d, nil, err
	}
	declared := map[string]bool{}
	err = readFiles(filepath.Join(dir, "offices"), func(name string, data []byte) error {
		var s sourceOffice
		if err := decodeJSON(data, &s); err != nil {
			return err
		}
		if len(s.Domains) == 0 || name != s.Domains[0]+".json" {
			return errors.New("the file of a post office must be named after its first domain")
		}
		if s.IndependentWitnesses == nil {
			return errors.New("independent_witnesses is missing: say plainly whether the witnesses are independent")
		}
		fp, err := hexFingerprint(s.DomainKeyFingerprint)
		if err != nil {
			return fmt.Errorf("domain_key_fingerprint: %v", err)
		}
		d.Offices = append(d.Offices, dearpost.DirectoryOffice{
			Domains: s.Domains, DomainKeyFingerprint: fp, Country: s.Country, Operator: s.Operator,
			PrivacyPolicy: s.PrivacyPolicy, Limits: s.Limits, AbuseContacts: s.AbuseContacts,
			Witnesses: s.Witnesses, IndependentWitnesses: *s.IndependentWitnesses,
		})
		declared[s.Domains[0]] = *s.IndependentWitnesses
		return nil
	})
	if err != nil {
		return d, nil, err
	}
	// Apps show the offices in the order of the directory: by first
	// domain, so that no office is first by its place in the list.
	slices.SortFunc(d.Offices, func(a, b dearpost.DirectoryOffice) int { return strings.Compare(a.Domains[0], b.Domains[0]) })
	slices.SortFunc(d.Witnesses, func(a, b dearpost.DirectoryWitness) int { return strings.Compare(a.Domain, b.Domain) })
	// Check the rules with times that pass them.
	check := d
	check.Issued, check.ValidUntil = 1, 2
	if _, err := dearpost.BuildDirectory(check); err != nil {
		return d, nil, err
	}
	used := map[string]bool{}
	for _, o := range d.Offices {
		for _, w := range o.Witnesses {
			used[w] = true
		}
		if o.IndependentWitnesses && !d.WitnessesIndependent(o) {
			return d, nil, fmt.Errorf("%s: independent_witnesses is true, but fewer than 3 of its witnesses are run by at least 2 operators other than its own, or its own operator runs more of them than the others", o.Domains[0])
		}
		if !o.IndependentWitnesses && d.WitnessesIndependent(o) {
			warnings = append(warnings, fmt.Sprintf("%s: the operators of its witnesses look independent, but independent_witnesses is false", o.Domains[0]))
		}
		if len(o.Witnesses) < 3 {
			warnings = append(warnings, fmt.Sprintf("%s: %d witnesses; with fewer than 3, one witness that is away stops clients from accepting its new heads", o.Domains[0], len(o.Witnesses)))
		}
	}
	for _, w := range d.Witnesses {
		if !used[w.Domain] {
			warnings = append(warnings, fmt.Sprintf("the witness %s witnesses no listed post office", w.Domain))
		}
	}
	return d, warnings, nil
}

// readFiles calls f with the name and contents of each .json file of dir,
// in the order of their names.
func readFiles(dir string, f func(name string, data []byte) error) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return err
		}
		if err := f(e.Name(), data); err != nil {
			return fmt.Errorf("%s: %w", filepath.Join(dir, e.Name()), err)
		}
	}
	return nil
}

// decodeJSON decodes one JSON object without fields it does not know.
func decodeJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("more than one JSON value")
	}
	return nil
}
