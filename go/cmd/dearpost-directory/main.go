// Command dearpost-directory builds, signs, verifies and shows the post
// office directory (PROTOCOL.md, section 15) and checks its source, the
// directory/ folder of the protocol repository.
//
//	dearpost-directory keygen -out <seed file> [-name <name>]
//	dearpost-directory build <source dir> -out <file> [-days 365]
//	dearpost-directory sign -key <seed file> <in> -out <out>
//	dearpost-directory verify -keys <keys file> <file>
//	dearpost-directory show <file>
//	dearpost-directory check <source dir> [-online]
//	dearpost-directory domain-key <domain> [-descriptor <file>]
//
// A directory key is a hybrid signing key whose 64-byte seed keygen writes
// to a file of its own, readable by its owner only. The tool never prints
// a seed. The keys file lists the public keys, one per line:
//
//	<name> <base64url of the CBOR hybrid public key>
//
// Blank lines and lines that start with # are ignored.
//
// verify and show read a directory as sign writes it, or with the
// confirmations of its post offices as dearpost.DirectoryURL answers it.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

const usage = `usage:
  dearpost-directory keygen -out <seed file> [-name <name>]
  dearpost-directory build <source dir> -out <file> [-days 365]
  dearpost-directory sign -key <seed file> <in> -out <out>
  dearpost-directory verify -keys <keys file> <file>
  dearpost-directory show <file>
  dearpost-directory check <source dir> [-online]
  dearpost-directory domain-key <domain> [-descriptor <file>]
`

// env is what the commands use of the world, so that tests can replace it.
type env struct {
	stdout, stderr io.Writer
	now            func() time.Time
	net            online
}

func main() {
	e := env{stdout: os.Stdout, stderr: os.Stderr, now: time.Now, net: defaultOnline()}
	os.Exit(e.run(os.Args[1:]))
}

// run runs a command and returns the exit status: 0 for success, 1 for a
// failed check or operation, 2 for wrong usage.
func (e env) run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(e.stderr, usage)
		return 2
	}
	cmds := map[string]func([]string) error{
		"keygen": e.keygen, "build": e.build, "sign": e.sign, "verify": e.verify,
		"show": e.show, "check": e.check, "domain-key": e.domainKey,
	}
	cmd, ok := cmds[args[0]]
	if !ok {
		fmt.Fprint(e.stderr, usage)
		return 2
	}
	err := cmd(args[1:])
	var u usageError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &u), errors.Is(err, flag.ErrHelp):
		fmt.Fprintf(e.stderr, "dearpost-directory %s: %v\n%s", args[0], err, usage)
		return 2
	default:
		fmt.Fprintf(e.stderr, "dearpost-directory %s: %v\n", args[0], err)
		return 1
	}
}

type usageError string

func (u usageError) Error() string { return string(u) }

// parse parses flags that may come before, between or after the
// positional arguments, and checks the number of positional arguments.
func (e env) parse(fs *flag.FlagSet, args []string, positional int) ([]string, error) {
	fs.SetOutput(io.Discard)
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, usageError(err.Error())
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(pos) != positional {
		return nil, usageError(fmt.Sprintf("%d arguments, want %d", len(pos), positional))
	}
	return pos, nil
}

var keyName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func (e env) keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "file to write the key's 64-byte seed to; it must not exist")
	name := fs.String("name", "", "name of the key in the keys file (default: the seed file's name without its extension)")
	if _, err := e.parse(fs, args, 0); err != nil {
		return err
	}
	if *out == "" {
		return usageError("-out is required")
	}
	if *name == "" {
		*name = strings.TrimSuffix(filepath.Base(*out), filepath.Ext(*out))
	}
	if !keyName.MatchString(*name) {
		return usageError("a key name is 1 to 64 letters, digits, '.', '_' or '-'")
	}
	k, err := dearpost.NewSigningKey()
	if err != nil {
		return err
	}
	seed := k.Seed()
	defer clear(seed)
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("the seed file: %w", err)
	}
	_, err = f.Write(seed)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(*out)
		return fmt.Errorf("the seed file: %w", err)
	}
	fmt.Fprintln(e.stdout, keyLine(*name, k.Public()))
	fmt.Fprintf(e.stderr, "fingerprint %x\nThe seed is in %s, readable by you only. Keep it offline; the line above goes into the keys file.\n", k.Public().Fingerprint(), *out)
	return nil
}

// keyLine is the line of a public key in the keys file.
func keyLine(name string, k dearpost.HybridPublicKey) string {
	return name + " " + dearpost.B64(dearpost.MustMarshal(k))
}

// namedKey is a directory key of the keys file.
type namedKey struct {
	name string
	key  dearpost.HybridPublicKey
}

// readKeys reads a keys file.
func readKeys(path string) ([]namedKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var keys []namedKey
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 || !keyName.MatchString(f[0]) {
			return nil, fmt.Errorf("%s:%d: want <name> <key>", path, i+1)
		}
		k, err := decodePublicKey(f[1])
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %v", path, i+1, err)
		}
		for _, o := range keys {
			if o.name == f[0] || o.key.Equal(k) {
				return nil, fmt.Errorf("%s:%d: %s is listed twice", path, i+1, f[0])
			}
		}
		keys = append(keys, namedKey{f[0], k})
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s: no keys", path)
	}
	return keys, nil
}

// decodePublicKey decodes the base64url of the CBOR of a hybrid public key,
// as written by keyLine and in the witness files of the source.
func decodePublicKey(s string) (dearpost.HybridPublicKey, error) {
	var k dearpost.HybridPublicKey
	raw, err := dearpost.FromB64(s)
	if err != nil {
		return k, errors.New("the key is not base64url")
	}
	if err := dearpost.Unmarshal(raw, &k); err != nil || string(dearpost.MustMarshal(k)) != string(raw) {
		return k, errors.New("the key is not a hybrid public key in deterministic CBOR")
	}
	if len(k.Ed25519) != 32 || len(k.MLDSA65) != 1952 {
		return k, errors.New("the key has parts of the wrong size")
	}
	return k, nil
}

// maxDays is how long a directory can be valid (section 15.1).
const maxDays = int(dearpost.MaxDirectoryValidity / (24 * time.Hour))

func (e env) build(args []string) error {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	out := fs.String("out", "", "file to write the unsigned directory to")
	days := fs.Int("days", 365, "days the directory is valid, at most 400")
	pos, err := e.parse(fs, args, 1)
	if err != nil {
		return err
	}
	if *out == "" {
		return usageError("-out is required")
	}
	if *days < 1 || *days > maxDays {
		return usageError(fmt.Sprintf("-days is 1 to %d", maxDays))
	}
	d, warnings, err := loadSource(pos[0])
	if err != nil {
		return err
	}
	for _, w := range warnings {
		fmt.Fprintln(e.stderr, "warning:", w)
	}
	now := e.now()
	d.Issued = uint64(now.Unix())
	d.ValidUntil = uint64(now.Add(time.Duration(*days) * 24 * time.Hour).Unix())
	data, err := dearpost.BuildDirectory(d)
	if err != nil {
		return err
	}
	if err := writeFile(*out, data); err != nil {
		return err
	}
	fmt.Fprintf(e.stderr, "%s: %d post offices, %d witnesses, issued %s, valid until %s; not signed yet\n",
		*out, len(d.Offices), len(d.Witnesses), when(d.Issued), when(d.ValidUntil))
	return nil
}

func (e env) sign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	keyPath := fs.String("key", "", "the directory key's seed file")
	out := fs.String("out", "", "file to write the signed directory to")
	pos, err := e.parse(fs, args, 1)
	if err != nil {
		return err
	}
	if *keyPath == "" || *out == "" {
		return usageError("-key and -out are required")
	}
	key, err := readSeed(*keyPath, e.stderr)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	d, err := dearpost.ParseDirectory(data)
	if err != nil {
		return err
	}
	if err := d.CheckTime(e.now()); err != nil {
		return fmt.Errorf("%w: build a new one", err)
	}
	signed, err := dearpost.SignDirectory(data, key)
	if errors.Is(err, dearpost.ErrDirectorySignedBy) {
		return errors.New("this key signed the directory already")
	}
	if err != nil {
		return err
	}
	if err := writeFile(*out, signed); err != nil {
		return err
	}
	fmt.Fprintf(e.stderr, "%s: signed with the key %x, %d signatures; %d post offices, valid until %s\n",
		*out, key.Public().Fingerprint(), len(d.Sigs)+1, len(d.Offices), when(d.ValidUntil))
	return nil
}

// readSeed reads a directory key from its seed file. It warns if others
// may read the file.
func readSeed(path string, warn io.Writer) (*dearpost.SigningKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(warn, "warning: %s can be read by others than you\n", path)
	}
	seed, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	if len(seed) != dearpost.SigningSeedSize {
		return nil, fmt.Errorf("%s is not a directory key: it has %d bytes, not %d", path, len(seed), dearpost.SigningSeedSize)
	}
	return dearpost.SigningKeyFromSeed(seed)
}

func (e env) verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	keysPath := fs.String("keys", "", "the keys file with the directory keys")
	pos, err := e.parse(fs, args, 1)
	if err != nil {
		return err
	}
	if *keysPath == "" {
		return usageError("-keys is required")
	}
	keys, err := readKeys(*keysPath)
	if err != nil {
		return err
	}
	d, err := readDirectory(pos[0])
	if err != nil {
		return err
	}
	public := make([]dearpost.HybridPublicKey, len(keys))
	for i, k := range keys {
		public[i] = k.key
	}
	valid := map[int]bool{}
	for _, i := range d.Signers(public) {
		valid[i] = true
	}
	seen := map[string]bool{}
	for _, s := range d.Sigs {
		fp := fmt.Sprintf("%x", s.Key)
		i := -1
		for j, k := range keys {
			if fmt.Sprintf("%x", k.key.Fingerprint()) == fp {
				i = j
			}
		}
		switch {
		case i < 0:
			fmt.Fprintf(e.stdout, "signature of a key not in %s: %s\n", *keysPath, fp)
		case seen[fp]:
			fmt.Fprintf(e.stdout, "%s signed again: counts once\n", keys[i].name)
		case valid[i]:
			fmt.Fprintf(e.stdout, "%s: valid\n", keys[i].name)
		default:
			fmt.Fprintf(e.stdout, "%s: does not verify\n", keys[i].name)
		}
		seen[fp] = true
	}
	var names []string
	for i := range keys {
		if valid[i] {
			names = append(names, keys[i].name)
		}
	}
	sigErr := d.VerifySignatures(public)
	if sigErr == nil {
		fmt.Fprintf(e.stdout, "signed by %d of the %d directory keys (%s): enough\n", len(names), len(keys), strings.Join(names, ", "))
	} else {
		fmt.Fprintf(e.stdout, "signed by %d of the %d directory keys: not enough, %d are needed\n", len(names), len(keys), dearpost.DirectorySigners)
	}
	timeErr := d.CheckTime(e.now())
	fmt.Fprintf(e.stdout, "issued %s, valid until %s: %s\n", when(d.Issued), when(d.ValidUntil), validity(d.Directory, e.now(), timeErr))
	e.freshness(d)
	return errors.Join(sigErr, timeErr)
}

// readDirectory reads a directory as sign writes it, or one with its
// confirmations as dearpost.DirectoryURL answers it.
func readDirectory(path string) (*dearpost.ConfirmedDirectory, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	d, err := dearpost.ParseDirectory(data)
	if err == nil {
		return d.WithConfirmations()
	}
	if c, cerr := dearpost.ParseConfirmedDirectory(data); cerr == nil {
		return c, nil
	}
	return nil, err
}

// freshness prints who confirmed a directory and until when apps offer its
// post offices to new people.
func (e env) freshness(d *dearpost.ConfirmedDirectory) {
	for _, c := range d.Confirmations {
		w, _ := d.Confirmer(c.Key)
		fmt.Fprintf(e.stdout, "confirmed by %s on %s\n", w.Domain, when(c.Time))
	}
	state := "apps offer its list until then, or longer once it is confirmed again"
	if d.Expired(e.now()) {
		state = "apps offer no list from it until it is confirmed"
	}
	fmt.Fprintf(e.stdout, "counts as the newest until %s: %s\n", when(d.FreshUntil(e.now())), state)
}

func (e env) show(args []string) error {
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	pos, err := e.parse(fs, args, 1)
	if err != nil {
		return err
	}
	d, err := readDirectory(pos[0])
	if err != nil {
		return err
	}
	w := e.stdout
	fmt.Fprintf(w, "DearPost post office directory, version %s\n", d.V)
	fmt.Fprintf(w, "issued       %s\n", when(d.Issued))
	fmt.Fprintf(w, "valid until  %s (%s)\n", when(d.ValidUntil), validity(d.Directory, e.now(), d.CheckTime(e.now())))
	fmt.Fprintf(w, "signatures   %d, not checked here: use verify\n", len(d.Sigs))
	for _, s := range d.Sigs {
		fmt.Fprintf(w, "             key %x\n", s.Key)
	}
	fmt.Fprintf(w, "confirmers   %s (%d of %d are needed)\n", strings.Join(d.ConfirmedBy, ", "), kt.Majority(len(d.ConfirmedBy)), len(d.ConfirmedBy))
	e.freshness(d)
	fmt.Fprintf(w, "\nPost offices (%d)\n", len(d.Offices))
	for _, o := range d.Offices {
		fmt.Fprintf(w, "\n  %s\n", strings.Join(o.Domains, ", "))
		fmt.Fprintf(w, "    domain key     %x\n", o.DomainKeyFingerprint)
		fmt.Fprintf(w, "    country        %s\n", o.Country)
		fmt.Fprintf(w, "    operator       %s\n", o.Operator)
		fmt.Fprintf(w, "    privacy        %s\n", o.PrivacyPolicy)
		fmt.Fprintf(w, "    limits         %s\n", o.Limits)
		fmt.Fprintf(w, "    abuse          %s\n", strings.Join(o.AbuseContacts, ", "))
		fmt.Fprintf(w, "    witnesses      %s (a head needs %d of %d)\n", strings.Join(o.Witnesses, ", "), kt.Majority(len(o.Witnesses)), len(o.Witnesses))
	}
	fmt.Fprintf(w, "\nWitnesses (%d)\n", len(d.Witnesses))
	for _, wt := range d.Witnesses {
		fmt.Fprintf(w, "  %s\n    operator       %s\n    key            %x\n", wt.Domain, wt.Operator, wt.Key.Fingerprint())
	}
	return nil
}

func (e env) check(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	isOnline := fs.Bool("online", false, "also fetch each descriptor over HTTPS and each privacy policy and limits page")
	pos, err := e.parse(fs, args, 1)
	if err != nil {
		return err
	}
	d, warnings, err := loadSource(pos[0])
	if err != nil {
		return err
	}
	now := e.now()
	d.Issued, d.ValidUntil = uint64(now.Unix()), uint64(now.Add(dearpost.MaxDirectoryValidity).Unix())
	if _, err := dearpost.BuildDirectory(d); err != nil {
		return err
	}
	for _, w := range warnings {
		fmt.Fprintln(e.stdout, "warning:", w)
	}
	if *isOnline {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		problems, warns := e.net.check(ctx, d)
		for _, w := range warns {
			fmt.Fprintln(e.stdout, "warning:", w)
		}
		for _, p := range problems {
			fmt.Fprintln(e.stdout, "problem:", p)
		}
		if len(problems) > 0 {
			return fmt.Errorf("%d problems online", len(problems))
		}
	}
	fmt.Fprintf(e.stdout, "ok: %d post offices, %d witnesses\n", len(d.Offices), len(d.Witnesses))
	return nil
}

func (e env) domainKey(args []string) error {
	fs := flag.NewFlagSet("domain-key", flag.ContinueOnError)
	file := fs.String("descriptor", "", "read the descriptor from this file rather than fetch it")
	pos, err := e.parse(fs, args, 1)
	if err != nil {
		return err
	}
	domain, err := dearpost.NormalizeDomain(pos[0])
	if err != nil {
		return usageError("not a domain")
	}
	var d dearpost.OfficeDescriptor
	if *file != "" {
		data, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		if err := dearpost.Unmarshal(data, &d); err != nil {
			return err
		}
		if d.Domain != domain {
			return fmt.Errorf("the descriptor is of %s", d.Domain)
		}
		if err := d.Verify(e.now()); err != nil {
			return err
		}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if d, err = e.net.describe(ctx, domain); err != nil {
			return err
		}
	}
	fmt.Fprintf(e.stdout, "domain_key_fingerprint %x\nkey %s\n", d.DomainKey.Fingerprint(), dearpost.B64(dearpost.MustMarshal(d.DomainKey)))
	fmt.Fprintf(e.stderr, "%s: post office API %s, log %s\n", domain, d.API, d.KTLog)
	return nil
}

func when(t uint64) string {
	return time.Unix(int64(t), 0).UTC().Format("2006-01-02 15:04:05 UTC")
}

func validity(d *dearpost.Directory, now time.Time, err error) string {
	switch {
	case errors.Is(err, dearpost.ErrDirectoryFuture):
		return "issued in the future"
	case err != nil:
		return "expired"
	}
	left := time.Unix(int64(d.ValidUntil), 0).Sub(now)
	return fmt.Sprintf("valid, %d days %d hours left", int(left.Hours())/24, int(left.Hours())%24)
}

// writeFile writes a file whole or not at all.
func writeFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".dearpost-directory-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, 0o644)
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// hexFingerprint decodes a fingerprint written in hex.
func hexFingerprint(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 || hex.EncodeToString(b) != s {
		return nil, errors.New("not 64 lowercase hex digits")
	}
	return b, nil
}
