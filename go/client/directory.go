package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// How often a client asks for the directory (PROTOCOL.md, section 15.3).
const (
	// DirectoryCheckEvery is how long a copy serves after the server
	// answered before the client asks again: at most once a day.
	DirectoryCheckEvery = 24 * time.Hour
	// DirectoryRetry is how long a client waits after a failed fetch
	// before it tries again in the background; before the registration
	// list it waits DirectoryRetryNow, and not at all while it has no
	// list to offer.
	DirectoryRetry    = time.Hour
	DirectoryRetryNow = time.Minute
)

// ErrNoDirectory means the client holds no directory that is still valid,
// so it cannot offer the list of post offices at registration. The app
// says calmly that the list could not be loaded and lets the person enter
// another domain.
var ErrNoDirectory = errors.New("dearpost: the list of post offices could not be loaded")

// ReadDirectoryKeys reads a file of the public directory keys, in the form
// of directory/keys.txt in this repository: a name and the key, base64url
// of its CBOR, on each line; lines that start with "#" are comments. It
// refuses a file with fewer keys than must sign a directory, with which no
// directory would ever count.
func ReadDirectoryKeys(path string) ([]dearpost.HybridPublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var keys []dearpost.HybridPublicKey
	for i, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		var k dearpost.HybridPublicKey
		raw, err := dearpost.FromB64(f[len(f)-1])
		if err == nil {
			err = dearpost.Unmarshal(raw, &k)
		}
		if err != nil {
			return nil, fmt.Errorf("%s:%d: not a directory key: %w", path, i+1, err)
		}
		if !slices.ContainsFunc(keys, k.Equal) {
			keys = append(keys, k)
		}
	}
	if len(keys) < dearpost.DirectorySigners {
		return nil, fmt.Errorf("%s: %d directory keys, want at least %d", path, len(keys), dearpost.DirectorySigners)
	}
	return keys, nil
}

// DirectoryKeeper fetches the post office directory, verifies it and keeps
// the newest copy it verified (section 15.3). It is the reference for apps:
// it asks at most once a day, with a conditional GET, never goes back to an
// older copy, offers the registration list only from a copy that has not
// expired, and keeps applying the key transparency requirements of its
// newest copy after that expired. It implements kt.Directory, so a Client
// that has it as Directory follows every copy it accepts at once.
//
// It is safe for concurrent use.
type DirectoryKeeper struct {
	// Keys are the directory keys the app ships.
	Keys []dearpost.HybridPublicKey
	// URL is where the directory is fetched; empty means
	// dearpost.DirectoryURL.
	URL string
	// HTTP fetches the directory; nil means DefaultHTTP().
	HTTP *http.Client
	// Now returns the current time; nil means time.Now.
	Now func() time.Time
	// Every is how long a copy that the server answered with serves before
	// the keeper asks again; zero means DirectoryCheckEvery, as apps do. A push
	// gateway asks more often (section 11.5).
	Every time.Duration

	mu     sync.Mutex
	st     DirectoryState
	cur    *dearpost.ConfirmedDirectory
	view   kt.Directory
	failed time.Time // the last fetch that failed, in memory
}

// DirectoryState is what a DirectoryKeeper keeps across restarts.
type DirectoryState struct {
	// Copy is the newest directory the keeper verified, with its
	// confirmations, as received.
	Copy         []byte `cbor:"copy,omitempty"`
	ETag         string `cbor:"etag,omitempty"`
	LastModified string `cbor:"last_modified,omitempty"`
	// Checked is the Unix time the server last answered with this copy,
	// an older one or "not modified".
	Checked uint64 `cbor:"checked,omitempty"`
}

func (k *DirectoryKeeper) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

// Load starts the keeper from the state it kept and the copy shipped in
// the app, both as dearpost.DirectoryURL answers and either of which may be
// empty. It keeps the newer of the two whose signatures verify, expired or
// not: an expired copy still sets what key transparency requires, and a
// fetch replaces it. A stored copy that does not verify, as one signed by
// the keys of an earlier version of the app, is as good as none: the next
// Refresh asks at once. It returns an error only if neither verifies, and
// the keeper then holds none.
func (k *DirectoryKeeper) Load(st DirectoryState, shipped []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	var errs []error
	verify := func(data []byte) *dearpost.ConfirmedDirectory {
		if len(data) == 0 {
			return nil
		}
		d, err := dearpost.ParseConfirmedDirectory(data)
		if err == nil {
			err = d.VerifySignatures(k.Keys)
		}
		if err != nil {
			errs = append(errs, err)
			return nil
		}
		return d
	}
	kept, inApp := verify(st.Copy), verify(shipped)
	if kept == nil {
		st = DirectoryState{}
	}
	switch newer := dearpost.NewerDirectory(kept, inApp, k.now()); {
	case newer != nil && newer == kept:
		k.set(kept, st)
	case newer != nil:
		// The app brought a newer copy: what the server said of the
		// one kept says nothing about it.
		k.set(inApp, DirectoryState{Copy: shipped, Checked: st.Checked})
	default:
		k.cur, k.view, k.st = nil, nil, DirectoryState{}
		if len(errs) == 0 {
			return nil
		}
		return errors.Join(errs...)
	}
	return nil
}

func (k *DirectoryKeeper) set(d *dearpost.ConfirmedDirectory, st DirectoryState) {
	st.Copy = d.Answer()
	k.cur, k.view, k.st = d, kt.DirectoryOf(d.Directory), st
}

// State returns what the keeper keeps, to store after a Refresh.
func (k *DirectoryKeeper) State() DirectoryState {
	k.mu.Lock()
	defer k.mu.Unlock()
	st := k.st
	st.Copy = slices.Clone(st.Copy)
	return st
}

// Current returns the newest directory the keeper verified, expired or
// not, or nil.
func (k *DirectoryKeeper) Current() *dearpost.ConfirmedDirectory {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.cur
}

// Office returns what the newest verified directory requires of a domain,
// whether or not it expired (kt.Directory).
func (k *DirectoryKeeper) Office(domain string) (kt.DirectoryOffice, bool) {
	k.mu.Lock()
	view := k.view
	k.mu.Unlock()
	if view == nil {
		return kt.DirectoryOffice{}, false
	}
	return view.Office(domain)
}

// Registration returns the post offices to offer at registration, from a
// copy that has not expired, or ErrNoDirectory. Offering a post office that
// a newer directory dropped to someone new is the one harm expiry prevents.
func (k *DirectoryKeeper) Registration() (*dearpost.ConfirmedDirectory, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.cur == nil || k.cur.Expired(k.now()) {
		return nil, ErrNoDirectory
	}
	return k.cur, nil
}

// Refresh fetches the directory in the background if the copy was last
// checked a day (Every) ago or more, and no fetch failed in the last hour.
// It returns nil when no fetch is due.
func (k *DirectoryKeeper) Refresh(ctx context.Context) error {
	return k.refresh(ctx, DirectoryRetry, false)
}

// RefreshForRegistration fetches the directory before the registration
// list is shown, if the copy was last checked a day ago or more, and no
// fetch failed in the last minute. If it fails, the list comes from the
// copy held while that has not expired. Once it has, every call fetches:
// somebody is waiting for the list.
func (k *DirectoryKeeper) RefreshForRegistration(ctx context.Context) error {
	_, err := k.Registration()
	return k.refresh(ctx, DirectoryRetryNow, err != nil)
}

func (k *DirectoryKeeper) refresh(ctx context.Context, retry time.Duration, always bool) error {
	now := k.now()
	k.mu.Lock()
	st, cur, failed := k.st, k.cur, k.failed
	k.mu.Unlock()
	every := k.Every
	if every <= 0 {
		every = DirectoryCheckEvery
	}
	// A clock that went back makes a check due rather than none.
	checked := time.Unix(int64(st.Checked), 0)
	if !always && st.Checked != 0 && !now.Before(checked) && now.Sub(checked) < every {
		return nil
	}
	if !always && !failed.IsZero() && !now.Before(failed) && now.Sub(failed) < retry {
		return nil
	}
	err := k.fetch(ctx, st, cur, now)
	k.mu.Lock()
	defer k.mu.Unlock()
	if err != nil {
		k.failed = now
	} else {
		k.failed = time.Time{}
	}
	return err
}

// fetch asks for the directory once and keeps a copy that is newer.
func (k *DirectoryKeeper) fetch(ctx context.Context, st DirectoryState, cur *dearpost.ConfirmedDirectory, now time.Time) error {
	u := k.URL
	if u == "" {
		u = dearpost.DirectoryURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/cbor")
	if cur != nil {
		if st.ETag != "" {
			req.Header.Set("If-None-Match", st.ETag)
		}
		if st.LastModified != "" {
			req.Header.Set("If-Modified-Since", st.LastModified)
		}
	}
	hc := k.HTTP
	if hc == nil {
		hc = DefaultHTTP()
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
		if cur == nil {
			return errors.New("dearpost: directory not modified, but none is held")
		}
		return k.checked(cur, now)
	case http.StatusOK:
	default:
		return fmt.Errorf("dearpost: directory: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, dearpost.MaxConfirmedDirectorySize+1))
	if err != nil {
		return err
	}
	d, err := dearpost.AcceptDirectory(data, k.Keys, now, cur)
	if errors.Is(err, dearpost.ErrDirectoryNotNewer) {
		// The server has nothing newer, here or behind a mirror that lags:
		// the copy held stays.
		return k.checked(cur, now)
	}
	if err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if dearpost.NewerDirectory(k.cur, d, now) != d {
		return nil // another fetch kept a copy as new meanwhile
	}
	k.set(d, DirectoryState{ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified"), Checked: uint64(now.Unix())})
	return nil
}

// checked records that the server answered without a newer copy than cur.
func (k *DirectoryKeeper) checked(cur *dearpost.ConfirmedDirectory, now time.Time) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.cur == cur {
		k.st.Checked = uint64(now.Unix())
	}
	return nil
}
