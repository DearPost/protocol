package outgoing

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// An answer whose headers are larger than any honest one is refused, over
// HTTP/1.1 and HTTP/2; one with ordinary headers is not.
func TestAnswerHeadersBounded(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := 8 << 10
			if r.URL.Path == "/large" {
				n = 4 * MaxHeader
			}
			for i := 0; i*1000 < n; i++ {
				w.Header().Set("X-"+strconv.Itoa(i), strings.Repeat("a", 1000))
			}
		}))
		srv.EnableHTTP2 = h2
		srv.StartTLS()
		defer srv.Close()
		c := Client(5 * time.Second)
		c.Transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig
		resp, err := c.Get(srv.URL)
		if err != nil {
			t.Fatalf("HTTP/2 %v: ordinary answer: %v", h2, err)
		}
		resp.Body.Close()
		if (resp.ProtoMajor == 2) != h2 {
			t.Fatalf("spoke %s, HTTP/2 wanted: %v", resp.Proto, h2)
		}
		if resp, err := c.Get(srv.URL + "/large"); err == nil {
			resp.Body.Close()
			t.Fatalf("HTTP/2 %v: took %d header fields", h2, len(resp.Header))
		}
	}
}

// A host that takes the request and says nothing holds it no longer than
// the client allows.
func TestSilentHost(t *testing.T) {
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stop }))
	defer srv.Close()
	defer close(stop)
	start := time.Now()
	if resp, err := Client(50 * time.Millisecond).Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Fatal("an answer from a host that sends none")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("gave up after %v", d)
	}
}

// Every HTTP client of the module comes from this package, so that none is
// left with the limits of the standard library.
func TestOnlyClientsFromHere(t *testing.T) {
	root := filepath.Join("..", "..")
	var files int
	err := filepath.WalkDir(root, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			if path == filepath.Join(root, "internal", "outgoing") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		files++
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, bad := range ownClients(f) {
			t.Errorf("%s: %s: take the client from internal/outgoing", fset.Position(bad.Pos()), bad.Sel.Name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 20 {
		t.Fatalf("looked at %d files only", files)
	}
}

// ownClients returns where a file makes a client or transport of its own or
// uses the standard ones.
func ownClients(f *ast.File) []*ast.SelectorExpr {
	name := ""
	for _, i := range f.Imports {
		if i.Path.Value == `"net/http"` {
			if name = "http"; i.Name != nil {
				name = i.Name.Name
			}
		}
	}
	if name == "" {
		return nil
	}
	var out []*ast.SelectorExpr
	is := func(e ast.Expr, names ...string) {
		s, ok := e.(*ast.SelectorExpr)
		if !ok {
			return
		}
		if x, ok := s.X.(*ast.Ident); !ok || x.Name != name {
			return
		}
		for _, n := range names {
			if s.Sel.Name == n {
				out = append(out, s)
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CompositeLit:
			is(n.Type, "Client", "Transport")
		case *ast.CallExpr:
			if fn, ok := n.Fun.(*ast.Ident); ok && fn.Name == "new" && len(n.Args) == 1 {
				is(n.Args[0], "Client", "Transport")
			}
		case *ast.ValueSpec:
			is(n.Type, "Client", "Transport")
		case *ast.SelectorExpr:
			is(n, "DefaultClient", "DefaultTransport", "Get", "Head", "Post", "PostForm")
		}
		return true
	})
	return out
}
