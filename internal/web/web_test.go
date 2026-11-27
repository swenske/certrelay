package web

import (
	"context"
	"crypto/x509"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"gitlab.sw-servers.net/swenske/certrelay/internal/acme"
	"gitlab.sw-servers.net/swenske/certrelay/internal/bundle"
	"gitlab.sw-servers.net/swenske/certrelay/internal/config"
	"gitlab.sw-servers.net/swenske/certrelay/internal/engine"
	"gitlab.sw-servers.net/swenske/certrelay/internal/store"
	"gitlab.sw-servers.net/swenske/certrelay/internal/testpki"
)

const cfgText = `listen: "127.0.0.1:8080"
state_dir: STATE
dns_providers:
  gandi: {type: gandi, token_file: /dev/null}
certificates:
  - name: example.net
    domains: ["*.example.net", "example.net"]
    dns_provider: gandi
    targets: [web]
targets:
  - name: web
    host: web.example.net
    host_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDqlHCdR3iNpn8L6MPitRdck85GOpKAiIgOFUNNFlFLO"
    verify: [{address: "web.example.net:443"}]
ssh: {private_key_file: /nonexistent/key}
`

func newServer(t *testing.T, extra string) (*httptest.Server, *engine.Engine) {
	t.Helper()
	dir := t.TempDir()
	text := strings.Replace(cfgText, "STATE", dir, 1) + extra
	path := filepath.Join(t.TempDir(), "config.yaml")
	_ = os.WriteFile(path, []byte(text), 0o600)
	cfg, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	st, _ := store.Open(dir)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	e := engine.New(path, cfg, st, log, "test")
	pki := testpki.New(t)
	e.Obtain = func(_ context.Context, crt *config.Certificate, _ *x509.Certificate) (*acme.Result, error) {
		fc, key := pki.Issue(t, crt.Domains, 90*24*time.Hour)
		return &acme.Result{FullChain: fc, Key: key}, nil
	}
	e.Window = func(context.Context, *x509.Certificate) (*acme.Window, error) { return nil, acme.ErrNoARI }
	e.Send = func(_ context.Context, _ *config.Target, req *bundle.Request) (*bundle.Response, error) {
		p, _ := bundle.Parse([]byte(req.FullChain), []byte(req.Key))
		return &bundle.Response{OK: true, Changed: true, Serial: bundle.Serial(p.Leaf), Receiver: "test"}, nil
	}
	e.Served = func(_ context.Context, _ config.Endpoint, want string, _ time.Duration) (string, error) {
		return want, nil
	}
	s, err := New(e, log)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return ts, e
}

func client(t *testing.T) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func get(t *testing.T, c *http.Client, u string) (*http.Response, string) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

var csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func TestPagesRenderInLocalMode(t *testing.T) {
	ts, e := newServer(t, "")
	if err := e.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	c := client(t)
	for _, p := range []string{"/", "/certificates/example.net", "/targets/web", "/events", "/config", "/setup", "/import", "/metrics", "/healthz"} {
		resp, body := get(t, c, ts.URL+p)
		if resp.StatusCode != 200 {
			t.Errorf("%s: HTTP %d\n%s", p, resp.StatusCode, body)
		}
		if p != "/metrics" && p != "/healthz" && !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
			t.Errorf("%s: no CSP", p)
		}
	}
	_, body := get(t, c, ts.URL+"/")
	if !strings.Contains(body, "up to date") || !strings.Contains(body, "local mode") {
		t.Errorf("dashboard does not show the deployed state:\n%s", body)
	}
	if resp, _ := get(t, c, ts.URL+"/certificates/nope"); resp.StatusCode != 404 {
		t.Errorf("unknown certificate: %d", resp.StatusCode)
	}
}

func TestPostNeedsCSRFAndSameOrigin(t *testing.T) {
	ts, _ := newServer(t, "")
	c := client(t)
	_, body := get(t, c, ts.URL+"/")
	m := csrfRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no CSRF token in the page")
	}
	post := func(form url.Values, origin string) int {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/cycle", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := post(url.Values{}, ""); code != http.StatusForbidden {
		t.Errorf("no token: %d", code)
	}
	if code := post(url.Values{"csrf": {"forged"}}, ""); code != http.StatusForbidden {
		t.Errorf("wrong token: %d", code)
	}
	if code := post(url.Values{"csrf": {m[1]}}, "https://evil.example"); code != http.StatusForbidden {
		t.Errorf("foreign origin: %d", code)
	}
	if code := post(url.Values{"csrf": {m[1]}}, ts.URL); code != http.StatusSeeOther {
		t.Errorf("good request: %d", code)
	}
}

func TestOIDCModeRequiresSignIn(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret")
	_ = os.WriteFile(secret, []byte("s"), 0o600)
	ts, _ := newServer(t, "public_url: https://certrelay.example.net\nauth:\n  oidc:\n    issuer: https://sso.example.net\n    client_id: certrelay\n    client_secret_file: "+secret+"\n    allowed_users: [alice]\n")
	c := client(t)
	resp, _ := get(t, c, ts.URL+"/config")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), "/login?next=") {
		t.Fatalf("want a redirect to /login, got %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, body := get(t, c, ts.URL+"/login")
	if resp.StatusCode != 200 || !strings.Contains(body, "sso.example.net") {
		t.Fatalf("login page: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/cycle", strings.NewReader("csrf=x"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r2, _ := c.Do(req)
	if r2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST without a session: %d", r2.StatusCode)
	}
	// a forged session cookie is ignored
	u, _ := url.Parse(ts.URL)
	c.Jar.SetCookies(u, []*http.Cookie{{Name: sessionCookie, Value: "eyJ1IjoiYWxpY2UifQ.AAAA"}})
	if resp, _ := get(t, c, ts.URL+"/"); resp.StatusCode != http.StatusFound {
		t.Fatalf("forged cookie accepted: %d", resp.StatusCode)
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"":                     "/",
		"/certificates/x":      "/certificates/x",
		"//evil.example/":      "/",
		"https://evil.example": "/",
		"/\\evil.example":      "/",
		"/config?x=1":          "/config?x=1",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAllowed(t *testing.T) {
	o := &config.OIDC{AllowedUsers: []string{"Alice"}, AllowedGroups: []string{"admins"}}
	if !allowed(o, "alice", "", nil) {
		t.Error("user match is case-insensitive")
	}
	if !allowed(o, "bob", "", []any{"users", "admins"}) {
		t.Error("group match")
	}
	if allowed(o, "bob", "bob@example.net", []any{"users"}) {
		t.Error("bob must be refused")
	}
}

func TestNetworkListenerNeedsOIDC(t *testing.T) {
	if _, err := config.Parse([]byte(strings.Replace(cfgText, `listen: "127.0.0.1:8080"`, `listen: ":8443"`, 1))); err == nil {
		t.Fatal("a network listener without OIDC must be refused")
	}
}
