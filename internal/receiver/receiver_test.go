package receiver

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"gitlab.sw-servers.net/swenske/certrelay/internal/bundle"
	"gitlab.sw-servers.net/swenske/certrelay/internal/duration"
	"gitlab.sw-servers.net/swenske/certrelay/internal/testpki"
)

var names = []string{"*.example.net", "example.net"}

func setup(t *testing.T, reload []string) (*Receiver, string, *testpki.PKI) {
	t.Helper()
	dir := t.TempDir()
	pki := testpki.New(t)
	cfg := &Config{
		MinValidity: duration.Duration(7 * 24 * time.Hour),
		Certificates: map[string]*CertConfig{
			"example.net": {
				RequireNames: []string{"*.example.net"},
				Files: []File{
					{Path: filepath.Join(dir, "fullchain.pem"), Content: ContentFullChain, Mode: "0644"},
					{Path: filepath.Join(dir, "key.pem"), Content: ContentKey, Mode: "0600"},
					{Path: filepath.Join(dir, "combined.pem"), Content: ContentFullChainKey, Mode: "0640"},
					{Path: filepath.Join(dir, "cert.pfx"), Content: ContentPFX, Mode: "0640"},
				},
				Reload: reload,
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return &Receiver{Config: cfg, Version: "test", Roots: pki.Roots}, dir, pki
}

func send(t *testing.T, r *Receiver, req bundle.Request) (*bundle.Response, int) {
	t.Helper()
	req.Version = bundle.ProtocolVersion
	in, _ := json.Marshal(req)
	var out bytes.Buffer
	code := r.Serve(context.Background(), bytes.NewReader(in), &out)
	var resp bundle.Response
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("response is not JSON: %v\n%s", err, out.String())
	}
	return &resp, code
}

func install(fc, key []byte) bundle.Request {
	return bundle.Request{Action: bundle.ActionInstall, Certificate: "example.net", FullChain: string(fc), Key: string(key)}
}

func TestInstallThenUnchanged(t *testing.T) {
	r, dir, pki := setup(t, []string{"/bin/true"})
	fc, key := pki.Issue(t, names, 90*24*time.Hour)

	resp, code := send(t, r, install(fc, key))
	if code != 0 || !resp.OK || !resp.Changed {
		t.Fatalf("first install: code %d %+v", code, resp)
	}
	if resp.Reload == nil || resp.Reload.ExitCode != 0 {
		t.Fatalf("reload not run: %+v", resp.Reload)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if !bytes.Equal(got, fc) {
		t.Errorf("fullchain differs")
	}
	st, _ := os.Stat(filepath.Join(dir, "key.pem"))
	if st.Mode().Perm() != 0o600 {
		t.Errorf("key mode %o", st.Mode().Perm())
	}
	combined, _ := os.ReadFile(filepath.Join(dir, "combined.pem"))
	if !bytes.HasPrefix(combined, fc) || !strings.Contains(string(combined), "PRIVATE KEY") {
		t.Errorf("combined file is not chain then key")
	}
	pfx, _ := os.ReadFile(filepath.Join(dir, "cert.pfx"))
	if _, leaf, cas, err := pkcs12.DecodeChain(pfx, ""); err != nil || leaf.DNSNames[0] != "*.example.net" || len(cas) != 1 {
		t.Errorf("pfx: %v", err)
	}

	resp, code = send(t, r, install(fc, key))
	if code != 0 || !resp.OK || resp.Changed || resp.Reload != nil {
		t.Fatalf("second install should change nothing and not reload: %+v", resp)
	}

	resp, _ = send(t, r, bundle.Request{Action: bundle.ActionStatus})
	if !resp.OK || len(resp.Status) != 1 || resp.Status[0].Files[0].Serial == "" || resp.Status[0].Files[3].Serial == "" {
		t.Fatalf("status: %+v", resp)
	}
}

func TestRenewKeepsBackupAndRollsBackOnReloadFailure(t *testing.T) {
	r, dir, pki := setup(t, []string{"/bin/true"})
	fc1, key1 := pki.Issue(t, names, 90*24*time.Hour)
	if resp, _ := send(t, r, install(fc1, key1)); !resp.OK {
		t.Fatal(resp.Error)
	}

	r.Config.Certificates["example.net"].Reload = []string{"/bin/false"}
	fc2, key2 := pki.Issue(t, names, 90*24*time.Hour)
	resp, code := send(t, r, install(fc2, key2))
	if code == 0 || resp.OK || !resp.RolledBack {
		t.Fatalf("a failing reload must roll back: %+v", resp)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if !bytes.Equal(got, fc1) {
		t.Fatal("old certificate not restored")
	}
	gotKey, _ := os.ReadFile(filepath.Join(dir, "key.pem"))
	if !bytes.Contains(gotKey, []byte("PRIVATE KEY")) {
		t.Fatal("key not restored")
	}

	r.Config.Certificates["example.net"].Reload = []string{"/bin/true"}
	resp, _ = send(t, r, install(fc2, key2))
	if !resp.OK || !resp.Changed || resp.Files[0].Backup == "" {
		t.Fatalf("renewal: %+v", resp)
	}
	backups, _ := filepath.Glob(filepath.Join(dir, "fullchain.pem.certrelay-*"))
	if len(backups) != 1 {
		t.Fatalf("want one backup, got %v", backups)
	}
}

func TestRefusals(t *testing.T) {
	r, _, pki := setup(t, nil)
	good, goodKey := pki.Issue(t, names, 90*24*time.Hour)
	other, otherKey := pki.Issue(t, []string{"www.example.org"}, 90*24*time.Hour)
	short, shortKey := pki.Issue(t, names, 2*24*time.Hour)
	_, strayKey := pki.Issue(t, names, 90*24*time.Hour)

	cases := map[string]struct {
		req  bundle.Request
		want string
	}{
		"wrong names":     {install(other, otherKey), "lacks the names"},
		"expires soon":    {install(short, shortKey), "sooner than"},
		"key mismatch":    {install(good, strayKey), "does not belong"},
		"unknown cert":    {bundle.Request{Action: bundle.ActionInstall, Certificate: "nope", FullChain: string(good), Key: string(goodKey)}, "not configured"},
		"unknown action":  {bundle.Request{Action: "rm -rf"}, "unknown action"},
		"untrusted chain": {install(good, goodKey), "not trusted"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			rr := *r
			if name == "untrusted chain" {
				rr.Roots = testpki.New(t).Roots // another root
			}
			resp, code := send(t, &rr, c.req)
			if code == 0 || resp.OK || !strings.Contains(resp.Error, c.want) {
				t.Fatalf("want error %q, got code %d %+v", c.want, code, resp)
			}
		})
	}
}

func TestProtocolVersion(t *testing.T) {
	r, _, _ := setup(t, nil)
	var out bytes.Buffer
	code := r.Serve(context.Background(), strings.NewReader(`{"version":99,"action":"status"}`), &out)
	if code == 0 || !strings.Contains(out.String(), "protocol version") {
		t.Fatalf("got %d %s", code, out.String())
	}
}

func TestValidate(t *testing.T) {
	base := func() *Config {
		return &Config{Certificates: map[string]*CertConfig{"c": {
			RequireNames: []string{"a.example"},
			Files:        []File{{Path: "/tmp/x.pem", Content: ContentFullChain}},
		}}}
	}
	if err := base().Validate(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*Config){
		"relative path":   func(c *Config) { c.Certificates["c"].Files[0].Path = "x.pem" },
		"unclean path":    func(c *Config) { c.Certificates["c"].Files[0].Path = "/tmp/../etc/x" },
		"unknown content": func(c *Config) { c.Certificates["c"].Files[0].Content = "der" },
		"readable key": func(c *Config) {
			c.Certificates["c"].Files[0].Content = ContentKey
			c.Certificates["c"].Files[0].Mode = "0644"
		},
		"no names":        func(c *Config) { c.Certificates["c"].RequireNames = nil },
		"relative reload": func(c *Config) { c.Certificates["c"].Reload = []string{"systemctl", "reload", "x"} },
		"pfx opts on pem": func(c *Config) { c.Certificates["c"].Files[0].PFXEncoding = "legacy" },
	}
	for name, mutate := range bad {
		c := base()
		mutate(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadConfigRefusesWritableFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "receiver.yaml")
	body := "certificates:\n  c:\n    require_names: [a.example]\n    files:\n      - {path: /tmp/a.pem, content: fullchain}\n"
	if err := os.WriteFile(p, []byte(body), 0o666); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(p, 0o666)
	if _, err := LoadConfig(p); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("want refusal, got %v", err)
	}
	_ = os.Chmod(p, 0o644)
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinValidity.D() != 7*24*time.Hour {
		t.Errorf("default min_validity %s", cfg.MinValidity)
	}
	if err := os.WriteFile(p, []byte(body+"surprise: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(p); err == nil {
		t.Fatal("unknown keys must be refused")
	}
}

func TestSymlinkRefused(t *testing.T) {
	r, dir, pki := setup(t, nil)
	target := filepath.Join(dir, "elsewhere")
	_ = os.WriteFile(target, []byte("x"), 0o600)
	_ = os.Symlink(target, filepath.Join(dir, "fullchain.pem"))
	fc, key := pki.Issue(t, names, 90*24*time.Hour)
	resp, _ := send(t, r, install(fc, key))
	if resp.OK || !strings.Contains(resp.Error, "symlink") {
		t.Fatalf("symlink must be refused: %+v", resp)
	}
	if b, _ := os.ReadFile(target); string(b) != "x" {
		t.Fatal("symlink target was written")
	}
}

func TestKeyBackupIsPrivateEvenIfTheOldFileWasNot(t *testing.T) {
	dir := t.TempDir()
	pki := testpki.New(t)
	path := filepath.Join(dir, "combined.pem")
	old, oldKey := pki.Issue(t, names, 90*24*time.Hour)
	if err := os.WriteFile(path, append(old, oldKey...), 0o644); err != nil { // the way it was found
		t.Fatal(err)
	}
	_ = os.Chmod(path, 0o644)
	r := &Receiver{Version: "test", Roots: pki.Roots, Config: &Config{Certificates: map[string]*CertConfig{"example.net": {
		RequireNames: []string{"*.example.net"},
		Files:        []File{{Path: path, Content: ContentFullChainKey, Mode: "0600"}},
	}}}}
	fc, key := pki.Issue(t, names, 90*24*time.Hour)
	resp, _ := send(t, r, install(fc, key))
	if !resp.OK || resp.Files[0].Backup == "" {
		t.Fatalf("%+v", resp)
	}
	for _, p := range []string{path, resp.Files[0].Backup} {
		st, _ := os.Stat(p)
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %o, want 0600", p, st.Mode().Perm())
		}
	}
}
