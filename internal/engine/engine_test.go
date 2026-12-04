package engine

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gitlab.sw-servers.net/swenske/certrelay/internal/acme"
	"gitlab.sw-servers.net/swenske/certrelay/internal/bundle"
	"gitlab.sw-servers.net/swenske/certrelay/internal/config"
	"gitlab.sw-servers.net/swenske/certrelay/internal/receiver"
	"gitlab.sw-servers.net/swenske/certrelay/internal/store"
	"gitlab.sw-servers.net/swenske/certrelay/internal/testpki"
)

const testConfig = `listen: "127.0.0.1:8080"
state_dir: STATE
dns_providers:
  gandi:
    type: gandi
    token_file: /dev/null
certificates:
  - name: example.net
    domains: ["*.example.net", "example.net"]
    dns_provider: gandi
    targets: [web, mail]
targets:
  - name: web
    host: web.example.net
    host_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDqlHCdR3iNpn8L6MPitRdck85GOpKAiIgOFUNNFlFLO"
    verify:
      - address: web.example.net:443
  - name: mail
    host: mail.example.net
    # the mail target keeps this comment
    host_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDqlHCdR3iNpn8L6MPitRdck85GOpKAiIgOFUNNFlFLO"
ssh:
  private_key_file: /nonexistent/certrelay-test-key
`

type harness struct {
	e         *Engine
	pki       *testpki.PKI
	receivers map[string]*receiver.Receiver
	dirs      map[string]string
	served    map[string]string // endpoint -> serial it serves
	obtained  int
	failNext  error
	now       time.Time
	mu        sync.Mutex
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	stateDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	text := strings.Replace(testConfig, "STATE", stateDir, 1)
	if err := os.WriteFile(cfgPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{
		pki:       testpki.New(t),
		receivers: map[string]*receiver.Receiver{},
		dirs:      map[string]string{},
		served:    map[string]string{},
		now:       time.Now().UTC(),
	}
	h.e = New(cfgPath, cfg, st, nil, "test")
	h.e.Now = func() time.Time { h.mu.Lock(); defer h.mu.Unlock(); return h.now }
	for _, tn := range []string{"web", "mail"} {
		dir := t.TempDir()
		h.dirs[tn] = dir
		h.receivers[tn] = &receiver.Receiver{Version: "test", Roots: h.pki.Roots, Config: &receiver.Config{
			MinValidity: 0,
			Certificates: map[string]*receiver.CertConfig{"example.net": {
				RequireNames: []string{"*.example.net"},
				Files: []receiver.File{
					{Path: filepath.Join(dir, "fullchain.pem"), Content: receiver.ContentFullChain, Mode: "0644"},
					{Path: filepath.Join(dir, "key.pem"), Content: receiver.ContentKey, Mode: "0600"},
				},
				Reload: []string{"/bin/true"},
			}},
		}}
	}
	h.e.Obtain = func(_ context.Context, crt *config.Certificate, _ *x509.Certificate) (*acme.Result, error) {
		if h.failNext != nil {
			err := h.failNext
			h.failNext = nil
			return nil, err
		}
		h.obtained++
		fc, key := h.pki.Issue(t, crt.Domains, 90*24*time.Hour)
		return &acme.Result{FullChain: fc, Key: key}, nil
	}
	h.e.Window = func(context.Context, *x509.Certificate) (*acme.Window, error) { return nil, acme.ErrNoARI }
	h.e.Send = func(ctx context.Context, tg *config.Target, req *bundle.Request) (*bundle.Response, error) {
		req.Version = bundle.ProtocolVersion
		in, _ := json.Marshal(req)
		var out bytes.Buffer
		h.receivers[tg.Name].Serve(ctx, bytes.NewReader(in), &out)
		var resp bundle.Response
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			return nil, err
		}
		// a successful install makes the target's endpoints serve it
		if resp.OK && req.Action == bundle.ActionInstall {
			for _, ep := range tg.Verify {
				h.served[ep.Address] = resp.Serial
			}
		}
		return &resp, nil
	}
	h.e.Served = func(_ context.Context, ep config.Endpoint, want string, _ time.Duration) (string, error) {
		got := h.served[ep.Address]
		if got != want {
			return got, errors.New("serves another certificate")
		}
		return got, nil
	}
	return h
}

func (h *harness) advance(d time.Duration) {
	h.mu.Lock()
	h.now = h.now.Add(d)
	h.mu.Unlock()
}

func TestCycleObtainsDeploysAndThenRests(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if err := h.e.Cycle(ctx); err != nil {
		t.Fatal(err)
	}
	if h.obtained != 1 {
		t.Fatalf("obtained %d certificates, want 1", h.obtained)
	}
	cur, _ := h.e.Store.Cert("example.net")
	st := h.e.Store.State()
	for _, tn := range []string{"web", "mail"} {
		if ts := st.Targets[tn]["example.net"]; ts == nil || ts.Serial != cur.Meta.Serial {
			t.Fatalf("%s not deployed: %+v", tn, ts)
		}
	}
	if !st.LastCycleOK {
		t.Fatalf("cycle not OK: %s", st.CycleError)
	}
	// nothing due: a second cycle neither renews nor pushes
	before := len(h.e.Store.Events(100, nil))
	if err := h.e.Cycle(ctx); err != nil {
		t.Fatal(err)
	}
	if h.obtained != 1 || len(h.e.Store.Events(100, nil)) != before {
		t.Fatalf("second cycle did something: obtained %d, events %d -> %d", h.obtained, before, len(h.e.Store.Events(100, nil)))
	}
	// the plan follows the lifetime rule: 30 days before a 90-day expiry
	p := h.e.PlanRenewal(h.e.Config().Certificate("example.net"), cur, st.Certificates["example.net"])
	if p.Due || cur.Meta.NotAfter.Sub(p.At).Round(time.Hour) != 30*24*time.Hour {
		t.Fatalf("plan %+v", p)
	}
	// 61 days later it is due, and the new one reaches both targets
	h.advance(61 * 24 * time.Hour)
	if err := h.e.Cycle(ctx); err != nil {
		t.Fatal(err)
	}
	next, _ := h.e.Store.Cert("example.net")
	if h.obtained != 2 || next.Meta.Serial == cur.Meta.Serial {
		t.Fatalf("not renewed")
	}
	if ts := h.e.Store.State().Targets["mail"]["example.net"]; ts.Serial != next.Meta.Serial {
		t.Fatal("renewal not deployed")
	}
	if len(h.e.Store.Archived("example.net")) != 1 {
		t.Fatal("previous certificate not archived")
	}
}

func TestDriftIsRepaired(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	_ = h.e.Cycle(ctx)
	h.served["web.example.net:443"] = "DEADBEEF" // a service restarted with an old file
	_ = h.e.Cycle(ctx)
	cur, _ := h.e.Store.Cert("example.net")
	if h.served["web.example.net:443"] != cur.Meta.Serial {
		t.Fatal("drift not repaired")
	}
	found := false
	for _, ev := range h.e.Store.Events(50, nil) {
		if ev.Kind == "verify" && strings.Contains(ev.Message, "drift") {
			found = true
		}
	}
	if !found {
		t.Fatal("drift not recorded")
	}
}

func TestFailureBacksOff(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.failNext = errors.New("rateLimited")
	_ = h.e.Cycle(ctx)
	if h.obtained != 0 {
		t.Fatal("should have failed")
	}
	st := h.e.Store.State()
	if st.LastCycleOK || st.Certificates["example.net"].Failures != 1 {
		t.Fatalf("failure not recorded: %+v", st.Certificates["example.net"])
	}
	_ = h.e.Cycle(ctx) // within the hour: no new attempt
	if h.obtained != 0 {
		t.Fatal("retried during the back-off")
	}
	h.advance(61 * time.Minute)
	_ = h.e.Cycle(ctx)
	if h.obtained != 1 || h.e.Store.State().Certificates["example.net"].Failures != 0 {
		t.Fatal("did not recover after the back-off")
	}
}

func TestARIWindowDrivesTheRenewal(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	_ = h.e.Cycle(ctx)
	start := h.now.Add(10 * 24 * time.Hour)
	h.e.Window = func(context.Context, *x509.Certificate) (*acme.Window, error) {
		return &acme.Window{Start: start, End: start.Add(24 * time.Hour)}, nil
	}
	h.advance(7 * time.Hour) // the ARI answer is cached 6 h
	_ = h.e.Cycle(ctx)
	cur, _ := h.e.Store.Cert("example.net")
	p := h.e.PlanRenewal(h.e.Config().Certificate("example.net"), cur, h.e.Store.State().Certificates["example.net"])
	if p.At.Before(start) || !p.At.Before(start.Add(24*time.Hour)) || !strings.Contains(p.Reason, "renewal window") {
		t.Fatalf("plan %+v, window %s", p, start)
	}
}

func TestDomainsChangeTriggersRenewal(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	_ = h.e.Cycle(ctx)
	cfg := *h.e.Config()
	crt := *cfg.Certificates[0]
	crt.Domains = append(crt.Domains, "extra.example.org")
	cfg.Certificates = []*config.Certificate{&crt}
	h.e.apply(&cfg)
	cur, _ := h.e.Store.Cert("example.net")
	if p := h.e.PlanRenewal(&crt, cur, nil); !p.Due || !strings.Contains(p.Reason, "domains") {
		t.Fatalf("plan %+v", p)
	}
}

func TestPinHostKeyKeepsComments(t *testing.T) {
	h := newHarness(t)
	line := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPxZPHv6JUkZtMhZei6umoC17ejZDz13KAhd1JvWBqV5"
	if err := h.e.PinHostKey("mail", line, "test"); err != nil {
		t.Fatal(err)
	}
	data, _ := h.e.ConfigText()
	if !strings.Contains(string(data), "# the mail target keeps this comment") {
		t.Fatalf("comment lost:\n%s", data)
	}
	if h.e.Config().Target("mail").HostKey != line {
		t.Fatal("host key not applied")
	}
	if h.e.Config().Target("web").HostKey == line {
		t.Fatal("pinned the wrong target")
	}
	backups, _ := filepath.Glob(h.e.ConfigPath() + ".bak-*")
	if len(backups) != 1 {
		t.Fatalf("backups %v", backups)
	}
	// the whole file is written again: a long value with spaces stays on one
	// line, not folded at 80 columns
	long := line + " root@mail.example.net"
	if err := h.e.PinHostKey("web", long, "test"); err != nil {
		t.Fatal(err)
	}
	if data, _ = h.e.ConfigText(); !strings.Contains(string(data), `host_key: "`+long+`"`) {
		t.Fatalf("host key folded:\n%s", data)
	}
}

func TestSaveConfigRefusesInvalid(t *testing.T) {
	h := newHarness(t)
	before, _ := h.e.ConfigText()
	if err := h.e.SaveConfig([]byte("listen: \"0.0.0.0:443\"\n"), "test"); err == nil {
		t.Fatal("a network listener without OIDC must be refused")
	}
	after, _ := h.e.ConfigText()
	if !bytes.Equal(before, after) {
		t.Fatal("refused configuration was written")
	}
}

func TestMetrics(t *testing.T) {
	h := newHarness(t)
	_ = h.e.Cycle(context.Background())
	var buf bytes.Buffer
	h.e.WriteMetrics(&buf)
	for _, want := range []string{
		`certrelay_target_up_to_date{certificate="example.net",target="web"} 1`,
		`certrelay_endpoint_serves_current{certificate="example.net",target="web",endpoint="web.example.net:443",server_name="web.example.net"} 1`,
		`certrelay_last_cycle_ok 1`,
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("missing %s in\n%s", want, buf.String())
		}
	}
}
