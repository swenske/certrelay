// Package engine is certrelay's core: it decides when to renew, obtains,
// pushes, verifies, and remembers what happened.
package engine

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gitlab.sw-servers.net/swenske/certrelay/internal/acme"
	"gitlab.sw-servers.net/swenske/certrelay/internal/bundle"
	"gitlab.sw-servers.net/swenske/certrelay/internal/config"
	"gitlab.sw-servers.net/swenske/certrelay/internal/deploy"
	"gitlab.sw-servers.net/swenske/certrelay/internal/gandi"
	"gitlab.sw-servers.net/swenske/certrelay/internal/notify"
	"gitlab.sw-servers.net/swenske/certrelay/internal/store"
	"gitlab.sw-servers.net/swenske/certrelay/internal/verify"
)

// ErrBusy is returned when another operation holds the engine.
var ErrBusy = errors.New("another operation is running")

// Engine runs the work. Its network calls go through replaceable functions so
// tests can run it without a CA, SSH servers or TLS endpoints.
type Engine struct {
	Store   *store.Store
	Log     *slog.Logger
	Version string

	// Obtain orders a certificate for crt (replacing replaces, may be nil).
	Obtain func(ctx context.Context, crt *config.Certificate, replaces *x509.Certificate) (*acme.Result, error)
	// Window asks the CA for a renewal window (acme.ErrNoARI when it has none).
	Window func(ctx context.Context, leaf *x509.Certificate) (*acme.Window, error)
	// Send runs the receiver on a target.
	Send func(ctx context.Context, t *config.Target, req *bundle.Request) (*bundle.Response, error)
	// Served reports the serial an endpoint serves, waiting up to wait for want.
	Served func(ctx context.Context, e config.Endpoint, want string, wait time.Duration) (string, error)
	Now    func() time.Time

	cfgPath  string
	mu       sync.RWMutex
	cfg      *config.Config
	notifier *notify.Notifier
	sshc     *deploy.Client
	sshErr   error

	op      sync.Mutex
	current atomic.Value // string: what the running operation is doing
}

// New builds an engine for a loaded configuration.
func New(cfgPath string, cfg *config.Config, st *store.Store, log *slog.Logger, version string) *Engine {
	e := &Engine{Store: st, Log: log, Version: version, cfgPath: cfgPath, Now: time.Now}
	e.current.Store("")
	e.apply(cfg)
	e.Obtain = e.obtainACME
	e.Window = e.windowACME
	e.Send = e.sendSSH
	e.Served = func(ctx context.Context, ep config.Endpoint, want string, wait time.Duration) (string, error) {
		return verify.Wait(ctx, ep.Address, ep.ServerName, ep.StartTLS, want, wait)
	}
	return e
}

func (e *Engine) apply(cfg *config.Config) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg = cfg
	n := &notify.Notifier{KumaURLFile: cfg.Notify.KumaPushURLFile, Log: e.Log}
	if nt := cfg.Notify.Ntfy; nt != nil {
		n.NtfyURL, n.NtfyTopic, n.NtfyTokenFile, n.Successes = nt.URL, nt.Topic, nt.TokenFile, nt.Successes
	}
	e.notifier = n
	e.sshc, e.sshErr = nil, nil
	if cfg.SSH.PrivateKeyFile != "" {
		signer, err := deploy.LoadSigner(cfg.SSH.PrivateKeyFile)
		if err != nil {
			e.sshErr = err
		} else {
			e.sshc = &deploy.Client{Signer: signer, Timeout: cfg.SSH.Timeout.D()}
		}
	}
	acme.SetResolvers(cfg.ACME.DNSResolvers)
}

// Config returns the configuration in use.
func (e *Engine) Config() *config.Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.cfg
}

// ConfigPath is the file the configuration was read from.
func (e *Engine) ConfigPath() string { return e.cfgPath }

// SSHPublicKey is the line to put in the targets' authorized_keys.
func (e *Engine) SSHPublicKey() (string, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.sshc == nil {
		if e.sshErr != nil {
			return "", e.sshErr
		}
		return "", errors.New("ssh.private_key_file is not set")
	}
	return e.sshc.PublicKey("certrelay"), nil
}

// Current says what the running operation is doing ("" when idle).
func (e *Engine) Current() string { return e.current.Load().(string) }

func (e *Engine) now() time.Time { return e.Now().UTC() }

// begin takes the in-process and cross-process locks. wait=false returns ErrBusy.
func (e *Engine) begin(what string, wait bool) (func(), error) {
	if wait {
		e.op.Lock()
	} else if !e.op.TryLock() {
		return nil, ErrBusy
	}
	unlock, err := e.Store.Lock()
	if err != nil {
		e.op.Unlock()
		return nil, err
	}
	e.current.Store(what)
	return func() {
		e.current.Store("")
		unlock()
		e.op.Unlock()
	}, nil
}

func (e *Engine) event(ev store.Event) {
	if err := e.Store.Append(ev); err != nil && e.Log != nil {
		e.Log.Error("history", "err", err)
	}
	if e.Log != nil {
		lvl := slog.LevelInfo
		if !ev.OK {
			lvl = slog.LevelWarn
		}
		e.Log.Log(context.Background(), lvl, ev.Message, "kind", ev.Kind, "certificate", ev.Certificate, "target", ev.Target, "actor", ev.Actor)
	}
}

func (e *Engine) notify() *notify.Notifier {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.notifier
}

// ---- ACME, SSH: the real implementations

func (e *Engine) acmeClient() *acme.Client {
	cfg := e.Config()
	return &acme.Client{Directory: cfg.ACME.Directory, Email: cfg.ACME.Email, UserAgent: "certrelay/" + e.Version, Store: e.Store}
}

func (e *Engine) obtainACME(ctx context.Context, crt *config.Certificate, replaces *x509.Certificate) (*acme.Result, error) {
	cfg := e.Config()
	p := cfg.DNSProviders[crt.DNSProvider]
	token, err := os.ReadFile(p.TokenFile)
	if err != nil {
		return nil, fmt.Errorf("dns provider %s: %w", crt.DNSProvider, err)
	}
	return e.acmeClient().Obtain(ctx, acme.Order{
		Domains:        crt.Domains,
		KeyType:        crt.KeyType,
		PreferredChain: crt.PreferredChain,
		Profile:        crt.Profile,
		Provider:       gandi.New(string(token), p.TTL),
		Replaces:       replaces,
	})
}

func (e *Engine) windowACME(ctx context.Context, leaf *x509.Certificate) (*acme.Window, error) {
	return e.acmeClient().RenewalWindow(ctx, leaf)
}

func (e *Engine) sendSSH(ctx context.Context, t *config.Target, req *bundle.Request) (*bundle.Response, error) {
	e.mu.RLock()
	c, cerr := e.sshc, e.sshErr
	e.mu.RUnlock()
	if c == nil {
		if cerr == nil {
			cerr = errors.New("ssh.private_key_file is not set")
		}
		return nil, cerr
	}
	return c.Send(ctx, deploy.Target{Host: t.Host, Port: t.Port, User: t.User, HostKey: t.HostKey}, req)
}

// ScanHostKeys reads the keys a target's SSH server offers.
func (e *Engine) ScanHostKeys(ctx context.Context, host string, port int) ([]deploy.ScannedKey, error) {
	e.mu.RLock()
	c := e.sshc
	e.mu.RUnlock()
	if c == nil {
		c = &deploy.Client{Timeout: 15 * time.Second}
	}
	return c.Scan(ctx, deploy.Target{Host: host, Port: port, User: "certrelay-scan"})
}

// ---- renewal decisions

// Plan says when a certificate will be renewed and why.
type Plan struct {
	Due    bool
	At     time.Time
	Reason string
}

func backoff(failures int) time.Duration {
	if failures <= 0 {
		return 0
	}
	d := time.Hour << min(failures-1, 5)
	return min(d, 24*time.Hour)
}

// PlanRenewal decides whether crt must be renewed now.
func (e *Engine) PlanRenewal(crt *config.Certificate, cur *store.Cert, cs *store.CertState) Plan {
	now := e.now()
	if cur == nil {
		return e.withBackoff(Plan{Due: true, At: now, Reason: "no certificate yet"}, cs, now)
	}
	if !sameNames(cur.Meta.Domains, crt.Domains) {
		return e.withBackoff(Plan{Due: true, At: now, Reason: "the domains changed"}, cs, now)
	}
	if cur.Meta.KeyType != crt.KeyType {
		return e.withBackoff(Plan{Due: true, At: now, Reason: "the key type changed"}, cs, now)
	}
	var p Plan
	if cs != nil && cs.ARISerial == cur.Meta.Serial && !cs.RenewAt.IsZero() {
		p = Plan{At: cs.RenewAt, Reason: "in the CA's renewal window"}
		if cs.ARIExplanation != "" {
			p.Reason += " (" + cs.ARIExplanation + ")"
		}
	} else {
		before := e.Config().ACME.RenewBefore.D()
		if before == 0 {
			before = cur.Meta.Lifetime() / 3
		}
		p = Plan{At: cur.Meta.NotAfter.Add(-before), Reason: fmt.Sprintf("%s before expiry", fmtDays(before))}
	}
	p.Due = !now.Before(p.At)
	return e.withBackoff(p, cs, now)
}

func (e *Engine) withBackoff(p Plan, cs *store.CertState, now time.Time) Plan {
	if p.Due && cs != nil && cs.Failures > 0 {
		retry := cs.LastAttempt.Add(backoff(cs.Failures))
		if now.Before(retry) {
			return Plan{Due: false, At: retry, Reason: fmt.Sprintf("retrying after %d failure(s): %s", cs.Failures, cs.LastError)}
		}
	}
	return p
}

func sameNames(a, b []string) bool {
	x := slices.Clone(a)
	y := slices.Clone(b)
	for i := range x {
		x[i] = strings.ToLower(x[i])
	}
	for i := range y {
		y[i] = strings.ToLower(y[i])
	}
	sort.Strings(x)
	sort.Strings(y)
	return slices.Equal(x, y)
}

func fmtDays(d time.Duration) string {
	if d >= 48*time.Hour {
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	}
	return d.Round(time.Minute).String()
}

// refreshWindow asks the CA for its renewal window when the last answer is stale.
func (e *Engine) refreshWindow(ctx context.Context, name string, cur *store.Cert) {
	st := e.Store.State()
	cs := st.Certificates[name]
	now := e.now()
	if cs != nil && cs.ARISerial == cur.Meta.Serial && now.Sub(cs.ARICheckedAt) < 6*time.Hour {
		return
	}
	certs, err := bundle.ParseCertificates(cur.FullChain)
	if err != nil {
		return
	}
	w, err := e.Window(ctx, certs[0])
	_ = e.Store.UpdateState(func(st *store.State) {
		cs := st.Cert(name)
		cs.ARICheckedAt = now
		if errors.Is(err, acme.ErrNoARI) {
			cs.ARISerial, cs.RenewAt, cs.ARIStart, cs.ARIEnd = cur.Meta.Serial, time.Time{}, time.Time{}, time.Time{}
			return
		}
		if err != nil || w == nil {
			return // keep what we had; the lifetime rule applies meanwhile
		}
		sameWindow := cs.ARISerial == cur.Meta.Serial && cs.ARIStart.Equal(w.Start) && cs.ARIEnd.Equal(w.End)
		cs.ARISerial, cs.ARIStart, cs.ARIEnd, cs.ARIExplanation = cur.Meta.Serial, w.Start, w.End, w.ExplanationURL
		if !sameWindow {
			// a random moment in the window, as RFC 9773 asks, kept until the window moves
			at := w.Start
			if span := w.End.Sub(w.Start); span > 0 {
				at = at.Add(time.Duration(rand.Int64N(int64(span))))
			}
			cs.RenewAt = at.UTC()
		}
	})
}

// ---- operations

// Renew obtains a new certificate now (force) or if due, then deploys it.
func (e *Engine) Renew(ctx context.Context, name string, force bool, actor string) (*store.CertMeta, error) {
	release, err := e.begin("Renewing "+name, false)
	if err != nil {
		return nil, err
	}
	defer release()
	crt := e.Config().Certificate(name)
	if crt == nil {
		return nil, fmt.Errorf("no certificate called %q", name)
	}
	cur, err := e.Store.Cert(name)
	if err != nil {
		return nil, err
	}
	if !force {
		if p := e.PlanRenewal(crt, cur, e.Store.State().Certificates[name]); !p.Due {
			return nil, fmt.Errorf("not due before %s (%s)", p.At.Format(time.RFC3339), p.Reason)
		}
	}
	meta, err := e.renew(ctx, crt, cur, actor, "requested")
	if err != nil {
		return nil, err
	}
	e.deployAll(ctx, crt, false, actor)
	return meta, nil
}

func (e *Engine) renew(ctx context.Context, crt *config.Certificate, cur *store.Cert, actor, reason string) (*store.CertMeta, error) {
	e.current.Store("Obtaining " + crt.Name)
	var replaces *x509.Certificate
	if cur != nil {
		if certs, err := bundle.ParseCertificates(cur.FullChain); err == nil {
			replaces = certs[0]
		}
	}
	started := e.now()
	res, err := e.Obtain(ctx, crt, replaces)
	if err == nil {
		var meta *store.CertMeta
		meta, err = e.Store.SaveCert(crt.Name, res.FullChain, res.Key, "acme", res.CertURL)
		if err == nil {
			_ = e.Store.UpdateState(func(st *store.State) {
				cs := st.Cert(crt.Name)
				cs.LastAttempt, cs.LastError, cs.Failures = started, "", 0
			})
			msg := fmt.Sprintf("obtained serial %s, valid until %s (%s)", meta.Serial, meta.NotAfter.Format("2006-01-02"), reason)
			e.event(store.Event{Kind: "renew", Certificate: crt.Name, OK: true, Message: msg, Actor: actor})
			e.notify().Success(ctx, crt.Name+" renewed", msg)
			return meta, nil
		}
	}
	failures := 0
	_ = e.Store.UpdateState(func(st *store.State) {
		cs := st.Cert(crt.Name)
		cs.LastAttempt, cs.LastError = started, err.Error()
		cs.Failures++
		failures = cs.Failures
	})
	msg := fmt.Sprintf("renewal failed (%s): %v", reason, err)
	e.event(store.Event{Kind: "renew", Certificate: crt.Name, OK: false, Message: msg, Actor: actor})
	note := msg
	if cur != nil {
		note += fmt.Sprintf("\nThe current certificate expires %s. Next try in %s.", cur.Meta.NotAfter.Format("2006-01-02"), backoff(failures))
	}
	e.notify().Failure(ctx, crt.Name+" renewal failed", note)
	return nil, err
}

// Import stores a certificate obtained elsewhere (a migration), then deploys it.
func (e *Engine) Import(ctx context.Context, name string, fullchain, key []byte, deployNow bool, actor string) (*store.CertMeta, error) {
	release, err := e.begin("Importing "+name, true)
	if err != nil {
		return nil, err
	}
	defer release()
	crt := e.Config().Certificate(name)
	if crt == nil {
		return nil, fmt.Errorf("no certificate called %q in the configuration", name)
	}
	p, err := bundle.Parse(fullchain, key)
	if err != nil {
		return nil, err
	}
	if missing := bundle.MissingNames(p.Leaf, crt.Domains); len(missing) > 0 {
		return nil, fmt.Errorf("the certificate lacks %s", strings.Join(missing, ", "))
	}
	meta, err := e.Store.SaveCert(name, fullchain, key, "import", "")
	if err != nil {
		return nil, err
	}
	e.event(store.Event{Kind: "import", Certificate: name, OK: true, Actor: actor,
		Message: fmt.Sprintf("imported serial %s, valid until %s", meta.Serial, meta.NotAfter.Format("2006-01-02"))})
	if deployNow {
		e.deployAll(ctx, crt, false, actor)
	}
	return meta, nil
}

// DeployResult is the outcome of one push.
type DeployResult struct {
	Target    string
	OK        bool
	Changed   bool
	Message   string
	Endpoints map[string]*store.EndpointState
}

// Deploy pushes the current certificate to one target or all of them.
func (e *Engine) Deploy(ctx context.Context, name, target string, force bool, actor string) ([]DeployResult, error) {
	release, err := e.begin("Deploying "+name, false)
	if err != nil {
		return nil, err
	}
	defer release()
	crt := e.Config().Certificate(name)
	if crt == nil {
		return nil, fmt.Errorf("no certificate called %q", name)
	}
	if target != "" && !slices.Contains(crt.Targets, target) {
		return nil, fmt.Errorf("%s is not a target of %s", target, name)
	}
	cur, err := e.Store.Cert(name)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, fmt.Errorf("%s has not been obtained yet", name)
	}
	var out []DeployResult
	for _, tn := range crt.Targets {
		if target == "" || tn == target {
			out = append(out, e.deployTarget(ctx, crt, cur, e.Config().Target(tn), force, actor))
		}
	}
	return out, nil
}

func (e *Engine) deployAll(ctx context.Context, crt *config.Certificate, force bool, actor string) []DeployResult {
	cur, err := e.Store.Cert(crt.Name)
	if err != nil || cur == nil {
		return nil
	}
	var out []DeployResult
	for _, tn := range crt.Targets {
		out = append(out, e.deployTarget(ctx, crt, cur, e.Config().Target(tn), force, actor))
	}
	return out
}

func (e *Engine) deployTarget(ctx context.Context, crt *config.Certificate, cur *store.Cert, t *config.Target, force bool, actor string) DeployResult {
	e.current.Store(fmt.Sprintf("Pushing %s to %s", crt.Name, t.Name))
	res := DeployResult{Target: t.Name, Endpoints: map[string]*store.EndpointState{}}
	started := e.now()
	resp, err := e.Send(ctx, t, &bundle.Request{
		Action:      bundle.ActionInstall,
		Certificate: crt.Name,
		FullChain:   string(cur.FullChain),
		Key:         string(cur.Key),
		Force:       force,
	})
	switch {
	case err != nil:
		res.Message = err.Error()
	case !resp.OK:
		res.Message = "receiver: " + resp.Error
		if resp.Reload != nil && strings.TrimSpace(resp.Reload.Output) != "" {
			res.Message += "\n" + strings.TrimSpace(resp.Reload.Output)
		}
	case resp.Serial != cur.Meta.Serial:
		res.Message = fmt.Sprintf("receiver installed serial %s, expected %s", resp.Serial, cur.Meta.Serial)
	default:
		res.OK, res.Changed = true, resp.Changed
	}
	if res.OK {
		e.current.Store(fmt.Sprintf("Checking %s on %s", crt.Name, t.Name))
		var bad []string
		for _, ep := range t.Verify {
			got, err := e.Served(ctx, ep, cur.Meta.Serial, t.VerifyWait.D())
			es := &store.EndpointState{Serial: got, CheckedAt: e.now()}
			if err != nil {
				es.Error = err.Error()
				bad = append(bad, fmt.Sprintf("%s (%s): %v", ep.Address, ep.ServerName, err))
			}
			res.Endpoints[ep.Address+"|"+ep.ServerName] = es
		}
		if len(bad) > 0 {
			res.OK = false
			res.Message = "installed, but not served: " + strings.Join(bad, "; ")
		}
	}
	_ = e.Store.UpdateState(func(st *store.State) {
		ts := st.Target(t.Name, crt.Name)
		ts.LastAttempt = started
		for k, v := range res.Endpoints {
			ts.Endpoints[k] = v
		}
		if resp != nil && resp.Receiver != "" {
			ts.ReceiverVersion = resp.Receiver
		}
		if res.OK {
			ts.Serial, ts.DeployedAt, ts.LastError, ts.Failures = cur.Meta.Serial, e.now(), "", 0
		} else {
			ts.LastError = res.Message
			ts.Failures++
		}
	})
	if res.OK {
		what := "already installed"
		if res.Changed {
			what = "installed and reloaded"
		} else if force {
			what = "reloaded"
		}
		res.Message = fmt.Sprintf("serial %s %s, %d endpoint(s) serve it", cur.Meta.Serial, what, len(t.Verify))
		e.event(store.Event{Kind: "deploy", Certificate: crt.Name, Target: t.Name, OK: true, Message: res.Message, Actor: actor})
		if res.Changed {
			e.notify().Success(ctx, fmt.Sprintf("%s deployed to %s", crt.Name, t.Name), res.Message)
		}
	} else {
		e.event(store.Event{Kind: "deploy", Certificate: crt.Name, Target: t.Name, OK: false, Message: res.Message, Actor: actor})
		e.notify().Failure(ctx, fmt.Sprintf("%s: deployment to %s failed", crt.Name, t.Name), res.Message)
	}
	return res
}

// TargetStatus asks a target's receiver what it has installed.
func (e *Engine) TargetStatus(ctx context.Context, target string) (*bundle.Response, error) {
	t := e.Config().Target(target)
	if t == nil {
		return nil, fmt.Errorf("no target called %q", target)
	}
	return e.Send(ctx, t, &bundle.Request{Action: bundle.ActionStatus})
}

// ---- the periodic cycle

// Cycle renews what is due, catches up targets that lag behind and checks
// that every endpoint serves the current certificate.
func (e *Engine) Cycle(ctx context.Context) error {
	release, err := e.begin("Checking", true)
	if err != nil {
		return err
	}
	defer release()
	cfg := e.Config()
	var problems []string

	for _, crt := range cfg.Certificates {
		cur, err := e.Store.Cert(crt.Name)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", crt.Name, err))
			continue
		}
		if cur != nil {
			e.refreshWindow(ctx, crt.Name, cur)
		}
		plan := e.PlanRenewal(crt, cur, e.Store.State().Certificates[crt.Name])
		if plan.Due {
			if _, err := e.renew(ctx, crt, cur, "scheduler", plan.Reason); err != nil {
				problems = append(problems, fmt.Sprintf("%s renewal: %v", crt.Name, err))
			}
			if cur, err = e.Store.Cert(crt.Name); err != nil || cur == nil {
				continue
			}
		}
		_ = e.Store.UpdateState(func(st *store.State) {
			st.Cert(crt.Name).RenewReason = plan.Reason
		})
		if cur == nil {
			continue
		}
		if cur.Meta.NotAfter.Before(e.now().Add(7 * 24 * time.Hour)) {
			problems = append(problems, fmt.Sprintf("%s expires %s", crt.Name, cur.Meta.NotAfter.Format(time.RFC3339)))
		}
		for _, tn := range crt.Targets {
			if msg := e.syncTarget(ctx, crt, cur, cfg.Target(tn)); msg != "" {
				problems = append(problems, msg)
			}
		}
	}
	for name, p := range cfg.DNSProviders {
		if exp := p.TokenExpiry(); !exp.IsZero() && exp.Before(e.now().Add(30*24*time.Hour)) {
			msg := fmt.Sprintf("the %s DNS token expires %s: create a new one and update %s", name, p.TokenExpires, p.TokenFile)
			problems = append(problems, msg)
			e.warnDaily(ctx, "token:"+name, "DNS token expires soon", msg)
		}
	}

	ok := len(problems) == 0
	_ = e.Store.UpdateState(func(st *store.State) {
		st.LastCycle, st.LastCycleOK, st.CycleError = e.now(), ok, strings.Join(problems, "; ")
	})
	if ok {
		e.notify().Heartbeat(ctx, true, "OK")
	} else {
		e.notify().Heartbeat(ctx, false, strings.Join(problems, "; "))
	}
	return nil
}

// syncTarget deploys when a target lags behind, and re-deploys (forcing the
// reload) when an endpoint serves something else than what was installed.
func (e *Engine) syncTarget(ctx context.Context, crt *config.Certificate, cur *store.Cert, t *config.Target) string {
	ts := e.Store.State().Target(t.Name, crt.Name)
	if ts.Serial != cur.Meta.Serial {
		if ts.Failures > 0 && e.now().Before(ts.LastAttempt.Add(backoff(ts.Failures))) {
			return fmt.Sprintf("%s on %s: waiting to retry (%s)", crt.Name, t.Name, ts.LastError)
		}
		if r := e.deployTarget(ctx, crt, cur, t, false, "scheduler"); !r.OK {
			return fmt.Sprintf("%s on %s: %s", crt.Name, t.Name, r.Message)
		}
		return ""
	}
	// installed: is it served?
	e.current.Store(fmt.Sprintf("Checking %s on %s", crt.Name, t.Name))
	var drift []string
	states := map[string]*store.EndpointState{}
	for _, ep := range t.Verify {
		got, err := e.Served(ctx, ep, cur.Meta.Serial, 0)
		es := &store.EndpointState{Serial: got, CheckedAt: e.now()}
		if err != nil {
			es.Error = err.Error()
			drift = append(drift, fmt.Sprintf("%s: %v", ep.Address, err))
		}
		states[ep.Address+"|"+ep.ServerName] = es
	}
	_ = e.Store.UpdateState(func(st *store.State) {
		t := st.Target(t.Name, crt.Name)
		for k, v := range states {
			t.Endpoints[k] = v
		}
	})
	if len(drift) == 0 {
		return ""
	}
	e.event(store.Event{Kind: "verify", Certificate: crt.Name, Target: t.Name, OK: false, Actor: "scheduler",
		Message: "drift: " + strings.Join(drift, "; ") + ": pushing again with a reload"})
	if r := e.deployTarget(ctx, crt, cur, t, true, "scheduler"); !r.OK {
		return fmt.Sprintf("%s on %s: %s", crt.Name, t.Name, r.Message)
	}
	return ""
}

var warned sync.Map // key -> time.Time of the last warning

func (e *Engine) warnDaily(ctx context.Context, key, title, msg string) {
	if last, ok := warned.Load(key); ok && e.now().Sub(last.(time.Time)) < 24*time.Hour {
		return
	}
	warned.Store(key, e.now())
	e.notify().Failure(ctx, title, msg)
}

// NextWake is when the scheduler should run next: the next check, or an
// earlier renewal time.
func (e *Engine) NextWake() time.Time {
	cfg := e.Config()
	next := e.now().Add(cfg.Schedule.CheckEvery.D())
	st := e.Store.State()
	for _, crt := range cfg.Certificates {
		cur, err := e.Store.Cert(crt.Name)
		if err != nil {
			continue
		}
		p := e.PlanRenewal(crt, cur, st.Certificates[crt.Name])
		if p.At.Before(next) {
			next = p.At
		}
	}
	if min := e.now().Add(time.Minute); next.Before(min) {
		next = min
	}
	return next
}

// Run calls Cycle at start (after delay) and then whenever NextWake says.
func (e *Engine) Run(ctx context.Context, delay time.Duration) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if err := e.Cycle(ctx); err != nil && e.Log != nil {
			e.Log.Error("cycle", "err", err)
		}
		timer.Reset(time.Until(e.NextWake()))
	}
}
