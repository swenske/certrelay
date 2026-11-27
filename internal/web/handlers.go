package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"strings"
	"time"

	"gitlab.sw-servers.net/swenske/certrelay/internal/bundle"
	"gitlab.sw-servers.net/swenske/certrelay/internal/config"
	"gitlab.sw-servers.net/swenske/certrelay/internal/deploy"
	"gitlab.sw-servers.net/swenske/certrelay/internal/engine"
	"gitlab.sw-servers.net/swenske/certrelay/internal/store"
)

// ---- template helpers

var funcs = template.FuncMap{
	"date": func(t time.Time) string {
		if t.IsZero() {
			return "–"
		}
		return t.Local().Format("2006-01-02")
	},
	"datetime": func(t time.Time) string {
		if t.IsZero() {
			return "–"
		}
		return t.Local().Format("2006-01-02 15:04")
	},
	"ago": func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return human(time.Since(t)) + " ago"
	},
	"in": func(t time.Time) string {
		if t.IsZero() {
			return "–"
		}
		d := time.Until(t)
		if d <= 0 {
			return "now"
		}
		return "in " + human(d)
	},
	"short": func(s string) string {
		if len(s) > 12 {
			return s[:6] + "…" + s[len(s)-6:]
		}
		return s
	},
	"join": strings.Join,
}

func human(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	}
}

// ---- view models

type base struct {
	Title   string
	User    string
	Local   bool
	CSRF    string
	Flash   *flash
	Busy    string
	Version string
	Refresh bool
	Nav     string
}

func (s *Server) base(w http.ResponseWriter, r *http.Request, title, nav string) base {
	b := base{Title: title, Local: s.local, Busy: s.engine.Current(), Version: s.engine.Version, Nav: nav}
	if sess := sessionOf(r); sess != nil {
		b.User, b.CSRF = sess.User, sess.CSRF
	}
	if r.Method == http.MethodGet {
		b.Flash = s.takeFlash(w, r)
		b.Refresh = b.Busy != ""
	}
	return b
}

type targetCell struct {
	Target      string
	State       string // ok, behind, failing, unknown
	Label       string
	Serial      string
	DeployedAt  time.Time
	LastAttempt time.Time
	LastError   string
	EndpointsOK int
	Endpoints   int
	Receiver    string
}

type certRow struct {
	Name      string
	Domains   []string
	Have      bool
	Meta      store.CertMeta
	DaysLeft  int
	Expiry    string // ok, warn, bad
	Plan      engine.Plan
	State     *store.CertState
	Targets   []targetCell
	TargetsOK int
}

func (s *Server) certRow(crt *config.Certificate, st *store.State) certRow {
	row := certRow{Name: crt.Name, Domains: crt.Domains, State: st.Certificates[crt.Name]}
	cur, _ := s.engine.Store.Cert(crt.Name)
	if cur != nil {
		row.Have, row.Meta = true, cur.Meta
		row.DaysLeft = int(time.Until(cur.Meta.NotAfter).Hours() / 24)
		switch {
		case row.DaysLeft < 7:
			row.Expiry = "bad"
		case row.DaysLeft < 21:
			row.Expiry = "warn"
		default:
			row.Expiry = "ok"
		}
	}
	row.Plan = s.engine.PlanRenewal(crt, cur, row.State)
	cfg := s.engine.Config()
	for _, tn := range crt.Targets {
		cell := targetCell{Target: tn, State: "unknown", Label: "not deployed"}
		if t := cfg.Target(tn); t != nil {
			cell.Endpoints = len(t.Verify)
		}
		if ts := st.Targets[tn][crt.Name]; ts != nil {
			cell.Serial, cell.DeployedAt, cell.LastAttempt, cell.LastError, cell.Receiver = ts.Serial, ts.DeployedAt, ts.LastAttempt, ts.LastError, ts.ReceiverVersion
			for _, es := range ts.Endpoints {
				if cur != nil && es.Error == "" && es.Serial == cur.Meta.Serial {
					cell.EndpointsOK++
				}
			}
			switch {
			case cur != nil && ts.Serial == cur.Meta.Serial && ts.LastError == "" && cell.EndpointsOK >= cell.Endpoints:
				cell.State, cell.Label = "ok", "up to date"
			case ts.LastError != "":
				cell.State, cell.Label = "bad", "failing"
			case cur != nil && ts.Serial != cur.Meta.Serial:
				cell.State, cell.Label = "warn", "behind"
			default:
				cell.State, cell.Label = "warn", "not served"
			}
		}
		if cell.State == "ok" {
			row.TargetsOK++
		}
		row.Targets = append(row.Targets, cell)
	}
	return row
}

// ---- pages

func (s *Server) render(w http.ResponseWriter, name string, data any) {
	var buf bytes.Buffer
	if err := s.tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		s.log.Error("template", "name", name, "err", err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) renderError(w http.ResponseWriter, r *http.Request, code int, title, msg string) {
	w.WriteHeader(code)
	s.render(w, "error", struct {
		base
		Message string
	}{base{Title: title, Local: s.local, Version: s.engine.Version}, msg})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.local || s.currentSession(r) != nil {
		http.Redirect(w, r, safeNext(r.URL.Query().Get("next")), http.StatusFound)
		return
	}
	issuer := ""
	if o := s.engine.Config().Auth.OIDC; o != nil {
		issuer = o.Issuer
	}
	s.render(w, "login", struct {
		base
		Issuer string
		Next   string
	}{base{Title: "Sign in", Version: s.engine.Version}, issuer, safeNext(r.URL.Query().Get("next"))})
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	cfg := s.engine.Config()
	st := s.engine.Store.State()
	var rows []certRow
	for _, crt := range cfg.Certificates {
		rows = append(rows, s.certRow(crt, st))
	}
	s.render(w, "dashboard", struct {
		base
		Certs    []certRow
		State    *store.State
		NextWake time.Time
		Events   []store.Event
		Targets  int
	}{s.base(w, r, "Certificates", "home"), rows, st, s.engine.NextWake(), s.engine.Store.Events(12, nil), len(cfg.Targets)})
}

func (s *Server) handleCertificate(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	crt := s.engine.Config().Certificate(name)
	if crt == nil {
		s.renderError(w, r, http.StatusNotFound, "Not found", "No certificate called "+name+".")
		return
	}
	st := s.engine.Store.State()
	s.render(w, "certificate", struct {
		base
		Cert     certRow
		Config   *config.Certificate
		Archived []store.CertMeta
		Events   []store.Event
	}{s.base(w, r, name, "home"), s.certRow(crt, st), crt, s.engine.Store.Archived(name),
		s.engine.Store.Events(40, func(e *store.Event) bool { return e.Certificate == name })})
}

type targetPage struct {
	base
	Target      *config.Target
	Fingerprint string
	Certs       []targetCertCell
	Events      []store.Event
	Scanned     []deploy.ScannedKey
	ScanError   string
	Status      *bundle.Response
	StatusError string
}

type targetCertCell struct {
	Cert string
	Cell targetCell
	TS   *store.TargetState
}

func (s *Server) targetPage(w http.ResponseWriter, r *http.Request, name string) (*targetPage, bool) {
	cfg := s.engine.Config()
	t := cfg.Target(name)
	if t == nil {
		s.renderError(w, r, http.StatusNotFound, "Not found", "No target called "+name+".")
		return nil, false
	}
	st := s.engine.Store.State()
	p := &targetPage{base: s.base(w, r, name, "home"), Target: t, Fingerprint: deploy.Fingerprint(t.HostKey)}
	for _, crt := range cfg.Certificates {
		for i, tn := range crt.Targets {
			if tn == name {
				row := s.certRow(crt, st)
				p.Certs = append(p.Certs, targetCertCell{Cert: crt.Name, Cell: row.Targets[i], TS: st.Targets[name][crt.Name]})
			}
		}
	}
	p.Events = s.engine.Store.Events(40, func(e *store.Event) bool { return e.Target == name })
	return p, true
}

func (s *Server) handleTarget(w http.ResponseWriter, r *http.Request) {
	if p, ok := s.targetPage(w, r, r.PathValue("name")); ok {
		s.render(w, "target", p)
	}
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	s.render(w, "events", struct {
		base
		Events []store.Event
	}{s.base(w, r, "History", "events"), s.engine.Store.Events(500, nil)})
}

type configPage struct {
	base
	Path  string
	Text  string
	Error string
	Saved bool
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	text, err := s.engine.ConfigText()
	p := configPage{base: s.base(w, r, "Configuration", "config"), Path: s.engine.ConfigPath(), Text: string(text)}
	if err != nil {
		p.Error = err.Error()
	}
	s.render(w, "config", p)
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	pub, err := s.engine.SSHPublicKey()
	cfg := s.engine.Config()
	var names []string
	for _, c := range cfg.Certificates {
		names = append(names, c.Name)
	}
	s.render(w, "setup", struct {
		base
		PublicKey string
		KeyError  string
		Certs     []string
		Domains   map[string][]string
	}{s.base(w, r, "Add a target", "setup"), pub, errString(err), names, domainsOf(cfg)})
}

func domainsOf(cfg *config.Config) map[string][]string {
	m := map[string][]string{}
	for _, c := range cfg.Certificates {
		m[c.Name] = c.Domains
	}
	return m
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (s *Server) handleImportForm(w http.ResponseWriter, r *http.Request) {
	var names []string
	for _, c := range s.engine.Config().Certificates {
		names = append(names, c.Name)
	}
	sort.Strings(names)
	s.render(w, "import", struct {
		base
		Certs []string
	}{s.base(w, r, "Import a certificate", "import"), names})
}

// ---- actions

// async starts a long operation and comes back to the page; its outcome lands in the history.
func (s *Server) async(w http.ResponseWriter, r *http.Request, what, back string, fn func(ctx context.Context, actor string) error) {
	if cur := s.engine.Current(); cur != "" {
		s.setFlash(w, false, "Busy: %s. Try again when it ends.", cur)
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	actor := sessionOf(r).User
	started := make(chan struct{})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		close(started)
		if err := fn(ctx, actor); err != nil {
			s.log.Warn(what, "err", err)
			if !errors.Is(err, engine.ErrBusy) {
				_ = s.engine.Store.Append(store.Event{Kind: "ui", OK: false, Actor: actor, Message: what + ": " + err.Error()})
			}
		}
	}()
	<-started
	time.Sleep(300 * time.Millisecond) // let the operation take the lock so the page shows it
	s.setFlash(w, true, "%s started: its result will appear below and in the history.", what)
	http.Redirect(w, r, back, http.StatusSeeOther)
}

func (s *Server) handleRenew(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	back := "/certificates/" + name
	if r.PostFormValue("confirm") != "yes" {
		s.setFlash(w, false, "Tick the box to confirm: a renewal orders a new certificate from the CA, and its rate limits count.")
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	s.async(w, r, "Renewal of "+name, back, func(ctx context.Context, actor string) error {
		_, err := s.engine.Renew(ctx, name, true, actor)
		return err
	})
}

func (s *Server) handleDeploy(w http.ResponseWriter, r *http.Request) {
	name, target := r.PathValue("name"), r.PostFormValue("target")
	force := r.PostFormValue("force") == "yes"
	back := r.PostFormValue("back")
	if back == "" || !strings.HasPrefix(back, "/") || strings.HasPrefix(back, "//") {
		back = "/certificates/" + name
	}
	what := "Deployment of " + name
	if target != "" {
		what += " to " + target
	}
	s.async(w, r, what, back, func(ctx context.Context, actor string) error {
		res, err := s.engine.Deploy(ctx, name, target, force, actor)
		if err != nil {
			return err
		}
		var bad []string
		for _, x := range res {
			if !x.OK {
				bad = append(bad, x.Target)
			}
		}
		if len(bad) > 0 {
			return fmt.Errorf("failed on %s", strings.Join(bad, ", "))
		}
		return nil
	})
}

func (s *Server) handleCycle(w http.ResponseWriter, r *http.Request) {
	s.async(w, r, "Check cycle", "/", func(ctx context.Context, _ string) error { return s.engine.Cycle(ctx) })
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	p, ok := s.targetPage(w, r, r.PathValue("name"))
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	keys, err := s.engine.ScanHostKeys(ctx, p.Target.Host, p.Target.Port)
	p.Scanned, p.ScanError = keys, errString(err)
	s.render(w, "target", p)
}

func (s *Server) handlePin(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	line := strings.TrimSpace(r.PostFormValue("key"))
	if fp := r.PostFormValue("fingerprint"); fp == "" || deploy.Fingerprint(line) != fp {
		s.setFlash(w, false, "The key and its fingerprint do not match: scan again.")
	} else if err := s.engine.PinHostKey(name, line, sessionOf(r).User); err != nil {
		s.setFlash(w, false, "Not pinned: %v", err)
	} else {
		s.setFlash(w, true, "Host key %s pinned for %s.", r.PostFormValue("fingerprint"), name)
	}
	http.Redirect(w, r, "/targets/"+name, http.StatusSeeOther)
}

func (s *Server) handleTargetStatus(w http.ResponseWriter, r *http.Request) {
	p, ok := s.targetPage(w, r, r.PathValue("name"))
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	resp, err := s.engine.TargetStatus(ctx, p.Target.Name)
	if err == nil && !resp.OK {
		err = errors.New(resp.Error)
	}
	p.Status, p.StatusError = resp, errString(err)
	s.render(w, "target", p)
}

func (s *Server) handleConfigSave(w http.ResponseWriter, r *http.Request) {
	text := strings.ReplaceAll(r.PostFormValue("config"), "\r\n", "\n")
	p := configPage{base: s.base(w, r, "Configuration", "config"), Path: s.engine.ConfigPath(), Text: text}
	if r.PostFormValue("action") == "validate" {
		if _, err := config.Parse([]byte(text)); err != nil {
			p.Error = err.Error()
		} else {
			p.Flash = &flash{OK: true, Message: "The configuration is valid. Nothing was saved yet."}
		}
		s.render(w, "config", p)
		return
	}
	if err := s.engine.SaveConfig([]byte(text), sessionOf(r).User); err != nil {
		p.Error = err.Error()
		s.render(w, "config", p)
		return
	}
	s.setFlash(w, true, "Configuration saved and in use. Changes to listen, ui_certificate and auth take effect after a restart.")
	http.Redirect(w, r, "/config", http.StatusSeeOther)
}

func (s *Server) handleConfigReload(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.ReloadConfig(sessionOf(r).User); err != nil {
		s.setFlash(w, false, "The file on disk is not valid, the previous configuration stays in use: %v", err)
	} else {
		s.setFlash(w, true, "Configuration reloaded from %s.", s.engine.ConfigPath())
	}
	http.Redirect(w, r, "/config", http.StatusSeeOther)
}

func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	name := r.PostFormValue("certificate")
	fc := strings.TrimSpace(r.PostFormValue("fullchain"))
	key := strings.TrimSpace(r.PostFormValue("key"))
	deployNow := r.PostFormValue("deploy") == "yes"
	meta, err := s.engine.Import(r.Context(), name, []byte(fc+"\n"), []byte(key+"\n"), false, sessionOf(r).User)
	if err != nil {
		s.setFlash(w, false, "Not imported: %v", err)
		http.Redirect(w, r, "/import", http.StatusSeeOther)
		return
	}
	if deployNow {
		s.async(w, r, "Deployment of "+name, "/certificates/"+name, func(ctx context.Context, actor string) error {
			_, err := s.engine.Deploy(ctx, name, "", false, actor)
			return err
		})
		return
	}
	s.setFlash(w, true, "Imported serial %s (valid until %s).", meta.Serial, meta.NotAfter.Format("2006-01-02"))
	http.Redirect(w, r, "/certificates/"+name, http.StatusSeeOther)
}
