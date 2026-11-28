package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"rsc.io/qr"

	"gitlab.sw-servers.net/swenske/certrelay/internal/config"
	"gitlab.sw-servers.net/swenske/certrelay/internal/store"
	"gitlab.sw-servers.net/swenske/certrelay/internal/users"
)

// Local accounts: POST /login checks the password; an account with a second
// factor then gets a pending sign-in (an in-memory entry, its token in a
// SameSite=Strict cookie, 5 minutes, 5 wrong factors) that /login/mfa
// finishes with an authenticator app code, a security key or a recovery code.
// A temporary password, or a missing second factor while MFA is required,
// gives a session at a stage: only the account page works until it is done.

const (
	pendingCookie  = "certrelay_mfa"
	pendingTTL     = 5 * time.Minute
	pendingTries   = 5
	maxWebAuthnReq = 64 << 10
)

// ---- brute-force protection, per client address

type limiter struct {
	mu  sync.Mutex
	m   map[string]*tries
	now func() time.Time
}

type tries struct {
	n     int
	until time.Time
	last  time.Time
}

const (
	freeTries  = 5
	maxLockout = 15 * time.Minute
	forgetFail = time.Hour
	maxTracked = 10_000
)

func newLimiter() *limiter { return &limiter{m: map[string]*tries{}, now: time.Now} }

// wait is how long ip must wait before its next try.
func (l *limiter) wait(ip string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if t := l.m[ip]; t != nil {
		if d := t.until.Sub(l.now()); d > 0 {
			return d
		}
	}
	return 0
}

// begin counts a try before it is checked, so that parallel tries are
// counted one by one: it returns how long ip must wait, or 0 and the try is
// counted as a failure until refund or reset says otherwise. After
// freeTries, each try locks ip out for twice as long (1 s, 2 s, 4 s... up to
// 15 minutes).
func (l *limiter) begin(ip string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	t := l.m[ip]
	if t != nil {
		if d := t.until.Sub(now); d > 0 {
			return d
		}
		if now.Sub(t.last) > forgetFail {
			t = nil
		}
	}
	if t == nil {
		if len(l.m) >= maxTracked && !l.evict(now) {
			return time.Minute // too many addresses failing at once: a new one waits
		}
		t = &tries{}
		l.m[ip] = t
	}
	t.n++
	t.last = now
	if t.n > freeTries {
		t.until = now.Add(min(time.Second<<min(t.n-freeTries-1, 10), maxLockout))
	}
	return 0
}

// evict makes room: forgotten addresses first, then those not locked out.
func (l *limiter) evict(now time.Time) bool {
	for k, t := range l.m {
		if now.Sub(t.last) > forgetFail {
			delete(l.m, k)
		}
	}
	if len(l.m) < maxTracked {
		return true
	}
	for k, t := range l.m {
		if !now.Before(t.until) {
			delete(l.m, k)
			if len(l.m) < maxTracked*9/10 {
				break
			}
		}
	}
	return len(l.m) < maxTracked
}

// refund gives back a try that turned out right (a password before its
// second factor).
func (l *limiter) refund(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if t := l.m[ip]; t != nil && t.n > 0 {
		t.n--
		if t.n <= freeTries {
			t.until = time.Time{}
		}
	}
}

func (l *limiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, ip)
}

// clientIP is the address tries are counted for: an IPv6 client by its /64
// (one host usually holds the whole prefix).
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
	return host
}

// tooMany counts a try of the client (limiter.begin) and answers it when
// it is locked out; true when it did.
func (s *Server) tooMany(w http.ResponseWriter, r *http.Request) bool {
	d := s.limiter.begin(clientIP(r))
	if d <= 0 {
		return false
	}
	secs := int(d.Seconds()) + 1
	w.Header().Set("Retry-After", fmt.Sprint(secs))
	s.renderError(w, r, http.StatusTooManyRequests, "Too many attempts", fmt.Sprintf("Too many failed attempts from this address: try again in %d s.", secs))
	return true
}

// ---- pending sign-ins (password checked, second factor to give)

type pendingLogin struct {
	user    string
	epoch   int
	next    string
	expires time.Time
	fails   int
	wa      *webauthn.SessionData
}

type pendingLogins struct {
	mu sync.Mutex
	m  map[string]*pendingLogin
}

func newPendingLogins() *pendingLogins { return &pendingLogins{m: map[string]*pendingLogin{}} }

func (p *pendingLogins) start(user string, epoch int, next string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for k, v := range p.m {
		if now.After(v.expires) {
			delete(p.m, k)
		}
	}
	tok := randomToken()
	p.m[tok] = &pendingLogin{user: user, epoch: epoch, next: next, expires: now.Add(pendingTTL)}
	return tok
}

// get returns a copy of the pending sign-in, if it is still alive.
func (p *pendingLogins) get(tok string) (pendingLogin, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v := p.m[tok]
	if v == nil || time.Now().After(v.expires) {
		delete(p.m, tok)
		return pendingLogin{}, false
	}
	return *v, true
}

// attempt counts a try of a second factor before it is checked (parallel
// tries are counted one by one). ok is false when the pending sign-in is
// over; last is true for the final try it allows.
func (p *pendingLogins) attempt(tok string) (ok, last bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v := p.m[tok]
	if v == nil || time.Now().After(v.expires) || v.fails >= pendingTries {
		delete(p.m, tok)
		return false, false
	}
	v.fails++
	return true, v.fails >= pendingTries
}

func (p *pendingLogins) setWebAuthn(tok string, data *webauthn.SessionData) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if v := p.m[tok]; v != nil {
		v.wa = data
	}
}

// takeWebAuthn returns the security key challenge once.
func (p *pendingLogins) takeWebAuthn(tok string) *webauthn.SessionData {
	p.mu.Lock()
	defer p.mu.Unlock()
	v := p.m[tok]
	if v == nil {
		return nil
	}
	d := v.wa
	v.wa = nil
	return d
}

func (p *pendingLogins) done(tok string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.m, tok)
}

// ---- security key registrations in progress, per session

type keyEnrollment struct {
	user    string
	name    string
	data    *webauthn.SessionData
	expires time.Time
}

type keyEnrollments struct {
	mu sync.Mutex
	m  map[string]*keyEnrollment // by the session's CSRF token
}

func newKeyEnrollments() *keyEnrollments { return &keyEnrollments{m: map[string]*keyEnrollment{}} }

func (k *keyEnrollments) put(sessTok string, e *keyEnrollment) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := time.Now()
	for t, v := range k.m {
		if now.After(v.expires) {
			delete(k.m, t)
		}
	}
	k.m[sessTok] = e
}

func (k *keyEnrollments) take(sessTok, user string) *keyEnrollment {
	k.mu.Lock()
	defer k.mu.Unlock()
	e := k.m[sessTok]
	delete(k.m, sessTok)
	if e == nil || e.user != user || time.Now().After(e.expires) {
		return nil
	}
	return e
}

// ---- recovery codes shown once (after a security key, whose page is JavaScript)

type reveal struct {
	user    string
	codes   []string
	expires time.Time
}

type reveals struct {
	mu sync.Mutex
	m  map[string]*reveal
}

func newReveals() *reveals { return &reveals{m: map[string]*reveal{}} }

func (v *reveals) put(user string, codes []string) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	id := randomToken()
	v.m[id] = &reveal{user: user, codes: codes, expires: time.Now().Add(10 * time.Minute)}
	return id
}

func (v *reveals) take(id, user string) []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	r := v.m[id]
	delete(v.m, id)
	if r == nil || r.user != user || time.Now().After(r.expires) {
		return nil
	}
	return r.codes
}

// ---- WebAuthn relying party

// relyingParty is certrelay as public_url names it: security keys are made
// for that host name and work there only.
func (s *Server) relyingParty() (*webauthn.WebAuthn, string, error) {
	pu := s.engine.Config().PublicURL
	if pu == "" {
		return nil, "", errors.New("security keys need public_url in the configuration")
	}
	u, err := url.Parse(pu)
	if err != nil {
		return nil, "", err
	}
	host := u.Hostname()
	if net.ParseIP(host) != nil {
		return nil, "", errors.New("security keys need public_url to be a host name, not an IP address")
	}
	if u.Scheme != "https" && host != "localhost" {
		return nil, "", errors.New("security keys need public_url to be https")
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          host,
		RPDisplayName: "certrelay",
		RPOrigins:     []string{u.Scheme + "://" + u.Host},
	})
	if err != nil {
		return nil, "", err
	}
	return wa, host, nil
}

// ---- sign-in pages

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request, code int, user, msg string) {
	auth := s.engine.Config().Auth
	issuer := ""
	if auth.OIDC != nil {
		issuer = auth.OIDC.Issuer
	}
	next := safeNext(r.URL.Query().Get("next"))
	if r.Method == http.MethodPost {
		next = safeNext(r.PostFormValue("next"))
	}
	b := base{Title: "Sign in", Version: s.engine.Version}
	if r.Method == http.MethodGet {
		b.Flash = s.takeFlash(w, r)
	}
	if code != http.StatusOK {
		w.WriteHeader(code)
	}
	s.render(w, "login", struct {
		base
		Issuer   string
		Next     string
		Local    bool
		NoUsers  bool
		Username string
		Error    string
	}{b, issuer, next, auth.LocalEnabled(), auth.LocalEnabled() && s.users.Count() == 0, user, msg})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.isOpen() || s.currentSession(r) != nil {
		http.Redirect(w, r, safeNext(r.URL.Query().Get("next")), http.StatusFound)
		return
	}
	s.loginPage(w, r, http.StatusOK, "", "")
}

// refuseLogin logs a failed sign-in (the try was counted by tooMany).
func (s *Server) refuseLogin(r *http.Request, user, why string) {
	if len(user) > 64 {
		user = user[:64]
	}
	_ = s.engine.Store.Append(store.Event{Kind: "auth", OK: false, Message: fmt.Sprintf("sign-in refused for %q from %s: %s", user, clientIP(r), why)})
}

func (s *Server) handlePasswordLogin(w http.ResponseWriter, r *http.Request) {
	if !s.engine.Config().Auth.LocalEnabled() {
		http.NotFound(w, r)
		return
	}
	if err := s.checkLoginOrigin(r); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	_ = r.ParseForm() // read the body before counting the try: the check follows at once
	if s.tooMany(w, r) {
		return
	}
	name := strings.ToLower(strings.TrimSpace(r.PostFormValue("user")))
	u, err := s.users.CheckPassword(name, r.PostFormValue("password"))
	if err != nil {
		s.refuseLogin(r, name, "wrong user name or password")
		s.loginPage(w, r, http.StatusUnauthorized, name, "Wrong user name or password.")
		return
	}
	s.limiter.refund(clientIP(r))
	next := safeNext(r.PostFormValue("next"))
	if u.HasMFA() {
		tok := s.pending.start(u.Name, u.Epoch, next)
		s.setStrictCookie(w, pendingCookie, tok, pendingTTL)
		http.Redirect(w, r, "/login/mfa", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, s.finishLogin(w, r, u, next, "password"), http.StatusSeeOther)
}

// finishLogin starts the session of u, signed in with how; it returns where
// to go (the account page while a stage is left).
func (s *Server) finishLogin(w http.ResponseWriter, r *http.Request, u *users.User, next, how string) string {
	stage := stageDone
	switch {
	case u.MustChange:
		stage = stagePassword
	case !u.HasMFA() && s.engine.Config().Auth.Local.MFA == config.MFARequired:
		stage = stageEnroll
	}
	if _, err := s.startSession(w, u.Name, methodLocal, u.Epoch, stage); err != nil {
		return "/login"
	}
	s.limiter.reset(clientIP(r))
	s.users.Touch(u.Name)
	_ = s.engine.Store.Append(store.Event{Kind: "auth", OK: true, Actor: u.Name, Message: fmt.Sprintf("%s signed in (%s) from %s", u.Name, how, clientIP(r))})
	if stage != stageDone {
		return "/account"
	}
	return next
}

func (s *Server) setStrictCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/login", MaxAge: int(maxAge.Seconds()), HttpOnly: true, Secure: s.tls, SameSite: http.SameSiteStrictMode})
}

func (s *Server) clearPending(w http.ResponseWriter, tok string) {
	s.pending.done(tok)
	http.SetCookie(w, &http.Cookie{Name: pendingCookie, Value: "", Path: "/login", MaxAge: -1, HttpOnly: true, Secure: s.tls, SameSite: http.SameSiteStrictMode})
}

// pendingOf returns the request's pending sign-in and its account, or
// sends the browser back to the sign-in page.
func (s *Server) pendingOf(w http.ResponseWriter, r *http.Request, jsonAnswer bool) (string, pendingLogin, *users.User, bool) {
	fail := func() (string, pendingLogin, *users.User, bool) {
		if jsonAnswer {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "the sign-in expired: start again", "next": "/login"})
		} else {
			s.setFlash(w, false, "The sign-in expired or failed too many times: start again.")
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		}
		return "", pendingLogin{}, nil, false
	}
	if !s.engine.Config().Auth.LocalEnabled() {
		return fail()
	}
	c, err := r.Cookie(pendingCookie)
	if err != nil {
		return fail()
	}
	p, ok := s.pending.get(c.Value)
	if !ok {
		return fail()
	}
	u, ok := s.users.Get(p.user)
	if !ok || u.Epoch != p.epoch {
		s.pending.done(c.Value)
		return fail()
	}
	return c.Value, p, u, true
}

type mfaPage struct {
	base
	TOTP     bool
	Keys     bool
	KeysNote string
	Recovery bool
	Error    string
}

func (s *Server) mfaPage(w http.ResponseWriter, r *http.Request, u *users.User, code int, msg string) {
	_, rpid, rpErr := s.relyingParty()
	p := mfaPage{base: base{Title: "Second factor", Version: s.engine.Version}, TOTP: u.TOTPAddedAt != nil, Recovery: len(u.RecoveryCodes) > 0, Error: msg}
	if rpErr == nil {
		p.Keys = len(u.KeysFor(rpid)) > 0
	}
	if !p.Keys && len(u.Keys) > 0 {
		p.KeysNote = "Your security keys were made for another address of certrelay."
	}
	if r.Method == http.MethodGet {
		p.Flash = s.takeFlash(w, r)
	}
	allowScript(w)
	if code != http.StatusOK {
		w.WriteHeader(code)
	}
	s.render(w, "login-mfa", p)
}

func (s *Server) handleMFAPage(w http.ResponseWriter, r *http.Request) {
	_, _, u, ok := s.pendingOf(w, r, false)
	if !ok {
		return
	}
	s.mfaPage(w, r, u, http.StatusOK, "")
}

// handleMFACode takes an authenticator app code or a recovery code.
func (s *Server) handleMFACode(w http.ResponseWriter, r *http.Request) {
	if err := s.checkLoginOrigin(r); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	_ = r.ParseForm()
	tok, p, u, ok := s.pendingOf(w, r, false)
	if !ok {
		return
	}
	if s.tooMany(w, r) {
		return
	}
	alive, last := s.pending.attempt(tok)
	if !alive {
		s.clearPending(w, tok)
		s.setFlash(w, false, "Too many wrong codes: start again.")
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	var err error
	how := "password + authenticator app"
	if rc := r.PostFormValue("recovery"); rc != "" {
		how = "password + recovery code"
		err = s.users.UseRecoveryCode(u.Name, rc)
	} else {
		err = s.users.UseTOTP(u.Name, r.PostFormValue("code"))
	}
	if err != nil {
		s.refuseLogin(r, u.Name, err.Error())
		if last {
			s.clearPending(w, tok)
			s.setFlash(w, false, "Too many wrong codes: start again.")
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		msg := "Wrong or already used code."
		if errors.Is(err, users.ErrMFALocked) {
			msg = "Too many wrong codes for this account: wait a few minutes."
		}
		s.mfaPage(w, r, u, http.StatusUnauthorized, msg)
		return
	}
	s.clearPending(w, tok)
	http.Redirect(w, r, s.finishLogin(w, r, u, p.next, how), http.StatusSeeOther)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleMFAKeyBegin(w http.ResponseWriter, r *http.Request) {
	if err := s.checkLoginOrigin(r); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	if d := s.limiter.wait(clientIP(r)); d > 0 {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": fmt.Sprintf("too many failed attempts: try again in %d s", int(d.Seconds())+1)})
		return
	}
	tok, _, u, ok := s.pendingOf(w, r, true)
	if !ok {
		return
	}
	wa, rpid, err := s.relyingParty()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	if len(u.KeysFor(rpid)) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no security key of this account works at " + rpid})
		return
	}
	if err := s.users.MFAAllowed(u.Name); err != nil {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
		return
	}
	opts, data, err := wa.BeginLogin(users.WebAuthnUser{U: u, RPID: rpid})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.pending.setWebAuthn(tok, data)
	writeJSON(w, http.StatusOK, opts)
}

func (s *Server) handleMFAKeyFinish(w http.ResponseWriter, r *http.Request) {
	if err := s.checkLoginOrigin(r); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWebAuthnReq))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "the answer is too large"})
		return
	}
	tok, p, u, ok := s.pendingOf(w, r, true)
	if !ok {
		return
	}
	if d := s.limiter.begin(clientIP(r)); d > 0 {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": fmt.Sprintf("too many failed attempts: try again in %d s", int(d.Seconds())+1)})
		return
	}
	alive, last := s.pending.attempt(tok)
	if !alive {
		s.clearPending(w, tok)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "too many failures: start again", "next": "/login"})
		return
	}
	if err := s.users.MFAAllowed(u.Name); err != nil {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
		return
	}
	wa, rpid, err := s.relyingParty()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	data := s.pending.takeWebAuthn(tok)
	if data == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "start with the security key again"})
		return
	}
	answer, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(body))
	var cred *webauthn.Credential
	if err == nil {
		cred, err = wa.ValidateLogin(users.WebAuthnUser{U: u, RPID: rpid}, *data, answer)
	}
	if err == nil && cred.Authenticator.CloneWarning {
		// its signature counter went backwards: another device holds its key
		err = errors.New("its signature counter went backwards: the key may have been cloned; remove it and use another factor")
	}
	if err == nil {
		err = s.users.KeyUsed(u.Name, cred.ID, func(k *users.SecurityKey) {
			k.Credential.Authenticator = cred.Authenticator
			k.Credential.Flags = cred.Flags
		})
	} else if !errors.Is(err, users.ErrMFALocked) {
		_ = s.users.MFAFailed(u.Name, err)
	}
	if err != nil {
		s.refuseLogin(r, u.Name, "security key: "+err.Error())
		if last {
			s.clearPending(w, tok)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "too many failures: start again", "next": "/login"})
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "the security key did not check: " + err.Error()})
		return
	}
	s.clearPending(w, tok)
	writeJSON(w, http.StatusOK, map[string]string{"next": s.finishLogin(w, r, u, p.next, "password + security key")})
}

// ---- the account page

type keyRow struct {
	ID, Name, RPID string
	CreatedAt      time.Time
	LastUsedAt     time.Time
	Here           bool
}

type accountPage struct {
	base
	Method        string
	Issuer        string
	MustChange    bool
	MFARequired   bool
	HasMFA        bool
	TOTP          bool
	TOTPAddedAt   time.Time
	Keys          []keyRow
	KeysAvailable bool
	KeysNote      string
	RecoveryLeft  int
	LastLogin     time.Time
	Error         string
}

func (s *Server) account(w http.ResponseWriter, r *http.Request, code int, msg string) {
	sess := sessionOf(r)
	p := accountPage{base: s.base(w, r, "Account", "account"), Method: sess.Method, Error: msg}
	auth := s.engine.Config().Auth
	if auth.OIDC != nil {
		p.Issuer = auth.OIDC.Issuer
	}
	if sess.Method == methodLocal {
		u, ok := s.users.Get(sess.User)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		_, rpid, rpErr := s.relyingParty()
		p.MustChange = u.MustChange
		p.MFARequired = auth.Local.MFA == config.MFARequired
		p.HasMFA = u.HasMFA()
		p.TOTP = u.TOTPAddedAt != nil
		if u.TOTPAddedAt != nil {
			p.TOTPAddedAt = *u.TOTPAddedAt
		}
		for _, k := range u.Keys {
			row := keyRow{ID: users.KeyID(k), Name: k.Name, RPID: k.RPID, CreatedAt: k.CreatedAt, Here: rpErr == nil && k.RPID == rpid}
			if k.LastUsedAt != nil {
				row.LastUsedAt = *k.LastUsedAt
			}
			p.Keys = append(p.Keys, row)
		}
		p.KeysAvailable = rpErr == nil
		if rpErr != nil {
			p.KeysNote = rpErr.Error()
		}
		p.RecoveryLeft = len(u.RecoveryCodes)
		if u.LastLogin != nil {
			p.LastLogin = *u.LastLogin
		}
		allowScript(w)
	}
	if code != http.StatusOK {
		w.WriteHeader(code)
	}
	s.render(w, "account", p)
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	s.account(w, r, http.StatusOK, "")
}

// localUser is the signed-in local account, or an answer saying there is none.
func (s *Server) localUser(w http.ResponseWriter, r *http.Request) (*session, *users.User, bool) {
	sess := sessionOf(r)
	if sess.Method != methodLocal {
		s.renderError(w, r, http.StatusBadRequest, "Not a local account", "This session did not sign in with a certrelay account: its provider manages it.")
		return nil, nil, false
	}
	u, ok := s.users.Get(sess.User)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return nil, nil, false
	}
	return sess, u, true
}

// checkCurrent re-proves the password before a change to the sign-in.
func (s *Server) checkCurrent(r *http.Request, u *users.User, pw string) error {
	if d := s.limiter.begin(clientIP(r)); d > 0 {
		return fmt.Errorf("too many failed attempts: try again in %d s", int(d.Seconds())+1)
	}
	if _, err := s.users.CheckPassword(u.Name, pw); err != nil {
		s.refuseLogin(r, u.Name, "wrong current password on the account page")
		return errors.New("the current password is wrong")
	}
	s.limiter.refund(clientIP(r))
	return nil
}

// checkLoginOrigin is checkOrigin for the sign-in forms, which carry no CSRF
// token: an opaque origin ("null": a sandboxed frame, a data: page) passes
// only when the browser's Fetch Metadata says the request is same-origin.
func (s *Server) checkLoginOrigin(r *http.Request) error {
	site := r.Header.Get("Sec-Fetch-Site")
	if site != "" && site != "same-origin" && site != "none" {
		return fmt.Errorf("%s request refused", site)
	}
	if r.Header.Get("Origin") == "null" && site != "same-origin" {
		return errors.New("origin null refused")
	}
	return s.checkOrigin(r)
}

// nextStage moves the session on once the user did what its stage asked
// (or after a password change, to the account's new epoch). It returns the
// request carrying the session now in force, for a page rendered next.
func (s *Server) nextStage(w http.ResponseWriter, r *http.Request, sess *session) *http.Request {
	u, ok := s.users.Get(sess.User)
	if !ok {
		return r
	}
	stage := stageDone
	switch {
	case u.MustChange:
		stage = stagePassword
	case !u.HasMFA() && s.engine.Config().Auth.Local.MFA == config.MFARequired:
		stage = stageEnroll
	}
	if stage != sess.Stage || u.Epoch != sess.Epoch {
		if ns, err := s.startSession(w, u.Name, methodLocal, u.Epoch, stage); err == nil {
			return r.WithContext(context.WithValue(r.Context(), ctxKey{}, ns))
		}
	}
	return r
}

func (s *Server) handleAccountPassword(w http.ResponseWriter, r *http.Request) {
	sess, u, ok := s.localUser(w, r)
	if !ok {
		return
	}
	if err := s.checkCurrent(r, u, r.PostFormValue("current")); err != nil {
		s.account(w, r, http.StatusBadRequest, err.Error())
		return
	}
	pw := r.PostFormValue("new")
	if pw != r.PostFormValue("confirm") {
		s.account(w, r, http.StatusBadRequest, "The two new passwords differ.")
		return
	}
	if _, err := s.users.SetPassword(u.Name, pw); err != nil {
		s.account(w, r, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.engine.Store.Append(store.Event{Kind: "auth", OK: true, Actor: u.Name, Message: u.Name + " changed their password (other sessions ended)"})
	s.nextStage(w, r, sess)
	s.setFlash(w, true, "Password changed. Your other browsers are signed out.")
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

// totpEnroll carries a new secret from the QR page to its confirmation,
// bound to the session (its CSRF token) and to the account's epoch.
type totpEnroll struct {
	User    string `json:"u"`
	Session string `json:"c"`
	Epoch   int    `json:"p"`
	Secret  string `json:"s"`
	Expires int64  `json:"e"`
}

type totpPage struct {
	base
	QR     template.URL // a data: URL certrelay drew
	Secret string
	Token  string
	Error  string
}

func (s *Server) totpPage(w http.ResponseWriter, r *http.Request, u *users.User, secret []byte, code int, msg string) {
	tok, err := s.signer.sign(purposeTOTPEnroll, totpEnroll{User: u.Name, Session: sessionOf(r).CSRF, Epoch: u.Epoch, Secret: base64.RawURLEncoding.EncodeToString(secret), Expires: time.Now().Add(15 * time.Minute).Unix()})
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Error", err.Error())
		return
	}
	issuer := "certrelay"
	if pu := s.engine.Config().PublicURL; pu != "" {
		if pu, err := url.Parse(pu); err == nil {
			issuer = "certrelay (" + pu.Hostname() + ")"
		}
	}
	var png template.URL
	if c, err := qr.Encode(users.TOTPURI(issuer, u.Name, secret), qr.M); err == nil {
		c.Scale = 5
		png = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(c.PNG())) //nolint:gosec // our own PNG
	}
	if code != http.StatusOK {
		w.WriteHeader(code)
	}
	s.render(w, "account-totp", totpPage{base: s.base(w, r, "Authenticator app", "account"), QR: png, Secret: groupsOf(users.TOTPSecretText(secret), 4), Token: tok, Error: msg})
}

func groupsOf(s string, n int) string {
	var parts []string
	for len(s) > n {
		parts = append(parts, s[:n])
		s = s[n:]
	}
	return strings.Join(append(parts, s), " ")
}

func (s *Server) handleTOTPNew(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.localUser(w, r)
	if !ok {
		return
	}
	if err := s.checkCurrent(r, u, r.PostFormValue("current")); err != nil {
		s.account(w, r, http.StatusBadRequest, err.Error())
		return
	}
	s.totpPage(w, r, u, users.NewTOTPSecret(), http.StatusOK, "")
}

type codesPage struct {
	base
	Codes []string
}

func (s *Server) showCodes(w http.ResponseWriter, r *http.Request, codes []string) {
	s.render(w, "account-codes", codesPage{base: s.base(w, r, "Recovery codes", "account"), Codes: codes})
}

func (s *Server) handleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	sess, u, ok := s.localUser(w, r)
	if !ok {
		return
	}
	var e totpEnroll
	if s.signer.verify(purposeTOTPEnroll, r.PostFormValue("token"), &e) != nil || e.User != u.Name || e.Session != sess.CSRF || e.Epoch != u.Epoch || time.Now().Unix() > e.Expires {
		s.account(w, r, http.StatusBadRequest, "The set-up took too long: start again.")
		return
	}
	secret, err := base64.RawURLEncoding.DecodeString(e.Secret)
	if err != nil || len(secret) != users.TOTPSecretSize {
		s.account(w, r, http.StatusBadRequest, "The set-up is damaged: start again.")
		return
	}
	codes, err := s.users.SetTOTP(u.Name, secret, r.PostFormValue("code"))
	if err != nil {
		s.totpPage(w, r, u, secret, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.engine.Store.Append(store.Event{Kind: "auth", OK: true, Actor: u.Name, Message: u.Name + " set up an authenticator app"})
	r = s.nextStage(w, r, sess)
	if codes != nil {
		s.showCodes(w, r, codes)
		return
	}
	s.setFlash(w, true, "Authenticator app set up.")
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (s *Server) handleTOTPRemove(w http.ResponseWriter, r *http.Request) {
	sess, u, ok := s.localUser(w, r)
	if !ok {
		return
	}
	if err := s.checkCurrent(r, u, r.PostFormValue("current")); err != nil {
		s.account(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.users.RemoveTOTP(u.Name); err != nil {
		s.account(w, r, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.engine.Store.Append(store.Event{Kind: "auth", OK: true, Actor: u.Name, Message: u.Name + " removed their authenticator app"})
	s.nextStage(w, r, sess)
	s.setFlash(w, true, "Authenticator app removed.")
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

type keyBeginRequest struct {
	Name    string `json:"name"`
	Current string `json:"current"`
}

func (s *Server) handleKeyBegin(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)
	if sess.Method != methodLocal {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "not a local account"})
		return
	}
	u, ok := s.users.Get(sess.User)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "signed out", "next": "/login"})
		return
	}
	var req keyBeginRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 60 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name the security key (1 to 60 characters): what it is, where it lives"})
		return
	}
	if err := s.checkCurrent(r, u, req.Current); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	wa, rpid, err := s.relyingParty()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	if err := s.users.NewWebAuthnID(u.Name); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	u, _ = s.users.Get(u.Name)
	var exclude []webauthn.Credential
	for _, k := range u.Keys {
		exclude = append(exclude, k.Credential)
	}
	opts, data, err := wa.BeginRegistration(users.WebAuthnUser{U: u, RPID: rpid}, webauthn.WithExclusions(webauthn.Credentials(exclude).CredentialDescriptors()))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.enrolls.put(sess.CSRF, &keyEnrollment{user: u.Name, name: req.Name, data: data, expires: time.Now().Add(pendingTTL)})
	writeJSON(w, http.StatusOK, opts)
}

func (s *Server) handleKeyFinish(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)
	e := s.enrolls.take(sess.CSRF, sess.User)
	if e == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "start adding the security key again"})
		return
	}
	u, ok := s.users.Get(sess.User)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "signed out", "next": "/login"})
		return
	}
	wa, rpid, err := s.relyingParty()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	answer, err := protocol.ParseCredentialCreationResponseBody(http.MaxBytesReader(w, r.Body, maxWebAuthnReq))
	var cred *webauthn.Credential
	if err == nil {
		cred, err = wa.CreateCredential(users.WebAuthnUser{U: u, RPID: rpid}, *e.data, answer)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "the security key was not added: " + err.Error()})
		return
	}
	codes, err := s.users.AddKey(u.Name, users.SecurityKey{Name: e.name, RPID: rpid, Credential: *cred})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	_ = s.engine.Store.Append(store.Event{Kind: "auth", OK: true, Actor: u.Name, Message: fmt.Sprintf("%s added the security key %q", u.Name, e.name)})
	s.nextStage(w, r, sess)
	next := "/account"
	if codes != nil {
		next = "/account/codes/" + s.reveals.put(u.Name, codes)
	} else {
		s.setFlash(w, true, "Security key added.")
	}
	writeJSON(w, http.StatusOK, map[string]string{"next": next})
}

func (s *Server) handleKeyRemove(w http.ResponseWriter, r *http.Request) {
	sess, u, ok := s.localUser(w, r)
	if !ok {
		return
	}
	if err := s.checkCurrent(r, u, r.PostFormValue("current")); err != nil {
		s.account(w, r, http.StatusBadRequest, err.Error())
		return
	}
	id := r.PostFormValue("id")
	name := id
	for _, k := range u.Keys {
		if users.KeyID(k) == id {
			name = k.Name
		}
	}
	if err := s.users.RemoveKey(u.Name, id); err != nil {
		s.account(w, r, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.engine.Store.Append(store.Event{Kind: "auth", OK: true, Actor: u.Name, Message: fmt.Sprintf("%s removed the security key %q", u.Name, name)})
	s.nextStage(w, r, sess)
	s.setFlash(w, true, "Security key removed.")
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (s *Server) handleRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.localUser(w, r)
	if !ok {
		return
	}
	if err := s.checkCurrent(r, u, r.PostFormValue("current")); err != nil {
		s.account(w, r, http.StatusBadRequest, err.Error())
		return
	}
	codes, err := s.users.NewRecoveryCodes(u.Name)
	if err != nil {
		s.account(w, r, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.engine.Store.Append(store.Event{Kind: "auth", OK: true, Actor: u.Name, Message: u.Name + " made new recovery codes (the old ones stopped working)"})
	s.showCodes(w, r, codes)
}

func (s *Server) handleRevealCodes(w http.ResponseWriter, r *http.Request) {
	codes := s.reveals.take(r.PathValue("id"), sessionOf(r).User)
	if codes == nil {
		s.setFlash(w, false, "Those recovery codes were already shown. Make new ones if you did not keep them.")
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	s.showCodes(w, r, codes)
}

// ---- user management (any signed-in user: certrelay has one role)

type userRow struct {
	Name       string
	CreatedAt  time.Time
	LastLogin  time.Time
	MustChange bool
	TOTP       bool
	Keys       int
	Recovery   int
	Self       bool
}

type usersPage struct {
	base
	Users       []userRow
	MFARequired bool
	Created     string // name whose temporary password is shown
	Password    string
	Error       string
}

func (s *Server) usersPage(w http.ResponseWriter, r *http.Request, code int, p usersPage) {
	if !s.engine.Config().Auth.LocalEnabled() {
		s.renderError(w, r, http.StatusNotFound, "No local accounts", "auth.local is not enabled in the configuration.")
		return
	}
	sess := sessionOf(r)
	p.base = s.base(w, r, "Users", "users")
	p.MFARequired = s.engine.Config().Auth.Local.MFA == config.MFARequired
	for _, u := range s.users.List() {
		row := userRow{Name: u.Name, CreatedAt: u.CreatedAt, MustChange: u.MustChange, TOTP: u.TOTPAddedAt != nil, Keys: len(u.Keys), Recovery: len(u.RecoveryCodes), Self: sess.Method == methodLocal && sess.User == u.Name}
		if u.LastLogin != nil {
			row.LastLogin = *u.LastLogin
		}
		p.Users = append(p.Users, row)
	}
	if code != http.StatusOK {
		w.WriteHeader(code)
	}
	s.render(w, "users", p)
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	s.usersPage(w, r, http.StatusOK, usersPage{})
}

func (s *Server) handleUserAdd(w http.ResponseWriter, r *http.Request) {
	if !s.engine.Config().Auth.LocalEnabled() {
		http.NotFound(w, r)
		return
	}
	name := strings.ToLower(strings.TrimSpace(r.PostFormValue("name")))
	pw, err := s.users.Add(name)
	if err != nil {
		s.usersPage(w, r, http.StatusBadRequest, usersPage{Error: err.Error()})
		return
	}
	actor := sessionOf(r).User
	_ = s.engine.Store.Append(store.Event{Kind: "auth", OK: true, Actor: actor, Message: fmt.Sprintf("%s created the account %s", actor, name)})
	s.usersPage(w, r, http.StatusOK, usersPage{Created: name, Password: pw})
}

func (s *Server) handleUserReset(w http.ResponseWriter, r *http.Request) {
	if !s.engine.Config().Auth.LocalEnabled() {
		http.NotFound(w, r)
		return
	}
	name := r.PathValue("name")
	sess := sessionOf(r)
	if sess.Method == methodLocal && sess.User == name {
		s.usersPage(w, r, http.StatusBadRequest, usersPage{Error: "Change your own password and factors on your account page."})
		return
	}
	pw, err := s.users.Reset(name)
	if err != nil {
		s.usersPage(w, r, http.StatusBadRequest, usersPage{Error: err.Error()})
		return
	}
	_ = s.engine.Store.Append(store.Event{Kind: "auth", OK: true, Actor: sess.User, Message: fmt.Sprintf("%s reset the account %s (temporary password, second factors removed)", sess.User, name)})
	s.usersPage(w, r, http.StatusOK, usersPage{Created: name, Password: pw})
}

func (s *Server) handleUserDelete(w http.ResponseWriter, r *http.Request) {
	if !s.engine.Config().Auth.LocalEnabled() {
		http.NotFound(w, r)
		return
	}
	name := r.PathValue("name")
	sess := sessionOf(r)
	if sess.Method == methodLocal && sess.User == name {
		s.usersPage(w, r, http.StatusBadRequest, usersPage{Error: "You cannot delete your own account."})
		return
	}
	if err := s.users.Delete(name); err != nil {
		s.usersPage(w, r, http.StatusBadRequest, usersPage{Error: err.Error()})
		return
	}
	_ = s.engine.Store.Append(store.Event{Kind: "auth", OK: true, Actor: sess.User, Message: fmt.Sprintf("%s deleted the account %s", sess.User, name)})
	s.setFlash(w, true, "Account %s deleted.", name)
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}
