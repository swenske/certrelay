package web

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"gitlab.sw-servers.net/swenske/certrelay/internal/config"
	"gitlab.sw-servers.net/swenske/certrelay/internal/store"
)

const (
	sessionCookie = "certrelay_session"
	loginCookie   = "certrelay_login"
	flashCookie   = "certrelay_flash"
)

// session is what the signed cookie carries.
type session struct {
	User    string `json:"u"`
	CSRF    string `json:"c"`
	Expires int64  `json:"e"`
}

type signer struct{ key []byte }

func (s signer) sign(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(b)
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func (s signer) verify(token string, v any) error {
	payload, sig, ok := strings.Cut(token, ".")
	if !ok {
		return errors.New("malformed")
	}
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(payload))
	want := mac.Sum(nil)
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, want) {
		return errors.New("bad signature")
	}
	b, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func randomToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Server) setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   int(maxAge.Seconds()),
		HttpOnly: true,
		Secure:   s.tls,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.tls, SameSite: http.SameSiteLaxMode})
}

// currentSession returns the signed-in session, or nil.
func (s *Server) currentSession(r *http.Request) *session {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	var sess session
	if s.signer.verify(c.Value, &sess) != nil || time.Now().Unix() > sess.Expires || sess.User == "" {
		return nil
	}
	return &sess
}

func (s *Server) startSession(w http.ResponseWriter, user string) (*session, error) {
	life := s.engine.Config().Auth.SessionLifetime.D()
	sess := &session{User: user, CSRF: randomToken(), Expires: time.Now().Add(life).Unix()}
	v, err := s.signer.sign(sess)
	if err != nil {
		return nil, err
	}
	s.setCookie(w, sessionCookie, v, life)
	return sess, nil
}

// ---- flash messages (one-shot, signed)

type flash struct {
	OK      bool   `json:"ok"`
	Message string `json:"m"`
}

func (s *Server) setFlash(w http.ResponseWriter, ok bool, format string, args ...any) {
	v, err := s.signer.sign(flash{OK: ok, Message: fmt.Sprintf(format, args...)})
	if err == nil {
		s.setCookie(w, flashCookie, v, time.Minute)
	}
}

func (s *Server) takeFlash(w http.ResponseWriter, r *http.Request) *flash {
	c, err := r.Cookie(flashCookie)
	if err != nil {
		return nil
	}
	s.clearCookie(w, flashCookie)
	var f flash
	if s.signer.verify(c.Value, &f) != nil {
		return nil
	}
	return &f
}

// ---- OIDC

type oidcClient struct {
	key      string
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	oauth    oauth2.Config
}

type oidcCache struct {
	mu sync.Mutex
	c  *oidcClient
}

func (s *Server) oidc(ctx context.Context) (*oidcClient, *config.OIDC, error) {
	cfg := s.engine.Config()
	o := cfg.Auth.OIDC
	if o == nil {
		return nil, nil, errors.New("OIDC is not configured")
	}
	secret, err := os.ReadFile(o.ClientSecretFile)
	if err != nil {
		return nil, nil, fmt.Errorf("client_secret_file: %w", err)
	}
	key := strings.Join([]string{o.Issuer, o.ClientID, string(secret), cfg.PublicURL, strings.Join(o.Scopes, " ")}, "\x00")
	s.oidcCache.mu.Lock()
	defer s.oidcCache.mu.Unlock()
	if c := s.oidcCache.c; c != nil && c.key == key {
		return c, o, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	p, err := oidc.NewProvider(ctx, o.Issuer)
	if err != nil {
		return nil, nil, fmt.Errorf("OIDC discovery at %s: %w", o.Issuer, err)
	}
	c := &oidcClient{
		key:      key,
		provider: p,
		verifier: p.Verifier(&oidc.Config{ClientID: o.ClientID}),
		oauth: oauth2.Config{
			ClientID:     o.ClientID,
			ClientSecret: strings.TrimSpace(string(secret)),
			Endpoint:     p.Endpoint(),
			RedirectURL:  strings.TrimRight(cfg.PublicURL, "/") + "/auth/callback",
			Scopes:       o.Scopes,
		},
	}
	s.oidcCache.c = c
	return c, o, nil
}

type loginState struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Next     string `json:"r"`
	Expires  int64  `json:"e"`
}

func (s *Server) handleAuthStart(w http.ResponseWriter, r *http.Request) {
	c, _, err := s.oidc(r.Context())
	if err != nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Sign-in is unavailable", err.Error())
		return
	}
	ls := loginState{State: randomToken(), Nonce: randomToken(), Verifier: oauth2.GenerateVerifier(), Next: safeNext(r.URL.Query().Get("next")), Expires: time.Now().Add(10 * time.Minute).Unix()}
	v, err := s.signer.sign(ls)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Sign-in failed", err.Error())
		return
	}
	s.setCookie(w, loginCookie, v, 10*time.Minute)
	http.Redirect(w, r, c.oauth.AuthCodeURL(ls.State, oauth2.S256ChallengeOption(ls.Verifier), oidc.Nonce(ls.Nonce)), http.StatusFound)
}

func (s *Server) handleAuthCallback(w http.ResponseWriter, r *http.Request) {
	refuse := func(why string) {
		_ = s.engine.Store.Append(store.Event{Kind: "auth", OK: false, Message: "sign-in refused: " + why})
		s.renderError(w, r, http.StatusForbidden, "Sign-in refused", why)
	}
	ck, err := r.Cookie(loginCookie)
	if err != nil {
		refuse("the sign-in took too long or cookies are blocked; try again")
		return
	}
	s.clearCookie(w, loginCookie)
	var ls loginState
	if s.signer.verify(ck.Value, &ls) != nil || time.Now().Unix() > ls.Expires {
		refuse("the sign-in expired; try again")
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		refuse("the identity provider answered " + e + ": " + r.URL.Query().Get("error_description"))
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("state")), []byte(ls.State)) != 1 {
		refuse("state mismatch")
		return
	}
	c, o, err := s.oidc(r.Context())
	if err != nil {
		refuse(err.Error())
		return
	}
	tok, err := c.oauth.Exchange(r.Context(), r.URL.Query().Get("code"), oauth2.VerifierOption(ls.Verifier))
	if err != nil {
		refuse("code exchange: " + err.Error())
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		refuse("no ID token in the answer")
		return
	}
	idt, err := c.verifier.Verify(r.Context(), raw)
	if err != nil {
		refuse("ID token: " + err.Error())
		return
	}
	if idt.Nonce != ls.Nonce {
		refuse("nonce mismatch")
		return
	}
	claims := map[string]any{}
	_ = idt.Claims(&claims)
	if claims[o.UsernameClaim] == nil || (len(o.AllowedGroups) > 0 && claims["groups"] == nil) {
		if ui, err := c.provider.UserInfo(r.Context(), oauth2.StaticTokenSource(tok)); err == nil {
			extra := map[string]any{}
			if ui.Claims(&extra) == nil {
				for k, v := range extra {
					if _, ok := claims[k]; !ok {
						claims[k] = v
					}
				}
			}
		}
	}
	user, _ := claims[o.UsernameClaim].(string)
	email, _ := claims["email"].(string)
	if user == "" {
		user = email
	}
	if user == "" {
		user = idt.Subject
	}
	if !allowed(o, user, email, claims["groups"]) {
		refuse(fmt.Sprintf("%s is not allowed (auth.oidc.allowed_users / allowed_groups)", user))
		return
	}
	if _, err := s.startSession(w, user); err != nil {
		refuse(err.Error())
		return
	}
	_ = s.engine.Store.Append(store.Event{Kind: "auth", OK: true, Actor: user, Message: user + " signed in"})
	http.Redirect(w, r, ls.Next, http.StatusFound)
}

func allowed(o *config.OIDC, user, email string, groups any) bool {
	for _, a := range o.AllowedUsers {
		if strings.EqualFold(a, user) || (email != "" && strings.EqualFold(a, email)) {
			return true
		}
	}
	var gs []string
	switch g := groups.(type) {
	case []any:
		for _, x := range g {
			if s, ok := x.(string); ok {
				gs = append(gs, s)
			}
		}
	case string:
		gs = strings.Split(g, ",")
	}
	for _, a := range o.AllowedGroups {
		if slices.ContainsFunc(gs, func(g string) bool { return strings.EqualFold(strings.TrimSpace(g), a) }) {
			return true
		}
	}
	return false
}

// safeNext keeps redirects on this site.
func safeNext(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/\\") {
		return "/"
	}
	if u, err := url.Parse(next); err != nil || u.Host != "" || u.Scheme != "" {
		return "/"
	}
	return next
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.clearCookie(w, sessionCookie)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
