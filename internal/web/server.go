// Package web is certrelay's web UI: server-rendered pages, no JavaScript,
// OIDC sign-in, CSRF-protected actions.
package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"gitlab.sw-servers.net/swenske/certrelay/internal/config"
	"gitlab.sw-servers.net/swenske/certrelay/internal/engine"
)

//go:embed templates/*.html static/*
var assets embed.FS

// Server serves the UI.
type Server struct {
	engine    *engine.Engine
	log       *slog.Logger
	tmpl      *template.Template
	signer    signer
	tls       bool
	local     bool
	oidcCache oidcCache
	selfCert  *tls.Certificate

	certMu   sync.Mutex
	certSer  string
	certTLS  *tls.Certificate
	certRead time.Time
}

// New prepares the server for the engine's configuration.
func New(e *engine.Engine, log *slog.Logger) (*Server, error) {
	key, err := e.Store.SessionKey()
	if err != nil {
		return nil, err
	}
	cfg := e.Config()
	s := &Server{
		engine: e,
		log:    log,
		signer: signer{key: key},
		tls:    cfg.UICertificate != "",
		local:  cfg.Auth.OIDC == nil,
	}
	if s.local && !config.IsLoopback(cfg.Listen) {
		return nil, fmt.Errorf("refusing to serve %s without auth.oidc", cfg.Listen)
	}
	s.tmpl, err = template.New("").Funcs(funcs).ParseFS(assets, "templates/*.html")
	if err != nil {
		return nil, err
	}
	return s, nil
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(assets, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		s.engine.WriteMetrics(w)
	})
	mux.HandleFunc("GET /login", s.handleLogin)
	mux.HandleFunc("GET /auth/start", s.handleAuthStart)
	mux.HandleFunc("GET /auth/callback", s.handleAuthCallback)
	mux.HandleFunc("POST /logout", s.authed(s.handleLogout))

	mux.HandleFunc("GET /{$}", s.authed(s.handleDashboard))
	mux.HandleFunc("GET /certificates/{name}", s.authed(s.handleCertificate))
	mux.HandleFunc("GET /targets/{name}", s.authed(s.handleTarget))
	mux.HandleFunc("GET /events", s.authed(s.handleEvents))
	mux.HandleFunc("GET /config", s.authed(s.handleConfig))
	mux.HandleFunc("GET /import", s.authed(s.handleImportForm))
	mux.HandleFunc("GET /setup", s.authed(s.handleSetup))

	mux.HandleFunc("POST /certificates/{name}/renew", s.authed(s.handleRenew))
	mux.HandleFunc("POST /certificates/{name}/deploy", s.authed(s.handleDeploy))
	mux.HandleFunc("POST /cycle", s.authed(s.handleCycle))
	mux.HandleFunc("POST /targets/{name}/scan", s.authed(s.handleScan))
	mux.HandleFunc("POST /targets/{name}/pin", s.authed(s.handlePin))
	mux.HandleFunc("POST /targets/{name}/status", s.authed(s.handleTargetStatus))
	mux.HandleFunc("POST /config", s.authed(s.handleConfigSave))
	mux.HandleFunc("POST /config/reload", s.authed(s.handleConfigReload))
	mux.HandleFunc("POST /import", s.authed(s.handleImport))
	return s.headers(mux)
}

// headers sets the security headers on every answer.
func (s *Server) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if s.tls {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

type ctxKey struct{}

// authed requires a session; POSTs also need the CSRF token and a same-origin request.
func (s *Server) authed(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := s.currentSession(r)
		if sess == nil && s.local {
			var err error
			if sess, err = s.startSession(w, "local"); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if r.Method == http.MethodPost {
				// a POST without a session cookie cannot carry its token
				http.Error(w, "session expired, reload the page", http.StatusForbidden)
				return
			}
		}
		if sess == nil {
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
				return
			}
			http.Error(w, "sign in first", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost {
			if err := s.checkOrigin(r); err != nil {
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
			if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(sess.CSRF)) != 1 {
				http.Error(w, "the form is stale (CSRF token mismatch): reload the page", http.StatusForbidden)
				return
			}
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, sess)))
	}
}

func (s *Server) checkOrigin(r *http.Request) error {
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return errors.New("cross-site request refused")
	}
	origin := r.Header.Get("Origin")
	if origin == "" || origin == "null" {
		return nil
	}
	if pu := s.engine.Config().PublicURL; pu != "" && strings.EqualFold(strings.TrimRight(pu, "/"), origin) {
		return nil
	}
	u, err := url.Parse(origin)
	if err == nil && strings.EqualFold(u.Host, r.Host) {
		return nil
	}
	return fmt.Errorf("origin %s refused", origin)
}

func sessionOf(r *http.Request) *session {
	s, _ := r.Context().Value(ctxKey{}).(*session)
	return s
}

// ---- TLS

// TLSConfig serves the managed ui_certificate, or a self-signed one until it exists.
func (s *Server) TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: s.getCertificate}
}

func (s *Server) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.certMu.Lock()
	defer s.certMu.Unlock()
	if s.certTLS != nil && time.Since(s.certRead) < time.Minute {
		return s.certTLS, nil
	}
	name := s.engine.Config().UICertificate
	if c, err := s.engine.Store.Cert(name); err == nil && c != nil {
		if c.Meta.Serial != s.certSer {
			if kp, err := tls.X509KeyPair(c.FullChain, c.Key); err == nil {
				s.certTLS, s.certSer = &kp, c.Meta.Serial
			}
		}
		s.certRead = time.Now()
		if s.certTLS != nil {
			return s.certTLS, nil
		}
	}
	if s.selfCert == nil {
		c, err := selfSigned(s.engine.Config().PublicURL)
		if err != nil {
			return nil, err
		}
		s.selfCert = c
	}
	return s.selfCert, nil
}

func selfSigned(publicURL string) (*tls.Certificate, error) {
	host := "certrelay"
	if u, err := url.Parse(publicURL); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: host + " (certrelay, self-signed until its certificate exists)"},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, nil
}

// UsesTLS says whether the UI is served over TLS.
func (s *Server) UsesTLS() bool { return s.tls }
