// Package acme obtains certificates with lego, keeping the account in the store.
package acme

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	legoacme "github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/acme/api"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/registration"

	"gitlab.sw-servers.net/swenske/certrelay/internal/store"
)

// Client talks to one ACME directory with one account.
type Client struct {
	Directory string
	Email     string
	UserAgent string
	Store     *store.Store
}

// Order is what to ask for.
type Order struct {
	Domains        []string
	KeyType        string // ec256, rsa2048...
	PreferredChain string
	Profile        string
	Provider       challenge.Provider
	// Replaces is the certificate being renewed: with ARI the CA links the two
	// (and exempts the renewal from some rate limits).
	Replaces *x509.Certificate
}

// Result is an issued certificate.
type Result struct {
	FullChain []byte
	Key       []byte
	CertURL   string
}

type user struct {
	email string
	key   crypto.Signer
	reg   *legoacme.ExtendedAccount
}

func (u *user) GetEmail() string                           { return u.email }
func (u *user) GetRegistration() *legoacme.ExtendedAccount { return u.reg }
func (u *user) GetPrivateKey() crypto.Signer               { return u.key }

// dnsMu guards lego's process-wide DNS client.
var dnsMu sync.Mutex

// SetResolvers points lego's zone lookups and propagation checks at resolvers
// (host:port). Call it once at start and whenever the configuration changes.
func SetResolvers(resolvers []string) {
	dnsMu.Lock()
	defer dnsMu.Unlock()
	opts := dns01.NewOptions()
	opts.RecursiveNameservers = resolvers
	opts.Timeout = 10 * time.Second
	dns01.SetDefaultClient(dns01.NewClient(opts))
}

func (c *Client) client(ctx context.Context) (*lego.Client, error) {
	key, err := c.Store.AccountKey()
	if err != nil {
		return nil, fmt.Errorf("account key: %w", err)
	}
	u := &user{email: c.Email, key: key}
	if raw := c.Store.Registration(c.Directory); raw != nil {
		var reg legoacme.ExtendedAccount
		if json.Unmarshal(raw, &reg) == nil && reg.Location != "" {
			u.reg = &reg
		}
	}
	cfg := lego.NewConfig(u)
	cfg.CADirURL = c.Directory
	cfg.UserAgent = c.UserAgent
	cl, err := lego.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("ACME directory %s: %w", c.Directory, err)
	}
	if u.reg == nil {
		reg, err := cl.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("ACME registration: %w", err)
		}
		raw, _ := json.Marshal(reg)
		if err := c.Store.SaveRegistration(c.Directory, raw); err != nil {
			return nil, err
		}
		u.reg = reg
	}
	return cl, nil
}

// Obtain orders a new certificate (and a new key).
func (c *Client) Obtain(ctx context.Context, o Order) (*Result, error) {
	cl, err := c.client(ctx)
	if err != nil {
		return nil, err
	}
	if err := cl.Challenge.SetDNS01Provider(o.Provider); err != nil {
		return nil, err
	}
	kt, err := certcrypto.ToKeyType(strings.ToUpper(o.KeyType))
	if err != nil {
		return nil, err
	}
	req := certificate.ObtainRequest{
		Domains:        o.Domains,
		KeyType:        kt,
		Bundle:         true,
		PreferredChain: o.PreferredChain,
		Profile:        o.Profile,
	}
	if o.Replaces != nil {
		if id, err := api.MakeARICertID(o.Replaces); err == nil {
			req.ReplacesCertID = id
		}
	}
	res, err := cl.Certificate.Obtain(ctx, req)
	if err != nil && req.ReplacesCertID != "" && strings.Contains(err.Error(), "replaces") {
		// the CA refused the link (e.g. already replaced): order a plain one
		req.ReplacesCertID = ""
		res, err = cl.Certificate.Obtain(ctx, req)
	}
	if err != nil {
		return nil, err
	}
	return &Result{FullChain: res.Certificate, Key: res.PrivateKey, CertURL: res.CertURL}, nil
}

// Window is the CA's suggested renewal window for a certificate.
type Window struct {
	Start, End     time.Time
	ExplanationURL string
	RetryAfter     time.Duration
}

// ErrNoARI means the CA publishes no renewal information.
var ErrNoARI = api.ErrNoARI

// RenewalWindow asks the CA when to renew leaf (RFC 9773).
func (c *Client) RenewalWindow(ctx context.Context, leaf *x509.Certificate) (*Window, error) {
	cl, err := c.client(ctx)
	if err != nil {
		return nil, err
	}
	info, err := cl.Certificate.GetRenewalInfo(ctx, leaf)
	if err != nil {
		if errors.Is(err, api.ErrNoARI) {
			return nil, ErrNoARI
		}
		return nil, err
	}
	return &Window{
		Start:          info.SuggestedWindow.Start,
		End:            info.SuggestedWindow.End,
		ExplanationURL: info.ExplanationURL,
		RetryAfter:     info.RetryAfter,
	}, nil
}
