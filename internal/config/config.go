// Package config is certrelay's server configuration: which certificates to
// obtain, where to push them and how to check they are served.
//
// Secrets never live in this file: it names the files that hold them, so the
// configuration can be shown, edited in the web UI and kept in git.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"
	"golang.org/x/crypto/ssh"

	"gitlab.sw-servers.net/swenske/certrelay/internal/duration"
)

// Config is the whole configuration file.
type Config struct {
	// Listen is the web UI address, e.g. ":8443" or "127.0.0.1:8080".
	Listen string `yaml:"listen"`
	// PublicURL is how browsers reach the UI (OIDC redirect, CSRF origin check).
	PublicURL string `yaml:"public_url"`
	// UICertificate serves the UI over TLS with one of the managed certificates
	// (a self-signed one until it exists). Empty: plain HTTP, loopback only.
	UICertificate string `yaml:"ui_certificate"`
	// StateDir holds the ACME account, the certificates and the history.
	StateDir string `yaml:"state_dir"`

	ACME         ACME                    `yaml:"acme"`
	DNSProviders map[string]*DNSProvider `yaml:"dns_providers"`
	Certificates []*Certificate          `yaml:"certificates"`
	Targets      []*Target               `yaml:"targets"`
	SSH          SSH                     `yaml:"ssh"`
	Notify       Notify                  `yaml:"notify"`
	Schedule     Schedule                `yaml:"schedule"`
	Auth         Auth                    `yaml:"auth"`
}

// ACME is the certificate authority and the account used with it.
type ACME struct {
	Directory string `yaml:"directory"`
	Email     string `yaml:"email"`
	// DNSResolvers find the zone and watch the challenge propagate. Public
	// resolvers by default: a split-horizon LAN resolver would show the
	// internal copy of the zone and the challenge would never appear.
	DNSResolvers []string `yaml:"dns_resolvers"`
	// RenewBefore is used when the CA gives no renewal window (ARI):
	// renew when less than this is left (default: a third of the lifetime).
	RenewBefore duration.Duration `yaml:"renew_before"`
}

// DNSProvider answers DNS-01 challenges.
type DNSProvider struct {
	Type      string `yaml:"type"` // gandi
	TokenFile string `yaml:"token_file"`
	// TokenExpires warns before the token stops working (Gandi PATs expire).
	TokenExpires string `yaml:"token_expires"` // YYYY-MM-DD
	TTL          int    `yaml:"ttl"`
}

// Certificate is one certificate to obtain and distribute.
type Certificate struct {
	Name           string   `yaml:"name"`
	Domains        []string `yaml:"domains"`
	KeyType        string   `yaml:"key_type"` // ec256 (default), ec384, rsa2048, rsa3072, rsa4096
	DNSProvider    string   `yaml:"dns_provider"`
	PreferredChain string   `yaml:"preferred_chain"`
	Profile        string   `yaml:"profile"` // ACME profile, e.g. "tlsserver" or "shortlived"
	Targets        []string `yaml:"targets"`
}

// Target is a host running the receiver.
type Target struct {
	Name string `yaml:"name"`
	Host string `yaml:"host"`
	Port int    `yaml:"port"`
	User string `yaml:"user"`
	// HostKey pins the server's SSH host key ("ssh-ed25519 AAAA..."). Mandatory:
	// the private key is sent over this connection.
	HostKey string `yaml:"host_key"`
	// Verify lists TLS endpoints that must serve the new certificate after the push.
	Verify []Endpoint `yaml:"verify"`
	// VerifyWait is how long a reload may take to show (default 60s).
	VerifyWait duration.Duration `yaml:"verify_wait"`
}

// Endpoint is a TLS service to check.
type Endpoint struct {
	Address    string `yaml:"address"`     // host:port to connect to
	ServerName string `yaml:"server_name"` // SNI; default: the host part of Address
	StartTLS   string `yaml:"starttls"`    // "" (TLS from the first byte) or "smtp"
}

// SSH is the client side of the pushes.
type SSH struct {
	PrivateKeyFile string            `yaml:"private_key_file"`
	Timeout        duration.Duration `yaml:"timeout"`
}

// Notify says who hears about failures and successes.
type Notify struct {
	Ntfy *Ntfy `yaml:"ntfy"`
	// KumaPushURLFile holds an Uptime Kuma push URL, called after every check
	// cycle (up when everything is fine, down with the reason otherwise).
	KumaPushURLFile string `yaml:"kuma_push_url_file"`
}

// Ntfy publishes to an ntfy topic.
type Ntfy struct {
	URL       string `yaml:"url"`
	Topic     string `yaml:"topic"`
	TokenFile string `yaml:"token_file"`
	Successes bool   `yaml:"successes"` // also announce renewals and deployments
}

// Schedule is how often the work is checked.
type Schedule struct {
	CheckEvery duration.Duration `yaml:"check_every"` // default 6h
}

// Auth protects the web UI: local accounts, an OpenID Connect provider, or both.
type Auth struct {
	Local *Local `yaml:"local"`
	OIDC  *OIDC  `yaml:"oidc"`
	// SessionLifetime of a signed-in browser (default 12h).
	SessionLifetime duration.Duration `yaml:"session_lifetime"`
}

// MFA policies of local accounts.
const (
	MFARequired = "required" // an account without a second factor sets one up first
	MFAOptional = "optional"
)

// Local accounts: a user name and password, then a second factor (an
// authenticator app or a security key). They live in state_dir/users.json;
// `certrelay user add NAME` makes the first one.
type Local struct {
	Enabled bool `yaml:"enabled"`
	// MFA: "required" (default) or "optional".
	MFA string `yaml:"mfa"`
}

// LocalEnabled reports whether local accounts can sign in.
func (a Auth) LocalEnabled() bool { return a.Local != nil && a.Local.Enabled }

// Open reports whether the UI has no sign-in at all (loopback only).
func (a Auth) Open() bool { return a.OIDC == nil && !a.LocalEnabled() }

// OIDC signs users in through an OpenID Connect provider.
type OIDC struct {
	Issuer           string   `yaml:"issuer"`
	ClientID         string   `yaml:"client_id"`
	ClientSecretFile string   `yaml:"client_secret_file"`
	Scopes           []string `yaml:"scopes"`
	// UsernameClaim names the claim shown and matched (default "preferred_username",
	// Synology uses "username").
	UsernameClaim string   `yaml:"username_claim"`
	AllowedUsers  []string `yaml:"allowed_users"`
	AllowedGroups []string `yaml:"allowed_groups"`
}

var nameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)

// Parse decodes and validates a configuration, filling the defaults.
func Parse(data []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the configuration is empty")
		}
		return nil, err
	}
	c.defaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Load reads a configuration file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func (c *Config) defaults() {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8080"
	}
	if c.StateDir == "" {
		c.StateDir = "/var/lib/certrelay"
	}
	if c.ACME.Directory == "" {
		c.ACME.Directory = "https://acme-v02.api.letsencrypt.org/directory"
	}
	if len(c.ACME.DNSResolvers) == 0 {
		c.ACME.DNSResolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	for _, p := range c.DNSProviders {
		if p != nil && p.TTL == 0 {
			p.TTL = 300
		}
	}
	for _, crt := range c.Certificates {
		if crt != nil && crt.KeyType == "" {
			crt.KeyType = "ec256"
		}
	}
	for _, t := range c.Targets {
		if t == nil {
			continue
		}
		if t.Port == 0 {
			t.Port = 22
		}
		if t.User == "" {
			t.User = "certrelay"
		}
		if t.VerifyWait == 0 {
			t.VerifyWait = duration.Duration(60 * time.Second)
		}
		for i := range t.Verify {
			if t.Verify[i].ServerName == "" {
				host, _, err := net.SplitHostPort(t.Verify[i].Address)
				if err == nil {
					t.Verify[i].ServerName = host
				}
			}
		}
	}
	if c.SSH.Timeout == 0 {
		c.SSH.Timeout = duration.Duration(30 * time.Second)
	}
	if c.Schedule.CheckEvery == 0 {
		c.Schedule.CheckEvery = duration.Duration(6 * time.Hour)
	}
	if c.Auth.SessionLifetime == 0 {
		c.Auth.SessionLifetime = duration.Duration(12 * time.Hour)
	}
	if l := c.Auth.Local; l != nil && l.MFA == "" {
		l.MFA = MFARequired
	}
	if o := c.Auth.OIDC; o != nil {
		if len(o.Scopes) == 0 {
			o.Scopes = []string{"openid", "email"}
		}
		if o.UsernameClaim == "" {
			o.UsernameClaim = "preferred_username"
		}
	}
}

// KeyTypes accepted in certificates[].key_type.
var KeyTypes = []string{"ec256", "ec384", "rsa2048", "rsa3072", "rsa4096"}

// Validate checks the configuration as a whole.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		add("listen %q: %v", c.Listen, err)
	}
	if c.PublicURL != "" {
		u, err := url.Parse(c.PublicURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || (u.Path != "" && u.Path != "/") {
			add("public_url %q must be an http(s) origin such as https://certrelay.example.net", c.PublicURL)
		}
	}
	if c.Auth.Open() && !IsLoopback(c.Listen) {
		add("listen %q is reachable from the network but no sign-in is set: enable auth.local or auth.oidc, or listen on 127.0.0.1 and use an SSH tunnel", c.Listen)
	}
	if l := c.Auth.Local; l != nil && l.MFA != MFARequired && l.MFA != MFAOptional {
		add("auth.local.mfa must be %q or %q, not %q", MFARequired, MFAOptional, l.MFA)
	}
	if o := c.Auth.OIDC; o != nil {
		if o.Issuer == "" || o.ClientID == "" || o.ClientSecretFile == "" {
			add("auth.oidc needs issuer, client_id and client_secret_file")
		}
		if c.PublicURL == "" {
			add("auth.oidc needs public_url (the redirect URL is built from it)")
		}
		if len(o.AllowedUsers) == 0 && len(o.AllowedGroups) == 0 {
			add("auth.oidc needs allowed_users or allowed_groups: nobody would be let in")
		}
		if !slices.Contains(o.Scopes, "openid") {
			add("auth.oidc.scopes must include openid")
		}
	}
	if !strings.HasPrefix(c.ACME.Directory, "https://") {
		add("acme.directory must be an https URL")
	}
	if c.ACME.Email != "" && !strings.Contains(c.ACME.Email, "@") {
		add("acme.email %q is not an address", c.ACME.Email)
	}
	for _, r := range c.ACME.DNSResolvers {
		if _, _, err := net.SplitHostPort(r); err != nil {
			add("acme.dns_resolvers: %q must be host:port", r)
		}
	}

	for name, p := range c.DNSProviders {
		if p == nil {
			add("dns_providers.%s is empty", name)
			continue
		}
		if p.Type != "gandi" {
			add("dns_providers.%s: unknown type %q (gandi)", name, p.Type)
		}
		if p.TokenFile == "" {
			add("dns_providers.%s: token_file is mandatory", name)
		}
		if p.TokenExpires != "" {
			if _, err := time.Parse(time.DateOnly, p.TokenExpires); err != nil {
				add("dns_providers.%s: token_expires %q must be YYYY-MM-DD", name, p.TokenExpires)
			}
		}
	}

	targets := map[string]*Target{}
	for i, t := range c.Targets {
		if t == nil {
			add("targets[%d] is empty", i)
			continue
		}
		where := fmt.Sprintf("target %q", t.Name)
		if !nameRE.MatchString(t.Name) {
			add("targets[%d]: name %q must be letters, digits, dot, dash or underscore", i, t.Name)
		}
		if targets[t.Name] != nil {
			add("%s is defined twice", where)
		}
		targets[t.Name] = t
		if t.Host == "" {
			add("%s: host is mandatory", where)
		}
		if t.Port < 1 || t.Port > 65535 {
			add("%s: port %d", where, t.Port)
		}
		if t.HostKey == "" {
			add("%s: host_key is mandatory (scan it from the web UI or with ssh-keyscan, then check its fingerprint)", where)
		} else if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(t.HostKey)); err != nil {
			add("%s: host_key: %v", where, err)
		}
		for _, e := range t.Verify {
			if _, _, err := net.SplitHostPort(e.Address); err != nil {
				add("%s: verify address %q must be host:port", where, e.Address)
			}
			if e.StartTLS != "" && e.StartTLS != "smtp" {
				add("%s: verify %s: starttls must be empty or \"smtp\", not %q", where, e.Address, e.StartTLS)
			}
		}
	}

	certs := map[string]bool{}
	for i, crt := range c.Certificates {
		if crt == nil {
			add("certificates[%d] is empty", i)
			continue
		}
		where := fmt.Sprintf("certificate %q", crt.Name)
		if !nameRE.MatchString(crt.Name) {
			add("certificates[%d]: name %q must be letters, digits, dot, dash or underscore", i, crt.Name)
		}
		if certs[crt.Name] {
			add("%s is defined twice", where)
		}
		certs[crt.Name] = true
		if len(crt.Domains) == 0 {
			add("%s: no domains", where)
		}
		for _, d := range crt.Domains {
			if !validDomain(d) {
				add("%s: %q is not a domain name", where, d)
			}
		}
		if !slices.Contains(KeyTypes, crt.KeyType) {
			add("%s: key_type %q (one of %s)", where, crt.KeyType, strings.Join(KeyTypes, ", "))
		}
		if c.DNSProviders[crt.DNSProvider] == nil {
			add("%s: dns_provider %q is not defined", where, crt.DNSProvider)
		}
		for _, tn := range crt.Targets {
			if targets[tn] == nil {
				add("%s: target %q is not defined", where, tn)
			}
		}
	}
	if c.UICertificate != "" && !certs[c.UICertificate] {
		add("ui_certificate %q is not one of the certificates", c.UICertificate)
	}
	if len(c.Targets) > 0 && c.SSH.PrivateKeyFile == "" {
		add("ssh.private_key_file is mandatory when targets are defined")
	}
	if n := c.Notify.Ntfy; n != nil {
		if u, err := url.Parse(n.URL); err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" {
			add("notify.ntfy.url %q", n.URL)
		}
		if n.Topic == "" {
			add("notify.ntfy.topic is mandatory")
		}
	}
	if c.Schedule.CheckEvery.D() < 5*time.Minute {
		add("schedule.check_every must be at least 5m")
	}
	return errors.Join(errs...)
}

var labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validDomain(d string) bool {
	d = strings.ToLower(strings.TrimPrefix(d, "*."))
	if len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	for _, l := range strings.Split(d, ".") {
		if !labelRE.MatchString(l) {
			return false
		}
	}
	return true
}

// IsLoopback reports whether a listen address only accepts local connections.
func IsLoopback(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Certificate returns the certificate called name.
func (c *Config) Certificate(name string) *Certificate {
	for _, crt := range c.Certificates {
		if crt.Name == name {
			return crt
		}
	}
	return nil
}

// Target returns the target called name.
func (c *Config) Target(name string) *Target {
	for _, t := range c.Targets {
		if t.Name == name {
			return t
		}
	}
	return nil
}

// TokenExpiry returns when a DNS provider's token expires (zero if unknown).
func (p *DNSProvider) TokenExpiry() time.Time {
	t, _ := time.Parse(time.DateOnly, p.TokenExpires)
	return t
}
